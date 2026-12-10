#!/usr/bin/env python3
"""Offline SELinux & property_contexts validator/reconciler for HyperOS_OnePlus.

Runs before repacking images:
1. Collects split SELinux CIL files across system/system_ext/product/vendor/odm
   matching vendor/etc/selinux/plat_sepolicy_vers.txt and extracts all declared
   types/typealiases.
2. Reconciles all 5 *_property_contexts files:
   - Removes duplicate (property, match_kind) entries within a file or across
     partitions (retaining vendor/odm hardware routes over donor entries).
   - Removes entries referencing SELinux types absent from the combined CILs.
3. Compiles the combined CIL policy with `secilc` (if available) to catch
   second_stage_init bootloops at build time instead of on-device.
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Order matters: hardware partitions first so their routes win collisions.
PROP_CTX_FILES = (
    ("vendor", "vendor/etc/selinux/vendor_property_contexts"),
    ("odm", "odm/etc/selinux/odm_property_contexts"),
    ("system", "system/system/etc/selinux/plat_property_contexts"),
    ("system_ext", "system_ext/etc/selinux/system_ext_property_contexts"),
    ("product", "product/etc/selinux/product_property_contexts"),
)

TYPE_DECL_RE = re.compile(r"\(\s*(?:type|typealias)\s+([A-Za-z0-9_.-]+)\s*\)")


def log(msg):
    print(msg, flush=True)


def collect_cil_files(work):
    vers_path = os.path.join(work, "vendor/etc/selinux/plat_sepolicy_vers.txt")
    vers = ""
    if os.path.isfile(vers_path):
        with open(vers_path, "r", encoding="utf-8", errors="replace") as f:
            vers = f.read().strip()
    log(f"[SELINUX] vendor plat_sepolicy_vers = {vers or '<missing>'}")

    candidates = [
        "system/system/etc/selinux/plat_sepolicy.cil",
        "system_ext/etc/selinux/system_ext_sepolicy.cil",
        "product/etc/selinux/product_sepolicy.cil",
        "vendor/etc/selinux/vendor_sepolicy.cil",
        "vendor/etc/selinux/plat_pub_versioned.cil",
        "odm/etc/selinux/odm_sepolicy.cil",
    ]
    if vers:
        candidates.extend([
            f"system/system/etc/selinux/mapping/{vers}.cil",
            f"system/system/etc/selinux/mapping/{vers}.compat.cil",
            f"system_ext/etc/selinux/mapping/{vers}.cil",
            f"system_ext/etc/selinux/mapping/{vers}.compat.cil",
            f"product/etc/selinux/mapping/{vers}.cil",
            f"product/etc/selinux/mapping/{vers}.compat.cil",
        ])

    cils = []
    for rel in candidates:
        full = os.path.join(work, rel)
        if os.path.isfile(full):
            cils.append(full)

    # Also include any versioned plat_sepolicy_genfs_*.cil if present
    for extra in sorted(glob.glob(os.path.join(work, "system/system/etc/selinux/plat_sepolicy_genfs_*.cil"))):
        if extra not in cils:
            cils.append(extra)

    if vers:
        plat_map = os.path.join(work, f"system/system/etc/selinux/mapping/{vers}.cil")
        if not os.path.isfile(plat_map):
            avail = sorted(os.listdir(os.path.join(work, "system/system/etc/selinux/mapping"))) \
                if os.path.isdir(os.path.join(work, "system/system/etc/selinux/mapping")) else []
            log(f"[SELINUX] WARNING: missing system mapping/{vers}.cil! Available: {avail}")

    log(f"[SELINUX] collected {len(cils)} CIL files:")
    for c in cils:
        log("  - " + os.path.relpath(c, work))
    return vers, cils


def extract_known_types(cils):
    types = set()
    for path in cils:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            types.update(TYPE_DECL_RE.findall(text))
        except OSError as exc:
            log(f"[SELINUX] WARNING: failed to read {path}: {exc}")
    log(f"[SELINUX] discovered {len(types)} SELinux types/aliases across CILs")
    return types


def parse_prop_line(line):
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    fields = stripped.split()
    if len(fields) < 2:
        return None
    prop = fields[0]
    ctx = fields[1]
    kind = fields[2] if len(fields) > 2 and fields[2] in ("exact", "prefix") else "prefix"
    ctx_parts = ctx.split(":")
    selinux_type = ctx_parts[2] if len(ctx_parts) >= 3 else ""
    return prop, ctx, kind, selinux_type


def reconcile_property_contexts(work, known_types):
    seen = {}  # (prop, kind) -> (part, line_no, ctx)
    total_dup = 0
    total_unknown = 0

    for part, rel in PROP_CTX_FILES:
        path = os.path.join(work, rel)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = f.read().splitlines()

        new_lines = []
        changed = False
        for idx, line in enumerate(raw_lines, 1):
            parsed = parse_prop_line(line)
            if parsed is None:
                new_lines.append(line)
                continue
            prop, ctx, kind, stype = parsed
            key = (prop, kind)

            if known_types and stype and stype not in known_types:
                log(f"[PROP_CTX] REMOVED unknown type '{stype}' in {rel}:{idx} -> {prop} ({ctx})")
                total_unknown += 1
                changed = True
                continue

            if key in seen:
                prev_part, prev_line, prev_ctx = seen[key]
                log(
                    f"[PROP_CTX] REMOVED duplicate ({prop}, {kind}) in {rel}:{idx} ({ctx}); "
                    f"kept {prev_part}:{prev_line} ({prev_ctx})"
                )
                total_dup += 1
                changed = True
                continue

            seen[key] = (part, idx, ctx)
            new_lines.append(line)

        if changed:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(new_lines) + "\n")

    log(f"[PROP_CTX] reconciliation complete: {total_dup} duplicates removed, {total_unknown} unknown-type entries removed")
    return total_dup, total_unknown


def compile_with_secilc(cils):
    secilc = shutil.which("secilc")
    if not secilc:
        log("[SELINUX] WARNING: secilc not found in PATH; skipping offline policy compile")
        return 0
    if not cils:
        log("[SELINUX] WARNING: no CIL files found; skipping offline policy compile")
        return 0

    with tempfile.NamedTemporaryFile(prefix="port_sepolicy_", delete=False) as tf:
        out_bin = tf.name
    try:
        cmd = [secilc, "-M", "true", "-G", "-N", "-o", out_bin, "-f", "/dev/null"] + cils
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0:
            sz = os.path.getsize(out_bin) if os.path.exists(out_bin) else 0
            log(f"[SELINUX] secilc offline compile PASSED! (sepolicy size: {sz} bytes)")
            return 0
        log("[SELINUX] ERROR: secilc offline compile FAILED! This ROM would bootloop at init:")
        if res.stdout:
            log(res.stdout.strip())
        if res.stderr:
            log(res.stderr.strip())
        return res.returncode or 1
    finally:
        if os.path.exists(out_bin):
            os.remove(out_bin)


def main(argv):
    if len(argv) < 1:
        print("usage: selinux_check.py <work_dir>", file=sys.stderr)
        return 2
    work = argv[0]
    _, cils = collect_cil_files(work)
    known_types = extract_known_types(cils)
    reconcile_property_contexts(work, known_types)
    return compile_with_secilc(cils)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
