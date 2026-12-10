#!/usr/bin/env python3
"""Offline SELinux & property_contexts validator/reconciler for HyperOS_OnePlus.

Runs before repacking images:
1. Collects split SELinux CIL files across system/system_ext/product/vendor/odm
   matching vendor/etc/selinux/plat_sepolicy_vers.txt.
2. Deduplicates conflicting `(typeattribute <name>)`, `(type <name>)`, and
   `(typealias <name>)` declarations across split CIL files, keeping the first
   declaration and preserving all `(typeattributeset ...)` and rules.
3. Deduplicates conflicting `(genfscon ...)` and `(fsuse ...)` rules across
   split CIL files (priority: plat > vendor/odm > system_ext/product), preventing
   `Problems processing genfscon rules / Post process failed` in secilc.
4. Reconciles all 5 *_property_contexts files (removes duplicates and unknown
   SELinux types, retaining vendor/odm hardware routes over donor entries).
5. Compiles the combined CIL policy with `secilc` to verify zero errors before
   repacking and uploading images.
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
SINGLE_DECL_LINE_RE = re.compile(
    r"^\s*\(\s*(typeattribute|type|typealias)\s+([A-Za-z0-9_.-]+)\s*\)\s*$"
)
# Matches:
#   (genfscon sysfs "/devices/..." (u object_r ...))
#   (genfscon proc "/foo" -f (u object_r ...))
GENFSCON_LINE_RE = re.compile(
    r'^\s*\(\s*genfscon\s+([^\s()]+)\s+("[^"]*"|[^\s()]+)(?:\s+(-[a-zA-Z]))?\s+\('
)
FSUSE_LINE_RE = re.compile(
    r'^\s*\(\s*fsuse\s+([^\s()]+)\s+("[^"]*"|[^\s()]+)\s+\('
)
GENFS_VER_RE = re.compile(r"plat_sepolicy_genfs_(\d+)\.cil$")
AT_LINE_RE = re.compile(r"at\s+(/[^:\s]+):(\d+)")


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
    ]
    if vers:
        candidates.extend([
            f"system/system/etc/selinux/mapping/{vers}.cil",
            f"system/system/etc/selinux/mapping/{vers}.compat.cil",
        ])
    candidates.append("system_ext/etc/selinux/system_ext_sepolicy.cil")
    if vers:
        candidates.extend([
            f"system_ext/etc/selinux/mapping/{vers}.cil",
            f"system_ext/etc/selinux/mapping/{vers}.compat.cil",
        ])
    candidates.append("product/etc/selinux/product_sepolicy.cil")
    if vers:
        candidates.extend([
            f"product/etc/selinux/mapping/{vers}.cil",
            f"product/etc/selinux/mapping/{vers}.compat.cil",
        ])
    candidates.extend([
        "vendor/etc/selinux/vendor_sepolicy.cil",
        "vendor/etc/selinux/plat_pub_versioned.cil",
        "odm/etc/selinux/odm_sepolicy.cil",
    ])

    cils = []
    for rel in candidates:
        full = os.path.join(work, rel)
        if os.path.isfile(full):
            cils.append(full)

    vers_int = int(vers) if vers.isdigit() else None
    for extra in sorted(glob.glob(os.path.join(work, "system/system/etc/selinux/plat_sepolicy_genfs_*.cil"))):
        m = GENFS_VER_RE.search(os.path.basename(extra))
        if m and vers_int is not None and int(m.group(1)) > vers_int:
            continue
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


def deduplicate_cil_declarations(work, cils):
    """Remove duplicate `(typeattribute X)`, `(type X)`, `(typealias X)` across split CILs."""
    seen = {}
    counts = {"typeattribute": 0, "type": 0, "typealias": 0}
    sample_logs = 0

    for path in cils:
        rel = os.path.relpath(path, work)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()

        new_lines = []
        changed = False
        for idx, line in enumerate(lines, 1):
            m = SINGLE_DECL_LINE_RE.match(line)
            if m:
                kind, sym = m.group(1), m.group(2)
                if sym in seen:
                    prev_kind, prev_loc = seen[sym]
                    counts[kind] = counts.get(kind, 0) + 1
                    changed = True
                    if sample_logs < 20:
                        log(
                            f"[SELINUX] REMOVED duplicate {kind} '{sym}' in {rel}:{idx} "
                            f"(already declared as {prev_kind} in {prev_loc})"
                        )
                        sample_logs += 1
                    continue
                seen[sym] = (kind, f"{rel}:{idx}")
            new_lines.append(line)

        if changed:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(new_lines) + "\n")

    log(
        f"[SELINUX] CIL deduplication complete: "
        f"{counts['typeattribute']} typeattributes, {counts['type']} types, "
        f"{counts['typealias']} typealiases removed"
    )
    return counts


def _genfs_priority(rel):
    norm = rel.replace("\\", "/")
    if norm.startswith("system/"):
        return 0
    if norm.startswith("vendor/") or norm.startswith("odm/"):
        return 1
    if norm.startswith("system_ext/"):
        return 2
    if norm.startswith("product/"):
        return 3
    return 4


def deduplicate_genfscon_and_fsuse(work, cils):
    """Deduplicate `(genfscon ...)` and `(fsuse ...)` across split CILs.

    Priority: system (plat) > vendor/odm (OnePlus hardware) > system_ext/product (donor).
    """
    ordered = sorted(cils, key=lambda p: _genfs_priority(os.path.relpath(p, work)))
    seen_genfs = {}  # (fstype, path, filetype) -> rel:line
    seen_fsuse = {}  # (behavior, fstype) -> rel:line
    genfs_removed = 0
    fsuse_removed = 0
    sample_logs = 0

    for path in ordered:
        rel = os.path.relpath(path, work)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()

        new_lines = []
        changed = False
        for idx, line in enumerate(lines, 1):
            gm = GENFSCON_LINE_RE.match(line)
            if gm:
                fstype = gm.group(1)
                gpath = gm.group(2).strip('"')
                ftype = gm.group(3) or ""
                key = (fstype, gpath, ftype)
                if key in seen_genfs:
                    genfs_removed += 1
                    changed = True
                    if sample_logs < 30:
                        log(
                            f"[SELINUX] REMOVED duplicate genfscon ({fstype} {gpath} {ftype}) "
                            f"in {rel}:{idx} (kept {seen_genfs[key]})"
                        )
                        sample_logs += 1
                    continue
                seen_genfs[key] = f"{rel}:{idx}"
                new_lines.append(line)
                continue

            fm = FSUSE_LINE_RE.match(line)
            if fm:
                key = (fm.group(1), fm.group(2).strip('"'))
                if key in seen_fsuse:
                    fsuse_removed += 1
                    changed = True
                    if sample_logs < 30:
                        log(
                            f"[SELINUX] REMOVED duplicate fsuse {key} "
                            f"in {rel}:{idx} (kept {seen_fsuse[key]})"
                        )
                        sample_logs += 1
                    continue
                seen_fsuse[key] = f"{rel}:{idx}"
                new_lines.append(line)
                continue

            new_lines.append(line)

        if changed:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(new_lines) + "\n")

    log(f"[SELINUX] genfscon/fsuse deduplication complete: {genfs_removed} genfscon, {fsuse_removed} fsuse removed")
    return genfs_removed, fsuse_removed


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
    seen = {}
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


def dump_error_context(stderr_text):
    seen_locs = set()
    for m in AT_LINE_RE.finditer(stderr_text):
        fpath, lno = m.group(1), int(m.group(2))
        if (fpath, lno) in seen_locs or not os.path.isfile(fpath):
            continue
        seen_locs.add((fpath, lno))
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            start = max(1, lno - 2)
            end = min(len(lines), lno + 2)
            log(f"[SELINUX] context around {fpath}:{lno}:")
            for i in range(start, end + 1):
                mark = ">>" if i == lno else "  "
                log(f"  {mark} {i}: {lines[i-1]}")
        except OSError:
            pass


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
        cmd = [secilc, "-M", "true", "-G", "-N", "-v", "-o", out_bin, "-f", "/dev/null"] + cils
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
            dump_error_context(res.stderr)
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
    deduplicate_cil_declarations(work, cils)
    deduplicate_genfscon_and_fsuse(work, cils)
    known_types = extract_known_types(cils)
    reconcile_property_contexts(work, known_types)
    return compile_with_secilc(cils)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
