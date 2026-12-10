#!/usr/bin/env python3
"""Offline SELinux, property_contexts, and BoringSSL boot-guard check for HyperOS_OnePlus.

Runs right before repacking images:
1. Suppresses `reboot_on_failure reboot,boringssl-self-check-failed` in init.rc /
   boringssl_self_test.rc (a documented early-boot bootloop cause on Android 16
   HyperOS 3 ports over OnePlus stock bases), while keeping original binaries intact.
2. Collects split SELinux CIL files in Android LoadSplitPolicy order matching
   vendor/etc/selinux/plat_sepolicy_vers.txt.
3. Reconciles all 5 *_property_contexts files (only modifies files if a real
   duplicate key or unknown SELinux type is detected; vendor/odm win collisions).
4. Compiles the combined split CIL policy using the exact AOSP init/selinux.cpp
   flags: `secilc -m -M true -G -N -c 30`.
   - Never strips valid type/typeattribute declarations (`-m` enables multiple-decls).
   - Only deduplicates conflicting `genfscon`/`fsuse` rules if the unmodified
     compile fails specifically with a genfscon/fsuse conflict, then re-verifies.
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Hardware partitions first so vendor/odm routes win property_contexts collisions.
PROP_CTX_FILES = (
    ("vendor", "vendor/etc/selinux/vendor_property_contexts"),
    ("odm", "odm/etc/selinux/odm_property_contexts"),
    ("system", "system/system/etc/selinux/plat_property_contexts"),
    ("system_ext", "system_ext/etc/selinux/system_ext_property_contexts"),
    ("product", "product/etc/selinux/product_property_contexts"),
)

BORINGSSL_RC_FILES = (
    "system/system/etc/init/hw/init.rc",
    "system/system/etc/init/boringssl_self_test.rc",
    "vendor/etc/init/boringssl_self_test.rc",
)

BORINGSSL_GUARD_RE = re.compile(
    r"^\s*reboot_on_failure\s+reboot,boringssl-self-check-failed[^\S\n]*\n",
    re.MULTILINE,
)

TYPE_DECL_RE = re.compile(r"\(\s*(?:type|typealias)\s+([A-Za-z0-9_.-]+)\s*\)")
GENFSCON_LINE_RE = re.compile(
    r'^\s*\(\s*genfscon\s+([^\s()]+)\s+("[^"]*"|[^\s()]+)(?:\s+(-[a-zA-Z]))?\s+\('
)
FSUSE_LINE_RE = re.compile(
    r'^\s*\(\s*fsuse\s+([^\s()]+)\s+("[^"]*"|[^\s()]+)\s+\('
)
GENFS_VER_RE = re.compile(r"plat_sepolicy_genfs_(\d+)\.cil$")
AT_LINE_RE = re.compile(r"at\s+(/[^:\s]+):(\d+)")
INVALID_POLICYCAP_RE = re.compile(r"Invalid policycap\s*\(([^)]+)\)")


def log(msg):
    print(msg, flush=True)


def suppress_boringssl_reboot_guards(work):
    total = 0
    for rel in BORINGSSL_RC_FILES:
        path = os.path.join(work, rel)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        updated, count = BORINGSSL_GUARD_RE.subn("", text)
        if count > 0:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(updated)
            log(f"[BOOTFIX] suppressed {count} boringssl reboot_on_failure guard(s) in {rel}")
            total += count
    log(f"[BOOTFIX] total boringssl reboot_on_failure guards suppressed: {total}")
    return total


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
        "vendor/etc/selinux/plat_pub_versioned.cil",
        "vendor/etc/selinux/vendor_sepolicy.cil",
        "odm/etc/selinux/odm_sepolicy.cil",
    ])

    cils = []
    for rel in candidates:
        full = os.path.join(work, rel)
        if os.path.isfile(full):
            cils.append(full)

    # Match Android LoadSplitPolicy: only include plat_sepolicy_genfs_<v>.cil where v <= vendor vers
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
            map_dir = os.path.join(work, "system/system/etc/selinux/mapping")
            avail = sorted(os.listdir(map_dir)) if os.path.isdir(map_dir) else []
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
                types.update(TYPE_DECL_RE.findall(f.read()))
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
    """Fallback only: deduplicate conflicting `(genfscon ...)` / `(fsuse ...)` rules."""
    ordered = sorted(cils, key=lambda p: _genfs_priority(os.path.relpath(p, work)))
    seen_genfs = {}
    seen_fsuse = {}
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


def _run_secilc(secilc, cils, verbose=False):
    with tempfile.NamedTemporaryFile(prefix="port_sepolicy_", delete=False) as tf:
        out_bin = tf.name
    try:
        # Exact AOSP system/core/init/selinux.cpp flags: -m -M true -G -N -c 30
        cmd = [secilc, "-m", "-M", "true", "-G", "-N", "-c", "30"]
        if verbose:
            cmd.append("-v")
        cmd.extend(["-o", out_bin, "-f", "/dev/null"])
        cmd.extend(cils)
        res = subprocess.run(cmd, capture_output=True, text=True)
        sz = os.path.getsize(out_bin) if (res.returncode == 0 and os.path.exists(out_bin)) else 0
        return res.returncode, res.stdout, res.stderr, sz
    finally:
        if os.path.exists(out_bin):
            os.remove(out_bin)


def _compile_with_policycap_fallback(secilc, cils, initial_combined):
    """If host secilc (e.g. Ubuntu 24.04) doesn't know a newer Android 17+ policycap
    like `functionfs_seclabel`, retry offline compile on temporary copies with only
    those unknown `(policycap ...)` lines stripped — NEVER modifying the real ROM files.
    """
    caps = sorted(set(INVALID_POLICYCAP_RE.findall(initial_combined)))
    if not caps:
        return None
    log(
        f"[SELINUX] host secilc is older than donor policycap(s) {caps}; "
        "re-validating on temporary CIL copies (ROM files remain untouched)..."
    )
    cap_res = [re.compile(rf"^\s*\(\s*policycap\s+{re.escape(c)}\s*\)\s*$") for c in caps]
    with tempfile.TemporaryDirectory(prefix="port_cil_compat_") as tmpd:
        tmp_cils = []
        for idx, src in enumerate(cils):
            dst = os.path.join(tmpd, f"{idx:02d}_{os.path.basename(src)}")
            with open(src, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            filtered = [ln for ln in lines if not any(r.match(ln) for r in cap_res)]
            with open(dst, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(filtered) + "\n")
            tmp_cils.append(dst)
        return _run_secilc(secilc, tmp_cils, verbose=False)


def compile_with_secilc(work, cils):
    secilc = shutil.which("secilc")
    if not secilc:
        log("[SELINUX] WARNING: secilc not found in PATH; skipping offline policy compile")
        return 0
    if not cils:
        log("[SELINUX] WARNING: no CIL files found; skipping offline policy compile")
        return 0

    rc, out, err, sz = _run_secilc(secilc, cils, verbose=False)
    if rc == 0:
        log(f"[SELINUX] secilc (-m -M true -G -N -c 30) offline compile PASSED cleanly! (sepolicy size: {sz} bytes)")
        return 0

    combined = (out or "") + "\n" + (err or "")
    if INVALID_POLICYCAP_RE.search(combined):
        retry = _compile_with_policycap_fallback(secilc, cils, combined)
        if retry is not None:
            rc, out, err, sz = retry
            if rc == 0:
                log(f"[SELINUX] secilc offline compile PASSED with host-policycap compat! (sepolicy size: {sz} bytes)")
                return 0
            combined = (out or "") + "\n" + (err or "")

    if "genfscon" in combined.lower() or "fsuse" in combined.lower():
        log("[SELINUX] genfscon/fsuse conflict detected under secilc -m; deduplicating conflicting rules and retrying...")
        g_rem, f_rem = deduplicate_genfscon_and_fsuse(work, cils)
        if g_rem or f_rem:
            rc, out, err, sz = _run_secilc(secilc, cils, verbose=False)
            if rc == 0:
                log(f"[SELINUX] secilc offline compile PASSED after genfscon/fsuse dedup! (sepolicy size: {sz} bytes)")
                return 0
            combined = (out or "") + "\n" + (err or "")
            if INVALID_POLICYCAP_RE.search(combined):
                retry = _compile_with_policycap_fallback(secilc, cils, combined)
                if retry is not None and retry[0] == 0:
                    log(f"[SELINUX] secilc offline compile PASSED after genfscon dedup + host-policycap compat! (sepolicy size: {retry[3]} bytes)")
                    return 0

    # Re-run with -v on final failure so exact offending rules/lines are printed
    _, v_out, v_err, _ = _run_secilc(secilc, cils, verbose=True)
    log("[SELINUX] ERROR: secilc offline compile FAILED! This ROM would bootloop at init:")
    if v_out:
        log(v_out.strip())
    if v_err:
        log(v_err.strip())
        dump_error_context(v_err)
    return rc or 1


def main(argv):
    if len(argv) < 1:
        print("usage: selinux_check.py <work_dir>", file=sys.stderr)
        return 2
    work = argv[0]
    suppress_boringssl_reboot_guards(work)
    _, cils = collect_cil_files(work)
    known_types = extract_known_types(cils)
    reconcile_property_contexts(work, known_types)
    return compile_with_secilc(work, cils)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
