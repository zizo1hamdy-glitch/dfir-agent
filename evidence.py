"""Evidence safety: work on a copy, hash before and after, never write to the originals.

`prepare_case` runs ONCE before the AI is involved (plain Python, no LLM):
  1. finds the artifacts the agent needs inside the evidence folder (KAPE output),
  2. hashes every original (SHA-256) -> case/hashes_before.json,
  3. copies them into case/evidence_copy/ and checks each copy hash matches,
  4. marks the copies read-only so no tool can change them.

`verify_evidence` hashes the originals again and compares with hashes_before.json.
"""
import hashlib
import json
import os
import shutil
import stat
from datetime import datetime, timezone

# Artifacts the assignment needs: Prefetch, $MFT, NTUSER.DAT, SYSTEM, SOFTWARE
# (+ SAM and UsrClass.dat as extras). Transaction logs are copied so RECmd can
# replay dirty hives.
HIVE_NAMES = {"system", "software", "sam"}
USER_HIVES = {"ntuser.dat", "usrclass.dat"}


def sha256(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest().upper()


def _is_wanted(rel_path):
    """Return True if a file (path relative to the evidence root) is an artifact we copy."""
    p = rel_path.replace("\\", "/").lower()
    name = p.rsplit("/", 1)[-1]
    parts = p.split("/")
    if name == "$mft":
        return True
    if name.endswith(".pf") and "prefetch" in parts:
        return True
    if "config" in parts and "system32" in parts:
        base = name.split(".")[0]
        return base in HIVE_NAMES and (name == base or name.endswith((".log1", ".log2")))
    for hive in USER_HIVES:
        if name == hive or name in (hive + ".log1", hive + ".log2"):
            return "users" in parts
    return False


def assert_outside(path, protected_dir):
    """Refuse any write target inside the original evidence folder."""
    path = os.path.normcase(os.path.realpath(path))          # normcase: Windows paths are case-insensitive
    protected = os.path.normcase(os.path.realpath(protected_dir))
    if path == protected or path.startswith(protected + os.sep):
        raise PermissionError(f"Refusing to write inside the evidence folder: {path}")


def prepare_case(evidence_dir, case_dir, analyst="Zeyad Hamdy (231003749)"):
    evidence_dir = os.path.abspath(evidence_dir)
    case_dir = os.path.abspath(case_dir)
    if not os.path.isdir(evidence_dir):
        raise FileNotFoundError(f"Evidence folder not found: {evidence_dir}")
    assert_outside(case_dir, evidence_dir)

    copy_root = os.path.join(case_dir, "evidence_copy")
    if os.path.exists(copy_root):
        raise FileExistsError(f"{copy_root} already exists. Use a new, empty case folder.")
    os.makedirs(os.path.join(case_dir, "out"), exist_ok=True)

    records = []
    for root, _dirs, files in os.walk(evidence_dir):
        for name in files:
            src = os.path.join(root, name)
            rel = os.path.relpath(src, evidence_dir)
            if not _is_wanted(rel):
                continue
            before = sha256(src)
            dst = os.path.join(copy_root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)  # read from original, write only to the copy
            copy_hash = sha256(dst)
            if copy_hash != before:
                raise IOError(f"Copy hash mismatch for {rel}")
            os.chmod(dst, stat.S_IREAD)  # working copy is read-only too
            records.append({"file": rel, "sha256": before, "size": os.path.getsize(src)})

    if not records:
        raise FileNotFoundError("No Prefetch, $MFT or registry hives found in the evidence folder.")

    case = {
        "analyst": analyst,
        "evidence_dir": evidence_dir,
        "evidence_copy": copy_root,
        "prepared_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "file_count": len(records),
    }
    _write_json(os.path.join(case_dir, "case.json"), case)
    _write_json(os.path.join(case_dir, "hashes_before.json"), records)
    return case, records


def verify_evidence(case_dir):
    """Re-hash the ORIGINAL files and compare with the hashes taken before analysis."""
    case = load_case(case_dir)
    before = _read_json(os.path.join(case_dir, "hashes_before.json"))
    results, all_match = [], True
    for rec in before:
        src = os.path.join(case["evidence_dir"], rec["file"])
        after = sha256(src) if os.path.exists(src) else "MISSING"
        match = after == rec["sha256"]
        all_match &= match
        results.append({"file": rec["file"], "before": rec["sha256"], "after": after, "match": match})
    out = {
        "checked_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "all_match": all_match,
        "files_checked": len(results),
        "results": results,
    }
    _write_json(os.path.join(case_dir, "hashes_after.json"), out)
    return out


def load_case(case_dir):
    path = os.path.join(case_dir, "case.json")
    if not os.path.exists(path):
        raise FileNotFoundError("Case not prepared. Run: python agent.py prepare --evidence <dir> --case <dir>")
    return _read_json(path)


def _write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)
