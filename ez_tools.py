"""One Python function per Eric Zimmerman tool.

Each function:
  * runs the EZ tool ONCE on the read-only evidence copy (output goes to case/out),
  * reuses that CSV on later calls (fast, and the evidence is parsed only once),
  * filters the rows and returns AT MOST 20 useful rows,
  * gives every row its source: the CSV file name and the row number
    (row 1 = first data row, the same as the "Line" column in Timeline Explorer).
"""
import csv
import glob
import os
import re
import subprocess
import sys

from evidence import assert_outside, load_case

MAX_ROWS = 20
FIELD_LIMIT = 110          # long cells are cut so the LLM context stays small
csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


# ----------------------------------------------------------------- helpers
def _ez_dir():
    return os.environ.get("EZTOOLS_DIR", r"C:\Tools\net")


def find_exe(name):
    """Find PECmd.exe / MFTECmd.exe / RECmd.exe under EZTOOLS_DIR (searches subfolders)."""
    hits = glob.glob(os.path.join(_ez_dir(), "**", name), recursive=True)
    if not hits:
        raise FileNotFoundError(f"{name} not found under EZTOOLS_DIR={_ez_dir()}")
    return sorted(hits, key=len)[0]


def _run(case_dir, cmd, log_name):
    """Run an EZ tool and log the exact command line (used in report.md)."""
    case = load_case(case_dir)
    out_dir = os.path.join(case_dir, "out")
    assert_outside(out_dir, case["evidence_dir"])          # never write into evidence
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    with open(os.path.join(case_dir, "commands.log"), "a", encoding="utf-8") as log:
        log.write(f"[{log_name}] exit={proc.returncode}\n  " + subprocess.list2cmdline(cmd) + "\n")
    if proc.returncode != 0:
        raise RuntimeError(f"{log_name} failed (exit {proc.returncode}): {proc.stderr[-400:] or proc.stdout[-400:]}")
    return proc


def _out(case_dir, name):
    return os.path.join(case_dir, "out", name)


def _rows(path):
    """Stream CSV rows as (row_number, dict). Row 1 = first data row."""
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f), start=1):
            yield i, row


def _cut(value):
    value = (value or "").strip()
    return value if len(value) <= FIELD_LIMIT else value[:FIELD_LIMIT] + "..."


def _pick(row, fields):
    return {k: _cut(row.get(k, "")) for k in fields if (row.get(k) or "").strip()}


def _base(path):
    """File name from a Windows or Linux path."""
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def _norm(text):
    """Lower-case and collapse '\\\\' or '/' to a single '\\' so path filters match however the model escapes them."""
    text = (text or "").lower().replace("/", "\\")
    while "\\\\" in text:
        text = text.replace("\\\\", "\\")
    return text.strip()


def _limit(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 8
    return max(1, min(n, MAX_ROWS))


def _result(tool, source_file, total, rows, note=""):
    return {
        "tool": tool,
        "source_file": source_file,
        "matched_rows": total,
        "returned_rows": len(rows),
        "note": note or f"Showing at most {MAX_ROWS} rows. 'row' = data row number in {source_file}.",
        "rows": rows,
    }


# ----------------------------------------------------------------- PECmd
# Allowlist of common built-in Windows / installer programs. Hiding them (known-good filtering)
# leaves the unusual programs an analyst should look at. Use hide_common=False to see everything.
COMMON_EXES = {
    "svchost.exe", "dllhost.exe", "runtimebroker.exe", "backgroundtaskhost.exe", "backgroundtransferhost.exe",
    "conhost.exe", "csrss.exe", "smss.exe", "winlogon.exe", "logonui.exe", "userinit.exe", "explorer.exe",
    "dwm.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "fontdrvhost.exe", "searchapp.exe",
    "searchfilterhost.exe", "searchprotocolhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "textinputhost.exe", "applicationframehost.exe", "systemsettings.exe", "systemsettingsadminflows.exe",
    "settingsynchost.exe", "securityhealthservice.exe", "securityhealthsystray.exe", "securityhealthhost.exe",
    "sechealthui.exe", "smartscreen.exe", "chxsmartscreen.exe", "msmpeng.exe", "mpcmdrun.exe", "am_delta.exe",
    "updateplatform.exe", "mousocoreworker.exe", "wuauclt.exe", "tiworker.exe", "trustedinstaller.exe",
    "sppsvc.exe", "sppextcomobj.exe", "slui.exe", "audiodg.exe", "wmiprvse.exe", "wmiadap.exe", "wmiapsrv.exe",
    "mscorsvw.exe", "ngen.exe", "ngentask.exe", "vssvc.exe", "defrag.exe", "drvinst.exe", "dashost.exe",
    "wudfhost.exe", "sgrmbroker.exe", "consent.exe", "pickerhost.exe", "wwahost.exe", "localbridge.exe",
    "firstlogonanim.exe", "useroobebroker.exe", "oobenetworkconnectionflow.exe", "genvalobj.exe",
    "windows.warp.jitservice.exe", "browser_broker.exe", "microsoftedge.exe", "microsoftedgecp.exe",
    "microsoftedgesh.exe", "bytecodegenerator.exe", "onedrive.exe", "onedrivesetup.exe", "filesyncconfig.exe",
    "vcredist_x64.exe", "vcredist_x86.exe", "vc_redist.x64.exe", "vc_redist.x86.exe", "msiexec.exe",
    "vmtoolsd.exe", "vm3dservice.exe", "vgauthservice.exe", "vmwareresolutionset.exe", "mobsync.exe",
    "wlrmdr.exe", "verclsid.exe", "msdtc.exe", "wowreg32.exe", "comreg.exe", "lpremove.exe", "fsquirt.exe",
}


def run_pecmd(case_dir, executable="", path_contains="", max_run_count=0, hide_common=True,
              sort_by="last_run", limit=8):
    """Prefetch -> which programs ran, how many times, and when (last 8 run times)."""
    csv_name = "prefetch.csv"
    path = _out(case_dir, csv_name)
    if not os.path.exists(path):
        case = load_case(case_dir)
        pf_dirs = [d for d in glob.glob(os.path.join(case["evidence_copy"], "**", "*"), recursive=True)
                   if os.path.isdir(d) and os.path.basename(d).lower() == "prefetch"]
        if not pf_dirs:
            raise FileNotFoundError("No Prefetch folder in the evidence copy.")
        _run(case_dir, [find_exe("PECmd.exe"), "-d", pf_dirs[0], "--csv", os.path.join(case_dir, "out"),
                        "--csvf", csv_name, "-q"], "PECmd")

    exe_f, path_f = executable.lower(), _norm(path_contains)
    matches = []
    for n, r in _rows(path):
        name = r.get("ExecutableName", "")
        if exe_f and exe_f not in name.lower():
            continue
        if hide_common and not exe_f and (name.lower() in COMMON_EXES or
                                           _base(r.get("SourceFilename", "")).lower().startswith("op-")):
            continue                          # 'Op-*.pf' = Windows operation traces, not separate programs
        # full path of the exe is inside FilesLoaded
        full = next((p.strip() for p in r.get("FilesLoaded", "").split(",")
                     if p.strip().lower().endswith("\\" + name.lower())), "")
        if path_f and path_f not in full.lower():
            continue
        try:                                  # least-frequency analysis: rarely run programs
            if max_run_count and int(r.get("RunCount") or 0) > int(max_run_count):
                continue
        except ValueError:
            pass
        full = re.sub(r"^\\VOLUME\{[^}]*\}", "", full)        # drop the volume id prefix
        item = {"row": n, "ExecutableName": name, "FullPath": _cut(full)}
        item.update(_pick(r, ["RunCount", "LastRun", "PreviousRun0", "SourceFilename"]))
        item["SourceFilename"] = _base(r.get("SourceFilename", ""))
        matches.append(item)

    if sort_by == "run_count":
        matches.sort(key=lambda x: int(x.get("RunCount") or 0), reverse=True)
    else:
        matches.sort(key=lambda x: x.get("LastRun", ""), reverse=True)
    return _result("PECmd", csv_name, len(matches), matches[:_limit(limit)],
                   "Times are UTC. LastRun = most recent execution; RunCount = times run."
                   + (" Common Windows programs are hidden (hide_common=true)." if hide_common and not exe_f else ""))


# ----------------------------------------------------------------- MFTECmd
MFT_FIELDS = ["EntryNumber", "ParentPath", "FileName", "Extension", "FileSize", "InUse", "IsAds",
              "Created0x10", "Created0x30", "LastModified0x10", "ZoneIdContents"]


def run_mftecmd(case_dir, name_contains="", path_contains="", extension="", created_after="",
                created_before="", ads_only=False, sort="created_desc", limit=8):
    """$MFT -> files: names, full paths, created times (0x10 and 0x30), ADS / Zone.Identifier."""
    csv_name = "mft.csv"
    path = _out(case_dir, csv_name)
    if not os.path.exists(path):
        case = load_case(case_dir)
        mft = os.path.join(case["evidence_copy"], "$MFT")
        if not os.path.exists(mft):
            hits = [p for p in glob.glob(os.path.join(case["evidence_copy"], "**", "*"), recursive=True)
                    if os.path.basename(p).lower() == "$mft"]
            if not hits:
                raise FileNotFoundError("No $MFT in the evidence copy.")
            mft = hits[0]
        _run(case_dir, [find_exe("MFTECmd.exe"), "-f", mft, "--csv", os.path.join(case_dir, "out"),
                        "--csvf", csv_name], "MFTECmd")

    name_f, path_f = name_contains.lower(), _norm(path_contains)
    ext_f = extension.lower() if not extension or extension.startswith(".") else "." + extension.lower()
    matches = []
    for n, r in _rows(path):
        if name_f and name_f not in r.get("FileName", "").lower():
            continue
        if path_f and path_f not in _norm(r.get("ParentPath", "")):
            continue
        if ext_f and r.get("Extension", "").lower() != ext_f:
            continue
        created = r.get("Created0x10", "")
        if created_after and created < created_after:
            continue
        if created_before and created > created_before:
            continue
        if ads_only and str(r.get("IsAds", "")).lower() != "true":
            continue
        item = {"row": n}
        item.update(_pick(r, MFT_FIELDS))
        matches.append(item)
        if len(matches) > 50000:      # safety cap on very broad filters
            break

    key = "Created0x10"
    matches.sort(key=lambda x: x.get(key, ""), reverse=(sort != "created_asc"))
    return _result("MFTECmd", csv_name, len(matches), matches[:_limit(limit)],
                   "Times are UTC. 0x10=$STANDARD_INFORMATION (changeable), 0x30=$FILE_NAME (kernel). "
                   "ParentPath '.' = volume root (C:).")


# ----------------------------------------------------------------- RECmd
PRESETS = {
    "persistence": ["currentversion\\run", "runonce", "winlogon", "startup", "autorun", "taskcache", "persistence"],
    "services": ["imagepath"],
    "usb": ["usbstor", "usb", "mounteddevices", "mountpoints2", "portable devices", "emdmgmt"],
    "system": ["computername", "timezone", "currentversion", "tcpip", "network"],
}


def run_recmd(case_dir, category="persistence", keyword="", hive="", limit=8):
    """Registry hives -> persistence (Run keys, services) and USB devices, via a RECmd batch file."""
    csv_name = "recmd.csv"
    path = _out(case_dir, csv_name)
    if not os.path.exists(path):
        case = load_case(case_dir)
        exe = find_exe("RECmd.exe")
        batch = os.environ.get("RECMD_BATCH") or _default_batch(exe)
        _run(case_dir, [exe, "-d", case["evidence_copy"], "--bn", batch, "--csv",
                        os.path.join(case_dir, "out"), "--csvf", csv_name], "RECmd")

    words = PRESETS.get(category.lower(), [category.lower()]) if category else []
    kw, hive_f = keyword.lower(), hive.lower()
    matches = []
    for n, r in _rows(path):
        text = " ".join([r.get("Category", ""), r.get("Description", ""), r.get("KeyPath", ""),
                         r.get("ValueName", "")]).lower()
        if words and not any(w in text for w in words):
            continue
        if kw and kw not in (text + " " + r.get("ValueData", "").lower()):
            continue
        if hive_f and hive_f not in r.get("HivePath", "").lower():
            continue
        item = {"row": n, "Hive": _base(r.get("HivePath", ""))}
        item.update(_pick(r, ["Category", "Description", "KeyPath", "ValueName", "ValueData",
                              "ValueData2", "LastWriteTimestamp", "Deleted"]))
        matches.append(item)

    matches.sort(key=lambda x: x.get("LastWriteTimestamp", ""), reverse=True)
    return _result("RECmd", csv_name, len(matches), matches[:_limit(limit)],
                   "LastWriteTimestamp is UTC and belongs to the KEY, not the single value.")


def _default_batch(exe):
    folder = os.path.join(os.path.dirname(exe), "BatchExamples")
    for name in ("Kroll_Batch.reb", "RECmd_Batch_MC.reb", "DFIRBatch.reb"):
        p = os.path.join(folder, name)
        if os.path.exists(p):
            return p
    any_reb = glob.glob(os.path.join(folder, "*.reb"))
    if not any_reb:
        raise FileNotFoundError("No RECmd batch (.reb) file found. Set RECMD_BATCH.")
    return any_reb[0]
