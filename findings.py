"""save_finding -> findings.json, and write_report -> report.md.

save_finding refuses any finding whose source (CSV file + row) does not exist,
and stores a copy of that row, so every line of the report can be traced back.
"""
import json
import os
import re
from datetime import datetime, timezone

from ez_tools import _rows, _cut
from evidence import load_case, verify_evidence

KNOWN_SOURCES = {"prefetch.csv": "PECmd", "mft.csv": "MFTECmd", "recmd.csv": "RECmd"}
KEEP_FIELDS = ["ExecutableName", "RunCount", "LastRun", "PreviousRun0", "SourceFilename", "ParentPath", "FileName",
               "EntryNumber", "Created0x10", "Created0x30", "ZoneIdContents", "HivePath", "Category",
               "Description", "KeyPath", "ValueName", "ValueData", "LastWriteTimestamp"]


def _findings_path(case_dir):
    return os.path.join(case_dir, "findings.json")


def load_findings(case_dir):
    p = _findings_path(case_dir)
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def save_finding(case_dir, title, description, source_file, source_row, category="",
                 timestamp_utc="", confidence="high"):
    source_file = os.path.basename(source_file)
    if source_file not in KNOWN_SOURCES:
        return {"saved": False, "error": f"Unknown source_file. Use one of {list(KNOWN_SOURCES)}."}
    path = os.path.join(case_dir, "out", source_file)
    if not os.path.exists(path):
        return {"saved": False, "error": f"{source_file} does not exist yet. Run the tool first."}
    try:
        source_row = int(source_row)
    except (TypeError, ValueError):
        return {"saved": False, "error": "source_row must be a number."}

    snapshot, full_row = None, None
    for n, row in _rows(path):
        if n == source_row:
            full_row = row
            snapshot = {k: _cut(row[k]) for k in KEEP_FIELDS if (row.get(k) or "").strip()}
            break
    if snapshot is None:
        return {"saved": False, "error": f"Row {source_row} not found in {source_file}. No guessing."}

    # No guessing, check 1: the finding must talk about the item in THIS row.
    items = _row_items(source_file, full_row)
    text = (title + " " + description).lower()
    if items and not any(i.lower() in text for i in items):
        return {"saved": False, "error": f"Row {source_row} of {source_file} is about {items[:2]}, which is not "
                                         "mentioned in the finding. Check the row number and use names from that row. No guessing."}
    # No guessing, check 2: a timestamp must be copied from the row, not invented.
    ts = timestamp_utc.strip()[:16]           # compare 'YYYY-MM-DD HH:MM'
    if ts and not any(ts in (v or "") for v in full_row.values()):
        return {"saved": False, "error": f"timestamp_utc '{timestamp_utc}' does not appear in row {source_row}. "
                                         "Copy the time exactly from the row (e.g. LastRun or Created0x30)."}

    findings = load_findings(case_dir)
    fid = f"F-{max([int(x['id'][2:]) for x in findings] + [0]) + 1:03d}"
    findings.append({
        "id": fid,
        "title": title.strip(),
        "category": category.strip(),
        "description": description.strip(),
        "timestamp_utc": timestamp_utc.strip(),
        "confidence": confidence,
        "source": {"tool": KNOWN_SOURCES[source_file], "file": f"out/{source_file}", "row": source_row},
        "source_row_data": snapshot,
        "saved_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    })
    with open(_findings_path(case_dir), "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return {"saved": True, "id": fid, "source": f"out/{source_file} row {source_row}"}


def _row_items(source_file, row):
    """Names the row is about: exe name (Prefetch), file name (MFT), value/key/data names (registry)."""
    if source_file == "prefetch.csv":
        names = [row.get("ExecutableName", "")]
    elif source_file == "mft.csv":
        names = [row.get("FileName", "").split(":")[0]]           # 'x.zip:Zone.Identifier' -> 'x.zip'
    else:
        data = (row.get("ValueData", "") or "").strip('" ')
        names = [row.get("ValueName", ""), row.get("KeyPath", "").rstrip("\\").split("\\")[-1],
                 data.split("\\")[-1].split(" ")[0], data]
    skip = {"multiple", "(default)", "default"}
    out = [n.strip() for n in names if len((n or "").strip()) >= 3 and n.strip().lower() not in skip]
    if source_file == "recmd.csv":
        # registry rows: also accept distinctive words from the data (device name, serial, program)
        generic = {"disk", "device", "devices", "dosdevices", "volume", "name", "data", "value", "prod", "ven",
                   "rev", "usbstor", "mounteddevices", "software", "microsoft", "windows", "currentversion",
                   "system", "controlset001", "enum", "storage", "class", "true", "false"}
        blob = " ".join(row.get(k, "") or "" for k in ("ValueName", "ValueData", "ValueData2", "ValueData3", "KeyPath"))
        out += [w for w in re.findall(r"[A-Za-z0-9]{5,}", blob) if w.lower() not in generic][:40]
    return out


def _md(text):
    return (text or "").replace("|", "\\|").replace("\n", " ")


def write_report(case_dir, executive_summary, conclusion, limitations="", model=""):
    case = load_case(case_dir)
    findings = load_findings(case_dir)
    if not findings:
        return {"written": False, "error": "No saved findings. Save findings first (report-writing skill)."}
    integrity = verify_evidence(case_dir)
    commands = ""
    log = os.path.join(case_dir, "commands.log")
    if os.path.exists(log):
        with open(log, encoding="utf-8") as f:
            commands = f.read().strip()

    L = []
    L.append("# Windows Forensic Investigation Report\n")
    L.append(f"**Analyst:** {case['analyst']}  ")
    L.append(f"**Report generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}  ")
    L.append(f"**Agent model:** {model or 'n/a'}  ")
    L.append(f"**Evidence folder:** `{case['evidence_dir']}`\n")

    L.append("## 1. Executive summary\n")
    L.append(executive_summary.strip() + "\n")

    L.append("## 2. Evidence and integrity\n")
    L.append(f"The agent worked only on a read-only copy (`evidence_copy/`). {integrity['files_checked']} "
             f"original files were hashed (SHA-256) before and after the analysis.\n")
    L.append(f"**Result: {'ALL HASHES MATCH - evidence unchanged' if integrity['all_match'] else 'HASH MISMATCH - see table'}**\n")
    L.append("| File | SHA-256 before | After matches |")
    L.append("|---|---|---|")
    for r in integrity["results"]:
        L.append(f"| `{_md(r['file'])}` | `{r['before'][:16]}...` | {'yes' if r['match'] else '**NO**'} |")
    L.append("\nFull hashes: `hashes_before.json` and `hashes_after.json`.\n")

    L.append("## 3. Tools and commands\n")
    L.append("Eric Zimmerman tools PECmd (Prefetch), MFTECmd ($MFT) and RECmd (registry, batch file). "
             "Each tool ran once; its CSV output is in `out/`.\n")
    if commands:
        L.append("```\n" + commands + "\n```\n")

    L.append("## 4. Findings summary\n")
    L.append("| ID | Finding | Time (UTC) | Source (file, row) |")
    L.append("|---|---|---|---|")
    for f in findings:
        s = f["source"]
        L.append(f"| {f['id']} | {_md(f['title'])} | {_md(f['timestamp_utc']) or '-'} | `{s['file']}` row {s['row']} |")
    L.append("")

    L.append("## 5. Findings in detail\n")
    for f in findings:
        s = f["source"]
        L.append(f"### {f['id']} - {f['title']}\n")
        if f["category"]:
            L.append(f"**Category:** {f['category']}  ")
        L.append(f"**Confidence:** {f['confidence']}  ")
        L.append(f"**Source:** {s['tool']} -> `{s['file']}`, row {s['row']}\n")
        L.append(f["description"] + "\n")
        L.append("Evidence (copied from the source row):\n")
        L.append("| Column | Value |")
        L.append("|---|---|")
        for k, v in f["source_row_data"].items():
            L.append(f"| {k} | `{_md(v)}` |")
        L.append("")

    L.append("## 6. Limitations\n")
    L.append((limitations.strip() or "Only Prefetch, $MFT and registry hives were analysed.") + "\n")
    L.append("## 7. Conclusion\n")
    L.append(conclusion.strip() + "\n")

    path = os.path.join(case_dir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return {"written": True, "path": path, "findings": len(findings), "evidence_unchanged": integrity["all_match"]}
