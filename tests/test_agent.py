"""Offline tests: no Groq key and no EZ tools needed.

They build a fake evidence folder, run `prepare`, drop SYNTHETIC CSVs (same columns as
PECmd / MFTECmd / RECmd output) into case/out, and drive the agent loop with a scripted
fake LLM. Run:  python tests/test_agent.py
"""
import csv
import json
import os
import shutil
import sys
import tempfile
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent, evidence, ez_tools, findings  # noqa: E402

agent.TPM_LIMIT = 10**9   # no rate-limit pacing in offline tests

PF_COLS = ["SourceFilename", "SourceCreated", "SourceModified", "SourceAccessed", "ExecutableName", "Hash",
           "Size", "Version", "RunCount", "LastRun", "PreviousRun0", "PreviousRun1", "Directories",
           "FilesLoaded", "ParsingError"]
MFT_COLS = ["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath",
            "FileName", "Extension", "FileSize", "IsDirectory", "HasAds", "IsAds", "Created0x10", "Created0x30",
            "LastModified0x10", "LastModified0x30", "ZoneIdContents"]
RE_COLS = ["HivePath", "HiveType", "Description", "Category", "KeyPath", "ValueName", "ValueType", "ValueData",
           "ValueData2", "ValueData3", "Comment", "Recursive", "Deleted", "LastWriteTimestamp", "PluginDetailFile"]


def _csv(path, cols, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def build_case(tmp):
    ev = os.path.join(tmp, "evidence", "C")
    for rel, data in [("$MFT", b"mft"), ("Windows/Prefetch/TESTAPP.EXE-1234ABCD.pf", b"pf"),
                      ("Windows/System32/config/SYSTEM", b"sys"), ("Windows/System32/config/SYSTEM.LOG1", b"l"),
                      ("Windows/System32/config/SOFTWARE", b"soft"), ("Users/test/NTUSER.DAT", b"nt"),
                      ("Users/test/Documents/ignore.docx", b"x")]:
        p = os.path.join(ev, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
    case = os.path.join(tmp, "case")
    evidence.prepare_case(ev, case, "Test Analyst")
    out = os.path.join(case, "out")
    _csv(os.path.join(out, "prefetch.csv"), PF_COLS, [
        {"SourceFilename": "C:\\x\\Op-SEARCHAPP.EXE-DD93808B-00000001.pf", "ExecutableName": "Op-SEARCHAPP.EXE-DD93808B",
         "RunCount": "1", "LastRun": "2024-01-02 11:00:00", "FilesLoaded": ""},
        {"SourceFilename": "C:\\x\\NOTEPAD.EXE-AAAA.pf", "ExecutableName": "NOTEPAD.EXE", "RunCount": "4",
         "LastRun": "2024-01-02 10:00:00", "FilesLoaded": "\\VOLUME{1}\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE"},
        {"SourceFilename": "C:\\x\\TESTAPP.EXE-1234ABCD.pf", "ExecutableName": "TESTAPP.EXE", "RunCount": "2",
         "LastRun": "2024-01-03 09:30:00",
         "FilesLoaded": "\\VOLUME{1}\\WINDOWS\\SYSTEM32\\NTDLL.DLL, \\VOLUME{1}\\USERS\\TEST\\DOWNLOADS\\TESTAPP.EXE"},
    ])
    _csv(os.path.join(out, "mft.csv"), MFT_COLS, [
        {"EntryNumber": "100", "ParentPath": ".\\Users\\test\\Downloads", "FileName": "testapp.exe",
         "Extension": ".exe", "IsAds": "False", "Created0x10": "2024-01-03 09:00:00.0000000",
         "Created0x30": "2024-01-03 09:00:00.0000000"},
        {"EntryNumber": "100", "ParentPath": ".\\Users\\test\\Downloads", "FileName": "testapp.exe:Zone.Identifier",
         "Extension": ".Identifier", "IsAds": "True", "Created0x10": "2024-01-03 09:00:00.0000000",
         "ZoneIdContents": "[ZoneTransfer] ZoneId=3 HostUrl=https://example.test/testapp.exe"},
    ])
    _csv(os.path.join(out, "recmd.csv"), RE_COLS, [
        {"HivePath": "C:\\case\\Users\\test\\NTUSER.DAT", "Description": "Run key", "Category": "Autoruns",
         "KeyPath": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "ValueName": "TestApp",
         "ValueData": "C:\\Users\\test\\Downloads\\testapp.exe", "LastWriteTimestamp": "2024-01-03 09:31:00"},
        {"HivePath": "C:\\case\\Windows\\System32\\config\\SYSTEM", "Description": "USBSTOR", "Category": "Devices",
         "KeyPath": "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_Test", "ValueName": "FriendlyName",
         "ValueData": "Test USB Device", "LastWriteTimestamp": "2024-01-01 08:00:00"},
    ])
    return ev, case


def test_tools_and_safety(tmp):
    ev, case = build_case(tmp)
    before = json.load(open(os.path.join(case, "hashes_before.json")))
    assert len(before) == 6 and not any("ignore.docx" in r["file"] for r in before)
    try:
        evidence.assert_outside(os.path.join(ev, "out"), ev)
        raise AssertionError("write inside evidence was allowed")
    except PermissionError:
        pass

    r = ez_tools.run_pecmd(case, path_contains="\\\\USERS\\\\")   # doubled backslashes from the LLM still match
    assert r["returned_rows"] == 1 and r["rows"][0]["row"] == 3 and "DOWNLOADS" in r["rows"][0]["FullPath"]
    assert ez_tools.run_pecmd(case, limit=999)["returned_rows"] <= ez_tools.MAX_ROWS
    r = ez_tools.run_mftecmd(case, name_contains="testapp", ads_only=True)
    assert r["rows"][0]["row"] == 2 and "HostUrl" in r["rows"][0]["ZoneIdContents"]
    assert ez_tools.run_recmd(case, category="persistence")["rows"][0]["ValueName"] == "TestApp"
    assert ez_tools.run_recmd(case, category="usb")["rows"][0]["ValueData"] == "Test USB Device"

    bad = findings.save_finding(case, "x", "y", "mft.csv", 999)
    assert bad["saved"] is False                       # no guessing: row must exist
    wrong_row = findings.save_finding(case, "python.exe executed", "d", "prefetch.csv", 3)
    assert wrong_row["saved"] is False                 # row 2 is TESTAPP.EXE, not python.exe
    fake_time = findings.save_finding(case, "TESTAPP.EXE ran", "d", "prefetch.csv", 3, "", "2026-12-11 13:00:00")
    assert fake_time["saved"] is False                 # invented timestamp is refused
    assert ez_tools.run_pecmd(case, max_run_count=2)["rows"][0]["ExecutableName"] == "TESTAPP.EXE"
    ez_tools.COMMON_EXES.add("notepad.exe")
    assert [r["ExecutableName"] for r in ez_tools.run_pecmd(case)["rows"]] == ["TESTAPP.EXE"]   # known-good hidden
    assert len(ez_tools.run_pecmd(case, hide_common=False)["rows"]) == 3
    ez_tools.COMMON_EXES.discard("notepad.exe")
    assert not any(r["SourceFilename"].lower().startswith("op-") for r in ez_tools.run_pecmd(case)["rows"])
    usb = findings.save_finding(case, "USB stick seen", "The USB device (Ven_Test) was connected", "recmd.csv", 2)
    assert usb["saved"], usb                           # registry rows: words from the data count
    data = json.load(open(os.path.join(case, "findings.json")))
    data.pop(); json.dump(data, open(os.path.join(case, "findings.json"), "w"))
    good = findings.save_finding(case, "TESTAPP.EXE executed", "d", "prefetch.csv", 3, "program-execution",
                                 "2024-01-03 09:30:00")
    assert good["saved"] and good["id"] == "F-001"
    v = evidence.verify_evidence(case)
    assert v["all_match"]
    print("tools + evidence safety: OK")
    return case


class FakeLLM:
    """Plays a scripted sequence of model replies (tool calls, then a final answer)."""

    def __init__(self, script):
        self.script = list(script)
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kw):
        step = self.script.pop(0)
        if isinstance(step, str):
            msg = NS(content=step, tool_calls=None)
        else:
            calls = [NS(id=f"c{i}", type="function",
                        function=NS(name=n, arguments=json.dumps(a)),
                        model_dump=lambda n=n, a=a, i=i: {"id": f"c{i}", "type": "function",
                                                          "function": {"name": n, "arguments": json.dumps(a)}})
                     for i, (n, a) in enumerate(step)]
            msg = NS(content="", tool_calls=calls)
        return NS(choices=[NS(message=msg)])


def test_agent_loop(case):
    llm = FakeLLM([
        [("load_skill", {"skill_name": "evidence-safety"})],
        [("load_skill", {"skill_name": "program-execution"}), ("run_pecmd", {"path_contains": "\\USERS\\"})],
        [("run_mftecmd", {"name_contains": "testapp", "ads_only": True})],
        [("save_finding", {"title": "testapp.exe downloaded", "description": "Zone.Identifier HostUrl",
                           "source_file": "mft.csv", "source_row": 2, "category": "download"})],
        [("load_skill", {"skill_name": "persistence-and-usb"}), ("run_recmd", {"category": "persistence"})],
        [("save_finding", {"title": "Run key starts testapp.exe", "description": "NTUSER Run",
                           "source_file": "recmd.csv", "source_row": 1, "category": "persistence"})],
        [("verify_evidence", {}), ("load_skill", {"skill_name": "report-writing"})],
        [("write_report", {"executive_summary": "TEST summary F-001..F-003.", "conclusion": "TEST conclusion."})],
        "Done. report.md written.",
    ])
    answer, msgs = agent.run_agent(case, agent.INVESTIGATE_TASK, client=llm, verbose=False)
    assert answer.startswith("Done")
    rep = open(os.path.join(case, "report.md"), encoding="utf-8").read()
    assert "ALL HASHES MATCH" in rep and "`out/mft.csv` row 2" in rep and "F-003" in rep
    assert len(json.load(open(os.path.join(case, "findings.json")))) == 3
    print("agent loop + report.md: OK")


def test_investigate_phases(tmp):
    _, case = build_case(os.path.join(tmp, "phases"))
    llm = FakeLLM([
        [("load_skill", {"skill_name": "program-execution"}), ("run_pecmd", {"max_run_count": 2})],
        [("save_finding", {"title": "TESTAPP.EXE executed twice", "description": "Prefetch row",
                           "source_file": "prefetch.csv", "source_row": 3, "timestamp_utc": "2024-01-03 09:30:00"})],
        "Phase 1 done.",
        [("run_recmd", {"category": "persistence"})],
        [("save_finding", {"title": "Run value TestApp", "description": "starts at logon",
                           "source_file": "recmd.csv", "source_row": 1})],
        "Phase 2 done.",
        [("run_recmd", {"category": "usb"})],
        [("save_finding", {"title": "Test USB Device connected", "description": "USBSTOR",
                           "source_file": "recmd.csv", "source_row": 2})],
        "Phase 3 done.",
        [("load_skill", {"skill_name": "report-writing"}), ("verify_evidence", {})],
        [("write_report", {"executive_summary": "F-001..F-003", "conclusion": "TEST"})],
        "Phase 4 done.",
    ])
    report = agent.investigate(case, client=llm, verbose=False)
    rep = open(report, encoding="utf-8").read()
    assert "F-003" in rep and "ALL HASHES MATCH" in rep
    print("phased investigate: OK")


def test_skills():
    s = agent.list_skills()
    assert set(s) == {"evidence-safety", "program-execution", "persistence-and-usb", "report-writing"}
    assert all(s.values())
    assert "error" in agent.load_skill("../agent")
    print("skills: OK")


if __name__ == "__main__":
    tmp = tempfile.mkdtemp()
    try:
        test_skills()
        c = test_tools_and_safety(tmp)
        test_agent_loop(c)
        test_investigate_phases(tmp)
        print("\nALL TESTS PASSED")
    finally:
        for root, dirs, files in os.walk(tmp):
            for n in files:
                os.chmod(os.path.join(root, n), 0o600)
        shutil.rmtree(tmp)
