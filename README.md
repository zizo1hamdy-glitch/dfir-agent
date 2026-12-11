# DFIR AI Agent with Eric Zimmerman Tools

**Students:** Zeyad Hamdy (231003749) and Omar Darwish (231001056)
**Course:** Advanced DFIR, Fall 2026

A small Python AI agent that investigates a Windows case with Eric Zimmerman's **PECmd**, **MFTECmd** and **RECmd**, saves every finding with its source (CSV file + row) and writes `report.md`.
The LLM runs on **Groq** (free, OpenAI-compatible API at `https://api.groq.com/openai/v1`).

---

## Dataset

**DFIR Madness, Case 001: "The Stolen Szechuan Sauce"** (free)
https://dfirmadness.com/the-stolen-szechuan-sauce/

From the case page, download **`DESKTOP-E01.zip`** (Windows 10 desktop `DESKTOP-SDN1RPT`). The agent uses these artifacts from it:

| Artifact | Location in the image | EZ tool |
|---|---|---|
| Prefetch | `C:\Windows\Prefetch\*.pf` | PECmd |
| $MFT | `C:\$MFT` | MFTECmd |
| SYSTEM, SOFTWARE, SAM (+ .LOG1/.LOG2) | `C:\Windows\System32\config\` | RECmd |
| NTUSER.DAT, UsrClass.dat | `C:\Users\<user>\...` | RECmd |

### Extract the artifacts (FTK Imager + KAPE)
1. Unzip `DESKTOP-E01.zip`. In **FTK Imager**, go to *File > Image Mounting*, select the `.E01`, set *Mount Method* to **Block Device / Read Only** and click **Mount** (for example as `F:`).
2. In **gkape**, set *Target source* to `F:\` and *Target destination* to `D:\Szechuan\KAPE_Out`, tick **Flush**, tick the targets **`$MFT`**, **`Prefetch`** and **`RegistryHives`**, and tick **Ignore FTK warning**. Click **Execute**.
3. The evidence folder for the agent is the drive folder KAPE creates, e.g. `D:\Szechuan\KAPE_Out\F`.

---

## Project structure

```
agent.py            agent loop + CLI (prepare / ask / investigate / chat) + tool schemas
ez_tools.py         one function per EZ tool: run_pecmd, run_mftecmd, run_recmd (max 20 rows each)
evidence.py         evidence safety: copy, SHA-256 before/after, read-only copy, no writes to evidence
findings.py         save_finding -> findings.json, write_report -> report.md
skills/
  evidence-safety/SKILL.md       work on a copy, hash before and after, never write/move/delete
  program-execution/SKILL.md     Prefetch + MFT
  persistence-and-usb/SKILL.md   Registry (Run keys, services, USBSTOR, MountedDevices, MountPoints2)
  report-writing/SKILL.md        structure, a source for every finding, no guessing
tests/test_agent.py offline tests (synthetic CSVs + fake LLM), no key or EZ tools needed
.env.example        settings template (copy to .env; .env is git-ignored)
```

## How it works

```
prepare (plain Python, no AI)          agent loop (LLM on Groq)
---------------------------------      -----------------------------------------------
find Prefetch, $MFT, hives      --->   system prompt lists the 4 skills
SHA-256 every original                 LLM calls load_skill -> reads a SKILL.md playbook
copy -> case/evidence_copy (RO)        LLM calls run_pecmd / run_mftecmd / run_recmd
hashes_before.json                       (tool runs once -> out/*.csv, returns <= 20 rows,
                                          each with its row number)
                                       LLM calls save_finding(file, row) -> findings.json
                                         (refused if the row does not exist: no guessing)
                                       verify_evidence -> hashes_after.json
                                       write_report -> report.md
```

**`investigate` runs in 4 phases** (program execution, persistence, USB, report). Each phase starts with a small, fresh context so it fits Groq's free tier; findings carry over through `findings.json`. A failing API call (malformed tool call, rate limit, server error) is retried, and a phase that keeps failing is skipped without stopping the run. `report.md` is always written from the saved findings.

**Tools the LLM can call:** `load_skill`, `run_pecmd`, `run_mftecmd`, `run_recmd`, `save_finding`, `verify_evidence`, `write_report`.

**Evidence safety (enforced in code, not only in the prompt):**
- The originals are only read once, to hash and copy them. The copies are set to read-only.
- Every EZ tool writes only to `case/out`. `assert_outside()` refuses any write inside the evidence folder.
- The hashes are checked again at the end, and the result is printed at the top of `report.md`.
- No tool can delete, move or change a file.

---

## Requirements
- Windows 10/11, Python 3.10+
- Eric Zimmerman tools (PECmd, MFTECmd, RECmd with its `BatchExamples` folder), e.g. from `Get-ZimmermanTools.ps1`, plus the matching .NET runtime
- A free Groq API key from https://console.groq.com/keys

## Setup
```powershell
git clone <this repo>
cd dfir-agent
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
notepad .env        # paste your GROQ_API_KEY and check EZTOOLS_DIR
```

`.env` settings:

| Variable | Meaning | Example |
|---|---|---|
| `GROQ_API_KEY` | your key (never commit it) | `gsk_...` |
| `GROQ_MODEL` | Groq model with tool use | `openai/gpt-oss-120b` (or `openai/gpt-oss-20b`) |
| `TPM_LIMIT` | your Groq tokens-per-minute limit (free tier: 8000) | `8000` |
| `EZTOOLS_DIR` | folder that contains the EZ tools (subfolders are searched) | `C:\Users\dell\Downloads\Cases\tools\net` |
| `RECMD_BATCH` | optional: a specific RECmd batch file | `...\RECmd\BatchExamples\Kroll_Batch.reb` |

## How to run
```powershell
# 1. copy + hash the evidence (no AI involved)
python agent.py prepare --evidence D:\Szechuan\KAPE_Out\F --case D:\Szechuan\case1

# 2a. full investigation -> D:\Szechuan\case1\report.md
python agent.py investigate --case D:\Szechuan\case1

# 2b. one question
python agent.py ask --case D:\Szechuan\case1 "Which programs ran from the Downloads or Temp folders?"

# 2c. interactive (for the live demo)
python agent.py chat --case D:\Szechuan\case1
```

Output in the case folder: `hashes_before.json`, `hashes_after.json`, `commands.log`, `out/prefetch.csv`, `out/mft.csv`, `out/recmd.csv`, **`findings.json`**, **`report.md`**.
After the run, copy `findings.json` and `report.md` into the repository root for submission.

Offline test (no key, no EZ tools): `python tests/test_agent.py`

### Groq free-tier limits
The free tier allows about **8,000 tokens per minute** per model. The agent is built for this:
- every request is kept small (old tool outputs are shortened, tool rows are compact, `reasoning_effort=low`);
- it counts the tokens used in the last minute and **waits** before sending a request that would go over the limit;
- if Groq still answers 413 (too large) or 429 (rate limit), it shortens the history or waits, then retries.

A full `investigate` run therefore takes several minutes; the `... pacing` lines are normal.

---

## Test findings (checked by hand before running the agent)

Run the tools manually once and note 3-4 findings, then check that the agent finds the same rows:

```powershell
PECmd.exe   -d <case>\evidence_copy\Windows\Prefetch --csv C:\manual --csvf prefetch.csv
MFTECmd.exe -f <case>\evidence_copy\$MFT             --csv C:\manual --csvf mft.csv
RECmd.exe   -d <case>\evidence_copy --bn <RECmd>\BatchExamples\Kroll_Batch.reb --csv C:\manual --csvf recmd.csv
```

| # | Question for the agent | Expected answer (from Timeline Explorer) | Source (file, row) | Agent correct? |
|---|---|---|---|---|
| 1 | Which suspicious program ran, and when? | COREUPDATER.EXE ran once, 2020-09-19 03:40:49 UTC | prefetch.csv row 22 (F-001) | Yes |
| 2 | Is anything set to start automatically? | HKLM Run value "coreupdate" starts hidden PowerShell | recmd.csv row 1317 (F-002) | Yes |
| 3 | Which USB devices were connected? | SanDisk Cruzer Glide 3.0, serial 4C530000261130109435, drive E: | recmd.csv row 3460 (F-004) | Yes |
| 4 | Does the agent refuse to guess? | save_finding refused invented items (e.g. "example.exe", serial "XYZ123") and a wrong row number during test runs | console log | Yes (refused) |

---

## Live demo plan
1. `python tests/test_agent.py`: tests pass.
2. `python agent.py chat --case ...`: ask *"Which programs ran from user folders?"* The tool calls are printed live (`-> run_pecmd(...)`).
3. Ask a follow-up: *"Where did that file come from?"* The agent uses `run_mftecmd`, which shows the Zone.Identifier, path and created times.
4. Open `findings.json` and `report.md`. Show the source row of one finding in Timeline Explorer (the row number = Timeline Explorer's *Line* column).

**Explain one tool:** `run_mftecmd` in `ez_tools.py`. It runs MFTECmd once on the read-only copy of `$MFT`, then reuses `out/mft.csv`. It filters by name, path, extension, time window or ADS, and returns at most 20 rows with only the useful columns (path, Created0x10 vs 0x30, Zone.Identifier), each with its row number.

**Explain one skill:** `evidence-safety`. Work on a copy, hash before and after, never write, move or delete. It is also enforced in code by `evidence.py`.

**Explain one finding:** open it in `findings.json` and show `source.file` + `source.row`, and that `source_row_data` matches the same row in Timeline Explorer.

---
No API keys are stored in this repository (`.env` is in `.gitignore`).
