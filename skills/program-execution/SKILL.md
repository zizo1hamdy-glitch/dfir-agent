---
name: program-execution
description: How to prove a program ran, and when, using Prefetch (PECmd) and the $MFT (MFTECmd).
---
# Program execution (Prefetch + MFT)

## Step 1. Prefetch: did it run, how often, when?
- `run_pecmd(sort_by="last_run")` shows the most recently run programs.
- `run_pecmd(executable="NAME")` checks one program.
- `run_pecmd(path_contains="\\USERS\\")` or `"\\TEMP\\"` or `"\\DOWNLOADS\\"` finds programs run from user-writable folders. These are the most suspicious.
- `Op-<NAME>-<hash>-0000000X.pf` files are Windows operation traces of a normal program, not a separate program; they are hidden by default.
- Common built-in Windows programs are hidden by default (`hide_common=true`), so the list shows the unusual ones.
- `run_pecmd(max_run_count=2)` lists programs that ran only once or twice (least-frequency analysis). Malware and attacker tools usually run only a few times, so read this list carefully, not only the most recent rows.
- Key columns: `ExecutableName`, `FullPath`, `RunCount`, `LastRun` (latest run) and `PreviousRun0..` (earlier runs), all UTC.
- A Prefetch file is strong proof that the program **executed**. It does not say which user ran it.
- An `.exe` found only in the MFT (no Prefetch row) proves the file **exists**, not that it ran. Do not call it "executed".

## Step 2. MFT: where did the file come from?
- `run_mftecmd(name_contains="NAME")` gives the file's full path and its created times.
- Compare `Created0x10` with `Created0x30`. If 0x10 is later than 0x30, or very different, the time may have been changed (timestomping). **0x30 is the more reliable time.**
- `run_mftecmd(name_contains="NAME", ads_only=true)` shows a `:Zone.Identifier` stream. `ZoneId=3` plus a `HostUrl` proves the file was **downloaded from the Internet** and from where.
- `run_mftecmd(created_after="YYYY-MM-DD HH:MM:SS", created_before="...", sort="created_asc")` lists files created around the execution time (dropped files).

## Step 3. Link them
A strong finding joins the evidence: the file was downloaded (MFT Zone.Identifier), it was created at time X (MFT 0x30), and it ran at time Y (Prefetch LastRun), with Y after X.

## Red flags
- Executables in `Users\*\Downloads`, `AppData`, `Temp`, `ProgramData` or `C:\` root.
- Names that copy system tools (`svch0st.exe`, `scvhost.exe`), or random names.
- Admin and attacker tools: `psexec`, `mimikatz`, `procdump`, `powershell` run many times, `certutil`, `wmic`, remote-access tools.

Save each confirmed point with `save_finding` (source = the CSV row you read).
