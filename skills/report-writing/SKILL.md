---
name: report-writing
description: How to save findings and write report.md (structure, a source for every finding, no guessing).
---
# Report writing

## Every finding needs a source
- Call `save_finding` once per fact, with `source_file` (`prefetch.csv`, `mft.csv` or `recmd.csv`) and `source_row` (the `row` number from the tool output).
- The tool checks that the row exists and copies it into `findings.json`. If it says "not found", do not save the finding.
- One finding = one fact from one row. If a conclusion needs two rows (for example "downloaded, then executed"), save two findings and connect them in the summary.
- `title`: short, e.g. "coreupdater.exe executed 3 times". `description`: what the row shows and why it matters, in 2-3 sentences. `timestamp_utc`: copied from the row.

## No guessing
- Only state what a tool returned. If something was not found, say "not found in the artifacts analysed".
- Use words that match the evidence: Prefetch = "executed"; Zone.Identifier = "downloaded from"; Run key = "configured to start at logon"; USBSTOR = "device connected".
- Do not name an attacker, motive or malware family unless the evidence shows it.
- Set `confidence` to `medium` or `low` when a fact is only suggestive (e.g. a suspicious name).
- The summary and conclusion must agree with the findings. Never call the system clean if a finding shows suspicious persistence or execution (e.g. a Run key that starts hidden PowerShell).

## Writing the report
Call `write_report` once, at the end, after `verify_evidence`. It builds report.md with this structure:
1. Executive summary (you write it: 4-6 sentences, what happened, in time order, with finding IDs like F-001)
2. Evidence and integrity (automatic: hashes before and after)
3. Tools and commands (automatic)
4. Findings summary table (automatic, from findings.json)
5. Findings in detail with the source row (automatic)
6. Limitations (you write it: what was not checked, e.g. no event logs or memory)
7. Conclusion (you write it: 2-4 sentences answering the question)
