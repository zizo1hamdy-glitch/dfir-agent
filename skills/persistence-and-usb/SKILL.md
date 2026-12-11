---
name: persistence-and-usb
description: How to find autostart persistence and USB device history in the registry with RECmd.
---
# Persistence and USB (Registry)

`run_recmd` runs RECmd once with a batch file over SYSTEM, SOFTWARE, SAM, NTUSER.DAT and UsrClass.dat, then filters the results.

## Persistence: what starts automatically?
- `run_recmd(category="persistence")`: Run/RunOnce keys, Winlogon, startup entries.
- `run_recmd(category="services")`: every service `ImagePath`, newest key first. A new service with an odd name or a path outside `C:\Windows\System32` is suspicious.
- Look at:
  - `NTUSER.DAT ...\CurrentVersion\Run` / `RunOnce`: starts when **that user** logs in.
  - `SOFTWARE ...\CurrentVersion\Run` / `RunOnce`: starts for **all users**.
  - `SYSTEM ...\Services\<name>` with `ImagePath`: a service. Check for odd names or paths in user folders.
  - `Winlogon` `Shell` / `Userinit` values: they should be `explorer.exe` / `userinit.exe` only.
- Suspicious: paths in `AppData`, `Temp`, `ProgramData`, `Users\Public`; `powershell -enc`, `cmd /c`, `rundll32` with odd DLLs; random names.
- Use `keyword="NAME"` to check one program, for example something seen in Prefetch.

## USB: which devices were connected?
- `run_recmd(category="usb")`
- `SYSTEM\...\Enum\USBSTOR`: device vendor, product and **serial number**.
- `SYSTEM\MountedDevices`: which drive letter the device received.
- `NTUSER.DAT ...\Explorer\MountPoints2`: **which user** opened the device.
- `SOFTWARE\...\Windows Portable Devices`: the friendly name or volume label.
- Report the device name, serial, drive letter (if found) and times. `LastWriteTimestamp` belongs to the key, so say "key last written", not "plugged in", unless the batch description says it is a connect time.

## Linking
If a program found in Prefetch also appears in a Run key or service, that shows both **execution and persistence**. Save both as separate findings, each with its own source row.
