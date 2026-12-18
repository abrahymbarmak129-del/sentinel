# Sentinel endpoint client for Windows

The desktop half of the platform. It scans files by content, watches for a USB
drive the moment it is plugged in, blocks what the drive carries before it can
be opened, and reports every finding to the dashboard so it lands next to the
WAF events.

Version 1.3.0. Pure Python standard library, no third-party packages, no
bundled secrets, and no driver to install.

## What it actually does

| Layer | What it does | Is it real |
| --- | --- | --- |
| Hash | SHA-256 of the whole file against a local signature list (`thertix_agent/signatures.json`) | Real signature matching. One shipped signature: the EICAR test file, which every engine detects. Add your own hashes to that file. |
| Content | Reads the file as text and matches 19 rules that describe droppers, script hosts, macro autoexec, autorun files and ransomware staging commands | Heuristic. Strong patterns (PowerShell download cradle, `certutil -urlcache`, `regsvr32 /i:http`, `vssadmin delete shadows`) block on their own; weak ones only mark a file suspicious. |
| Structure | Checks a file against what its extension claims, opens zip-based archives and macro documents and checks their entries | Heuristic, but deterministic: an `.exe` with no PE header is not a program, and a `.docm` with `AutoOpen` + `Shell` is not a document. |
| Windows Defender | Runs `MpCmdRun.exe -Scan -ScanType 3 -File <path>` when Defender is installed | Microsoft's own scanner, used as an extra opinion. Optional, and off on a machine without Defender. |

A file is **malicious** at a score of 50 or more, or on any signature hit.
**Suspicious** starts at 25. One rule can be switched off by id from the config
(`scanner.disabled_content_rules`), and the whole scanner can be switched off.

## What it is not

Say this out loud if a judge asks, because the alternative is a claim that
falls apart in one question:

- **No kernel filter driver.** There is a window of a few seconds between a
  drive appearing and the scan reaching a given file. Windows Defender's
  real-time protection covers that window when it is on; this client does not.
- **No unpacker, no emulator, no cloud verdict.** A packed sample, a new
  variant or a clean-looking dropper can pass. That is why every result says
  which layers ran and which rule fired.
- **Not a full protection suite.** It scans on demand, on new files in the
  watched folders, and on removable drives. It does not scan every read, and it
  has no driver of its own.
- **Mobile is file scanning only**, because a USB drive does not work that way
  on a phone.

## Install on Windows (no Python needed)

1. Copy the whole `client/windows` folder to the PC.
2. Right-click `setup.ps1` → *Run with PowerShell*. It downloads the official
   embeddable CPython 3.11 into `runtime\python` (about 11 MB) and creates
   `config.json` from `config.example.json`.
3. Double-click `run-thertix-agent.bat`. The local dashboard opens at
   `http://127.0.0.1:8787`.

Short Arabic version of the same steps: [HOW-TO-RUN-AR.md](HOW-TO-RUN-AR.md).

### Connect the dashboard

In the local UI, **Settings → Dashboard reporting**:

- **Ingest URL**: `https://<project>.supabase.co/functions/v1/ingest`
- **Ingest key**: the same service key the gateway carries in
  `gateway/.env.local` (`INGEST_TOKEN`). The page stores it and never reads it
  back.

Then press **Test dashboard**: it sends a deliberately invalid body, so the
function answers `400 Unknown field` when the key is good, and nothing is
written. Findings then appear on the WAF page as `FILE` / `USB` rows with
`CLIENT/<rule>` in the Rule column.

Without the key the client still protects the PC and keeps everything in its
local database; it just does not report. The UI says so instead of pretending.

## How a USB drive is handled

1. Polled every 2 seconds (`usb.poll_seconds`); a new drive is noticed at once.
2. `autorun.inf` is removed first, always, because a drive that starts a
   program when it opens is the classic USB attack.
3. The drive is scanned: executables, scripts, shortcuts, archives, macro
   documents, and any non-media file. Media is counted, not hashed, unless
   `usb.hash_media` is on. Limits: 3000 files / 120 seconds per drive.
4. Every malicious file is **blocked**: moved into the local quarantine, so it
   is no longer on the stick at all. If the stick refuses the move (write
   protected), the file is renamed to `<name>.sentinel-blocked` where it is, so
   double-clicking it does nothing.
5. A `SENTINEL-BLOCKED.txt` marker is written to the stick listing what was
   removed, so the owner of the drive can see what happened.
6. The drive gets a verdict, **allowed** / **suspicious** / **blocked**, which
   stays in the UI, and each blocked file becomes an event on the dashboard.

Nothing is ever deleted: blocked files are in
`%LOCALAPPDATA%\Thertix\quarantine\` and come back with one click in the
Quarantine tab.

## Command line

```
run-thertix-agent.bat                     start the agent and the local UI
run-thertix-agent.bat --diagnose          what the agent can see on this PC
run-thertix-agent.bat --devices           list removable drives
run-thertix-agent.bat --scan C:\path      scan one file or folder and print the verdict
run-thertix-agent.bat --scan-usb E:       scan a drive now, block what it finds
run-thertix-agent.bat --self-test         run the test suite
```

A single file you point at is blocked when it is malicious. A folder scan only
reports unless you pass `--block` (or tick *Block what a folder scan finds* in
the UI), so inspecting a folder never eats files nobody asked to touch. The USB
path always blocks.

## Tests

```
python tests/run_tests.py
```

77 tests. The scanner, the USB policy and the drive scan, and the reporter are
covered end to end: a real EICAR file, a real zip with a malicious entry, a
real macro document, a real quarantine, and a fake ingest server that enforces
the same field names and enums as `supabase/functions/ingest/index.ts`.

The Windows-only parts that cannot run in CI are the drive enumeration
(`GetLogicalDriveStringsW`), the ACL-free blocking path and Defender. They are
covered by `--diagnose`, `--devices` and `--scan-usb` on the real machine, which
is why those commands exist.

## Where this code came from

The source of the shipped Windows app (v1.2.2) was only ever published as a
release zip in `thertix-app-windows`; that repository carries a README and
nothing else. This directory is that source, so the client can be read, tested
and changed in the same place as the rest of the platform. `client/windows` is
now the source of record for the Windows client.

Files added in 1.3.0: `thertix_agent/scanner.py`, `thertix_agent/signatures.json`,
`thertix_agent/usb.py`, `thertix_agent/report.py`, `tests/test_scanner.py`,
`tests/test_usb.py`, `tests/test_report.py`, `setup.ps1`, `HOW-TO-RUN-AR.md`.
Changed: `watcher.py` (content scan, USB guard, reporter), `ui.py` (scan and
device endpoints), `webui/` (Devices & scan view, dashboard settings),
`config.py`, `rules.py`, `store.py`, `main.py`.
