# How it fits together

```
collectors                    detectors                 sinks
----------                    ---------                 -----
platform_win.list_processes    -> check_process     ->  Store (SQLite)
platform_win.list_connections  -> check_connection  ->  Notifier (desktop warning)
watcher.scan_files             -> check_file        ->  Quarantine (move + record)
platform_win.list_autoruns     -> check_autoruns    ->  SyncWorker (HTTPS to Thertix)
```

- `models.py` plain records: `ProcessInfo`, `NetConn`, `FileInfo`, `Detection`.
- `detectors.py` pure functions, no I/O except `os.path` checks. This is why the
  whole rule set is unit testable on any operating system.
- `watcher.Agent` owns the loops, deduplicates repeated hits for 10 minutes, and
  sends each detection through `handle_detections` (store -> quarantine -> warn).
- `platform_win.py` is the only Windows specific file. It uses ctypes for the
  process snapshot and `netstat -ano` for connections, with `/proc` fallbacks so
  the simulation and tests run on Linux.
- `sync.py` builds the payload, posts it, and keeps events queued offline.
- `ui.py` is a loopback only HTTP server; `webui/` is plain HTML/CSS/JS with no
  build step and no external assets.

## Threads

| Thread | Job |
| --- | --- |
| `process-monitor` | process scan + network scan every `scan_interval_seconds` |
| `file-monitor` | file scan every `file_scan_interval_seconds` |
| `autorun-monitor` | startup key check every 5 minutes |
| `sync` | flush the event queue every `sync_interval_seconds` |
| `notifier` | one warning at a time, rate limited to one per 3 seconds |
| `ui` | HTTP server, daemon threads per request |

SQLite access is serialised by one lock in `store.py`; the database runs with a
15 second busy timeout, which is plenty for this write volume.

## 1.3.0: content scanning, the USB guard and dashboard reporting

```
                      collectors                    decisions                     sinks
                      ----------                    ---------                     -----
  watcher.scan_files   -> scanner.scan_file   -> verdict_for() -> Detection  ->  Store (SQLite)
  usb.UsbGuard         -> scanner.scan_tree   -> plan_block()  -> _block_file ->  Quarantine (move)
  ui / CLI --scan      -> scanner.scan_file   ->               ->              ->  Reporter (ingest)
```

- `scanner.py` decides what a file *is*: hash, content rules, structure, archive
  entries, and Windows Defender when it is installed. Pure functions of a path
  plus the config, so it is fully unit tested off Windows.
- `usb.py` owns the drive lifecycle: enumeration (`GetLogicalDriveStringsW` on
  Windows, `/proc/mounts` elsewhere), the poll loop, the blocking policy
  (`plan_block`, pure) and the blocking itself (quarantine move, rename
  fallback, `SENTINEL-BLOCKED.txt` marker).
- `report.py` posts each event to the `ingest` edge function - `waf-event` for
  every finding, `security-event` as well for high/critical ones - with the same
  service key the gateway uses. Events queue in the same SQLite table, so
  nothing is lost offline. A row the function rejects as malformed is dropped
  after the reason is recorded, so one bad row cannot block the queue.
- The old PostgREST path (`sync.py`, publishable key + user JWT) still exists and
  is only started when no ingest route is configured. After the December
  hardening migration it cannot write `waf_events` at all: that table is
  append-only and only the service role may insert.

Threads added:

| Thread | Job |
| --- | --- |
| `usb-guard` | poll for removable drives, scan a new one, block what it finds |
| `reporter` | flush the event queue to the ingest function every 15 seconds |
| `report-kick` | one short lived thread that flushes immediately after a detection, so the dashboard row appears at once |

## 1.4.0: the ransomware behaviour guard

```
  snapshot_tree()  ->  diff_snapshots()  ->  BurstDetector.evaluate()
        |                    |                        |
   every poll          modified/renamed/        sliding window counts
                       deleted/created          + writer bytes
                                                     |
                            ShadowStore.release() -> recovery set
                                                     |
                       suspend/kill_process()  ->  Detection -> Store -> Reporter
```

- `ransomware.py` holds the whole guard. `snapshot_tree`, `diff_snapshots`,
  `pick_suspect` and the `ShadowStore` are pure enough to test anywhere; the
  Windows-specific parts are `GetProcessIoCounters` and `NtSuspendProcess`, both
  behind small functions that degrade to "no value" instead of raising.
- The guard keeps a copy of each watched file as it was before it changed. On a
  burst, the copies of the touched files move into `recovery/<burst id>/` and
  are recorded in the `recovery` table, so the UI can put them back one by one
  or all at once. Restore writes the original back and keeps the current file as
  `<name>.before-restore`; nothing is ever deleted.
- The agent's own process is excluded from writer attribution: it writes the
  shadow copies of everything it sees, so on raw bytes it would always win.
- `store.py` gained `shadow` and `recovery` tables; `report.py` maps the rule to
  `CLIENT/RANSOMWARE-BEHAVIOUR`.

Thread added:

| Thread | Job |
| --- | --- |
| `ransomware-guard` | snapshot, diff, sample writers, decide, act, record, every `ransomware.poll_seconds` |
