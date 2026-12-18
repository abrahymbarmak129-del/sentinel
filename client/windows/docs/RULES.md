# Detection rules

Twelve rules, grouped in four categories. Each one has a stable `id` that is
what your Thertix platform receives, a default severity, and a bilingual
title. From the Rules tab you can switch a rule off or change its severity;
overrides are stored in `config.json` under `detection`.

Severities: `info` < `low` < `medium` < `high` < `critical`.

## Process rules

| id | Default | Triggers when | Why it matters |
| --- | --- | --- | --- |
| `proc_unusual_path` | high | a process image lives under `%TEMP%`, `%LOCALAPPDATA%`, `Downloads`, `Users\Public`, `ProgramData\Temp` or the recycle bin | droppers and loaders run from writable folders, real applications install into Program Files |
| `proc_masquerade` | critical | a well known Windows process name (`svchost.exe`, `lsass.exe`, `csrss.exe`, `winlogon.exe`, `services.exe`, `smss.exe`, `wininit.exe`, `taskhostw.exe`, `dwm.exe`, `explorer.exe`) runs from outside `\Windows\System32`, `\Windows\SysWOW64` or `\Windows` | name spoofing is the cheapest way to hide in Task Manager |
| `proc_encoded_powershell` | high (critical when a download cradle is also present) | `powershell.exe` or `pwsh.exe` with `-EncodedCommand`/`-enc` and a base64 blob, a hidden window, or strings like `IEX`, `DownloadString`, `FromBase64String`, `Net.WebClient` | the standard first stage of most Windows intrusions |
| `proc_lolbin` | high | `mshta`, `regsvr32`, `rundll32`, `certutil`, `bitsadmin`, `wscript`, `cscript`, `installutil`, `msbuild` or `forfiles` started with a URL, `scrobj`, `javascript:`, `-urlcache`, `-decode` or `/transfer` | signed Windows binaries used to fetch or run attacker code |
| `proc_new_autorun` | medium | a new value appears in `HKCU`/`HKLM` `...\CurrentVersion\Run` (or `RunOnce`) since the first scan | persistence |

## Network rules

| id | Default | Triggers when | Why it matters |
| --- | --- | --- | --- |
| `net_unusual_port` | medium | an established outbound connection to a port outside the allow list (80, 443, 53, 123, 22, 25, 465, 587, 993, 995, 143, 8080, 8443, 3478, 5222, 5223, 5228) | remote access tools and C2 channels pick odd ports |
| `net_unusual_process` | high | same, but the owning process lives in a temp or user folder | a temp process talking outbound is the classic beacon pattern |

Tune the allow list in `config.json` under `detection.allowed_ports`. Add the
ports your own software uses (game launchers, dev servers, VPN clients) to keep
the noise down.

## File rules

| id | Default | Triggers when | Why it matters |
| --- | --- | --- | --- |
| `file_double_extension` | high | a name ends in a document extension followed by an executable or script extension, for example `invoice.pdf.exe`, `photo.jpg.scr` | the file looks like a document in Explorer |
| `file_executable_in_user_folder` | medium | `.exe`, `.msi`, `.scr`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.hta`, `.lnk`, `.iso`, `.jar` and similar appear in Downloads, Desktop, Documents or Temp | most malware arrives as a download |
| `file_browser_dropped_script` | high | a script (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.wsf`, `.hta`, `.scr`) appears in a watched folder while a browser process is running | drive by downloads drop scripts next to the browser's temp files |
| `file_macro_document` | low | `.docm`, `.xlsm`, `.pptm`, `.xlam`, `.dotm` written to a user folder | macro documents are still a common delivery route |

## Reputation rule

| id | Default | Triggers when | Why it matters |
| --- | --- | --- | --- |
| `hash_bad_reputation` | critical | the SHA-256 of a new file has at least one malicious verdict from the configured provider (VirusTotal by default) | catches malware that has no telltale name |

Enable it in Settings and put your free API key in the environment variable
named there (default `THERTIX_VT_API_KEY`). The key never enters the repository.
Answers are cached in the local database for the configured number of hours, so
a file is looked up once.

## Quarantine policy

A file is quarantined when:

- the detection has a file path,
- its severity is at or above `agent.quarantine_min_severity` (default `high`),
- the file is not under `Program Files`, `Program Files (x86)` or `%WINDIR%`,
- and the file is smaller than `detection.max_file_bytes` (default 256 MB).

Quarantine moves the file and records a sidecar. Restore puts it back. There is
no delete path in the code, and `tests/test_quarantine.py` asserts that.

## Reducing false positives

- Add your own tooling paths to `detection.trusted_processes`.
- Add ports to `detection.allowed_ports`.
- Lower a rule's severity instead of disabling it, so it still reaches the platform.
- Disable `file_executable_in_user_folder` if you download installers all day; the
  double extension rule still covers the dangerous case.

## Content rules (1.3.0)

Matched against the first 8 MB of a file read as text, and against the entries of
archives and the VBA part of macro documents. The score is summed per file: 50 or
more is malicious, 25 or more is suspicious. Turn one off with
`scanner.disabled_content_rules: ["<id>"]`.

| id | Default | Score | Matches |
| --- | --- | --- | --- |
| `client_hash_signature` | critical | 100 | SHA-256 or marker in `signatures.json` (EICAR ships as the honest test case) |
| `client_double_extension` | high | 50 | `invoice.pdf.exe` style names |
| `client_fake_pe` | high | 50 | `.exe`/`.dll`/`.scr`/`.com` with no `MZ` header |
| `client_ps_download_cradle` | high | 50 | `DownloadString`, `New-Object Net.WebClient`, `Invoke-WebRequest` + `IEX` |
| `client_ps_encoded_command` | high | 50 | `-EncodedCommand` / `-enc` with a base64 blob |
| `client_iex_from_base64` | high | 50 | `FromBase64String` feeding `IEX` / `[ScriptBlock]::Create` |
| `client_certutil_download` | high | 50 | `certutil -urlcache` / `-decode` |
| `client_mshta_remote` | high | 50 | `mshta http://...`, `mshta javascript:` |
| `client_regsvr32_scrobj` | critical | 60 | `regsvr32 /i:http`, `scrobj.dll` |
| `client_rundll32_javascript` | high | 50 | `rundll32 javascript:`, `url.dll` with a URL |
| `client_bitsadmin_transfer` | high | 50 | `bitsadmin /transfer ... http` |
| `client_hta_activex` | high | 50 | `<hta:application>`, shell object inside an HTA |
| `client_autorun_inf` | high | 55 | `[autorun]` with `open=` / `shellexecute=` |
| `client_powershell_in_link` | high | 50 | a shortcut that launches PowerShell with `-enc` / `-w hidden` |
| `client_shadow_copy_delete` | critical | 65 | `vssadmin delete shadows`, `wmic shadowcopy delete` |
| `client_recovery_disabled` | critical | 60 | `bcdedit` disabling recovery |
| `client_event_log_cleared` | high | 50 | `wevtutil cl`, `Clear-EventLog` |
| `client_archive_double_extension` | high | 40 | a zip entry named like `invoice.pdf.exe` |
| `client_macro_present` | low | 10 | a macro document with `vbaProject.bin` |
| `client_macro_autoexec` | high | 50 | VBA that runs itself (`AutoOpen`, `Document_Open`) plus `Shell`/`CreateObject` |
| `client_wscript_shell_run` | medium | 35 | `WScript.Shell.Run`, `Shell.Application.ShellExecute` |
| `client_schtasks_persistence` | medium | 30 | `schtasks /create` |
| `client_reg_run_persistence` | medium | 35 | `reg add ... CurrentVersion\Run` |
| `client_hidden_window` | medium | 25 | `-WindowStyle Hidden`, `WScript.Shell.Run ...,0` |
| `client_url_in_script` | medium | 25 | a download in a script (`Invoke-WebRequest`, `wget`, `curl`) |

The weak ones are deliberately below the block line: a plain `Invoke-WebRequest`
in your own script is suspicious, not malware, and is reported without being
moved.

## USB policy (1.3.0)

- `autorun.inf` is always removed from a removable drive (`usb.block_autorun`).
- Malicious files are blocked (`usb.block_malicious`): moved to the local
  quarantine, or renamed in place to `<name>.sentinel-blocked` when the drive
  refuses the move.
- Suspicious files are only reported unless `usb.block_suspicious` is on.
- Media files are counted, not hashed, unless `usb.hash_media` is on.
- Limits per drive: `usb.max_files` (3000) and `usb.max_seconds` (120). The
  verdict records whether the scan stopped early.

## Ransomware behaviour rule (1.4.0)

| id | Default | Fires when |
| --- | --- | --- |
| `ransomware_behaviour` | critical | a burst in a watched folder: 10 renames or extension changes inside the window, or 30 files changed with a writer that pushed at least 4 MB |

It is not a file rule, so it carries no single path: the event lists the burst,
the writer (pid, name, bytes written) and how many files went into the recovery
set. The dashboard row is named `CLIENT/RANSOMWARE-BEHAVIOUR`.

Policy (`ransomware` section of the config):

- `action`: `suspend` (default, reversible from the UI) or `kill`.
- `protected_processes`: names that are never acted on. The shell, editors,
  Office, backup and sync tools are already on the built-in list, and the agent
  never acts on itself.
- `rename_threshold` / `modify_threshold` / `write_bytes_threshold` /
  `window_seconds`: the burst definition.
- `shadow_max_files`, `shadow_max_bytes`, `shadow_max_file_bytes`: how much the
  pre-change copies may cost.
- `poll_seconds`: how often the folders are re-read. This is the window a fast
  encryptor can exploit; it is the honest limit of doing this without a driver.
