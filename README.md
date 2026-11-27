# Torwacht

**English** · [Deutsch](README.de.md)

A modern firewall control for Windows, written in Rust with a Tauri UI. It replaces the discontinued
Windows10FirewallControl and builds on the built-in Windows Firewall — no custom drivers. The user interface is
available in English and German and follows the Windows display language unless set otherwise in the settings
("Torwacht" means *gatekeeper*).

| Connection prompt | Program view |
|---|---|
| <img src="docs/screenshots/nachfrage.png" width="300" alt="Prompt window for a suspicious program"> | <img src="docs/screenshots/programm.png" alt="Program view with status, connections, rules and log"> |

<img src="docs/screenshots/auswertung.png" alt="Report with findings, daily traffic, programs and countries">

*Screenshots show test data from the browser preview.*

## Build and install

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
powershell -ExecutionPolicy Bypass -File dist\Torwacht\install.ps1
```

`install.ps1` copies everything to `C:\Program Files\Torwacht` and sets up the service plus a logon task (highest
privileges, no UAC prompt). To remove it, run `C:\Program Files\Torwacht\deinstall.ps1`.

## Architecture

| Part | Purpose |
|---|---|
| `core/` | Data model, pipe protocol and pure logic (prompts, cleanup, hash protection, network profiles, rule-watcher diff, event XML, blocklists, statistics, behavior detection, country lookup) – `cargo test -p torwacht-core` |
| `dienst/` | Windows service (SYSTEM): firewall via COM (`INetFwPolicy2`), event log (5157 + firewall channel), ETW network events, connections, signature checks, snapshots, named pipe |
| `app/` | Tauri UI: main window, prompt window, tray icon, program icons, game-mode detection |
| `ui/` | Plain HTML/CSS/JS without a build step; `mock.js` simulates the service for the browser preview; `i18n.js` plus `en-*.js` hold the English texts (German is the source language) |

**Security:** The pipe `\\.\pipe\Torwacht` only accepts SYSTEM and *elevated* administrators, so a program without
admin rights cannot allow itself. That is why the UI starts through a task with highest privileges.

**How prompts work:** In "ask" mode, outbound traffic is blocked by default. Windows logs every blocked connection
(audit policy "Filtering Platform Connection", event 5157). The service follows that log live and asks about
programs that have no rule yet.

## Features

- **Modes:** Ask · Allow most · Learning (creates allow rules automatically) · Block everything (emergency stop) · Off
- **Prompt window:** program, publisher from its signature, target with host name and country. Applies to the whole
  program, only this target, only one port or only one service (svchost). Duration: always, 1 hour, until reboot or
  5 minutes.
- **Live connections** with per-program data rates (ETW) and history
- **Real host names:** Torwacht reads the DNS client's ETW events and shows the name a program actually looked up
  (e.g. `api.discord.com`) instead of the server's reverse-DNS name (`server-…cloudfront.net`). Purely passive;
  reverse DNS is only the fallback.
- **Log** of blocked connections; any entry can be turned into a rule
- **Rules:** search, filter, group by program, edit, enable/disable and delete every Windows Firewall rule
- **Program view:** everything about one program on one page – status ("blocked", "may connect" …), signature,
  suspicion hints, open connections, rules, log; allow or block with one click
- **Quick search (Ctrl+K):** programs, rules, addresses, settings and commands (switch mode, game mode …)
- **Rule watcher:** reports rules that installers or other programs add, change or delete; accept or revert them
- **Hash protection:** if an allowed program changes, its rules are suspended. Updates with a valid signature from the
  same publisher pass.
- **Suspicion hints:** disguised system programs (e.g. `svchost.exe` outside System32, `scvhost.exe`), unsigned
  programs from Downloads/Temp/AppData/Recycle Bin, abusable Windows tools (PowerShell, certutil, mshta …) and
  provably tampered signatures. "Danger" can be blocked immediately (open IPv4 connections are cut), "warning" leads to
  a highlighted prompt. Suspicious programs are never learned or allowed automatically. A connection scan every 10 s
  also catches them in the "allow most" and "learning" modes.
- **Microsoft Defender scan** with one click (`MpCmdRun -Scan -ScanType 3`, report only, nothing is deleted)
- **Blocklists of known malicious servers:** Spamhaus DROP and abuse.ch Feodo Tracker (plus custom list URLs) are
  downloaded daily (WinHTTP) and applied as block rules with at most 1000 address ranges each — inbound and
  outbound, in every mode except "off". Block rules win over allow rules in the Windows Firewall. Existing connections
  to listed addresses are cut (IPv4); hits appear in the log as "malicious server". Home-network, loopback and
  oversized ranges from broken lists are discarded. Cache: `C:\ProgramData\Torwacht\blocklists`.
- **Report:** daily statistics (data volume per program and country, new connections, blocks; 62 days, no content)
  with a 7- or 30-day report: daily traffic, top programs, countries, "new online", most blocked.
- **Behavior warnings:** unusual uploads (much sent, little received within 15 minutes; threshold configurable, at
  most 50 MB for unsigned programs) and beaconing (connections to the same target at regular intervals). Loud only
  for unsigned or suspicious programs, otherwise a quiet note in the report. Source: Kernel-Network ETW events
  (send/receive/connect with remote address).
- **Countries:** DB-IP "IP to Country Lite" (CC BY 4.0), downloaded monthly and looked up locally in a compact form
  (~6 MB, `C:\ProgramData\Torwacht\geo`). No addresses are sent anywhere.
- **Game mode:** while a program runs full screen (or manually for one hour via the tray icon), the UI holds back
  prompts and warnings and shows them afterwards. Exception: if the foreground program itself wants to connect,
  Torwacht still asks — otherwise the game would never get online.
- **Cleanup:** orphaned, duplicate, expired and forgotten rules
- **Network profiles:** mode per network (name and/or category); the stricter one wins
- **Backup:** snapshots of the complete firewall (`netsh advfirewall export`), automatically before larger changes;
  export and import of Torwacht's own rules

Resource use of the service: about 18 MB of private memory and well under 1 % of one CPU core.

## Development

```powershell
cargo test -p torwacht-core                       # logic tests
cargo run -p torwacht-dienst -- pruefen           # read-only: what does the service see? (changes nothing)
cargo run -p torwacht-dienst -- blocklisten       # read-only: load lists and check open connections against them
cargo run -p torwacht-dienst -- konsole           # run the service in the foreground (requires administrator)
cargo run -p torwacht -- --ohne-rechte            # UI without admin rights (shows "service not reachable")
```

The UI can also be developed in a browser with test data: serve `ui/index.html` or `ui/prompt.html` from a local web
server; `index.html#rules` jumps straight to a page.

## License

MIT – see [LICENSE](LICENSE). Country data: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0), downloaded at
runtime and not part of this repository.
