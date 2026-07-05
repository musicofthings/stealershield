# StealerShield Architecture

StealerShield is a local-first endpoint defense MVP (Windows + macOS) with a platform-neutral core
and per-OS sensor layers:

1. **Core library** (`net8.0`, platform-neutral): domain models, path-zone vocabulary, signer/privilege
   abstractions, JSON rules engine, risk scoring, SQLite storage, quarantine, incident reporting, and
   the platform interfaces in `StealerShield.Core.Abstractions`.
2. **Platform modules**: `StealerShield.Platform.Windows` (`net8.0-windows`) implements the sensors with
   WMI process monitoring, registry persistence, Authenticode signing, and Defender/ASR hardening;
   `StealerShield.Platform.MacOS` (`net8.0`) implements them with the EndpointSecurity sensor,
   LaunchAgent/Daemon persistence, codesign/spctl signing, and SIP/Gatekeeper/FileVault hardening.
   Each registers its implementations via `AddStealerShieldWindows()` / `AddStealerShieldMacOS()`.
3. **Agent**: .NET Worker Service (Windows Service / launchd daemon) that runs the recurring hardening
   assessment, process monitoring, credential-store monitoring, persistence polling, and network
   correlation through the Core abstractions — identical logic on both OSes.
4. **API/dashboard**: ASP.NET Core minimal API bound to `127.0.0.1` and a static local web dashboard.
5. **Scripts/docs**: install/diagnostics scripts (`scripts/` for Windows, `scripts/macos/` for macOS),
   Defender ASR audit/block scripts, and the EndpointSecurity sensor under `native/StealerShieldESF`.

## Privacy model

Telemetry remains local in SQLite under `C:\ProgramData\StealerShield`. The MVP does not upload data. Credential-store monitoring stores metadata only and never reads or decrypts browser databases.

## Data flow

```text
Windows telemetry -> Agent monitors -> RulesEngine -> SQLite store -> Local API -> Browser dashboard
                                                -> IncidentReportService -> HTML/JSON files
```

## Failure model

Background monitoring catches exceptions per iteration/event. A sensor failure should produce a warning log, not crash the service. Sysmon is optional future work; current telemetry uses WMI, registry polling, managed TCP APIs, and file watchers.
