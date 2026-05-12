# StealerShield Architecture

StealerShield is a local-first Windows endpoint defense MVP with four layers:

1. **Core library**: domain models, path classification, signer abstraction, JSON rules engine, risk scoring, SQLite storage, quarantine, and incident reporting.
2. **Agent**: .NET Worker Service that performs recurring hardening assessment, WMI process monitoring, FileSystemWatcher credential-store monitoring, persistence polling, and network correlation.
3. **API/dashboard**: ASP.NET Core minimal API bound to `127.0.0.1` and static local web dashboard.
4. **Scripts/docs**: development service install, diagnostics, and Defender ASR audit/block scripts.

## Privacy model

Telemetry remains local in SQLite under `C:\ProgramData\StealerShield`. The MVP does not upload data. Credential-store monitoring stores metadata only and never reads or decrypts browser databases.

## Data flow

```text
Windows telemetry -> Agent monitors -> RulesEngine -> SQLite store -> Local API -> Browser dashboard
                                                -> IncidentReportService -> HTML/JSON files
```

## Failure model

Background monitoring catches exceptions per iteration/event. A sensor failure should produce a warning log, not crash the service. Sysmon is optional future work; current telemetry uses WMI, registry polling, managed TCP APIs, and file watchers.
