# StealerShield

**StealerShield — stop credential theft before it leaves the machine.**

StealerShield is a local-first Windows endpoint hardening and behavioral monitoring MVP for defending against infostealer-style infection chains such as fake installers, script lures, browser credential store access, suspicious persistence, and outbound activity correlated with suspicious process starts.

## What it does

- Assesses Windows hardening posture: Defender, cloud protection, Tamper Protection where available, SmartScreen, UAC, local admin status, PowerShell execution policy, MSI policy, application control indicators, script-host presence, and ASR configuration.
- Scores endpoint risk from 0-100 and shows top risk reasons.
- Monitors process launches via WMI and flags user-writable execution, LOLBins, encoded PowerShell, browser-to-script-host chains, and MSI-to-script-host chains.
- Watches browser credential store paths for metadata-only access/change alerts.
- Polls common Run/RunOnce keys and Startup folders for risky persistence.
- Correlates outbound TCP connections after suspicious process events without sniffing, intercepting, or decrypting traffic.
- Stores findings locally in SQLite.
- Provides a localhost-only ASP.NET Core dashboard.
- Generates local HTML and JSON incident reports for IT/security teams.
- Provides safe quarantine and restore services with safeguards for system and Microsoft-signed files.

## What it does not do

- Does **not** extract, decrypt, print, display, transmit, or store browser passwords, cookies, wallet secrets, tokens, or credentials.
- Does **not** dump credentials or memory.
- Does **not** implement exploit code, malware payloads, stealth, EDR/AV bypass, or offensive functionality.
- Does **not** upload telemetry externally in the MVP.
- Does **not** disable security tools.

## Safety and privacy guarantees

All telemetry is stored locally under `C:\ProgramData\StealerShield` by default. Browser credential monitoring records metadata only: event type, process name when detectable, file path, timestamp, severity, and rule explanation. The tool never reads credential-store contents.

## Repository layout

```text
StealerShield/
  src/StealerShield.Agent      Windows Worker Service
  src/StealerShield.Core       Domain models, rules, storage, monitors, reports
  src/StealerShield.Api        Localhost dashboard/API
  src/StealerShield.UI         Static web assets source copy
  docs/                        Architecture, threat model, hardening, IR
  scripts/                     Install, ASR, diagnostics scripts
  tests/StealerShield.Tests    Unit tests
  rules/stealer-rules.json     Local JSON detection rules
```

## Development setup

Prerequisites on Windows 10/11:

- .NET 8 SDK
- PowerShell 5.1+ or PowerShell 7
- Administrator shell for service install, Defender ASR changes, and some hardening checks

Build and test:

```powershell
cd StealerShield
dotnet restore
dotnet build .\StealerShield.sln
dotnet test .\StealerShield.sln
```

Run the dashboard locally:

```powershell
dotnet run --project .\src\StealerShield.Api\StealerShield.Api.csproj
Start-Process http://127.0.0.1:5127
```

Run the agent interactively during development:

```powershell
dotnet run --project .\src\StealerShield.Agent\StealerShield.Agent.csproj
```

## Run as admin

Open **Windows Terminal** or **PowerShell** as Administrator before running install scripts, Defender ASR scripts, or any quarantine action that needs privileged file moves.

## Install service for development

```powershell
Set-ExecutionPolicy RemoteSigned -Scope Process
.\scripts\install-dev.ps1
```

Uninstall the development service:

```powershell
.\scripts\uninstall-dev.ps1
```

## Generate an incident report

From the dashboard, click **Export incident report**, or call:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:5127/api/reports
```

Reports are written under `C:\ProgramData\StealerShield\Reports`.

## Enable Defender ASR rules

Start with audit mode:

```powershell
.\scripts\enable-defender-asr-audit.ps1
```

After reviewing audit impact, move to block mode:

```powershell
.\scripts\enable-defender-asr-block.ps1
```

## How detections work

- **Process rules** classify executable paths as Temp, AppData, LocalAppData, Downloads, Desktop, Recycle Bin, Program Files, or Windows and combine that with signer status, parent process, and command-line patterns.
- **Credential-store rules** monitor browser profile locations for changes and create metadata-only alerts when access is not attributable to an allowlisted browser in the MVP.
- **Persistence rules** poll Run/RunOnce keys and Startup folders and flag user-writable or unsigned targets.
- **Network correlation** records outbound TCP connection context observed shortly after a suspicious process event; it does not inspect traffic.
- **Risk scoring** adds weighted hardening findings and suspicious events and reports the top five reasons.

## Limitations

- FileSystemWatcher cannot reliably identify the accessor process for browser credential-store access; a future ETW/minifilter sensor can improve fidelity.
- Managed TCP APIs do not expose owning process IDs; correlation is best-effort in the MVP.
- Sysmon integration is not yet included; the current MVP degrades gracefully without Sysmon.
- Authenticode verification is simplified and should be hardened with full chain validation for production.
- Linux/macOS can inspect the source, but runtime monitoring targets Windows 10/11.
- MSI/MSIX packaging is future work; development install uses PowerShell and Windows Service APIs.

## Roadmap

- Sysmon installer/config integration.
- WDAC/AppLocker policy generator.
- Defensive-only YARA scanning for known stealer families.
- VirusTotal hash lookup with user-provided API key, opt-in only.
- Cloud/SIEM export, opt-in only.
- Intune deployment package.
- Enterprise management dashboard.
- Signed installer.
- Auto-update mechanism.
- Tamper-resistant service mode.
- Memory-safe native sensor module if needed later.
