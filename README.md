# StealerShield

**StealerShield — stop credential theft before it leaves the machine.**

StealerShield is a local-first endpoint hardening and behavioral monitoring MVP for defending against infostealer-style infection chains such as fake installers, script lures, browser credential store access, suspicious persistence, and outbound activity correlated with suspicious process starts.

**Platforms:** Windows 10/11 (WMI / registry / Authenticode sensors) and macOS 13+ (EndpointSecurity sensor). Detection rules, risk scoring, storage, the dashboard, and incident reports are shared; sensors and hardening probes are platform-specific.

Landing page: <https://musicofthings.github.io/stealershield/> · Docs: [`docs/`](docs/) · macOS design: [`docs/macos-architecture.md`](docs/macos-architecture.md)

## What it does

- Assesses hardening posture — Windows: Defender, cloud protection, Tamper Protection, SmartScreen, UAC, local admin, PowerShell/MSI policy, application control, script hosts, ASR. macOS: SIP, Gatekeeper, FileVault, application firewall, XProtect, admin/root identity, Remote Login.
- Scores endpoint risk from 0-100 and shows the top risk reasons.
- Monitors process launches (Windows: WMI; macOS: EndpointSecurity) and flags user-writable execution, LOLBins, encoded PowerShell, browser/MSI-to-script-host chains, AppleScript password phishing, `security`/Keychain access, and `curl|bash` cradles.
- Watches browser credential stores (and, on macOS, the login Keychain) for metadata-only access alerts — with accessor attribution on macOS via EndpointSecurity.
- Polls persistence surfaces (Windows Run/RunOnce + Startup; macOS LaunchAgents/LaunchDaemons + crontab).
- Correlates outbound TCP connections after suspicious process events without sniffing, intercepting, or decrypting traffic.
- Stores findings locally in SQLite, serves a localhost-only dashboard, and generates local HTML/JSON incident reports.
- Provides safe quarantine/restore with safeguards for system and verified OS-signed files.

## What it does not do

- Does **not** extract, decrypt, print, display, transmit, or store browser passwords, cookies, wallet secrets, tokens, or credentials.
- Does **not** dump credentials or memory.
- Does **not** implement exploit code, malware payloads, stealth, EDR/AV bypass, or offensive functionality.
- Does **not** upload telemetry externally in the MVP.
- Does **not** disable security tools.

## Installation

StealerShield builds from source with the **.NET 8 SDK**. Clone once, then follow the section for your OS.

```bash
git clone https://github.com/musicofthings/stealershield.git
cd stealershield
```

### Windows (10 / 11)

**Prerequisites:** .NET 8 SDK · PowerShell 5.1+ or 7 · an **Administrator** shell for service install and Defender/ASR changes.

```powershell
# 1. Build and test
dotnet build .\StealerShield.sln
dotnet test  .\StealerShield.sln

# 2. Run the local dashboard  ->  http://127.0.0.1:5127
dotnet run --project .\src\StealerShield.Api\StealerShield.Api.csproj
Start-Process http://127.0.0.1:5127

# 3. Install the monitoring agent as a Windows Service (run PowerShell as Administrator)
Set-ExecutionPolicy RemoteSigned -Scope Process
.\scripts\install-dev.ps1
#    uninstall later with:  .\scripts\uninstall-dev.ps1

# 4. Harden with Defender ASR — audit first, then move to block after reviewing impact
.\scripts\enable-defender-asr-audit.ps1
.\scripts\enable-defender-asr-block.ps1
```

Telemetry, logs, and reports are written under `C:\ProgramData\StealerShield`.

### macOS (13+)

**Prerequisites:** .NET 8 SDK · Xcode command line tools. The EndpointSecurity sensor additionally needs an Apple Developer account with the **EndpointSecurity client entitlement**, code-signing, and notarization (the agent runs without it — hardening and persistence checks still work).

```bash
# 1. Build and test the neutral + macOS projects
dotnet build src/StealerShield.Platform.MacOS/StealerShield.Platform.MacOS.csproj -c Release
dotnet test  tests/StealerShield.Tests/StealerShield.Tests.csproj

# 2. Run the local dashboard  ->  http://127.0.0.1:5127
dotnet run --project src/StealerShield.Api/StealerShield.Api.csproj -f net8.0
open http://127.0.0.1:5127

# 3. Install the monitoring agent as a launchd daemon
./scripts/macos/install-dev.sh

# 4. Build + sign + notarize the EndpointSecurity sensor (needs the Apple entitlement)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./scripts/macos/build-esf.sh
#    then grant the sensor Full Disk Access:
#    System Settings > Privacy & Security > Full Disk Access
```

Process and credential-access detection begin once the signed sensor is streaming on `/var/run/stealershield-esf.sock`. See [`native/StealerShieldESF/README.md`](native/StealerShieldESF/README.md) for the entitlement, signing, and notarization flow, and [`docs/macos-architecture.md`](docs/macos-architecture.md) for the design.

### Diagnostics

```powershell
# Windows
.\scripts\collect-diagnostics.ps1
```
```bash
# macOS
./scripts/macos/collect-diagnostics.sh
```

## Generate an incident report

From the dashboard, click **Export incident report**, or call the local API:

```bash
# macOS / Linux
curl -X POST http://127.0.0.1:5127/api/reports
```
```powershell
# Windows PowerShell
Invoke-RestMethod -Method Post http://127.0.0.1:5127/api/reports
```

Reports are written to the local data directory (`C:\ProgramData\StealerShield\Reports` on Windows; the exact path is shown at `GET /api/settings` on macOS).

## Repository layout

```text
./
  src/StealerShield.Agent            Worker service (Windows Service / launchd daemon)
  src/StealerShield.Core             Platform-neutral models, rules, scoring, storage, reports, abstractions
  src/StealerShield.Platform.Windows Windows sensors, hardening, Authenticode signer (WMI/registry)
  src/StealerShield.Platform.MacOS   macOS sensors, hardening, signer, persistence (EndpointSecurity)
  src/StealerShield.Api              Localhost dashboard/API
  src/StealerShield.UI               Static web assets source copy
  native/StealerShieldESF            Swift EndpointSecurity sensor (root daemon)
  docs/                              Architecture, macOS architecture, threat model, code review, IR
  scripts/                           Windows install/ASR/diagnostics; scripts/macos/ for macOS
  tests/StealerShield.Tests          Unit tests (run on Windows and macOS/Linux)
  rules/stealer-rules.json           Windows JSON detection rules
  rules/macos-stealer-rules.json     macOS JSON detection rules
  index.html                         GitHub Pages landing page
```

The projects sit behind a platform-abstraction layer (`StealerShield.Core.Abstractions`): `Core` is platform-neutral (`net8.0`), and `StealerShield.Platform.Windows` (`net8.0-windows`) and `StealerShield.Platform.MacOS` (`net8.0`) provide the per-OS implementations of the same interfaces. The Agent/Api reference the platform project by target framework and select the module at startup (`AddStealerShieldWindows()` / `AddStealerShieldMacOS()`).

## Safety and privacy

All telemetry is stored locally (SQLite) and the dashboard binds to `127.0.0.1` only; there are no external uploads in the MVP. Credential monitoring records metadata only — event type, process name when detectable, file path, timestamp, severity, and rule explanation — and never reads credential-store contents. Quarantine refuses system, application-bundle, and verified OS-signed files, and restore requires explicit elevated confirmation.

## How detections work

- **Process rules** classify executable paths into zones (Temp/AppData/Downloads/Desktop on both OSes; Windows/ProgramFiles or /Applications/SystemArea) and combine that with signer status, parent process, and command-line patterns. macOS adds AppleScript password-dialog phishing, `security`/Keychain access, download-and-execute cradles, and unnotarized binaries run from DMGs.
- **Credential-store rules** watch browser profile stores (and the macOS login Keychain). On Windows a FileSystemWatcher cannot attribute the accessor, so those events are low-severity context; on macOS EndpointSecurity supplies the accessing process, so non-browser access is raised as Critical.
- **Persistence rules** poll Run/RunOnce + Startup (Windows) and LaunchAgents/LaunchDaemons + crontab (macOS), flagging user-writable or unsigned targets.
- **Network correlation** records outbound TCP context observed shortly after a suspicious process event; it does not inspect traffic.
- **Risk scoring** weights hardening findings and suspicious events and reports the top five reasons.

## Limitations

- Windows credential-store attribution is best-effort until an ETW/minifilter sensor lands; macOS gets real attribution from EndpointSecurity.
- Managed TCP APIs do not expose owning PIDs; network correlation is host-wide context, not attribution.
- The macOS EndpointSecurity sensor requires an Apple-granted entitlement, notarization, root, and Full Disk Access.
- Sysmon integration and MSI/MSIX (Windows) / system-extension packaging (macOS) are future work.

## Roadmap

- Sysmon integration (Windows) and system-extension packaging + MDM PPPC profile (macOS).
- WDAC/AppLocker (Windows) and login-item (`sfltool dumpbtm`) coverage (macOS).
- Defensive-only YARA scanning for known stealer families.
- Owning-PID network attribution (`GetExtendedTcpTable` / `libproc`).
- Opt-in VirusTotal hash lookup and SIEM export; signed installers and auto-update.
