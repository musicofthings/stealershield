# StealerShield on macOS

StealerShield now targets macOS 13+ alongside Windows 10/11. The detection model, risk scoring,
storage, dashboard, and incident reports are shared; only the sensors and hardening probes are
platform-specific. This document covers the macOS design, the threat model it defends, and how the
pieces fit together.

## Why macOS needs its own module

The dominant macOS infostealers of the last two years — **Atomic/AMOS**, **Poseidon**, **Banshee**,
and **Cthulhu** — do not look like Windows stealers. They are typically delivered as unsigned apps
inside DMGs ("cracked" software, fake browser/Zoom updates), and they steal by:

- **Phishing the login password** with an AppleScript `display dialog` that impersonates macOS, then
  using it to unlock the **login Keychain**.
- Reading **browser credential stores** (`Login Data`, `Cookies`, `Web Data`) for Chrome/Brave/Edge/Firefox.
- Dumping the Keychain via the `security` CLI (`dump-keychain`, `find-generic-password`).
- Stealing **crypto wallets** (Exodus, Electrum, and browser wallet extensions like MetaMask).
- Persisting via **LaunchAgents/LaunchDaemons**, login items, or crontab, and re-fetching payloads
  with `curl | bash` cradles.

None of these map to WMI, the registry, or Authenticode, so a native macOS sensor and macOS-specific
rules/hardening checks are required.

## Layered architecture

```
                       shared, platform-neutral (net8.0)
   ┌───────────────────────────────────────────────────────────────┐
   │ StealerShield.Core                                             │
   │  models · RulesEngine · RiskScoringEngine · SQLite store       │
   │  IncidentReportService · QuarantineService · Abstractions      │
   │   IPathClassifier IProcessMonitor IPersistenceMonitor          │
   │   ICredentialStoreMonitor IHardeningAssessor ISignerVerifier   │
   └───────────────▲───────────────────────────────▲───────────────┘
                   │                                │
   ┌───────────────┴───────────┐      ┌─────────────┴──────────────────────────┐
   │ StealerShield.Platform.    │      │ StealerShield.Platform.MacOS (net8.0)  │
   │ Windows (net8.0-windows)   │      │  MacPathClassifier · MacSignerVerifier │
   │  WMI ProcessMonitor        │      │  MacHardeningAssessmentService         │
   │  Registry PersistenceMon.  │      │  MacPersistenceMonitor (LaunchAgents)  │
   │  Authenticode SignerVerif. │      │  MacProcessMonitor ─┐                  │
   │  Defender/ASR hardening    │      │  MacKeychainCredentialMonitor ─┤       │
   └────────────────────────────┘      │           EndpointSecurityStream ◄─────┼── UNIX socket
                                        └──────────────────────────────▲─────────┘   (NDJSON)
                                                                        │
                                        ┌───────────────────────────────┴─────────┐
                                        │ native/StealerShieldESF (Swift)          │
                                        │  root EndpointSecurity client (launchd)  │
                                        └──────────────────────────────────────────┘
```

The Agent and Api pick the platform module at startup (`#if WINDOWS` → `AddStealerShieldWindows`,
else `AddStealerShieldMacOS`). Everything downstream of the abstractions is identical on both OSes.

## The EndpointSecurity sensor

EndpointSecurity (ESF) is the macOS analog of Windows kernel process telemetry, and the reason to
build native. A small Swift root daemon (`native/StealerShieldESF`) owns the ES client and streams
newline-delimited JSON to the .NET agent over `/var/run/stealershield-esf.sock`:

| ESF event | Detection value |
|-----------|-----------------|
| `NOTIFY_EXEC` | Full argv + code-signing status for every launch — drives all macOS process rules |
| `NOTIFY_OPEN` (sensitive paths only) | A process opening a credential store / Keychain / wallet, **with the accessor named** |
| `NOTIFY_GET_TASK` / `GET_TASK_READ` | One process taking another's task port (memory/Keychain access) |

The accessor attribution on `OPEN` is the key advantage over a file watcher: on Windows a
`FileSystemWatcher` cannot say *who* touched `Login Data` (so those events are low-severity context),
but ESF tells us it was `/Users/x/Downloads/Installer.app/...` and StealerShield can raise a Critical.

ESF requires an Apple-granted entitlement, notarization, root, and Full Disk Access — see
`native/StealerShieldESF/README.md` for the full provisioning and install flow. Until the daemon is
running, `MacProcessMonitor` and `MacKeychainCredentialMonitor` simply receive no events (the socket
reader retries with backoff); the hardening and persistence probes still work.

## macOS detections (`SS-MAC-*`)

Process rules (`MacProcessRules`):

- `SS-MAC-PROC-001` AppleScript password dialog (credential phishing) — **Critical**
- `SS-MAC-PROC-002` osascript "with administrator privileges" — High
- `SS-MAC-PROC-003` Keychain theft via `security` CLI — **Critical**
- `SS-MAC-PROC-004` `curl|wget … | sh/bash` download cradle — **Critical**
- `SS-MAC-PROC-005` unsigned/unverified binary from Downloads/temp/DMG — High
- `SS-MAC-PROC-006` `launchctl` loading a user-writable job — Medium
- `SS-MAC-PROC-007` unnotarized binary run from a mounted image — High
- `SS-MAC-PROC-008` task-port acquisition (memory access) — High

Credential rules (`MacKeychainCredentialMonitor`, ESF-attributed):

- `SS-MAC-CRED-001` non-browser process reading a browser credential store — **Critical**
- `SS-MAC-CRED-002` non-daemon process reading the login Keychain — **Critical**

Persistence rules (`MacPersistenceMonitor`):

- `SS-MAC-PERSIST-001` LaunchAgent/Daemon target in a user-writable path — High
- `SS-MAC-PERSIST-002` LaunchAgent/Daemon target unsigned/unverified — Medium
- `SS-MAC-PERSIST-003` crontab entry with download/temp/base64 patterns — High

## macOS hardening posture (`SS-MAC-*`)

`MacHardeningAssessmentService` reports on SIP (`csrutil`), Gatekeeper (`spctl`), FileVault
(`fdesetup`), the application firewall (`socketfilterfw`), XProtect presence, admin-vs-standard
identity (`id -Gn`), and Remote Login (`systemsetup`). These feed the same 0–100 risk score and
incident report as the Windows Defender/ASR checks.

## Signing model

`MacSignerVerifier` shells out to `codesign --verify --deep --strict`, inspects the authority with
`codesign -dv`, and asks Gatekeeper via `spctl --assess`, mapping the result onto the shared
`SignerStatus` (`Unsigned / Invalid / SignedUnverified / Valid / AppleSigned / Notarized`). High-volume
exec signing status comes inline from ESF flags instead, so `codesign` is only invoked for lower-volume
persistence and quarantine checks.

## Deployment

- **Sensor:** `native/StealerShieldESF` built + signed + notarized, installed at
  `/usr/local/stealershield/bin/`, loaded via `scripts/macos/com.stealershield.esf.plist`, granted
  Full Disk Access.
- **Agent:** `dotnet publish -f net8.0` and run under launchd
  (`scripts/macos/com.stealershield.agent.plist`).
- **Dashboard/Api:** `dotnet run -f net8.0` bound to `127.0.0.1:5127`.

See `scripts/macos/install-dev.sh` for a developer setup and `scripts/macos/collect-diagnostics.sh`
for support bundles.

## Known limitations / roadmap (macOS)

- The bare-executable ESF daemon is easiest to iterate on; production should ship ESF as a **system
  extension** inside a host app activated with `OSSystemExtensionRequest`, and deploy the entitlement,
  TCC (Full Disk Access) grant, and notarization via **MDM**.
- Login-item enumeration currently relies on LaunchAgents/Daemons + crontab; add `sfltool dumpbtm`
  (Background Task Management, macOS 13+) for the full modern login-item surface.
- Network correlation is host-wide context on both platforms; add `libproc`/`GetExtendedTcpTable`
  PID→socket resolution for true attribution (docs/code-review.md #6).
- Consider consuming Apple's **XProtect Remediator** and Unified Log signals as an additional feed.
```
