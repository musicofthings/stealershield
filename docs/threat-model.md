# Threat Model

## Infostealer chain

Typical commodity infostealer activity follows this sequence:

```text
lure -> download -> execution -> credential store access -> staging -> exfiltration -> persistence/cleanup
```

## Mapping to StealerShield

| Chain phase | Defensive detection/control |
| --- | --- |
| Lure/download | SmartScreen, Defender cloud protection, ASR audit/block scripts, Mark-of-the-Web awareness |
| Execution | WMI process monitor, path classification, unsigned Downloads execution, Temp/AppData execution, encoded PowerShell, browser/Office/MSI spawning script hosts |
| Credential store access | Metadata-only FileSystemWatcher coverage for Chrome, Edge, Brave, and Firefox profile stores |
| Staging | Risk scoring and suspicious event timeline help identify recent payload activity |
| Exfiltration | Best-effort outbound TCP correlation within two minutes of suspicious process starts; no packet sniffing or decryption |
| Persistence/cleanup | Run/RunOnce and Startup folder polling, user-writable target and unsigned startup-item rules |

## Mapping to StealerShield (macOS)

macOS commodity stealers (Atomic/AMOS, Poseidon, Banshee, Cthulhu) follow the same chain with
platform-specific tools. Detection lives in `StealerShield.Platform.MacOS`; see
`docs/macos-architecture.md` for the full rule list.

| Chain phase | Defensive detection/control (macOS) |
| --- | --- |
| Lure/download | Gatekeeper + XProtect + quarantine attribute; hardening flags for SIP/Gatekeeper/FileVault |
| Execution | EndpointSecurity exec rules: AppleScript password phishing, `security` Keychain access, `curl\|bash` cradles, unsigned/unnotarized binaries from Downloads/DMG |
| Credential store access | EndpointSecurity `open` events with accessor attribution on browser stores and the login Keychain (`SS-MAC-CRED-001/002`) |
| Staging | Risk scoring + suspicious-event timeline (shared) |
| Exfiltration | Best-effort outbound TCP correlation (shared; host-wide context, not attribution) |
| Persistence/cleanup | LaunchAgents/LaunchDaemons + crontab polling; task-port acquisition detection |

## Explicit non-goals

StealerShield does not perform credential dumping, browser database decryption, packet interception, offensive payload execution, stealth, or bypass of Windows or macOS security controls.
