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

## Explicit non-goals

StealerShield does not perform credential dumping, browser database decryption, packet interception, offensive payload execution, stealth, or bypass of Windows security controls.
