# StealerShield EndpointSecurity Sensor

A root EndpointSecurity (ESF) client that streams process-execution, credential-file-open, and
task-port-acquisition events to the StealerShield .NET agent as newline-delimited JSON over a
UNIX-domain socket (`/var/run/stealershield-esf.sock`).

This is the primary macOS sensor. It is deliberately **notify-only** (never `AUTH`/blocking) and
**metadata-only** — it reports *that* a credential store was opened and *by whom*, never the contents.

## Why a native component

EndpointSecurity is a C framework that can only be driven by a native process holding the
`com.apple.developer.endpoint-security.client` entitlement. .NET cannot host an ES client directly,
so this small Swift daemon owns the ES client and the managed agent consumes its event stream. This
gives us kernel-quality exec telemetry (full argv, code-signing status, team id, platform-binary flag)
and — crucially — **accessor attribution** on credential-store reads, which a FileSystemWatcher cannot
provide.

## Events emitted

| ES event | Why it matters for stealers | JSON `type` |
|----------|-----------------------------|-------------|
| `NOTIFY_EXEC` | Every launch; drives the behavioral rules (osascript phishing, `security` abuse, curl-pipe-bash, unsigned app from Downloads/quarantine) | `exec` |
| `NOTIFY_OPEN` (filtered) | A process reads a browser credential store, the login Keychain, or a wallet file — filtered to sensitive paths | `open` |
| `NOTIFY_GET_TASK` / `GET_TASK_READ` | One process acquires another's task port (memory access / keychain dumping) | `get_task` |

## Requirements (the hard part)

1. **Apple entitlement.** Request the EndpointSecurity client entitlement for your Team ID:
   <https://developer.apple.com/contact/request/system-extension/>. Until granted, `es_new_client`
   returns `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`.
2. **Signing + notarization.** The binary must be signed with the hardened runtime and a provisioning
   profile carrying the entitlement, then notarized.
3. **Root.** ES clients must run as root — hence the LaunchDaemon.
4. **Full Disk Access.** Grant it in System Settings › Privacy & Security › Full Disk Access, or via MDM
   (PPPC profile). Required to observe other processes' file activity.
5. **macOS 13+** (uses `NOTIFY_GET_TASK_READ` and `.withoutEscapingSlashes`).

## Build

```bash
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
  ./scripts/macos/build-esf.sh
# add --notarize --keychain-profile AC_PROFILE to notarize
```

`swift build` alone (unsigned) is fine for compiling/CI, but `es_new_client` will fail at runtime
without the signed entitlement.

## Packaging options

- **System extension (recommended for production).** Wrap this ES client as an `.appex`
  `EndpointSecurity` system extension inside a host `.app`, activated with `OSSystemExtensionRequest`.
  This is the Apple-blessed distribution path and integrates with MDM. Migrate the `main.swift`
  socket bootstrap into the extension's `NSEndpointSecurityMachServiceName`/principal class.
- **Root LaunchDaemon (this repo's default).** Simpler to iterate on; ship the signed binary to
  `/usr/local/stealershield/bin/` and load `scripts/macos/com.stealershield.esf.plist`. Still requires
  the entitlement + notarization + Full Disk Access.

## Install (LaunchDaemon path)

```bash
sudo mkdir -p /usr/local/stealershield/bin /Library/Logs/StealerShield
sudo cp artifacts/macos/stealershield-esf /usr/local/stealershield/bin/
sudo cp scripts/macos/com.stealershield.esf.plist /Library/LaunchDaemons/
sudo chown root:wheel /Library/LaunchDaemons/com.stealershield.esf.plist
sudo launchctl load -w /Library/LaunchDaemons/com.stealershield.esf.plist
# then grant Full Disk Access to /usr/local/stealershield/bin/stealershield-esf
```

## Wire format

One compact JSON object per line. Consumed by `MacProcessMonitor` /
`MacKeychainCredentialMonitor` in `src/StealerShield.Platform.MacOS`.

```json
{"type":"exec","timestampUtc":"2026-07-04T18:22:01.481Z","pid":5123,"ppid":410,"path":"/usr/bin/osascript","args":["osascript","-e","display dialog \"...\""],"signingId":"com.apple.osascript","teamId":null,"isPlatformBinary":true,"codeSignatureValid":true,"originalName":"/bin/zsh","user":"shibi"}
{"type":"open","timestampUtc":"2026-07-04T18:22:03.902Z","pid":5140,"path":"/Users/shibi/Library/Application Support/Google/Chrome/Default/Login Data","accessorPath":"/Users/shibi/Downloads/Installer.app/Contents/MacOS/Installer","signingId":null,"isPlatformBinary":false}
```
