# StealerShield — Code Review

Reviewed commit `b8fc41f`. Scope: `src/`, `tests/`, `rules/`, `scripts/`, `docs/`.

Overall this is a clean, well-scoped defensive MVP. Layering (Core / Agent / Api / UI) is sensible, the privacy posture (metadata-only, local-first) is consistent, and the safety guardrails in `QuarantineService` show good instincts. The issues below are what stands between the MVP and something you'd trust on a real endpoint — plus the structural blocker for the macOS work.

Severity legend: **P0** correctness/security that can cause a miss or a bypass · **P1** reliability/accuracy · **P2** hygiene/maintainability.

## Priority summary

| # | Sev | Area | Issue |
|---|-----|------|-------|
| 1 | P0 | Signer | `MicrosoftSigned` is decided by cert **subject string only**, no signature/chain validation → quarantine + trust bypass |
| 2 | P0 | Credential monitor | Accessor hardcoded `"unknown-process"` → every browser's own write raises a **Critical** alert (alarm fatigue, hides real events) |
| 3 | P0 | Cross-platform | `Core` targets `net8.0-windows` and calls WMI / Registry / `WindowsIdentity` directly → **cannot be referenced by a macOS build**; no platform abstraction |
| 4 | P1 | Process monitor | `GetOwner` read as a property → `User` always null; and `Win32_ProcessStartTrace` + follow-up query races short-lived droppers → path/cmdline null on exactly the malicious case |
| 5 | P1 | Hardening | Defender status parsed by naive substring; absent cmdlets read as "disabled" (false positive); "unknown" not distinguished from "off" |
| 6 | P1 | Network correlation | Every established non-loopback TCP conn attributed to the suspicious PID (managed API has no owning PID) → correlation noise |
| 7 | P1 | Storage | SQLite: connection-per-op, no WAL, no busy_timeout → `database is locked` under concurrent monitor writes |
| 8 | P1 | Rules | `SS-PROC-007` passes the full command line into `PathClassifier.Classify` (quotes+args) → misclassification |
| 9 | P2 | Rules data | `rules/stealer-rules.json` is decorative — real logic is hardcoded and has drifted from the file |
| 10 | P2 | Repo | Stale nested `StealerShield/` duplicate tree; committed `.DS_Store` |
| 11 | P2 | API | POST endpoints mutate state with no Host/origin allowlist (DNS-rebind reachable) |
| 12 | P2 | Watcher | `FileSystemWatcher` default 8 KB buffer + no `Error` handler → dropped events under bursts |

## P0 — must fix

### 1. Authenticode "validation" is a substring check
`SignerVerifier.GetSignerStatus` does:

```csharp
var cert = X509Certificate.CreateFromSignedFile(filePath);
if (cert.Subject.Contains("Microsoft", ...)) return SignerStatus.MicrosoftSigned;
return SignerStatus.Valid;
```

`CreateFromSignedFile` extracts the signer certificate but performs **no signature or chain verification** — a tampered or revoked binary still yields a certificate, and any attacker can put `Microsoft` in a self-signed subject. Because `QuarantineService.QuarantineAsync` refuses to quarantine `MicrosoftSigned` files, and several `SS-PROC` rules treat signed code as lower risk, this is an exploitable trust/quarantine bypass.

Fix: verify the Authenticode signature and chain (`WinVerifyTrust` P/Invoke, or build an `X509Chain` and require it to terminate at the Microsoft root with a code-signing EKU). Split the enum so "signature present but unverified" is not conflated with "verified": e.g. `Unsigned / SignedUnverified / SignedValid / SignedInvalid / MicrosoftSigned`. Also, the blanket `catch { return Unsigned; }` conflates "unsigned" with "couldn't read" — return `Unknown` on I/O errors.

### 2. Credential-store monitor is a false-positive generator
`BrowserCredentialStoreMonitor.OnTouched` always calls `EvaluateCredentialAccess(browser, "unknown-process", path)`, and `EvaluateCredentialAccess` marks any non-browser accessor **Critical**. Since `FileSystemWatcher` never supplies the accessor, *every* write — including Chrome/Edge writing their own `Login Data` during normal use — is logged Critical. In practice the dashboard fills with false criticals and a real theft event is indistinguishable.

Fix: `FileSystemWatcher` cannot attribute the accessor; don't pretend it can. Options: (a) downgrade watcher-only events to `Info` and aggregate; (b) suppress while a known browser process holds the handle; (c) do real attribution via the sensor that *can* see it — on Windows an ETW/minifilter, on macOS the EndpointSecurity `open`/`mmap` events on the credential files (this is a strong reason to route credential access through ESF on the Mac side from day one). Also note the Firefox branch (`browser != "Firefox"`) currently alerts on *every* file under the profile, not just `logins.json`/`key4.db`.

### 3. `Core` is not platform-neutral (blocks macOS) — RESOLVED
Originally `StealerShield.Core.csproj` was `net8.0-windows` and referenced `System.Management` and `Microsoft.Win32.Registry`; `HardeningAssessmentService`, `ProcessMonitor`, `PersistenceMonitor`, `SignerVerifier`, and `QuarantineService` bound Windows APIs directly, so a macOS project could not reference it.

This is now fully split: `Core` is a neutral `net8.0` library (models, rules, scoring, store, reports, quarantine, abstractions) and the Windows implementations live in their own **`StealerShield.Platform.Windows`** (`net8.0-windows`) project, symmetric with **`StealerShield.Platform.MacOS`**. Both implement the common interfaces (`IHardeningAssessor`, `IProcessMonitor`, `IPersistenceMonitor`, `ICredentialStoreMonitor`, `ISignerVerifier`, `IPathClassifier`, `IPrivilegeChecker`) and register them via `AddStealerShieldWindows()` / `AddStealerShieldMacOS()`. The Agent/Api reference the platform project by TFM and select the module with `#if WINDOWS`.

## P1 — accuracy & reliability

### 4. Process telemetry gaps
`ProcessMonitor.TryGetProcessProperty(pid, "GetOwner")` reads `GetOwner` as a WMI *property*; it is a *method*. `obj["GetOwner"]` is null, so `SuspiciousEvent.User` is always null. Use `((ManagementObject)o).InvokeMethod("GetOwner", args)`.

Deeper issue: `Win32_ProcessStartTrace` fires the start event but carries no path/commandline, so the code issues a *second* `Win32_Process WHERE ProcessId=pid` query. Droppers and loaders are frequently gone by then, so path/cmdline/hash come back null — you lose fidelity precisely on short-lived malicious processes. Prefer `SELECT * FROM __InstanceCreationEvent ... ISA 'Win32_Process'` (the target instance already carries `CommandLine`/`ExecutablePath`), or move to ETW (`Microsoft-Windows-Kernel-Process`) / Sysmon EID 1. Mirrors the macOS design, where ESF `NOTIFY_EXEC` delivers argv and the executable inline.

### 5. Hardening parsing is brittle
`HardeningAssessmentService` checks `defender.Contains("\"RealTimeProtectionEnabled\":true")`. `ConvertTo-Json` spacing/casing, or a missing Defender module, makes this silently read "disabled/unknown" and flag Critical. Deserialize the JSON into a typed object; represent an unreadable probe as a distinct `Unknown` status rather than folding it into "disabled". Same brittleness in `CheckSmartScreen` (the registry key/semantics changed across Windows releases).

### 6. Network correlation over-attributes
`NetworkCorrelationService` enumerates *all* established TCP connections and records each as correlated to the event's PID, with a comment noting the managed API lacks an owning PID. That produces one correlation row per open socket on the box. Use `GetExtendedTcpTable` (Windows) / `libproc` or `lsof` (macOS) to get the owning PID and correlate only matching sockets; until then, label these as host-wide context, not attribution, so the dashboard doesn't imply certainty.

### 7. SQLite concurrency
`StealerShieldStore` opens a fresh connection per call with no journal-mode or busy-timeout settings. Multiple monitors writing concurrently will hit `SQLITE_BUSY`. Enable WAL and a busy timeout on open (`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`), and consider funnelling writes through a single serialized channel. Connection pooling is on by default for Microsoft.Data.Sqlite but WAL is the key fix.

### 8. `SS-PROC-007` classifies a whole command line as a path
`_paths.IsUserWritable(command)` feeds the entire command line (with quotes and arguments) into `Path.GetFullPath`. Extract the executable/target token first (you already have `PersistenceMonitor.ExtractPath` — factor it into a shared, neutral `PersistencePathParser` and reuse it).

## P2 — hygiene & hardening

- **9. Rules data drift.** `rules/stealer-rules.json` is loaded but never actually drives evaluation; the real rules are hardcoded in `RulesEngine`, and the two have already diverged (e.g. `SS-NET-001`, credential IDs). Either make the engine data-driven from the JSON (nice for tuning without recompiles) or delete the file so it can't mislead.
- **10. Repo cleanup.** There's a full duplicate tree under `StealerShield/` (leftover from the "move to root" commit) and committed `.DS_Store` files. Remove the duplicate, add `.DS_Store` to `.gitignore`.
- **11. API surface.** `/api/assess` and `/api/reports` are state-changing POSTs with no Host-header allowlist; a malicious web page can reach `127.0.0.1` via DNS rebinding. Add a Host allowlist (`127.0.0.1`, `localhost`) and, ideally, a per-install local token. `AddDirectoryBrowser()` is registered but unused — drop it so it can't be turned into a file-listing endpoint later.
- **12. FileSystemWatcher robustness.** Raise `InternalBufferSize` (default 8 KB drops events under bursts) and handle the `Error` event to re-arm the watcher. `OnTouched` has no try/catch — an exception there is unobserved.
- **Minor.** `QuarantineService.QuarantineAsync` `File.Move` will throw on a running/locked image (consider terminate-then-move behind a guard, or schedule move-on-reboot); `RestoreAsync` doesn't re-verify the SH-256 before restoring; `PathClassifier` substring fallbacks (`\downloads\`) can misclassify paths that merely contain those words.

## What's already good
- Consistent metadata-only privacy model and explicit non-goals.
- `QuarantineService` refuses system/Program Files/Microsoft-signed targets and gates restore on explicit admin confirmation (the signer check just needs real verification per #1).
- Per-iteration exception isolation in the worker loop.
- HTML report output is HTML-encoded (`WebUtility.HtmlEncode`) — no injection from event fields.
- Interfaces already exist for `ISignerVerifier` / `IFileHasher`, so the abstraction direction is right; the refactor extends that pattern.
