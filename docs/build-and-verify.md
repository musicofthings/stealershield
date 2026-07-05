# Build & Verify Checklist

This change set was authored without a .NET or Swift toolchain in the authoring environment, so it
has **not** been compiled here. The code was written and cross-checked for reference/namespace
consistency; the steps below are what to run on-device to validate it. CI (`.github/workflows/build.yml`)
runs the .NET and Swift builds on `windows-latest` and `macos-14`.

## 1. Manual repo cleanup (one-time)

A stale duplicate tree remains from an earlier "move to root" commit and could not be removed from
the authoring sandbox. Remove it:

```bash
git rm -r StealerShield/
git rm --cached -r --ignore-unmatch '**/.DS_Store' 2>/dev/null || true
```

`.DS_Store` and `artifacts/` are now in `.gitignore`.

## 2. Windows build & test

```powershell
dotnet restore StealerShield.sln
dotnet build StealerShield.sln -c Release
dotnet test tests/StealerShield.Tests/StealerShield.Tests.csproj -c Release
```

Expected: Core (both `net8.0` and `net8.0-windows`), Agent, Api, Platform.MacOS, and Tests build.
All existing tests plus the new `MacTests` pass.

## 3. macOS build & test

```bash
dotnet build src/StealerShield.Core/StealerShield.Core.csproj -c Release -f net8.0
dotnet build src/StealerShield.Platform.MacOS/StealerShield.Platform.MacOS.csproj -c Release
dotnet test  tests/StealerShield.Tests/StealerShield.Tests.csproj -c Release -f net8.0
```

Only the `net8.0` target builds on macOS/Linux; `net8.0-windows` projects are Windows-only by design.

## 4. EndpointSecurity sensor (compile, then sign)

```bash
cd native/StealerShieldESF
swift build -c release      # compiles unsigned; runtime needs the entitlement
```

To actually run it you need the Apple `com.apple.developer.endpoint-security.client` entitlement,
notarization, root, and Full Disk Access — see `native/StealerShieldESF/README.md`.

## 5. Things a compiler will catch that a human review may miss

Watch for these when you first build:

- **`WINDOWS` preprocessor symbol.** The Agent/Api use `#if WINDOWS` to select the platform module.
  This symbol is auto-defined for the `net8.0-windows` TFM by the SDK; if you rename TFMs, update the
  guards.
- **Package version alignment.** `Serilog.Sinks.Console` is pinned to `5.0.1` to match Serilog 3.x
  pulled by `Serilog.Extensions.Hosting` 8.0.0. If you bump Serilog, bump the sink together.
- **DI resolution.** `RulesEngine` now takes `IPathClassifier`; the platform modules register it. If
  you wire a custom composition root, register `IPathClassifier` before resolving `RulesEngine`.

## 6. What changed (map to the review)

| Review item | Where |
|-------------|-------|
| #1 Authenticode chain verification | `Security/SignerVerifier.cs` (WinVerifyTrust), `SignerStatus` enum |
| #2 Credential-monitor false positives | `RulesEngine.EvaluateCredentialAccess`, `BrowserCredentialStoreMonitor`; macOS uses ESF attribution |
| #3 Cross-platform split | `Abstractions/`, neutral `Core` (net8.0), `Platform.Windows` + `Platform.MacOS`, platform modules |
| #4 GetOwner / exec race | `Monitoring/ProcessMonitor.cs` (`__InstanceCreationEvent`, `InvokeMethod("GetOwner")`) |
| #6 Network correlation noise | `Monitoring/NetworkCorrelationService.cs` (external-only, de-duped) |
| #7 SQLite WAL | `Data/StealerShieldStore.cs` (`ApplyPragmasAsync`) |
| #8 SS-PROC-007 path parse | `Rules/RulesEngine.cs` + `Monitoring/PersistencePathParser.cs` |
| #11 API host allowlist | `StealerShield.Api/Program.cs` middleware |
| #12 Watcher buffer/errors | `Monitoring/BrowserCredentialStoreMonitor.cs` |
| macOS module (new) | `src/StealerShield.Platform.MacOS/`, `native/StealerShieldESF/`, `docs/macos-architecture.md` |

## 7. Remaining follow-ups (not done here)

- ~~Lift the Windows implementations out of `Core` into a dedicated `StealerShield.Platform.Windows`
  project.~~ **Done** — `Core` is now neutral `net8.0`; Windows code lives in
  `src/StealerShield.Platform.Windows` (`net8.0-windows`), symmetric with `Platform.MacOS`.
- Replace the `_paths` default-construction in `RulesEngine` if you want a fully DI-driven engine.
- Add PID→socket resolution (`GetExtendedTcpTable` / `libproc`) for true network attribution.
- Ship the ESF sensor as a system extension + MDM PPPC profile for production (code-review, macOS roadmap).
