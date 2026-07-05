#!/usr/bin/env bash
# Developer install for StealerShield on macOS. Builds the agent + API and installs the
# LaunchDaemons. The EndpointSecurity sensor is built/signed separately (build-esf.sh) because it
# needs the Apple entitlement + notarization.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="/usr/local/stealershield"
LOGDIR="/Library/Logs/StealerShield"

command -v dotnet >/dev/null || { echo "dotnet 8 SDK required"; exit 1; }

echo "==> Publishing agent + api (net8.0)"
dotnet publish "$HERE/src/StealerShield.Agent/StealerShield.Agent.csproj" -f net8.0 -c Release -o "$HERE/artifacts/macos/agent"
dotnet publish "$HERE/src/StealerShield.Api/StealerShield.Api.csproj"     -f net8.0 -c Release -o "$HERE/artifacts/macos/api"

echo "==> Installing to $PREFIX (requires sudo)"
sudo mkdir -p "$PREFIX/bin" "$LOGDIR"
sudo cp -R "$HERE/artifacts/macos/agent/." "$PREFIX/bin/"
sudo cp -R "$HERE/artifacts/macos/api/."   "$PREFIX/bin/api/"

echo "==> Installing LaunchDaemon for the agent"
sudo cp "$HERE/scripts/macos/com.stealershield.agent.plist" /Library/LaunchDaemons/
sudo chown root:wheel /Library/LaunchDaemons/com.stealershield.agent.plist
sudo launchctl load -w /Library/LaunchDaemons/com.stealershield.agent.plist || true

cat <<'EOF'

Next steps:
  1. Build + sign + notarize the EndpointSecurity sensor:
       SIGN_IDENTITY="Developer ID Application: ... (TEAMID)" ./scripts/macos/build-esf.sh
     then install it and load com.stealershield.esf.plist (see native/StealerShieldESF/README.md).
  2. Grant Full Disk Access to the ESF binary (System Settings > Privacy & Security > Full Disk Access).
  3. Start the dashboard:
       dotnet run --project src/StealerShield.Api/StealerShield.Api.csproj -f net8.0
       open http://127.0.0.1:5127
EOF
