#!/usr/bin/env bash
# Collect a StealerShield macOS diagnostics bundle (hardening posture + service status).
# Metadata only — no credential contents are read or collected.
set -euo pipefail

OUT="${1:-$HOME/stealershield-diagnostics-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"

echo "==> Collecting hardening posture into $OUT"
{ echo "# SIP";        csrutil status; } > "$OUT/sip.txt" 2>&1 || true
{ echo "# Gatekeeper"; spctl --status; } > "$OUT/gatekeeper.txt" 2>&1 || true
{ echo "# FileVault";  fdesetup status; } > "$OUT/filevault.txt" 2>&1 || true
{ echo "# Firewall";   /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate; } > "$OUT/firewall.txt" 2>&1 || true
{ echo "# Identity";   id -Gn; } > "$OUT/identity.txt" 2>&1 || true
{ echo "# RemoteLogin"; systemsetup -getremotelogin; } > "$OUT/remote-login.txt" 2>&1 || true

echo "==> LaunchAgents / LaunchDaemons inventory (paths only)"
for d in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
  [ -d "$d" ] && ls -la "$d" > "$OUT/launch$(echo "$d" | tr '/ ' '__').txt" 2>&1 || true
done

echo "==> Service status"
{ launchctl list | grep -i stealershield || echo "no stealershield services loaded"; } > "$OUT/services.txt" 2>&1 || true
{ [ -S /var/run/stealershield-esf.sock ] && echo "ESF socket present" || echo "ESF socket MISSING (sensor not running)"; } > "$OUT/esf-socket.txt" 2>&1 || true

echo "==> Recent StealerShield logs"
cp -R /Library/Logs/StealerShield "$OUT/logs" 2>/dev/null || true

echo "==> Done: $OUT"
