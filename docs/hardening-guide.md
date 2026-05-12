# Windows Hardening Guide

## MSI policy choices

`DisableMSI` lives under `HKLM\Software\Policies\Microsoft\Windows\Installer`:

- `DisableMSI = 0`: Windows Installer is enabled for all applications.
- `DisableMSI = 1`: Blocks unmanaged MSI installations while allowing managed deployments.
- `DisableMSI = 2`: Always disables Windows Installer.

For most managed fleets, start by blocking unmanaged MSI installs (`1`) rather than fully disabling MSI (`2`), because enterprise software deployment may depend on managed installer flows.

## Why MSI-only blocking is insufficient

Infostealers often arrive as ZIP/ISO/LNK/JS/VBS/PowerShell/HTA payloads or fake browser updates. MSI policy helps, but it does not stop script hosts, Office child processes, LOLBins, or user-writable executable launches. Combine MSI policy with Defender ASR, SmartScreen, standard users, application control, and monitoring.

## AppLocker/WDAC recommendation

Use WDAC where possible for stronger kernel-enforced application control. AppLocker can still provide practical allow/deny rules for many enterprise environments. Prioritize rules that block executable and script launch from `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, Downloads, and Desktop unless explicitly allowed.

## Standard user accounts

Daily work from local admin accounts increases damage if a lure is executed. Use standard user accounts for routine activity and separate admin credentials with just-in-time elevation.
