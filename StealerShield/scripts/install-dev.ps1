#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Publish = Join-Path $Root 'artifacts\agent'
dotnet publish (Join-Path $Root 'src\StealerShield.Agent\StealerShield.Agent.csproj') -c Release -o $Publish
New-Service -Name 'StealerShieldAgent' -DisplayName 'StealerShield Agent' -Description 'Local-first defensive anti-infostealer monitoring agent.' -BinaryPathName (Join-Path $Publish 'StealerShield.Agent.exe') -StartupType Automatic
Start-Service StealerShieldAgent
Write-Host 'StealerShield Agent installed and started.'
