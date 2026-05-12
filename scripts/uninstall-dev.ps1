#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
if (Get-Service StealerShieldAgent -ErrorAction SilentlyContinue) { Stop-Service StealerShieldAgent -ErrorAction SilentlyContinue; sc.exe delete StealerShieldAgent | Out-Host }
Write-Host 'StealerShield Agent service removed. Local data in ProgramData is preserved.'
