$ErrorActionPreference='Continue'
$Out = Join-Path $env:TEMP ("StealerShield-Diagnostics-{0:yyyyMMdd-HHmmss}" -f (Get-Date))
New-Item -ItemType Directory -Path $Out | Out-Null
Copy-Item 'C:\ProgramData\StealerShield\Logs\*' $Out -ErrorAction SilentlyContinue
Get-Service StealerShieldAgent -ErrorAction SilentlyContinue | Format-List * | Out-File (Join-Path $Out 'service.txt')
Get-MpComputerStatus | Out-File (Join-Path $Out 'defender-status.txt')
Get-MpPreference | Out-File (Join-Path $Out 'defender-preference.txt')
Compress-Archive -Path $Out -DestinationPath "$Out.zip" -Force
Write-Host "Diagnostics written to $Out.zip"
