# Enables recommended Microsoft Defender Attack Surface Reduction rules in AuditMode.
# Run in an elevated PowerShell prompt. This script prints every change and does not disable protections.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$Rules = @(
  @{ Id='BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Name='Block executable content from email client and webmail' },
  @{ Id='D3E037E1-3EB8-44C8-A917-57927947596D'; Name='Block JavaScript or VBScript from launching downloaded executable content' },
  @{ Id='D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Name='Block Office applications from creating child processes' },
  @{ Id='3B576869-A4EC-4529-8536-B80A7769E899'; Name='Block Office applications from creating executable content' },
  @{ Id='9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'; Name='Block credential stealing from LSASS' },
  @{ Id='C1DB55AB-C21A-4637-BB3F-A12568109D35'; Name='Use advanced protection against ransomware' },
  @{ Id='56A863A9-875E-4185-98A7-B882C64B5CE5'; Name='Block abuse of exploited vulnerable signed drivers' },
  @{ Id='E6DB77E5-3DF2-4CF1-B95A-636979351E5B'; Name='Block persistence through WMI event subscription' },
  @{ Id='D1E49AAC-8F56-4280-B9BA-993A6D77406C'; Name='Block process creations originating from PSExec and WMI' }
)
Write-Host 'StealerShield: enabling recommended ASR rules in AUDIT mode.' -ForegroundColor Cyan
$current = Get-MpPreference
foreach ($rule in $Rules) {
  Write-Host "AuditMode: $($rule.Id) - $($rule.Name)"
  Add-MpPreference -AttackSurfaceReductionRules_Ids $rule.Id -AttackSurfaceReductionRules_Actions AuditMode
}
Write-Host 'Resulting ASR configuration:' -ForegroundColor Green
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids
