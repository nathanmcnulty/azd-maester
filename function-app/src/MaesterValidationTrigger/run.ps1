#Requires -Version 7.6
param([string]$ValidationRequest, $TriggerMetadata)

Write-Information 'MaesterValidation stage=Bound' -InformationAction Continue

# The worker supplies the decoded queue input or the admin API request ID.
$parsed = [guid]::Empty
if (-not [guid]::TryParse($ValidationRequest, [ref]$parsed) -or $parsed -eq [guid]::Empty) {
  Write-Information 'MaesterValidation stage=InvalidRequest' -InformationAction Continue
  throw 'Validation trigger requires a nonempty GUID request ID.'
}

Write-Information 'MaesterValidation stage=RunnerDispatch' -InformationAction Continue
try {
  & (Join-Path $PSScriptRoot '../MaesterTimerTrigger/Invoke-MaesterRun.ps1') `
    -Timer @{ IsPastDue = $false } -TriggerMetadata $TriggerMetadata -ValidationId $parsed.ToString('D')
}
catch {
  Write-Information 'MaesterValidation stage=RunnerFailed' -InformationAction Continue
  throw
}
Write-Information 'MaesterValidation stage=RunnerReturned' -InformationAction Continue
