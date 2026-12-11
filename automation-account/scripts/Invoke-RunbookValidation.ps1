#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$SubscriptionId,

  [Parameter(Mandatory = $false)]
  [string]$TenantId,

  [Parameter(Mandatory = $true)]
  [string]$ResourceGroupName,

  [Parameter(Mandatory = $true)]
  [string]$AutomationAccountName,

  [string]$RunbookName = 'maester-runbook',

  [int]$TimeoutMinutes = 20,

  [string]$ExpectedPrincipalId,
  [ValidatePattern('^[a-f0-9]{64}$')]
  [string]$ExpectedContentSha256,

  [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-SetupHelpers.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'RunbookValidationStreams.psm1') -Force

$azAccount = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
if (-not $TenantId) { $TenantId = $azAccount.tenantId }
$armToken = az account get-access-token --subscription $SubscriptionId --resource https://management.azure.com/ --query accessToken -o tsv
$armHeaders = @{ Authorization = "Bearer $armToken" }

$apiVersion = '2023-11-01'
$jobId = [guid]::NewGuid().ToString()
$basePath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName"

if ($ExpectedPrincipalId -or $ExpectedContentSha256) {
  $expectedPrincipal = [guid]::Empty
  if (-not [guid]::TryParse($ExpectedPrincipalId, [ref]$expectedPrincipal) -or
      $expectedPrincipal -eq [guid]::Empty -or -not $ExpectedContentSha256) {
    throw 'Validation binding requires a verified principal and content hash.'
  }
  $account = Invoke-RestMethod -Method GET -Uri "https://management.azure.com${basePath}?api-version=$apiVersion" -Headers $armHeaders
  if ($account.id -ine $basePath -or $account.identity.principalId -ine $expectedPrincipal.ToString()) {
    throw 'Automation account or managed identity changed before validation.'
  }
  $runbookId = "$basePath/runbooks/$RunbookName"
  $runbook = Invoke-RestMethod -Method GET -Uri "https://management.azure.com${runbookId}?api-version=2024-10-23" -Headers $armHeaders
  if ($runbook.id -ine $runbookId -or $runbook.properties.state -cne 'Published' -or
      $runbook.properties.runtimeEnvironment -cne 'PowerShell-76-Maester') {
    throw 'Published retained runbook or runtime changed before validation.'
  }
  $content = [string](Invoke-RestMethod -Method GET -Uri "https://management.azure.com$runbookId/content?api-version=2024-10-23" -Headers $armHeaders)
  $normalized = $content.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
  $observedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($normalized))).ToLowerInvariant()
  if ($observedHash -cne $ExpectedContentSha256) { throw 'Published runbook content changed before validation.' }
}

$jobBody = @{
  properties = @{
    runbook = @{
      name = $RunbookName
    }
    parameters = @{}
  }
} | ConvertTo-Json -Depth 10 -Compress

Invoke-RestMethod -Method PUT -Uri "https://management.azure.com$basePath/jobs/${jobId}?api-version=$apiVersion" -Headers $armHeaders -Body $jobBody -ContentType 'application/json' | Out-Null
Write-Host "Started runbook job: $jobId"

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$status = 'New'
do {
  Start-Sleep -Seconds 15
  $job = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$basePath/jobs/${jobId}?api-version=$apiVersion" -Headers $armHeaders
  $status = $job.properties.status
  Write-Host "Job status: $status"
} while ($status -in @('New', 'Activating', 'Running', 'Queued') -and (Get-Date) -lt $deadline)

$streams = @()
$streamsUrl = "https://management.azure.com$basePath/jobs/${jobId}/streams?api-version=$apiVersion"
do {
  $streamsPayload = Invoke-RestMethod -Method GET -Uri $streamsUrl -Headers $armHeaders
  $hasValueProperty = $false
  $hasNextLinkProperty = $false
  if ($streamsPayload -and $streamsPayload.PSObject) {
    $hasValueProperty = $streamsPayload.PSObject.Properties.Match('value').Count -gt 0
    $hasNextLinkProperty = $streamsPayload.PSObject.Properties.Match('nextLink').Count -gt 0
  }

  if ($streamsPayload -is [System.Array]) {
    $streams += $streamsPayload
    $nextLink = $null
  }
  elseif ($hasValueProperty -and $streamsPayload.value) {
    $streams += $streamsPayload.value
    $nextLink = if ($hasNextLinkProperty) { $streamsPayload.nextLink } else { $null }
  }
  else {
    $nextLink = $null
  }
  if ($nextLink) {
    $streamsUrl = if ($nextLink -like 'https://*') {
      $nextLink
    }
    else {
      "https://management.azure.com$nextLink"
    }
  }
} while ($nextLink)

$streamSummary = Get-MaesterAutomationJobStreamSummary -Streams $streams -DetailResolver {
  param($stream)

  $streamId = if ($stream.properties.jobStreamId) { $stream.properties.jobStreamId } else { ($stream.id -split '/')[-1] }
  Invoke-RestMethod -Method GET -Uri "https://management.azure.com$basePath/jobs/${jobId}/streams/${streamId}?api-version=$apiVersion" -Headers $armHeaders
}

foreach ($message in $streamSummary.Messages) {
  Write-Host "[$($message.Type)] $($message.Message)"
}

Write-Host (
  'Automation job stream summary: ' +
  "Output=$($streamSummary.Counts.Output), " +
  "Warning=$($streamSummary.Counts.Warning), " +
  "Error=$($streamSummary.Counts.Error), " +
  "omitted=$($streamSummary.OmittedCount)."
)
if ($streamSummary.Counts.Error -gt 0) {
  Write-Warning (
    "The completed runbook emitted $($streamSummary.Counts.Error) error stream record(s). " +
    'Lifecycle validation confirms execution and report generation; review the Maester report for test outcomes and permission-limited coverage.'
  )
}

if ($status -ne 'Completed') {
  $job = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$basePath/jobs/${jobId}?api-version=$apiVersion" -Headers $armHeaders
  $exception = $job.properties.exception
  if ($exception) {
    throw "Runbook job did not complete successfully. Final status: $status. Exception: $exception"
  }
  throw "Runbook job did not complete successfully. Final status: $status"
}

Write-Host 'Runbook validation completed successfully.'

$result = [pscustomobject]@{
  ValidationPassed      = $true
  JobId                 = $jobId
  FinalStatus           = $status
  SubscriptionId        = $SubscriptionId
  ResourceGroupName     = $ResourceGroupName
  AutomationAccountName = $AutomationAccountName
  RunbookName           = $RunbookName
  CompletedAt           = (Get-Date).ToString('o')
}

if ($PassThru) {
  return $result
}
