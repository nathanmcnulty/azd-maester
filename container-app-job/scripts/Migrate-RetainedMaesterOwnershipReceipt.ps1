#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory)][guid]$SubscriptionId,
  [Parameter(Mandatory)][guid]$TenantId,
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_().-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$EnvironmentName,
  [Parameter(Mandatory)][string]$ReceiptPath,
  [Parameter(Mandatory)][string]$PreviousProjectRoot,
  [switch]$Apply,
  [string]$ApprovedPlanHash,
  [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (($Apply -and ($ApprovedPlanHash -cnotmatch '^[a-f0-9]{64}$' -or -not $OutputPath)) -or
    (-not $Apply -and ($ApprovedPlanHash -or $OutputPath))) {
  throw 'Use -Apply, -ApprovedPlanHash and a separate .candidate.json output path together.'
}

if (-not [IO.Path]::IsPathFullyQualified($ReceiptPath) -or -not [IO.Path]::IsPathFullyQualified($PreviousProjectRoot) -or
    ($Apply -and -not [IO.Path]::IsPathFullyQualified($OutputPath))) {
  throw 'Receipt paths and the predecessor project root must be absolute.'
}

Import-Module (Join-Path $PSScriptRoot 'Maester-KeylessMigration.psm1')
Import-Module (Join-Path $PSScriptRoot 'Maester-ReceiptMigration.psm1')
. (Join-Path $PSScriptRoot 'Resolve-DeploymentTargets.ps1')

$projectRoot = Split-Path $PSScriptRoot -Parent
$selection = @{
  SubscriptionId = $SubscriptionId.ToString()
  ResourceGroupName = $ResourceGroupName
  EnvironmentName = $EnvironmentName
}
$groupId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
$context = @{ GroupId = $groupId; SubscriptionId = $SubscriptionId; TenantId = $TenantId }
$binding = @{
  environmentName = $EnvironmentName; solutionName = 'container-app-job'
  tenantId = $TenantId.ToString(); subscriptionId = $SubscriptionId.ToString(); resourceGroupId = $groupId
}

Push-Location -LiteralPath $projectRoot
try {
  Assert-MaesterKeylessProvisioning @selection -TenantId $TenantId -RequireExistingGroup
  $values = Get-MaesterDeploymentValues @selection
  if ($values['AZURE_TENANT_ID'] -ine $TenantId.ToString()) { throw 'The selected environment tenant changed.' }
  $deployment = @{ EnvironmentValues = $values; SolutionName = 'container-app-job' }
  $readResource = {
    param($Path)
    $resource = Invoke-MaesterMigrationRead @context -Path $Path
    if ($null -ne $resource) { return ($resource | ConvertTo-Json -Depth 50 -Compress | ConvertFrom-Json) }
  }
  $job = Resolve-MaesterMainDeploymentTarget @selection @deployment -GetResource $readResource `
    -NameOutput 'containerAppJobName' -PrincipalOutput 'containerAppJobPrincipalId' -ProviderType 'Microsoft.App/jobs' -ApiVersion '2024-03-01'
  $storage = (Resolve-MaesterDeploymentTargets @selection @deployment -GetResource $readResource).StorageAccount
  $containers = @($job.properties.template.containers)
  $shell = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Start-MaesterRuntimeBootstrap.sh'))
  if ($containers.Count -ne 1 -or $containers[0].name -cne 'maester' -or
      $containers[0].image -cne 'mcr.microsoft.com/azure-powershell@sha256:3459545c448b8ae639370b3cf46e1816a3d68a045e45b96ba25e46e8de815581' -or
      @($containers[0].command).Count -ne 3 -or $containers[0].command[0] -cne '/bin/sh' -or
      $containers[0].command[1] -cne '-c' -or $containers[0].command[2] -cne $shell -or
      ($containers[0].PSObject.Properties['args'] -and $null -ne $containers[0].args -and @($containers[0].args).Count)) {
    throw 'Receipt migration requires the exact retained Blob bootstrap Job, without launch overrides.'
  }
  $required = @{
    MAESTER_RUNTIME_BOOTSTRAP = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Get-MaesterRuntimeBundle.ps1')))
    MAESTER_RUNTIME_PACKAGE_LOCK = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $projectRoot 'runtime-packages.lock.json')))
    MAESTER_RUNTIME_STORAGE_ACCOUNT = $storage.name
    STORAGE_ACCOUNT_NAME = $storage.name
  }
  foreach ($key in $required.Keys) {
    $entries = @($containers[0].env | Where-Object name -EQ $key)
    if ($entries.Count -ne 1 -or $entries[0].name -cne $key -or $entries[0].value -cne $required[$key]) {
      throw "Receipt migration requires the exact retained Job setting '$key'."
    }
  }

  $group = Invoke-MaesterMigrationRead @context -Path "${groupId}?api-version=2021-04-01"
  $resources = Invoke-MaesterMigrationRead @context -Path "$groupId/resources?api-version=2021-04-01"
  $locks = Invoke-MaesterMigrationRead @context -Path "$groupId/providers/Microsoft.Authorization/locks?api-version=2016-09-01"
  if ($null -eq $group -or $resources['value'] -isnot [Collections.IList] -or $locks['value'] -isnot [Collections.IList]) {
    throw 'A complete live group, resource and lock inventory is required.'
  }
  $migration = New-MaesterRetainedReceiptMigration -ReceiptPath $ReceiptPath -Binding $binding `
    -PreviousProjectRoot $PreviousProjectRoot -CandidateProjectRoot $projectRoot -LiveGroup $group `
    -LiveResources $resources.value -LiveLocks $locks.value
  if (-not $Apply) { return $migration.Plan }
  Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash $ApprovedPlanHash -OutputPath $OutputPath
} finally { Pop-Location }
