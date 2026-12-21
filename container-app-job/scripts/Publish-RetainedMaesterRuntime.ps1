#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory)][guid]$SubscriptionId,
  [Parameter(Mandatory)][guid]$TenantId,
  [Parameter(Mandatory)][guid]$OperatorObjectId,
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_().-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
  [Parameter(Mandatory)][string]$EnvironmentName,
  [string]$PackageDirectory,
  [string]$PowerShellArchive,
  [switch]$Apply,
  [string]$ApprovedPlanHash
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($OperatorObjectId -eq [guid]::Empty -or ($Apply -and $ApprovedPlanHash -cnotmatch '^[a-f0-9]{64}$') -or
    (-not $Apply -and $ApprovedPlanHash)) {
  throw 'Select the publishing operator and provide the reviewed plan hash only when applying.'
}

Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-SetupHelpers.psm1')
Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1')
Import-Module (Join-Path $PSScriptRoot 'Maester-RuntimeFiles.psm1')
Import-Module (Join-Path $PSScriptRoot 'Maester-KeylessMigration.psm1')
. (Join-Path $PSScriptRoot 'Resolve-DeploymentTargets.ps1')

$projectRoot = Split-Path $PSScriptRoot -Parent
$selection = @{
  SubscriptionId = $SubscriptionId.ToString()
  ResourceGroupName = $ResourceGroupName
  EnvironmentName = $EnvironmentName
}

function Get-KeylessPublicationTarget {
  Assert-MaesterKeylessProvisioning @selection -TenantId $TenantId -RequireExistingGroup
  $values = Get-MaesterDeploymentValues @selection
  if ($values['AZURE_TENANT_ID'] -ine $TenantId.ToString()) { throw 'The selected environment tenant changed.' }
  $token = Get-AzCliAccessToken -SubscriptionId $SubscriptionId -TenantId $TenantId -Resource 'https://management.azure.com/'
  if (-not $token) { throw 'Unable to acquire a verified management token for runtime inventory.' }

  $readResource = {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers @{ Authorization = "Bearer $token" } `
      -MaximumRedirection 0 -ConnectionTimeoutSeconds 60 -OperationTimeoutSeconds 60
  }
  $deployment = @{ EnvironmentValues = $values; SolutionName = 'container-app-job'; GetResource = $readResource }
  $storage = (Resolve-MaesterDeploymentTargets @selection @deployment).StorageAccount
  $keyPolicy = $storage.properties.PSObject.Properties['allowSharedKeyAccess']
  $publicPolicy = $storage.properties.PSObject.Properties['allowBlobPublicAccess']
  if (-not $keyPolicy -or $keyPolicy.Value -isnot [bool] -or $keyPolicy.Value -or
      -not $publicPolicy -or $publicPolicy.Value -isnot [bool] -or $publicPolicy.Value) {
    throw 'The selected runtime storage must explicitly disable Shared Key and public Blob access.'
  }
  $job = Resolve-MaesterMainDeploymentTarget @selection @deployment -NameOutput 'containerAppJobName' `
    -PrincipalOutput 'containerAppJobPrincipalId' -ProviderType 'Microsoft.App/jobs' -ApiVersion '2024-03-01'
  $configuration = $job.properties.configuration
  Assert-MaesterRuntimeManualConfiguration $configuration
  $template = $job.properties.template
  if (@($template.containers).Count -ne 1 -or ($template.PSObject.Properties['volumes'] -and $null -ne $template.volumes -and @($template.volumes).Count)) {
    throw 'The selected job is not an unmounted retained runtime.'
  }
  $container = $template.containers[0]
  $shell = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Start-MaesterRuntimeBootstrap.sh'))
  if ($container.name -cne 'maester' -or
      $container.image -cne 'mcr.microsoft.com/azure-powershell@sha256:3459545c448b8ae639370b3cf46e1816a3d68a045e45b96ba25e46e8de815581' -or
      ($container.PSObject.Properties['volumeMounts'] -and $null -ne $container.volumeMounts -and @($container.volumeMounts).Count) -or
      @($container.command).Count -ne 3 -or $container.command[0] -cne '/bin/sh' -or
      $container.command[1] -cne '-c' -or $container.command[2] -cne $shell -or
      ($container.PSObject.Properties['args'] -and $null -ne $container.args -and @($container.args).Count)) {
    throw 'The selected job is not running the reviewed retained Blob bootstrap.'
  }
  $expected = @{
    MAESTER_RUNTIME_BOOTSTRAP = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Get-MaesterRuntimeBundle.ps1')))
    MAESTER_RUNTIME_PACKAGE_LOCK = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $projectRoot 'runtime-packages.lock.json')))
    MAESTER_RUNTIME_STORAGE_ACCOUNT = $storage.name
    STORAGE_ACCOUNT_NAME = $storage.name
  }
  foreach ($name in $expected.Keys) {
    $entries = @($container.env | Where-Object name -EQ $name)
    if ($entries.Count -ne 1 -or $entries[0].name -cne $name -or $entries[0].value -cne $expected[$name]) {
      throw "The selected job has an unexpected runtime setting '$name'."
    }
  }

  $runtimeScope = "$($storage.id)/blobServices/default/containers/runtime"
  $runtime = & $readResource "${runtimeScope}?api-version=2023-05-01"
  if ($runtime.id -ine $runtimeScope -or $runtime.properties.publicAccess -cne 'None') {
    throw 'The selected runtime container is not private.'
  }
  $roles = & $readResource "$runtimeScope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"
  if (-not $roles.PSObject.Properties['value'] -or $null -eq $roles.value -or
      ($roles.PSObject.Properties['nextLink'] -and $roles.nextLink)) {
    throw 'The runtime container role inventory is incomplete.'
  }
  $readerId = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
  $contributorId = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  $jobRoles = @($roles.value | Where-Object { $_.properties.principalId -ieq $job.identity.principalId })
  $reader = @($jobRoles | Where-Object {
    $_.properties.scope -ieq $runtimeScope -and ($_.properties.roleDefinitionId -split '/')[-1] -ieq $readerId
  })
  $operator = @($roles.value | Where-Object {
    $_.properties.principalId -ieq $OperatorObjectId.ToString() -and $_.properties.scope -ieq $runtimeScope -and
    ($_.properties.roleDefinitionId -split '/')[-1] -ieq $contributorId
  })
  if ($OperatorObjectId.ToString() -ieq $job.identity.principalId -or $reader.Count -ne 1 -or
      $jobRoles.Count -ne 1 -or $operator.Count -ne 1) {
    throw 'Publication requires the exact runtime-container Reader and a distinct approved runtime-container publisher. Review effective grants separately.'
  }

  return @{
    jobId = $job.id
    jobName = $job.name
    runtimePrincipalId = $job.identity.principalId
    templateHash = Get-MaesterRuntimeTemplateHash $template
    configurationHash = Get-MaesterRuntimeTemplateHash $configuration
    triggerType = $configuration.triggerType
    storageAccountId = $storage.id
    storageAccountName = $storage.name
    runtimeReaderAssignmentId = $reader[0].id
    runtimePublisherAssignmentId = $operator[0].id
  }
}

function New-RuntimePublicationPlan {
  param([hashtable]$Target, $Bundle)
  New-MaesterConsentPlan -TenantId $TenantId -PrincipalObjectId $OperatorObjectId -Capability 'RetainedRuntimeBundlePublication' `
    -ManifestVersion '1.0' -ManifestSha256 $Bundle.Sha256 -Desired @() -Missing @() -Details @{
      subscriptionId = $SubscriptionId.ToString()
      environmentName = $EnvironmentName
      target = $Target
      blobName = $Bundle.BlobName
      byteLength = $Bundle.Size
      operations = @('Create-only OAuth upload', 'Verify exact bytes', 'Pin the approved job template')
    }
}

$target = Get-KeylessPublicationTarget
$staging = New-MaesterRuntimeStaging -ProjectRoot $projectRoot -PackageDirectory $PackageDirectory -PowerShellArchive $PowerShellArchive
try {
  $bundle = New-MaesterRuntimeBundle -Staging $staging
  $plan = New-RuntimePublicationPlan -Target $target -Bundle $bundle
  if (-not $Apply) { return $plan }
  if ($plan.planHash -cne $ApprovedPlanHash -or
      (New-RuntimePublicationPlan -Target (Get-KeylessPublicationTarget) -Bundle $bundle).planHash -cne $ApprovedPlanHash) {
    throw 'The approved publication plan does not match the current target and bundle.'
  }
  $published = Publish-MaesterRuntimeFiles -SubscriptionId $SubscriptionId -TenantId $TenantId `
    -ResourceGroupName $ResourceGroupName -OperatorObjectId $OperatorObjectId -StorageAccountName $target.storageAccountName -Bundle $bundle
  if ((New-RuntimePublicationPlan -Target (Get-KeylessPublicationTarget) -Bundle $bundle).planHash -cne $ApprovedPlanHash) {
    throw 'The target changed after upload. The verified blob may exist, but this invocation did not activate it.'
  }
  Set-MaesterRuntimeBundlePin -SubscriptionId $SubscriptionId -TenantId $TenantId -OperatorObjectId $OperatorObjectId `
    -ResourceGroupName $ResourceGroupName -JobName $target.jobName -RuntimePrincipalId $target.runtimePrincipalId `
    -Bundle $published -ExpectedTemplateHash $target.templateHash -ExpectedConfigurationHash $target.configurationHash
  [pscustomobject]@{ PlanHash = $plan.planHash; JobId = $target.jobId; Bundle = $published }
} finally { Remove-Item -LiteralPath $staging.Path -Recurse -Force }
