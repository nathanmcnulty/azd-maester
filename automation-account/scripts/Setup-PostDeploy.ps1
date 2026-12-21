#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$SubscriptionId,

  [Parameter(Mandatory = $false)]
  [string]$EnvironmentName,

  [Parameter(Mandatory = $false)]
  [string]$ResourceGroupName,

  [Parameter(Mandatory = $false)]
  [string]$TenantId,

  [Parameter(Mandatory = $false)]
  [string]$SecurityGroupObjectId,

  [Parameter(Mandatory = $false)]
  [string]$SecurityGroupDisplayName,

  [Parameter(Mandatory = $false)]
  [ValidateSet('Minimal', 'Full', 'Extended')]
  [string]$PermissionProfile = 'Full',

  [Parameter(Mandatory = $false)]
  [switch]$IncludeExchange,

  [Parameter(Mandatory = $false)]
  [switch]$IncludeTeams,

  [Parameter(Mandatory = $false)]
  [switch]$IncludeAzure,

  [Parameter(Mandatory = $false)]
  [string[]]$AzureScopes,

  [switch]$IncludeMailSend,
  [switch]$IncludeReportSettingsWrite,
  [switch]$Apply,
  [string]$ApprovedPlanHash,
  [switch]$InteractiveConsent,
  [switch]$AllowInteractiveGraphLogin,
  [switch]$AllowGraphContextReplacement,
  [switch]$Publication,
  [switch]$ApplyPublication,
  [string]$ApprovedPublicationPlanHash,
  [switch]$VerifyPublishedRunbook
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $projectRoot

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-SetupHelpers.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-Helpers.psm1') -Force


# ──────────────────────────────────────────────
# Resolve parameters from environment
# ──────────────────────────────────────────────

if (-not $SubscriptionId) {
  $SubscriptionId = $env:AZURE_SUBSCRIPTION_ID
}
if (-not $SubscriptionId) {
  throw 'SubscriptionId is required. Pass -SubscriptionId or set AZURE_SUBSCRIPTION_ID.'
}

if (-not $TenantId -and $env:AZURE_TENANT_ID) {
  $TenantId = $env:AZURE_TENANT_ID
}

if ([string]::IsNullOrWhiteSpace($TenantId)) {
  throw 'TenantId is required. Pass -TenantId or set AZURE_TENANT_ID to the expected tenant.'
}

$azAccount = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
$TenantId = $azAccount.tenantId
$armToken = Get-AzCliAccessToken -SubscriptionId $SubscriptionId -TenantId $TenantId -Resource 'https://management.azure.com/'
if ([string]::IsNullOrWhiteSpace($armToken)) { throw 'ARM token acquisition failed for the validated target.' }
$armHeaders = @{ Authorization = "Bearer $armToken" }
if (-not $EnvironmentName) {
  $EnvironmentName = if ($env:AZURE_ENV_NAME) { $env:AZURE_ENV_NAME } else { 'dev' }
}
if (-not $PSBoundParameters.ContainsKey('PermissionProfile') -and $env:PERMISSION_PROFILE) {
  $envPermissionProfile = $env:PERMISSION_PROFILE.Trim()
  if ($envPermissionProfile -notin @('Minimal', 'Full', 'Extended')) {
    throw "PERMISSION_PROFILE must be 'Minimal', 'Full', or legacy 'Extended'. Current value: '$envPermissionProfile'."
  }
  $PermissionProfile = $envPermissionProfile
}
if (-not $SecurityGroupObjectId) {
  if ($env:SECURITY_GROUP_OBJECT_ID) {
    $SecurityGroupObjectId = $env:SECURITY_GROUP_OBJECT_ID
  }
  elseif ($env:EASY_AUTH_SECURITY_GROUP_OBJECT_ID) {
    $SecurityGroupObjectId = $env:EASY_AUTH_SECURITY_GROUP_OBJECT_ID
  }
}
if (-not $SecurityGroupDisplayName -and $env:SECURITY_GROUP_DISPLAY_NAME) {
  $SecurityGroupDisplayName = $env:SECURITY_GROUP_DISPLAY_NAME
}

if (-not $PSBoundParameters.ContainsKey('IncludeExchange')) {
  $IncludeExchange = ConvertTo-BoolOrDefault -Value $env:INCLUDE_EXCHANGE -Default $false
}
if (-not $PSBoundParameters.ContainsKey('IncludeTeams')) {
  $IncludeTeams = ConvertTo-BoolOrDefault -Value $env:INCLUDE_TEAMS -Default $false
}
if (-not $PSBoundParameters.ContainsKey('IncludeAzure')) {
  $IncludeAzure = ConvertTo-BoolOrDefault -Value $env:INCLUDE_AZURE -Default $false
}

if (-not $PSBoundParameters.ContainsKey('AzureScopes')) {
  if ($env:AZURE_RBAC_SCOPES) {
    $rawScopes = $env:AZURE_RBAC_SCOPES.Trim()
    if ($rawScopes.StartsWith('[')) {
      try {
        $parsed = $rawScopes | ConvertFrom-Json
        if ($parsed -is [string]) {
          $AzureScopes = @($parsed)
        }
        elseif ($parsed) {
          $AzureScopes = @($parsed)
        }
      }
      catch {
        Write-Warning "AZURE_RBAC_SCOPES looked like JSON but could not be parsed. Falling back to ';' splitting. Value: $rawScopes"
        $AzureScopes = @($rawScopes -split ';' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
      }
    }
    else {
      $AzureScopes = @($rawScopes -split ';' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
  }
}

if ($IncludeAzure -and (-not $AzureScopes -or $AzureScopes.Count -eq 0)) {
  $AzureScopes = @("/subscriptions/$SubscriptionId")
}

$securityGroupSource = 'parameter'
if (-not $PSBoundParameters.ContainsKey('SecurityGroupObjectId') -and -not $PSBoundParameters.ContainsKey('SecurityGroupDisplayName')) {
  if ($env:SECURITY_GROUP_OBJECT_ID -or $env:EASY_AUTH_SECURITY_GROUP_OBJECT_ID) {
    $securityGroupSource = 'environment'
  }
}

$resolvedResourceGroupName = if ($ResourceGroupName) { $ResourceGroupName } elseif ($env:AZURE_RESOURCE_GROUP) { $env:AZURE_RESOURCE_GROUP } else { "rg-$EnvironmentName" }

. (Join-Path $PSScriptRoot 'Resolve-DeploymentTargets.ps1')
Import-Module (Join-Path $PSScriptRoot 'Resolve-DeploymentTarget.psm1') -Force
$deploymentValues = Assert-MaesterAzdTarget -EnvironmentName $EnvironmentName -SubscriptionId $SubscriptionId `
  -ResourceGroupName $resolvedResourceGroupName -ProjectRoot $projectRoot
if ([string]$deploymentValues['AZURE_TENANT_ID'] -ine $TenantId) {
  throw 'The selected azd environment does not match the verified tenant.'
}
$setupClientId = [string]$deploymentValues['MAESTER_SETUP_CLIENT_ID']
$setupAccount = [string]$deploymentValues['MAESTER_SETUP_ACCOUNT']

# Capability selection is distinct from approval of the resulting concrete plan.
foreach ($capability in @('IncludeMailSend', 'IncludeReportSettingsWrite')) {
  $environmentKey = if ($capability -eq 'IncludeMailSend') { 'INCLUDE_MAIL_SEND' } else { 'INCLUDE_REPORT_SETTINGS_WRITE' }
  if (-not $PSBoundParameters.ContainsKey($capability)) {
    $value = $deploymentValues[$environmentKey]
    if ($null -ne $value -and $value -notin @('true', 'false')) { throw "$environmentKey must be true or false." }
    Set-Variable -Name $capability -Value ($value -eq 'true')
  }
}

$targets = Resolve-MaesterDeploymentTargets -EnvironmentValues $deploymentValues -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName -EnvironmentName $EnvironmentName -SolutionName 'automation-account' -GetResource {
  param($path)
  Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
}
$storageAccount = $targets.StorageAccount
$webApp = $targets.WebApp
$automationAccount = Resolve-MaesterMainDeploymentTarget -EnvironmentValues $deploymentValues `
  -NameOutput 'automationAccountName' -PrincipalOutput 'automationPrincipalId' `
  -ProviderType 'Microsoft.Automation/automationAccounts' -ApiVersion '2023-11-01' `
  -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName `
  -EnvironmentName $EnvironmentName -SolutionName 'automation-account' -GetResource {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
  }
$automationAccountName = [string]$automationAccount.name
$expectedAutomationAccountId = [string]$automationAccount.id
$principalId = [string]$automationAccount.identity.principalId

# Strict, local upgrade controls are separate from the shared setup wizard.
if ($null -ne $env:AUTOMATION_UPGRADE_PRESERVE_ACCESS -and
    $deploymentValues.ContainsKey('AUTOMATION_UPGRADE_PRESERVE_ACCESS') -and
    $env:AUTOMATION_UPGRADE_PRESERVE_ACCESS -ine [string]$deploymentValues['AUTOMATION_UPGRADE_PRESERVE_ACCESS']) {
  throw 'The process AUTOMATION_UPGRADE_PRESERVE_ACCESS differs from the selected azd environment.'
}
$preserveAccessValue = if ($deploymentValues.ContainsKey('AUTOMATION_UPGRADE_PRESERVE_ACCESS')) {
  [string]$deploymentValues['AUTOMATION_UPGRADE_PRESERVE_ACCESS']
} elseif ($null -ne $env:AUTOMATION_UPGRADE_PRESERVE_ACCESS) {
  $env:AUTOMATION_UPGRADE_PRESERVE_ACCESS
} else { 'false' }
if ($preserveAccessValue -notin @('true', 'false')) {
  throw 'AUTOMATION_UPGRADE_PRESERVE_ACCESS must be true or false.'
}
$preserveExistingAccess = $preserveAccessValue -eq 'true'
if ($null -ne $env:AUTOMATION_EXISTING_RESOURCES -and
    $deploymentValues.ContainsKey('AUTOMATION_EXISTING_RESOURCES') -and
    $env:AUTOMATION_EXISTING_RESOURCES -ine [string]$deploymentValues['AUTOMATION_EXISTING_RESOURCES']) {
  throw 'The process AUTOMATION_EXISTING_RESOURCES differs from the selected azd environment.'
}
$existingResourcesValue = if ($deploymentValues.ContainsKey('AUTOMATION_EXISTING_RESOURCES')) {
  [string]$deploymentValues['AUTOMATION_EXISTING_RESOURCES']
} elseif ($null -ne $env:AUTOMATION_EXISTING_RESOURCES) {
  $env:AUTOMATION_EXISTING_RESOURCES
} else { $null }
if ($null -ne $existingResourcesValue -and $existingResourcesValue -notin @('true', 'false')) {
  throw 'AUTOMATION_EXISTING_RESOURCES must be true or false.'
}

$jobScheduleId = [string]$deploymentValues['AUTOMATION_JOB_SCHEDULE_ID']
if (-not (Test-MaesterGuid -Value $jobScheduleId)) {
  throw 'AUTOMATION_JOB_SCHEDULE_ID must be a GUID before changing the Automation deployment.'
}
$ownershipParameters = @{
  ReceiptAccountId = [string]$deploymentValues['AUTOMATION_OWNED_ACCOUNT_ID']
  ReceiptPrincipalId = [string]$deploymentValues['AUTOMATION_OWNED_PRINCIPAL_ID']
  ReceiptJobScheduleId = [string]$deploymentValues['AUTOMATION_OWNED_JOB_SCHEDULE_ID']
  AdoptAccountId = [string]$deploymentValues['AUTOMATION_ADOPT_ACCOUNT_ID']
  AdoptPrincipalId = [string]$deploymentValues['AUTOMATION_ADOPT_PRINCIPAL_ID']
  AdoptJobScheduleId = [string]$deploymentValues['AUTOMATION_ADOPT_JOB_SCHEDULE_ID']
}

function Get-MaesterPostDeployAutomationState {
  # Never interpret an unreadable, malformed, or truncated inventory as absence.
  $account = Resolve-MaesterMainDeploymentTarget -EnvironmentValues $deploymentValues `
    -NameOutput 'automationAccountName' -PrincipalOutput 'automationPrincipalId' `
    -ProviderType 'Microsoft.Automation/automationAccounts' -ApiVersion '2023-11-01' `
    -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName `
    -EnvironmentName $EnvironmentName -SolutionName 'automation-account' -GetResource {
      param($path)
      Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
    }
  $inventories = @{}
  foreach ($childType in @('jobSchedules', 'schedules', 'runbooks')) {
    $response = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$expectedAutomationAccountId/$childType`?api-version=2023-11-01" -Headers $armHeaders
    Assert-MaesterCompleteInventory -Response $response -Name $childType
    $inventories[$childType] = @($response.value)
  }
  Assert-MaesterJobScheduleWriteTarget -ExpectedAccountId $expectedAutomationAccountId -ExpectedPrincipalId $principalId `
    -JobScheduleId $jobScheduleId -Account $account -JobSchedules $inventories['jobSchedules'] @ownershipParameters
  $ownership = [pscustomobject]@{ JobScheduleId = $jobScheduleId; OwnedJobScheduleId = '' }
  if (@($inventories['jobSchedules'] | Where-Object {
      [string]$_.properties.schedule.name -ieq 'maester-weekly-sunday' -and
      [string]$_.properties.runbook.name -ieq 'maester-runbook'
    }).Count -gt 0) {
    $ownership = Resolve-MaesterJobScheduleOwnership -ExpectedAccountId $expectedAutomationAccountId `
      -Account $account -JobSchedules $inventories['jobSchedules'] @ownershipParameters
  }
  $resources = Assert-MaesterExistingAutomationResources -ExpectedAccountId $expectedAutomationAccountId `
    -Account $account -JobSchedules $inventories['jobSchedules'] -Schedules $inventories['schedules'] `
    -Runbooks $inventories['runbooks'] -Ownership $ownership -RequireExisting:$preserveExistingAccess
  return [pscustomobject]@{ Account = $account; Resources = $resources }
}

# Complete all exact-target, ownership, and live-child checks before any write.
$initialAutomationState = Get-MaesterPostDeployAutomationState
$existingAutomationResources = [bool]$initialAutomationState.Resources.Existing
$originalAssociationProperties = if ($existingAutomationResources) {
  ConvertTo-MaesterJobSchedulePropertiesJson $initialAutomationState.Resources.JobSchedule.properties
} else { $null }
$originalScheduleProperties = if ($existingAutomationResources) {
  ConvertTo-MaesterCanonicalJson $initialAutomationState.Resources.Schedule.properties
} else { $null }
if ($null -ne $existingResourcesValue -and
    (($existingResourcesValue -eq 'true') -ne $existingAutomationResources)) {
  throw 'The live Automation resources differ from the verified preprovision state.'
}
function Assert-RetainedAutomationSelection {
  $null = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
  $selected = Assert-MaesterAzdTarget -EnvironmentName $EnvironmentName -SubscriptionId $SubscriptionId `
    -ResourceGroupName $resolvedResourceGroupName -ProjectRoot $projectRoot
  foreach ($name in @(
    'AZURE_TENANT_ID', 'automationAccountName', 'automationPrincipalId', 'AUTOMATION_JOB_SCHEDULE_ID',
    'AUTOMATION_OWNED_ACCOUNT_ID', 'AUTOMATION_OWNED_PRINCIPAL_ID', 'AUTOMATION_OWNED_JOB_SCHEDULE_ID',
    'AUTOMATION_ADOPT_ACCOUNT_ID', 'AUTOMATION_ADOPT_PRINCIPAL_ID', 'AUTOMATION_ADOPT_JOB_SCHEDULE_ID',
    'AUTOMATION_UPGRADE_PRESERVE_ACCESS', 'AUTOMATION_ADOPT_SOLUTION_TAG', 'AUTOMATION_EXISTING_RESOURCES', 'STORAGE_ACCOUNT_NAME',
    'WEB_APP_ENABLED', 'WEB_APP_NAME', 'MAESTER_SETUP_CLIENT_ID', 'MAESTER_SETUP_ACCOUNT',
    'INCLUDE_MAIL_SEND', 'INCLUDE_REPORT_SETTINGS_WRITE'
  )) {
    if ([string]$selected[$name] -cne [string]$deploymentValues[$name]) {
      throw "Deployment selection '$name' changed after setup planning."
    }
  }
}

if ($VerifyPublishedRunbook -and ($Publication -or $ApplyPublication -or $ApprovedPublicationPlanHash -or $Apply -or $ApprovedPlanHash -or $InteractiveConsent)) {
  throw 'Publication verification requires its own read-only invocation.'
}
if ($ApplyPublication -or $VerifyPublishedRunbook) { $Publication = $true }
if ($Publication -and ($Apply -or $ApprovedPlanHash -or $InteractiveConsent)) {
  throw 'Access setup and runbook publication require separate approvals.'
}
if (-not $Publication -and $preserveExistingAccess) {
  Write-Host 'Verified existing Automation deployment; preserving all permissions, setup receipts, and Easy Auth settings.'
  return
}
if (-not $Publication) {
  # Access planning runs only after every deployment target and ownership guard.
  Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
  Import-Module (Join-Path $PSScriptRoot 'Maester-SetupConsent.psm1') -Force
  $includeWebApp = $null -ne $webApp
  if ($AllowGraphContextReplacement -and -not $AllowInteractiveGraphLogin) {
    throw 'Context replacement requires explicit -AllowInteractiveGraphLogin and -AllowGraphContextReplacement.'
  }
  if ($InteractiveConsent -and -not $AllowInteractiveGraphLogin) {
    if ($env:CI -eq 'true' -or $env:AZD_NON_INTERACTIVE -eq 'true' -or [Console]::IsInputRedirected) {
      throw 'Interactive setup is unavailable. Generate a plan with an existing session, then pass -Apply -ApprovedPlanHash.'
    }
    $answer = Read-Host "Allow normal browser sign-in if needed for setup account '$setupAccount' and tenant '$TenantId'? [y/N]"
    $AllowInteractiveGraphLogin = $answer -match '^(?i:y|yes)$'
  }
  Assert-GraphAccess -TenantId $TenantId -ClientId $setupClientId -ExpectedAccount $setupAccount `
    -Scopes (Get-MaesterSetupScopes -IncludeTeams:$IncludeTeams -IncludeWebApp:$includeWebApp) `
    -AllowInteractive:$AllowInteractiveGraphLogin -AllowContextReplacement:$AllowGraphContextReplacement

  if ($IncludeExchange) {
    # Reading Exchange RBAC is mandatory before approval. No best-effort fallback
    # can convert a missing module or failed inventory into a grant.
    if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
      throw 'Install the reviewed ExchangeOnlineManagement module before planning Exchange access.'
    }
    $organization = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains'
    $domains = @($organization.value | ForEach-Object { $_.verifiedDomains } | Where-Object { $_.isInitial -eq $true })
    if ($domains.Count -ne 1) { throw 'Exactly one initial tenant domain is required to inspect Exchange access.' }
    Connect-ExchangeOnlineSilent -Organization $domains[0].name -TenantId $TenantId
  }
  $accessPlanParameters = @{
    TenantId = $TenantId; SubscriptionId = $SubscriptionId; PrincipalObjectId = $principalId
    SetupClientId = $setupClientId; SetupAccount = $setupAccount
    ResourceId = $expectedAutomationAccountId; StorageAccount = $storageAccount; WebApp = $webApp; ArmHeaders = $armHeaders
    SecurityGroupObjectId = $SecurityGroupObjectId; SecurityGroupDisplayName = $SecurityGroupDisplayName
    PermissionProfile = $PermissionProfile; IncludeMailSend = [bool]$IncludeMailSend
    IncludeReportSettingsWrite = [bool]$IncludeReportSettingsWrite
    IncludeExchange = $IncludeExchange; IncludeTeams = $IncludeTeams; IncludeAzure = $IncludeAzure; AzureScopes = $AzureScopes
  }
  $accessPlan = Get-MaesterSetupAccessPlan @accessPlanParameters
  Write-Host ($accessPlan | ConvertTo-Json -Depth 30)
  if ($InteractiveConsent) {
    $ApprovedPlanHash = Confirm-MaesterConsentPlan -Plan $accessPlan
    $Apply = $true
  }
  if (-not $Apply) {
    Write-Host 'Plan only. No setup grants, application changes, uploads, or receipts were written. Review the plan and rerun with -Apply -ApprovedPlanHash.'
    return $accessPlan
  }
  Assert-RetainedAutomationSelection
  $currentTargets = Resolve-MaesterDeploymentTargets -EnvironmentValues $deploymentValues -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName -EnvironmentName $EnvironmentName -SolutionName 'automation-account' -GetResource {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
  }
  if ($currentTargets.StorageAccount.id -ine $storageAccount.id -or
      (($null -eq $currentTargets.WebApp) -ne ($null -eq $webApp)) -or
      ($webApp -and $currentTargets.WebApp.id -ine $webApp.id)) {
    throw 'Automation storage or Web App changed after setup planning.'
  }
  $null = Get-MaesterPostDeployAutomationState
  $accessResult = Invoke-MaesterSetupAccessPlan -PlanParameters $accessPlanParameters -ApprovedPlanHash $ApprovedPlanHash
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'AUTOMATION_MI_PRINCIPAL_ID' -Value $principalId

  $exchangeSetupStatus = if ($IncludeExchange) { 'configured' } else { 'disabled' }
  $teamsSetupStatus = if ($IncludeTeams) { 'configured' } else { 'disabled' }
  $azureSetupStatus = if ($IncludeAzure) { 'configured' } else { 'disabled' }
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_EXCHANGE_STATUS' -Value $exchangeSetupStatus
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_TEAMS_STATUS' -Value $teamsSetupStatus
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_AZURE_STATUS' -Value $azureSetupStatus
  foreach ($receiptName in @('EXO_APPROLE_ASSIGNMENT_IDS', 'TEAMS_READER_ROLE_ASSIGNMENT_IDS', 'AZURE_ROLE_ASSIGNMENT_IDS')) {
    $receipts = @(Merge-MaesterSetupReceiptIds -Previous ([string]$deploymentValues[$receiptName]) -Added @($accessResult.Receipts[$receiptName]))
    Set-MaesterAzdEnvJsonArray -EnvironmentName $EnvironmentName -Name $receiptName -Values $receipts
  }
  if ($IncludeExchange) {
    Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'EXO_SERVICE_PRINCIPAL_DISPLAY_NAME' -Value $accessResult.PrincipalDisplayName
  }
  if ($accessResult.EasyAuth) {
    Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'EASY_AUTH_ENTRA_APP_OBJECT_ID' -Value $accessResult.EasyAuth.objectId
    Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'EASY_AUTH_ENTRA_APP_CLIENT_ID' -Value $accessResult.EasyAuth.clientId
    Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'EASY_AUTH_ENTRA_APP_DISPLAY_NAME' -Value $accessResult.EasyAuth.displayName
    $SecurityGroupObjectId = $accessResult.EasyAuth.securityGroupId
  }

  Write-Host 'Automation access setup completed. Review and authorize runbook publication separately.'
  return
}

# ──────────────────────────────────────────────
# Publish runbook to Automation Account
# ──────────────────────────────────────────────

Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
$runbookContentPath = Join-Path $PSScriptRoot 'Invoke-MaesterAutomationRunbook.ps1'
$runbookName = 'maester-runbook'
$runbookBytes = [IO.File]::ReadAllBytes($runbookContentPath)
$runbookContent = [Text.UTF8Encoding]::new($false, $true).GetString($runbookBytes)
$expectedRunbookContent = $runbookContent.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
$localHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($runbookBytes)).ToLowerInvariant()
$armApiVersion = '2024-10-23'
$runbookResourceUri = "$expectedAutomationAccountId/runbooks/$runbookName`?api-version=$armApiVersion"
$contentUri = "$expectedAutomationAccountId/runbooks/$runbookName/content?api-version=$armApiVersion"

function Read-RetainedWeeklySchedule {
  $id = "$expectedAutomationAccountId/schedules/maester-weekly-sunday"
  $schedule = Invoke-RestMethod -Method GET -Uri "https://management.azure.com${id}?api-version=2023-11-01" -Headers $armHeaders
  if ($schedule.id -ine $id -or $schedule.type -ine 'Microsoft.Automation/automationAccounts/schedules' -or $null -eq $schedule.properties) {
    throw 'The exact retained weekly schedule could not be verified.'
  }
  ConvertTo-MaesterCanonicalJson $schedule.properties
}

$jobScheduleUri = "$expectedAutomationAccountId/jobSchedules/$($jobScheduleId)?api-version=2023-11-01"

function Read-RetainedJobSchedulePropertiesSha256 {
  param($Account, $ListedJobSchedule, [switch]$RequireEmptyCloudAssociation)

  $exact = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$jobScheduleUri" -Headers $armHeaders
  if ($exact -is [array] -or ($exact -isnot [pscustomobject] -and $exact -isnot [System.Collections.IDictionary])) {
    throw 'The exact Automation association detail must be a single object.'
  }
  $continuation = ([pscustomobject]$exact).PSObject.Properties['nextLink']
  if ($continuation -and $null -ne $continuation.Value -and
      ($continuation.Value -isnot [string] -or $continuation.Value -cne '')) {
    throw 'The exact Automation association detail is incomplete.'
  }
  Assert-MaesterOwnershipReceiptTarget -ExpectedAccountId $expectedAutomationAccountId -ExpectedPrincipalId $principalId `
    -ExpectedJobScheduleId $jobScheduleId -Account $Account -JobSchedule $exact
  if ($RequireEmptyCloudAssociation) {
    $properties = [pscustomobject]$exact.properties
    $parameters = $properties.PSObject.Properties['parameters']
    $worker = $properties.PSObject.Properties['runOn']
    foreach ($link in @($properties.schedule, $properties.runbook)) {
      if ($link -is [array] -or ($link -isnot [pscustomobject] -and $link -isnot [System.Collections.IDictionary]) -or
          ([pscustomobject]$link).name -isnot [string]) {
        throw 'The fresh Automation association must have scalar linkage names in single objects.'
      }
    }
    if (-not $parameters -or
        ($null -ne $parameters.Value -and (ConvertTo-MaesterCanonicalJson $parameters.Value) -cne '{}') -or
        ($worker -and $null -ne $worker.Value -and ($worker.Value -isnot [string] -or $worker.Value -cne ''))) {
      throw 'The fresh Automation association must have scalar linkage names, empty parameters and cloud execution.'
    }
  }
  $exactProperties = ConvertTo-MaesterJobSchedulePropertiesJson $exact.properties
  if ($null -ne $ListedJobSchedule) {
    $listed = [pscustomobject]$ListedJobSchedule.properties
    # A null List parameter bag can be a projection. Exact GET still binds every saved value.
    $comparison = if ($listed.PSObject.Properties['parameters'] -and $null -eq $listed.parameters) {
      ConvertTo-MaesterJobSchedulePropertiesJson $exact.properties -OmitParameterValues
    } else { $exactProperties }
    if ((ConvertTo-MaesterJobSchedulePropertiesJson $listed) -cne $comparison) {
      throw 'The existing Automation association properties disagree with the inventory.'
    }
  }
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($exactProperties))).ToLowerInvariant()
}

function Get-RetainedRunbookPublicationPlan {
  Assert-RetainedAutomationSelection
  $live = Get-MaesterPostDeployAutomationState
  $resource = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$runbookResourceUri" -Headers $armHeaders
  if ($resource.id -ine "$expectedAutomationAccountId/runbooks/$runbookName" -or
      $resource.type -ine 'Microsoft.Automation/automationAccounts/runbooks' -or
      $resource.properties.runbookType -ine 'PowerShell' -or $resource.properties.state -cne 'Published' -or
      ($resource.properties.PSObject.Properties['draft'] -and $resource.properties.draft -and $resource.properties.draft.inEdit)) {
    throw 'Publication requires the exact currently published runbook. Resolve any existing draft before planning.'
  }
  if ($resource.properties.runtimeEnvironment -cne 'PowerShell-76-Maester') {
    throw 'The retained runbook must use its verified PowerShell-76-Maester runtime.'
  }
  $runbookMetadata = Get-MaesterRunbookPreservationMetadata -ExpectedAccountId $expectedAutomationAccountId `
    -Runbook ($resource | ConvertTo-Json -Depth 100 | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
  $published = [string](Invoke-RestMethod -Method GET -Uri "https://management.azure.com$contentUri" -Headers $armHeaders)
  if ([string]::IsNullOrWhiteSpace($published)) { throw 'Could not verify the published runbook baseline.' }
  $publishedNormalized = $published.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
  $replaceRequired = $publishedNormalized -cne $expectedRunbookContent
  if ($preserveExistingAccess -and $replaceRequired) {
    throw 'Runtime-only preservation requires matching published/local runbook content.'
  }
  $publishedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($publishedNormalized))).ToLowerInvariant()
  $operations = @()
  if ($replaceRequired) { $operations += 'Publish exact runbook bytes' }
  if (-not $live.Resources.Existing) { $operations += 'Attach exact weekly schedule association' }
  if ([string]::IsNullOrWhiteSpace($ownershipParameters.ReceiptAccountId)) { $operations += 'Record verified association ownership' }
  $plan = New-MaesterConsentPlan -TenantId $TenantId -PrincipalObjectId $principalId `
    -Capability 'AutomationRunbookPublication' -ManifestVersion '1.0' -ManifestSha256 $localHash `
    -Desired $operations -Missing $operations -Details @{
      automationAccountId = $expectedAutomationAccountId
      runbookId = $resource.id
      currentRunbookSha256 = $publishedHash
      publicationSha256 = $localHash
      runtime = $resource.properties.runtimeEnvironment
      runbookMetadata = $runbookMetadata
      weeklyAssociationId = $jobScheduleId
      existingAssociation = [bool]$live.Resources.Existing
      associationPropertiesSha256 = if ($live.Resources.Existing) { Read-RetainedJobSchedulePropertiesSha256 -Account $live.Account -ListedJobSchedule $live.Resources.JobSchedule } else { $null }
      scheduleProperties = Read-RetainedWeeklySchedule
    }
  [pscustomobject]@{ Plan = $plan; Publish = $replaceRequired }
}

$publicationCandidate = Get-RetainedRunbookPublicationPlan
if ($VerifyPublishedRunbook) {
  if ($publicationCandidate.Publish -or -not $publicationCandidate.Plan.details.existingAssociation -or
      [string]::IsNullOrWhiteSpace($ownershipParameters.ReceiptAccountId)) {
    throw 'Validation requires verified published local source and a recorded weekly association.'
  }
  return [pscustomobject]@{
    AutomationAccountName = $automationAccountName
    PrincipalId = $principalId
    RunbookName = $runbookName
    PublishedSha256 = $publicationCandidate.Plan.details.currentRunbookSha256
  }
}
Write-Host ($publicationCandidate.Plan | ConvertTo-Json -Depth 30)
if (-not $ApplyPublication) { return $publicationCandidate.Plan }
$currentPublication = Get-RetainedRunbookPublicationPlan
if ($ApprovedPublicationPlanHash -cne $currentPublication.Plan.planHash) {
  throw 'Runbook publication approval is missing or stale. Review the current plan before applying.'
}
Assert-MaesterConsentPlanApproval -Plan $currentPublication.Plan -ApprovedPlanHash $ApprovedPublicationPlanHash
$existingAutomationResources = $currentPublication.Plan.details.existingAssociation
$originalAssociationPropertiesSha256 = $currentPublication.Plan.details.associationPropertiesSha256
$originalScheduleProperties = $currentPublication.Plan.details.scheduleProperties
if ($currentPublication.Publish) {
  $draftUri = "$expectedAutomationAccountId/runbooks/$runbookName/draft/content?api-version=$armApiVersion"
  Invoke-RestMethod -Method PUT -Uri "https://management.azure.com$draftUri" -Headers $armHeaders -Body $runbookBytes -ContentType 'text/powershell; charset=utf-8' | Out-Null
  $draft = [string](Invoke-RestMethod -Method GET -Uri "https://management.azure.com$draftUri" -Headers $armHeaders)
  if ($draft.TrimStart([char]0xFEFF).Replace("`r`n", "`n") -cne $expectedRunbookContent) {
    throw 'The uploaded draft differs from the approved source. Inspect it before publishing.'
  }
  Assert-RetainedAutomationSelection
  $publishUri = "$expectedAutomationAccountId/runbooks/$runbookName/publish?api-version=$armApiVersion"
  Invoke-RestMethod -Method POST -Uri "https://management.azure.com$publishUri" -Headers $armHeaders -Body '{}' -ContentType 'application/json' | Out-Null
  Write-Host "Published runbook '$runbookName' with the reviewed local content."
}

# The infrastructure creates the weekly schedule without an association. Attach it
# only after the locally maintained runbook has replaced the pinned seed content.
$expectedRunbookContent = $runbookContent.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
$publishedLocalRunbook = $false
$runbookResourceUri = "/subscriptions/$SubscriptionId/resourceGroups/$resolvedResourceGroupName/providers/Microsoft.Automation/automationAccounts/$automationAccountName/runbooks/$runbookName`?api-version=$armApiVersion"
$contentUri = "/subscriptions/$SubscriptionId/resourceGroups/$resolvedResourceGroupName/providers/Microsoft.Automation/automationAccounts/$automationAccountName/runbooks/$runbookName/content?api-version=$armApiVersion"
for ($attempt = 0; $attempt -lt 30; $attempt++) {
  $runbookResource = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$runbookResourceUri" -Headers $armHeaders
  if ($runbookResource.properties.state -eq 'Published') {
    $publishedContent = [string](Invoke-RestMethod -Method GET -Uri "https://management.azure.com$contentUri" -Headers $armHeaders)
    if ($publishedContent.TrimStart([char]0xFEFF).Replace("`r`n", "`n") -ceq $expectedRunbookContent) {
      $publishedLocalRunbook = $true
      break
    }
  }
  Start-Sleep -Seconds 2
}
if (-not $publishedLocalRunbook) { throw 'Local Maester runbook publication was not confirmed; weekly schedule was not attached.' }

# The retained template provisions the runtime. Do not rebind it during publication.
Assert-RetainedAutomationSelection
# Re-read all children after publication, before touching any association. Existing
# associations are read back only, retaining custom parameters, runOn, and IDs.
$finalAutomationState = Get-MaesterPostDeployAutomationState
if ([bool]$finalAutomationState.Resources.Existing -ne $existingAutomationResources) {
  throw 'The Automation association changed during postdeployment; refusing to recreate or overwrite it.'
}
# Verify the same runtime and unchanged metadata on first attachment and reruns.
$finalRunbook = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$runbookResourceUri" -Headers $armHeaders
$finalRunbookRecord = $finalRunbook | ConvertTo-Json -Depth 100 | ConvertFrom-Json -AsHashtable -ErrorAction Stop
$finalMetadata = Get-MaesterRunbookPreservationMetadata -ExpectedAccountId $expectedAutomationAccountId -Runbook $finalRunbookRecord
if ([string]$finalRunbookRecord['properties']['runtimeEnvironment'] -cne $currentPublication.Plan.details.runtime -or
    (ConvertTo-MaesterCanonicalJson $finalMetadata) -cne (ConvertTo-MaesterCanonicalJson $currentPublication.Plan.details.runbookMetadata)) {
  throw 'Runbook runtime or metadata changed after publication approval; refusing schedule or ownership writes.'
}
if ((Read-RetainedWeeklySchedule) -cne $originalScheduleProperties) {
  throw 'The Automation schedule properties changed during postdeployment.'
}
$liveAccount = $finalAutomationState.Account
if (-not $existingAutomationResources) {
  $jobScheduleBody = @{ properties = @{ schedule = @{ name = 'maester-weekly-sunday' }; runbook = @{ name = $runbookName } } } | ConvertTo-Json -Depth 5
  Invoke-RestMethod -Method PUT -Uri "https://management.azure.com$jobScheduleUri" -Headers $armHeaders -Body $jobScheduleBody -ContentType 'application/json' | Out-Null
  $null = Read-RetainedJobSchedulePropertiesSha256 -Account $liveAccount -RequireEmptyCloudAssociation
}
elseif ((Read-RetainedJobSchedulePropertiesSha256 -Account $liveAccount -ListedJobSchedule $finalAutomationState.Resources.JobSchedule) -cne $originalAssociationPropertiesSha256) {
  throw 'The existing Automation association properties changed during postdeployment.'
}
# Preserve existing receipts exactly; explicit adoption records a receipt only
# after the live association has been verified without rewriting it.
if ([string]::IsNullOrWhiteSpace($ownershipParameters.ReceiptAccountId)) {
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'AUTOMATION_OWNED_ACCOUNT_ID' -Value $expectedAutomationAccountId
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'AUTOMATION_OWNED_PRINCIPAL_ID' -Value $principalId
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'AUTOMATION_OWNED_JOB_SCHEDULE_ID' -Value $jobScheduleId
}
if ($existingAutomationResources) {
  Write-Host "Verified existing weekly association for local runbook '$runbookName'; its properties were retained."
}
else {
  # The successful first association is now an existing deployment, including
  # when a caller retries this script directly after a later summary failure.
  Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'AUTOMATION_EXISTING_RESOURCES' -Value 'true'
  $env:AUTOMATION_EXISTING_RESOURCES = 'true'
  Write-Host "Attached verified local runbook '$runbookName' to the weekly schedule."
}
