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
  [ValidateSet('FC1', 'B1')]
  [string]$Plan
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $projectRoot

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-SetupHelpers.psm1') -Force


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

if ([string]::IsNullOrWhiteSpace($TenantId)) { throw 'TenantId is required. Pass -TenantId or set AZURE_TENANT_ID.' }
$azAccount = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
$SubscriptionId = $azAccount.id
$TenantId = $azAccount.tenantId
$armToken = az account get-access-token --subscription $SubscriptionId --resource https://management.azure.com/ --query accessToken -o tsv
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

if (-not $PSBoundParameters.ContainsKey('Plan') -or [string]::IsNullOrWhiteSpace($Plan)) {
  $Plan = if ($env:FUNCTION_APP_PLAN) { $env:FUNCTION_APP_PLAN.Trim() } else { 'FC1' }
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

Import-Module (Join-Path $PSScriptRoot 'Resolve-DeploymentTarget.psm1') -Force
. (Join-Path $PSScriptRoot 'Resolve-DeploymentTargets.ps1')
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

$targets = Resolve-MaesterDeploymentTargets -EnvironmentValues $deploymentValues -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName -EnvironmentName $EnvironmentName -SolutionName 'function-app' -GetResource {
  param($path)
  Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
}
$storageAccount = $targets.StorageAccount
$webApp = $targets.WebApp
$functionApp = Resolve-MaesterMainDeploymentTarget -EnvironmentValues $deploymentValues `
  -NameOutput 'functionAppName' -PrincipalOutput 'functionAppPrincipalId' `
  -ProviderType 'Microsoft.Web/sites' -ApiVersion '2023-12-01' `
  -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName `
  -EnvironmentName $EnvironmentName -SolutionName 'function-app' -Kind FunctionApp -GetResource {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
  }
$functionAppName = [string]$functionApp.name
$principalId = [string]$functionApp.identity.principalId

function Assert-CurrentSetupTargets {
  $selected = Assert-MaesterAzdTarget -EnvironmentName $EnvironmentName -SubscriptionId $SubscriptionId `
    -ResourceGroupName $resolvedResourceGroupName -ProjectRoot $projectRoot
  foreach ($name in @('AZURE_TENANT_ID', 'functionAppName', 'functionAppPrincipalId', 'STORAGE_ACCOUNT_NAME', 'WEB_APP_ENABLED', 'WEB_APP_NAME', 'MAESTER_SETUP_CLIENT_ID', 'MAESTER_SETUP_ACCOUNT', 'INCLUDE_MAIL_SEND', 'INCLUDE_REPORT_SETTINGS_WRITE')) {
    if ([string]$selected[$name] -cne [string]$deploymentValues[$name]) {
      throw "Deployment output '$name' changed after setup planning."
    }
  }
  $null = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
  $current = Resolve-MaesterDeploymentTargets -EnvironmentValues $deploymentValues -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName -EnvironmentName $EnvironmentName -SolutionName 'function-app' -GetResource {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
  }
  $currentFunction = Resolve-MaesterMainDeploymentTarget -EnvironmentValues $deploymentValues `
    -NameOutput 'functionAppName' -PrincipalOutput 'functionAppPrincipalId' `
    -ProviderType 'Microsoft.Web/sites' -ApiVersion '2023-12-01' `
    -SubscriptionId $SubscriptionId -ResourceGroupName $resolvedResourceGroupName `
    -EnvironmentName $EnvironmentName -SolutionName 'function-app' -Kind FunctionApp -GetResource {
      param($path)
      Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
    }
  if ($currentFunction.id -ine $functionApp.id -or $currentFunction.identity.principalId -ine $principalId -or
      $current.StorageAccount.id -ine $storageAccount.id -or
      (($null -eq $current.WebApp) -ne ($null -eq $webApp)) -or
      ($webApp -and $current.WebApp.id -ine $webApp.id)) { throw 'Deployment targets changed after setup planning.' }
}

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
Assert-CurrentSetupTargets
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
  ResourceId = $functionApp.id; StorageAccount = $storageAccount; WebApp = $webApp; ArmHeaders = $armHeaders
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
Assert-CurrentSetupTargets
$accessResult = Invoke-MaesterSetupAccessPlan -PlanParameters $accessPlanParameters -ApprovedPlanHash $ApprovedPlanHash
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'STORAGE_ACCOUNT_NAME' -Value $storageAccount.name
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'FUNCTION_APP_MI_PRINCIPAL_ID' -Value $principalId
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'FUNCTION_APP_NAME' -Value $functionAppName
$exchangeSetupStatus = if ($IncludeExchange) { 'configured' } else { 'disabled' }
$teamsSetupStatus = if ($IncludeTeams) { 'configured' } else { 'disabled' }
$azureSetupStatus = if ($IncludeAzure) { 'configured' } else { 'disabled' }
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_EXCHANGE_STATUS' -Value $exchangeSetupStatus
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_TEAMS_STATUS' -Value $teamsSetupStatus
Set-MaesterAzdEnvValue -EnvironmentName $EnvironmentName -Name 'SETUP_AZURE_STATUS' -Value $azureSetupStatus
foreach ($receiptName in @('EXO_APPROLE_ASSIGNMENT_IDS', 'TEAMS_READER_ROLE_ASSIGNMENT_IDS', 'AZURE_ROLE_ASSIGNMENT_IDS')) {
  Set-MaesterAzdEnvJsonArray -EnvironmentName $EnvironmentName -Name $receiptName -Values @($accessResult.Receipts[$receiptName])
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

# ──────────────────────────────────────────────
# Deploy Function App code via zip deploy
# ──────────────────────────────────────────────

$deployArgs = @{
  SubscriptionId    = $SubscriptionId
  TenantId          = $TenantId
  ResourceGroupName = $resolvedResourceGroupName
  FunctionAppName   = $functionAppName
  Plan              = $Plan
}
if ($IncludeExchange) {
  $deployArgs['IncludeExchange'] = $true
}
if ($IncludeTeams) {
  $deployArgs['IncludeTeams'] = $true
}

& "$PSScriptRoot\Deploy-FunctionCode.ps1" @deployArgs

