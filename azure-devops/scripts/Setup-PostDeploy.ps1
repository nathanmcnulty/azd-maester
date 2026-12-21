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

  [Parameter(Mandatory = $false)]
  [string]$AdoOrganization,

  [Parameter(Mandatory = $false)]
  [string]$AdoProject,

  [Parameter(Mandatory = $false)]
  [string]$AdoRepositoryName,

  [Parameter(Mandatory = $false)]
  [string]$AdoPipelineName,

  [Parameter(Mandatory = $false)]
  [string]$AdoServiceConnectionName,

  [Parameter(Mandatory = $false)]
  [string]$PipelineYamlPath,

  [Parameter(Mandatory = $false)]
  [string]$DefaultBranch,

  [Parameter(Mandatory = $false)]
  [string]$ScheduleCron,

  [Parameter(Mandatory = $false)]
  [bool]$CreateRepositoryIfMissing,

  [Parameter(Mandatory = $false)]
  [bool]$PushPipelineFiles,

  [Parameter(Mandatory = $false)]
  [bool]$ValidatePipelineRun,

  [Parameter(Mandatory = $false)]
  [bool]$FailOnTestFailures,
  [switch]$IncludeMailSend,
  [switch]$IncludeReportSettingsWrite,
  [switch]$Bootstrap,
  [switch]$ApplyBootstrap,
  [string]$ApprovedBootstrapPlanHash,
  [switch]$PublishPipeline,
  [switch]$ApplyPublication,
  [string]$ApprovedPublicationPlanHash,
  [switch]$ValidatePipeline,
  [switch]$ApplyValidation,
  [string]$ApprovedValidationPlanHash,
  [switch]$Apply,
  [string]$ApprovedPlanHash,
  [switch]$InteractiveConsent,
  [switch]$AllowInteractiveGraphLogin,
  [switch]$AllowGraphContextReplacement
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$PublishPipeline = $PublishPipeline -or $ApplyPublication
$ValidatePipeline = $ValidatePipeline -or $ApplyValidation
$Bootstrap = $Bootstrap -or $ApplyBootstrap
if (@($PublishPipeline, $ValidatePipeline, $Bootstrap).Where({ $_ }).Count -gt 1 -or
    (($PublishPipeline -or $ValidatePipeline) -and ($Apply -or $ApprovedPlanHash -or $InteractiveConsent)) -or
    ($ApprovedPublicationPlanHash -and -not $ApplyPublication) -or
    ($ApprovedValidationPlanHash -and -not $ApplyValidation)) {
  throw 'Each Azure DevOps operation requires its own stage and approval.'
}
if ($PushPipelineFiles -or $ValidatePipelineRun) {
  throw 'Source publication and pipeline execution require their own approved stage.'
}
if (($Apply -and -not $ApprovedPlanHash -and -not $InteractiveConsent) -or
    ($ApplyBootstrap -and -not $ApprovedBootstrapPlanHash -and -not $InteractiveConsent)) {
  throw 'Applying a setup stage requires its approved plan hash.'
}
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $PSScriptRoot 'Resolve-DeploymentTarget.psm1') -Force
if (-not $EnvironmentName) { $EnvironmentName = $env:AZURE_ENV_NAME }
if (-not $EnvironmentName -or ($env:AZURE_ENV_NAME -and $EnvironmentName -cne $env:AZURE_ENV_NAME)) {
  throw 'The requested azd environment does not match the hook environment.'
}
$selected = Assert-MaesterAzdSelectedEnvironment -EnvironmentName $EnvironmentName -ProjectRoot $projectRoot -SubscriptionId $SubscriptionId -TenantId $TenantId
if (-not $SubscriptionId) { $SubscriptionId = [string]$selected['AZURE_SUBSCRIPTION_ID'] }
if (-not $TenantId) { $TenantId = [string]$selected['AZURE_TENANT_ID'] }
if (-not $ResourceGroupName) { $ResourceGroupName = [string]$selected['AZURE_RESOURCE_GROUP'] }
$target = @{ EnvironmentName = $EnvironmentName; SubscriptionId = $SubscriptionId; ResourceGroupName = $ResourceGroupName; ProjectRoot = $projectRoot }
$deploymentValues = Assert-MaesterAzdTarget @target
if (-not $TenantId -or [string]$deploymentValues['AZURE_TENANT_ID'] -ine $TenantId) {
  throw 'The selected azd environment does not match the verified tenant.'
}
foreach ($setting in @{
  AdoOrganization = 'AZDO_ORGANIZATION'; AdoProject = 'AZDO_PROJECT'; AdoRepositoryName = 'AZDO_REPOSITORY'
  AdoPipelineName = 'AZDO_PIPELINE_NAME'; AdoServiceConnectionName = 'AZDO_SERVICE_CONNECTION_NAME'
  SecurityGroupObjectId = 'SECURITY_GROUP_OBJECT_ID'; SecurityGroupDisplayName = 'SECURITY_GROUP_DISPLAY_NAME'
  PipelineYamlPath = 'AZDO_PIPELINE_YAML_PATH'; DefaultBranch = 'AZDO_DEFAULT_BRANCH'; ScheduleCron = 'AZDO_SCHEDULE_CRON'
  PermissionProfile = 'PERMISSION_PROFILE'
}.GetEnumerator()) {
  if (-not $PSBoundParameters.ContainsKey($setting.Key) -and $deploymentValues[$setting.Value]) {
    Set-Variable -Name $setting.Key -Value ([string]$deploymentValues[$setting.Value])
  }
}
foreach ($setting in @{
  IncludeExchange = 'INCLUDE_EXCHANGE'; IncludeTeams = 'INCLUDE_TEAMS'; IncludeAzure = 'INCLUDE_AZURE'
  IncludeMailSend = 'INCLUDE_MAIL_SEND'; IncludeReportSettingsWrite = 'INCLUDE_REPORT_SETTINGS_WRITE'
  CreateRepositoryIfMissing = 'AZDO_CREATE_REPO_IF_MISSING'
}.GetEnumerator()) {
  if (-not $PSBoundParameters.ContainsKey($setting.Key)) {
    $value = $deploymentValues[$setting.Value]
    if ($null -ne $value -and $value -notin @('true','false')) { throw "$($setting.Value) must be true or false." }
    Set-Variable -Name $setting.Key -Value ($value -eq 'true' -or ($null -eq $value -and $setting.Key -eq 'CreateRepositoryIfMissing'))
  }
}
if (-not $SecurityGroupObjectId) { $SecurityGroupObjectId = [string]$deploymentValues['EASY_AUTH_SECURITY_GROUP_OBJECT_ID'] }
if (-not $PSBoundParameters.ContainsKey('AzureScopes')) {
  $AzureScopes = @(([string]$deploymentValues['AZURE_RBAC_SCOPES']) -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
if ($IncludeAzure -and -not $AzureScopes) { $AzureScopes = @("/subscriptions/$SubscriptionId") }

Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-SetupHelpers.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Maester-AdoBootstrap.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Maester-AdoSetupConsent.psm1') -Force
. (Join-Path $PSScriptRoot 'Resolve-DeploymentTargets.ps1')
$subscriptionName = (Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId).name
$managementToken = Get-AzCliAccessToken -Resource 'https://management.azure.com/' -SubscriptionId $SubscriptionId -TenantId $TenantId
if (-not $managementToken) { throw 'A selected subscription ARM token is required.' }
$armHeaders = @{ Authorization = "Bearer $managementToken" }
function Read-SelectedAdoResources {
  param([hashtable]$EnvironmentValues)
  Resolve-MaesterDeploymentTargets -EnvironmentValues $EnvironmentValues -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -EnvironmentName $EnvironmentName -SolutionName 'azure-devops' -GetResource {
    param($path)
    Invoke-RestMethod -Method GET -Uri "https://management.azure.com$path" -Headers $armHeaders
  }
}
$targets = Read-SelectedAdoResources -EnvironmentValues $deploymentValues
$storageResource = $targets.StorageAccount
$webAppResource = $targets.WebApp
$includeWebApp = $null -ne $webAppResource
$setupClientId = [string]$deploymentValues['MAESTER_SETUP_CLIENT_ID']
$setupAccount = [string]$deploymentValues['MAESTER_SETUP_ACCOUNT']

function Assert-SelectedAdoEnvironment {
  $current = Assert-MaesterAzdTarget @target
  foreach ($key in @(@($deploymentValues.Keys) + @($current.Keys) | Sort-Object -Unique)) {
    if ([string]$current[$key] -cne [string]$deploymentValues[$key]) {
      throw "Selected azd configuration '$key' changed. Review a fresh plan."
    }
  }
  $null = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
  $observed = Read-SelectedAdoResources -EnvironmentValues $current
  if ($observed.StorageAccount.id -ine $targets.StorageAccount.id -or
      ($null -eq $observed.WebApp) -ne ($null -eq $targets.WebApp) -or
      ($observed.WebApp -and ($observed.WebApp.id -ine $targets.WebApp.id -or
        $observed.WebApp.properties.defaultHostName -cne $targets.WebApp.properties.defaultHostName))) {
    throw 'Deployment targets changed after setup planning.'
  }
}
function Set-AdoReceipt {
  param([string]$Name, [AllowEmptyString()][string]$Value)
  Set-MaesterAzdValue -EnvironmentName $EnvironmentName -ProjectRoot $projectRoot -Name $Name -Value $Value
}

if ($PermissionProfile -notin @('Minimal', 'Full', 'Extended')) { throw 'Unknown permission profile. Choose Minimal, Full, or legacy Extended.' }
if ($ApplyBootstrap) { $Bootstrap = $true }
if ($Bootstrap -and ($Apply -or $ApprovedPlanHash)) { throw 'Bootstrap and setup access approval are separate stages.' }
if ($AllowGraphContextReplacement -and -not $AllowInteractiveGraphLogin) { throw 'Context replacement requires explicit interactive login and replacement approval.' }
if ($InteractiveConsent -and -not $AllowInteractiveGraphLogin) {
  if ($env:CI -eq 'true' -or $env:AZD_NON_INTERACTIVE -eq 'true' -or [Console]::IsInputRedirected) { throw 'Interactive setup is unavailable; use an existing exact session and explicit approved plan hash.' }
  $answer = Read-Host "Allow normal browser sign-in if needed for setup account '$setupAccount' and tenant '$TenantId'? [y/N]"
  $AllowInteractiveGraphLogin = $answer -match '^(?i:y|yes)$'
}
$setupScopes = @(Get-MaesterSetupScopes -IncludeTeams:$IncludeTeams -IncludeWebApp:$includeWebApp)
if ($Bootstrap) { $setupScopes += 'Application.ReadWrite.All' }
$setupScopes = @($setupScopes | Sort-Object -Unique)
Assert-GraphAccess -TenantId $TenantId -ClientId $setupClientId -ExpectedAccount $setupAccount `
  -Scopes $setupScopes -AllowInteractive:$AllowInteractiveGraphLogin -AllowContextReplacement:$AllowGraphContextReplacement
$adoParameters = @{
  TenantId = $TenantId; SubscriptionId = $SubscriptionId; ResourceGroupName = $ResourceGroupName; EnvironmentName = $EnvironmentName
  Organization = $AdoOrganization; Project = $AdoProject; RepositoryName = $AdoRepositoryName; ServiceConnectionName = $AdoServiceConnectionName
  SubscriptionName = $subscriptionName; SetupScopes = $setupScopes; CreateRepositoryIfMissing = $CreateRepositoryIfMissing
}
foreach ($binding in @(
  @('ExpectedServiceConnectionId', 'AZDO_SERVICE_CONNECTION_ID'), @('ExpectedApplicationId', 'AZDO_WORKLOAD_APP_ID'),
  @('ExpectedApplicationObjectId', 'AZDO_WORKLOAD_APP_OBJECT_ID'), @('ExpectedPrincipalObjectId', 'AZDO_WORKLOAD_SERVICE_PRINCIPAL_OBJECT_ID'), @('ExpectedRepositoryId', 'AZDO_REPOSITORY_ID')
)) {
  $value = [string]$deploymentValues[$binding[1]]
  if ($value) { $adoParameters[$binding[0]] = $value }
}
if ($Bootstrap) {
  $bootstrapPlan = Get-MaesterAdoBootstrapPlan -Parameters $adoParameters -SetupClientId $setupClientId -SetupAccount $setupAccount
  Write-Host ($bootstrapPlan | ConvertTo-Json -Depth 100)
  if ($InteractiveConsent) { $ApprovedBootstrapPlanHash = Confirm-MaesterConsentPlan -Plan $bootstrapPlan; $ApplyBootstrap = $true }
  if (-not $ApplyBootstrap) { Write-Host 'Bootstrap plan only. Review the exact operations and use -ApplyBootstrap -ApprovedBootstrapPlanHash.'; return $bootstrapPlan }
  Assert-SelectedAdoEnvironment
  $bootstrapResult = Invoke-MaesterAdoBootstrapPlan -Parameters $adoParameters -ApprovedPlanHash $ApprovedBootstrapPlanHash -SetupClientId $setupClientId -SetupAccount $setupAccount
  if (@($bootstrapResult.AppliedPlan.details.operations | Where-Object kind -eq 'Repository').Count) {
    Set-AdoReceipt -Name 'AZDO_REPOSITORY_ID' -Value $bootstrapResult.Snapshot.repository.id
    Set-AdoReceipt -Name 'AZDO_REPOSITORY_CREATED' -Value 'true'
  }
  if (@($bootstrapResult.NextPlan.missing).Count -eq 0) {
    $snapshot = $bootstrapResult.Snapshot
    foreach ($entry in @(
      @('AZDO_SERVICE_CONNECTION_ID', $snapshot.endpoint.id), @('AZDO_WORKLOAD_APP_ID', $snapshot.application.appId),
      @('AZDO_WORKLOAD_APP_OBJECT_ID', $snapshot.application.id), @('AZDO_WORKLOAD_SERVICE_PRINCIPAL_OBJECT_ID', $snapshot.principal.id),
      @('AZDO_REPOSITORY_ID', $snapshot.repository.id)
    )) { Set-AdoReceipt -Name $entry[0] -Value $entry[1] }
    Write-Host 'Runtime bootstrap verified. Stop here; generate and approve a separate fresh setup access plan.'
  } else {
    Write-Host 'This bootstrap stage completed. Newly resolved identities require a fresh -Bootstrap plan and exact approval before further operations.'
  }
  return $bootstrapResult
}
$adoIdentity = Get-MaesterAdoIdentity @adoParameters
if (-not ($PublishPipeline -or $ValidatePipeline)) {
  if ($IncludeExchange) {
    if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { throw 'Install the reviewed ExchangeOnlineManagement module before planning Exchange access.' }
    $orgResponse = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains'
    $domains = @($orgResponse.value | ForEach-Object { $_.verifiedDomains } | Where-Object { $_.isInitial -eq $true })
    if ($domains.Count -ne 1) { throw 'Exactly one initial tenant domain is required for Exchange access planning.' }
    $exoOrganization = $domains[0].name
    Connect-ExchangeOnlineSilent -Organization $exoOrganization -TenantId $TenantId
  }

  $accessPlanParameters = @{
    TenantId = $TenantId; SubscriptionId = $SubscriptionId; PrincipalObjectId = $adoIdentity.principalId
    ResourceId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
    StorageAccount = $storageResource; WebApp = $webAppResource; ArmHeaders = $armHeaders
    AdoParameters = $adoParameters; SetupAccount = $setupAccount; SetupClientId = $setupClientId
    SecurityGroupObjectId = $SecurityGroupObjectId; SecurityGroupDisplayName = $SecurityGroupDisplayName
    PermissionProfile = $PermissionProfile; IncludeMailSend = [bool]$IncludeMailSend; IncludeReportSettingsWrite = [bool]$IncludeReportSettingsWrite
    IncludeExchange = $IncludeExchange; IncludeTeams = $IncludeTeams; IncludeAzure = $IncludeAzure; AzureScopes = $AzureScopes
  }
  $accessPlan = Get-MaesterSetupAccessPlan @accessPlanParameters
  Write-Host ($accessPlan | ConvertTo-Json -Depth 100)
  if ($InteractiveConsent) { $ApprovedPlanHash = Confirm-MaesterConsentPlan -Plan $accessPlan; $Apply = $true }
  if (-not $Apply) { return $accessPlan }
  Assert-SelectedAdoEnvironment
  $accessResult = Invoke-MaesterSetupAccessPlan -PlanParameters $accessPlanParameters -ApprovedPlanHash $ApprovedPlanHash
  $decoder = Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-Helpers.psm1') -PassThru
  foreach ($name in $accessResult.Receipts.Keys) {
    $existing = @(& $decoder { param($Value) ConvertFrom-JsonArrayOrEmpty -Json $Value } ([string]$deploymentValues[$name]))
    Set-AdoReceipt -Name $name -Value (@($existing + $accessResult.Receipts[$name] | Sort-Object -Unique) -join ';')
  }
  Set-AdoReceipt -Name 'AZDO_SERVICE_CONNECTION_ID' -Value ([string]$adoIdentity.snapshot.endpoint.id)
  Set-AdoReceipt -Name 'AZDO_REPOSITORY_ID' -Value ([string]$adoIdentity.snapshot.repository.id)
  if ($accessResult.EasyAuth) {
    Set-AdoReceipt -Name 'EASY_AUTH_ENTRA_APP_OBJECT_ID' -Value $accessResult.EasyAuth.objectId
    Set-AdoReceipt -Name 'EASY_AUTH_ENTRA_APP_CLIENT_ID' -Value $accessResult.EasyAuth.clientId
    Set-AdoReceipt -Name 'EASY_AUTH_ENTRA_APP_DISPLAY_NAME' -Value $accessResult.EasyAuth.displayName
  }
  return $accessResult
}
$aadApplication = $adoIdentity.snapshot.application
$repositoryId = [string]$adoIdentity.snapshot.repository.id
$repositoryUrl = [string]$adoIdentity.snapshot.repository.remoteUrl
if (-not $DefaultBranch) { $DefaultBranch = 'main' }
if (-not $ScheduleCron) { $ScheduleCron = '0 0 * * 0' }
$pipelineTemplatePath = Join-Path -Path $projectRoot -ChildPath 'pipelines/template-maester.yml'
if (-not (Test-Path -Path $pipelineTemplatePath)) {
  throw "Pipeline template was not found: $pipelineTemplatePath"
}

$pipelineRepoPath = $PipelineYamlPath.Trim()
if ([string]::IsNullOrWhiteSpace($pipelineRepoPath)) {
  $pipelineRepoPath = '/azure-pipelines.yml'
}
$pipelineRepoPath = $pipelineRepoPath.TrimStart('/')

$templateContent = Get-Content -Path $pipelineTemplatePath -Raw
$runnerScriptContent = Get-Content -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Invoke-MaesterAzureDevOpsRun.ps1') -Raw
$moduleInstallerContent = Get-Content -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Install-LockedModules.ps1') -Raw
$driftInputsContent = Get-Content -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Maester.DriftInputs.psm1') -Raw
$assessmentEvidenceContent = Get-Content -Path (Join-Path $PSScriptRoot 'Maester.AssessmentEvidence.psm1') -Raw
$driftRunContent = Get-Content -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Maester.DriftRun.psm1') -Raw
$moduleLockContent = Get-Content -Path (Join-Path -Path $projectRoot -ChildPath 'runtime-packages.lock.json') -Raw

$replacementMap = @{
  '__SERVICE_CONNECTION__' = $AdoServiceConnectionName
  '__DEFAULT_BRANCH__' = $DefaultBranch
  '__SCHEDULE_CRON__' = $ScheduleCron
  '__PERMISSION_PROFILE__' = $PermissionProfile
  '__INCLUDE_MAIL_SEND__' = ([bool]$IncludeMailSend).ToString().ToLowerInvariant()
  '__INCLUDE_REPORT_SETTINGS_WRITE__' = ([bool]$IncludeReportSettingsWrite).ToString().ToLowerInvariant()
  '__INCLUDE_EXCHANGE__' = ([bool]$IncludeExchange).ToString().ToLower()
  '__INCLUDE_TEAMS__' = ([bool]$IncludeTeams).ToString().ToLower()
  '__INCLUDE_AZURE__' = ([bool]$IncludeAzure).ToString().ToLower()
  '__INCLUDE_WEB_APP__' = ([bool]$includeWebApp).ToString().ToLower()
  '__STORAGE_ACCOUNT_NAME__' = $storageResource.name
  '__WEB_APP_NAME__' = $(if ($webAppResource) { $webAppResource.name } else { '' })
  '__WEB_APP_RESOURCE_GROUP__' = $(if ($webAppResource) { $ResourceGroupName } else { '' })
  '__TENANT_ID__' = $TenantId
  '__SUBSCRIPTION_ID__' = $SubscriptionId
  '__CLIENT_ID__' = $aadApplication.AppId
  '__MAIL_RECIPIENT__' = $(if ($IncludeMailSend) { [string]$deploymentValues['MAIL_RECIPIENT'] } else { '' })
  '__FAIL_ON_TEST_FAILURES__' = $FailOnTestFailures.ToString().ToLower()
}

foreach ($value in $replacementMap.Values) {
  if ([string]$value -match '[\r\n\x22\x27\x60$]') { throw 'Pipeline settings must be literal single-line values without quotes, backticks or dollar-sign expansions.' }
}
$renderedPipeline = $templateContent
foreach ($key in $replacementMap.Keys) {
  $renderedPipeline = $renderedPipeline.Replace($key, [string]$replacementMap[$key])
}

$pipelineFiles = @(
  [pscustomobject]@{
    Path = $pipelineRepoPath
    Content = $renderedPipeline
  },
  [pscustomobject]@{
    Path = 'scripts/Invoke-MaesterAzureDevOpsRun.ps1'
    Content = $runnerScriptContent
  },
  [pscustomobject]@{
    Path = 'scripts/Install-LockedModules.ps1'
    Content = $moduleInstallerContent
  },
  [pscustomobject]@{
    Path = 'scripts/Maester.DriftInputs.psm1'
    Content = $driftInputsContent
  },
  [pscustomobject]@{
    Path = 'scripts/Maester.DriftRun.psm1'
    Content = $driftRunContent
  },
  [pscustomobject]@{ Path = 'scripts/Maester.AssessmentEvidence.psm1'; Content = $assessmentEvidenceContent },
  [pscustomobject]@{
    Path = 'runtime-packages.lock.json'
    Content = $moduleLockContent
  }
)


$pipelineConfiguration = @{ pipelineName = $AdoPipelineName; branch = $DefaultBranch; yamlPath = $pipelineRepoPath }
$fileEvidence = @($pipelineFiles | ForEach-Object {
  $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($_.Content))
  [ordered]@{ path = $_.Path; sha256 = [Convert]::ToHexString($hash).ToLowerInvariant() }
})
if (@($fileEvidence.path | Sort-Object -Unique).Count -ne $fileEvidence.Count) {
  throw 'Pipeline YAML path conflicts with another publication file.'
}

function Get-PipelineCreationBinding {
  param($Pipeline)
  [ordered]@{
    AZDO_ORGANIZATION = $AdoOrganization
    AZDO_PROJECT = $AdoProject
    AZDO_PROJECT_ID = [string]$Pipeline.projectId
    AZDO_PIPELINE_ID = [string]$Pipeline.id
    AZDO_PIPELINE_NAME = $AdoPipelineName
    AZDO_PIPELINE_REPOSITORY_ID = [string]$Pipeline.repositoryId
    AZDO_PIPELINE_YAML_PATH = '/' + $pipelineRepoPath
    AZDO_PIPELINE_BRANCH = [string]$Pipeline.branch
    AZDO_PIPELINE_REVISION = [string]$Pipeline.revision
  }
}

function Test-PipelineCreationReceipt {
  param($Pipeline)
  if ($deploymentValues['AZDO_PIPELINE_CREATED'] -isnot [string] -or
      -not [string]::Equals($deploymentValues['AZDO_PIPELINE_CREATED'], 'true', [StringComparison]::Ordinal)) { return $false }
  if (-not $Pipeline) { throw 'The recorded owned pipeline is missing. Reconcile its creation receipt before publishing.' }
  $binding = Get-PipelineCreationBinding $Pipeline
  foreach ($key in $binding.Keys) {
    if (-not [string]::Equals([string]$deploymentValues[$key], [string]$binding[$key], [StringComparison]::Ordinal)) {
      throw 'The selected definition differs from the owned pipeline creation receipt.'
    }
  }
  return $true
}

function Get-PipelineStagePlan {
  param([string]$AccessToken)

  $identity = Get-MaesterAdoIdentity @adoParameters
  if ($identity.snapshot.repository.id -ine $repositoryId -or $identity.snapshot.repository.remoteUrl -cne $repositoryUrl) {
    throw 'Repository identity changed during setup.'
  }
  $inventory = Get-MaesterAdoPipelineInventory -Identity $identity -Configuration $pipelineConfiguration -Parameters $adoParameters -AccessToken $AccessToken
  $owned = Test-PipelineCreationReceipt $inventory.pipeline
  if ($ValidatePipeline -and (-not $inventory.pipeline -or $inventory.branchObjectId -cnotmatch '^[0-9a-f]{40}$')) {
    throw 'Pipeline execution requires an existing exact definition and published source commit.'
  }
  if ([guid](Get-MaesterGraphSetupClientId -TenantId $TenantId) -ne [guid]$setupClientId) {
    throw 'The verified setup client changed.'
  }
  $operator = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
  if (-not $operator.id -or $operator.userPrincipalName -ine $setupAccount) { throw 'The verified setup account changed.' }
  $capability = if ($PublishPipeline) { 'AzureDevOpsSourcePublication' } else { 'AzureDevOpsPipelineExecution' }
  $operation = if ($PublishPipeline) { "Publish refs/heads/$DefaultBranch and bind definition '$AdoPipelineName'" } else { "Queue pipeline $($inventory.pipeline.id) revision $($inventory.pipeline.revision) at $($inventory.branchObjectId)" }
  $details = @{
    organization = $AdoOrganization; project = $AdoProject
    organizationId = $identity.snapshot.organization.id; projectId = $identity.snapshot.project.id
    repositoryId = $repositoryId; repositoryUrl = $repositoryUrl; endpointId = $identity.snapshot.endpoint.id
    applicationId = $identity.snapshot.application.appId; runtimePrincipalId = $identity.principalId
    setupClientId = $setupClientId; setupAccount = $setupAccount; setupScopes = $setupScopes
    environmentName = $EnvironmentName; subscriptionId = $SubscriptionId
    branch = $DefaultBranch; yamlPath = $pipelineRepoPath; pipelineName = $AdoPipelineName
    inventory = $inventory
  }
  $details.pipelineOwned = $owned
  $details.pipelineAccess = @(Get-MaesterAdoAccessDelta -Identity $identity -Parameters $adoParameters -Pipeline $inventory.pipeline -Owned:($PublishPipeline -and $owned) -AccessToken $AccessToken)
  if ($PublishPipeline) {
    $details.files = $fileEvidence
    $details.accessPolicy = 'Preserve existing project-wide and individual grants. Authorize only this exact owned definition, or the definition created by this publication, when required.'
  }
  $planParameters = @{
    TenantId = $TenantId; PrincipalObjectId = $operator.id; Capability = $capability; ManifestVersion = '1.0'
    ManifestSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Details = $details; Desired = @($operation); Missing = @($operation)
  }
  New-MaesterConsentPlan @planParameters
}

$stagePlan = Get-PipelineStagePlan
Write-Host ($stagePlan | ConvertTo-Json -Depth 100)
if (-not ($ApplyPublication -or $ApplyValidation)) { return $stagePlan }
Assert-SelectedAdoEnvironment
$stagePlan = Get-PipelineStagePlan
$approvedHash = if ($ApplyPublication) { $ApprovedPublicationPlanHash } else { $ApprovedValidationPlanHash }
Assert-MaesterConsentPlanApproval -Plan $stagePlan -ApprovedPlanHash $approvedHash
$reviewed = $stagePlan.details.inventory
if ($ApplyPublication) {
  $accessToken = Get-AzCliAccessToken -Resource '499b84ac-1321-427f-aa17-267ca6975798' -SubscriptionId $SubscriptionId -TenantId $TenantId
  if (-not $accessToken) { throw 'An existing Azure CLI session for the selected Azure DevOps tenant is required.' }
  $tokenIdentity = @{
    Organization = $AdoOrganization; OrganizationId = $stagePlan.details.organizationId
    TenantId = $TenantId; OperatorId = $stagePlan.principalObjectId; AccessToken = $accessToken
  }
  Assert-MaesterAdoTokenOperator @tokenIdentity
  # The same verified operator must observe the approved provider state before publication.
  $stagePlan = Get-PipelineStagePlan -AccessToken $accessToken
  Assert-MaesterConsentPlanApproval -Plan $stagePlan -ApprovedPlanHash $approvedHash
  $reviewed = $stagePlan.details.inventory
  $publishParameters = @{
    Organization = $AdoOrganization; ProjectId = $stagePlan.details.projectId
    RepositoryId = $stagePlan.details.repositoryId; TenantId = $TenantId; Branch = $DefaultBranch
    Files = $pipelineFiles; ExpectedBranchObjectId = $reviewed.branchObjectId; AccessToken = $accessToken
  }
  $pushed = Push-MaesterAdoPublication @publishParameters
  $observed = Get-MaesterAdoPipelineInventory -Identity $adoIdentity -Configuration $pipelineConfiguration -Parameters $adoParameters -AccessToken $accessToken
  if ($pushed.CommitId -cnotmatch '^[0-9a-f]{40}$' -or $observed.branchObjectId -cne $pushed.CommitId) {
    throw 'Publication could not be read back at the exact published commit.'
  }
  $bindingParameters = @{
    Identity = $adoIdentity; Configuration = $pipelineConfiguration; Parameters = $adoParameters; AccessToken = $accessToken
  }
  $pipeline = Assert-MaesterAdoPipelineBinding @bindingParameters -ExpectedPipeline $reviewed.pipeline
  $owned = [bool]$stagePlan.details.pipelineOwned
  if (-not $pipeline) {
    $projectApi = "https://dev.azure.com/$AdoOrganization/$($stagePlan.details.projectId)/_apis"
    $body = @{ name = $AdoPipelineName; configuration = @{
      type = 'yaml'; path = $pipelineRepoPath; repository = @{ id = $repositoryId; type = 'azureReposGit' }
    } }
    $created = Invoke-MaesterAdoRequest -Method POST -Uri "$projectApi/pipelines?api-version=7.1" -TenantId $TenantId -Body $body -AccessToken $accessToken
    $pipeline = Assert-MaesterAdoPipelineBinding @bindingParameters -CreatedPipelineId ([string]$created.id)
    $owned = $true
  }
  # Confirm the complete tuple before the ownership flag. An interrupted receipt
  # replacement cannot turn an adopted definition into an owned one.
  if (-not $stagePlan.details.pipelineOwned) {
    Set-AdoReceipt -Name AZDO_PIPELINE_CREATED -Value 'false'
    $ownership = Get-PipelineCreationBinding $pipeline
    foreach ($key in $ownership.Keys) { Set-AdoReceipt -Name $key -Value $ownership[$key] }
    if ($owned) { Set-AdoReceipt -Name AZDO_PIPELINE_CREATED -Value 'true' }
  }
  $pipeline = Assert-MaesterAdoPipelineBinding @bindingParameters -ExpectedPipeline $pipeline
  Invoke-MaesterAdoAccessDelta -Delta $stagePlan.details.pipelineAccess -Pipeline $pipeline -Owned $owned -Parameters $adoParameters -AccessToken $accessToken
  Set-AdoReceipt -Name AZDO_PIPELINE_FILES_PUSHED -Value (([string]([bool]$pushed.Pushed)).ToLowerInvariant())
  Set-AdoReceipt -Name AZDO_PIPELINE_SOURCE_VERSION -Value $pushed.CommitId
  return [pscustomobject]@{ Plan = $stagePlan; Publication = $pushed; Pipeline = $pipeline }
}
$validationParameters = @{
  AdoOrganization = $AdoOrganization; AdoProject = $AdoProject; PipelineName = $AdoPipelineName
  Branch = $DefaultBranch; SubscriptionId = $SubscriptionId; TenantId = $TenantId
  ExecutionPlan = $stagePlan; ApprovedPlanHash = $approvedHash; PassThru = $true
}
$validation = & (Join-Path $PSScriptRoot 'Invoke-PipelineValidation.ps1') @validationParameters
Set-AdoReceipt -Name AZDO_LAST_PIPELINE_RUN_ID -Value ([string]$validation.RunId)
if ($validation.RunUrl) { Set-AdoReceipt -Name AZDO_LAST_PIPELINE_RUN_URL -Value $validation.RunUrl }
return $validation
