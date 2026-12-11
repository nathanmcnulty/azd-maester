#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$AdoOrganization,

  [Parameter(Mandatory = $true)]
  [string]$AdoProject,

  [Parameter(Mandatory = $true)]
  [string]$PipelineName,

  [Parameter(Mandatory = $false)]
  [string]$Branch = 'main',

  [Parameter(Mandatory = $false)]
  [int]$TimeoutMinutes = 30,

  [Parameter(Mandatory = $false)]
  [string]$SubscriptionId,

  [Parameter(Mandatory = $false)]
  [string]$TenantId,

  [Parameter(Mandatory)]$ExecutionPlan,

  [Parameter(Mandatory)][string]$ApprovedPlanHash,

  [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PipelineValidation.Core.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
if ($ExecutionPlan.capability -cne 'AzureDevOpsPipelineExecution' -or $ExecutionPlan.tenantId -ine $TenantId -or
    $ExecutionPlan.details.subscriptionId -ine $SubscriptionId -or
    $ExecutionPlan.details.organization -cne $AdoOrganization -or $ExecutionPlan.details.project -cne $AdoProject -or
    $ExecutionPlan.planHash -cne $ApprovedPlanHash -or @($ExecutionPlan.missing).Count -ne 1) {
  throw 'Execution plan does not match the requested Azure DevOps target.'
}
Assert-MaesterConsentPlanApproval -Plan $ExecutionPlan -ApprovedPlanHash $ApprovedPlanHash
$ExpectedPipelineBinding = $ExecutionPlan.details.inventory.pipeline
$ExpectedSourceVersion = $ExecutionPlan.details.inventory.branchObjectId
if (-not $ExpectedPipelineBinding -or $ExpectedSourceVersion -cnotmatch '^[0-9a-f]{40}$') {
  throw 'An exact approved pipeline binding and source version are required.'
}


function Get-OptionalPropertyValue {
  param(
    [Parameter(Mandatory = $false)]
    $InputObject,

    [Parameter(Mandatory = $true)]
    [string]$PropertyName
  )

  if ($null -eq $InputObject) {
    return $null
  }

  $property = $InputObject.PSObject.Properties | Where-Object { $_.Name -ieq $PropertyName } | Select-Object -First 1
  if ($property) {
    return $property.Value
  }

  return $null
}

Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-SetupHelpers.psm1')
$setupIdentity = @{
  TenantId = $TenantId; ClientId = $ExecutionPlan.details.setupClientId
  ExpectedAccount = $ExecutionPlan.details.setupAccount; Scopes = @($ExecutionPlan.details.setupScopes)
}
Assert-GraphAccess @setupIdentity
$operator = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
if ($operator.id -ine $ExecutionPlan.principalObjectId -or $operator.userPrincipalName -ine $ExecutionPlan.details.setupAccount) {
  throw 'The active setup operator differs from the approved execution operator.'
}
Import-Module ADOPS -Force

if (-not $SubscriptionId) {
  $SubscriptionId = $env:AZURE_SUBSCRIPTION_ID
}
if (-not $TenantId -and $env:AZURE_TENANT_ID) {
  $TenantId = $env:AZURE_TENANT_ID
}

if ([string]::IsNullOrWhiteSpace($SubscriptionId) -or [string]::IsNullOrWhiteSpace($TenantId)) {
  throw 'SubscriptionId and TenantId are required to validate the intended pipeline target.'
}
$selectedSubscription = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
$SubscriptionId = $selectedSubscription.id
$TenantId = $selectedSubscription.tenantId

$devOpsToken = Get-AzCliAccessToken -Resource '499b84ac-1321-427f-aa17-267ca6975798' -SubscriptionId $SubscriptionId -TenantId $TenantId
if (-not $devOpsToken) { throw 'An existing Azure CLI session for the selected Azure DevOps tenant is required.' }
Connect-ADOPS -Organization $AdoOrganization -OAuthToken $devOpsToken -SkipVerification | Out-Null

if ($ExpectedPipelineBinding) {
  $binding = $ExpectedPipelineBinding
  if ([string]$binding.id -cnotmatch '^[1-9][0-9]*$' -or [string]$binding.revision -cnotmatch '^[1-9][0-9]*$' -or
      $binding.name -cne $PipelineName -or $binding.branch -cne "refs/heads/$Branch" -or
      $ExpectedSourceVersion -cnotmatch '^[a-f0-9]{40}$') { throw 'Invalid approved pipeline validation binding.' }
  $root = "https://dev.azure.com/$([uri]::EscapeDataString($AdoOrganization))/$( [guid]$ExecutionPlan.details.projectId )/_apis"
  $instanceUri = "https://dev.azure.com/$([uri]::EscapeDataString($AdoOrganization))/_apis/connectionData?api-version=7.1-preview.1"
  $instance = Invoke-ADOPSRestMethod -Method GET -Uri $instanceUri
  if (-not $instance.instanceId -or $instance.instanceId -ine $ExecutionPlan.details.organizationId) {
    throw 'Azure DevOps organization identity changed after approval.'
  }
  $definition = Invoke-ADOPSRestMethod -Method GET -Uri "$root/build/definitions/$($binding.id)?api-version=7.1"
  if ([string]$definition.id -cne [string]$binding.id -or [string]$definition.revision -cne [string]$binding.revision -or
      $definition.name -cne $PipelineName -or $definition.project.id -ine $binding.projectId -or
      $definition.repository.id -ine $binding.repositoryId -or $definition.repository.defaultBranch -cne $binding.branch -or
      $definition.process.yamlFilename.TrimStart('/') -cne $binding.yamlPath.TrimStart('/')) {
    throw 'Pipeline definition changed after setup approval; validation was not queued.'
  }
  $filter = [uri]::EscapeDataString("heads/$Branch")
  $refs = Invoke-ADOPSRestMethod -Method GET -Uri "$root/git/repositories/$($binding.repositoryId)/refs?filter=$filter&api-version=7.1"
  $currentRef = @($refs.value | Where-Object name -CEQ $binding.branch)
  if ($currentRef.Count -ne 1 -or $currentRef[0].objectId -cne $ExpectedSourceVersion) {
    throw 'Pipeline branch changed after execution approval. Review a fresh plan.'
  }
  # ADOPS Start-ADOPSPipeline resolves by name internally. Queue directly by the
  # verified ID and revision, pinning the repository commit as well as its ref.
  $body = @{ resources = @{ repositories = @{ self = @{ refName = $binding.branch; version = $ExpectedSourceVersion } } } } | ConvertTo-Json -Depth 10 -Compress
  $run = Invoke-ADOPSRestMethod -Method POST -Uri "$root/pipelines/$($binding.id)/runs?pipelineVersion=$($binding.revision)&api-version=7.1" -Body $body
  $pipelineId = [string]$binding.id
  if (-not $run.pipeline -or [string]$run.pipeline.id -cne $pipelineId -or [string]$run.pipeline.revision -cne [string]$binding.revision) {
    throw 'Pipeline was queued but its response did not match the exact approved definition.'
  }
  $runRepositories = Get-OptionalPropertyValue -InputObject (Get-OptionalPropertyValue -InputObject $run -PropertyName 'resources') -PropertyName 'repositories'
  $runSource = Get-OptionalPropertyValue -InputObject $runRepositories -PropertyName 'self'
  if ([string](Get-OptionalPropertyValue -InputObject $runSource -PropertyName 'refName') -cne $binding.branch -or
      [string](Get-OptionalPropertyValue -InputObject $runSource -PropertyName 'version') -cne $ExpectedSourceVersion) {
    throw 'Pipeline was queued but its response did not verify the exact requested repository ref and source commit.'
  }
}
$runId = [string](Get-OptionalPropertyValue -InputObject $run -PropertyName 'id')
if (-not $runId) {
  throw "Pipeline '$PipelineName' was started but run id could not be determined."
}

Write-Host "Started pipeline run id: $runId"

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$runState = [string](Get-OptionalPropertyValue -InputObject $run -PropertyName 'state')
if ([string]::IsNullOrWhiteSpace($runState)) {
  $runState = 'unknown'
}
$runResult = [string](Get-OptionalPropertyValue -InputObject $run -PropertyName 'result')
$runUrl = $null
$lastStatusMessage = $null
$notStartedSince = $null

$runDetailsUri = "https://dev.azure.com/$AdoOrganization/$($ExecutionPlan.details.projectId)/_apis/pipelines/$pipelineId/runs/$($runId)?api-version=7.1-preview.1"
while ((Get-Date) -lt $deadline) {
  $runDetails = Invoke-ADOPSRestMethod -Method GET -Uri $runDetailsUri
  $detailsState = [string](Get-OptionalPropertyValue -InputObject $runDetails -PropertyName 'state')
  if (-not [string]::IsNullOrWhiteSpace($detailsState)) {
    $runState = $detailsState
  }

  $detailsResult = [string](Get-OptionalPropertyValue -InputObject $runDetails -PropertyName 'result')
  if (-not [string]::IsNullOrWhiteSpace($detailsResult)) {
    $runResult = $detailsResult
  }

  $links = Get-OptionalPropertyValue -InputObject $runDetails -PropertyName '_links'
  $webLink = Get-OptionalPropertyValue -InputObject $links -PropertyName 'web'
  $href = [string](Get-OptionalPropertyValue -InputObject $webLink -PropertyName 'href')
  if (-not [string]::IsNullOrWhiteSpace($href)) {
    $runUrl = $href
  }

  $statusMessage = if (-not [string]::IsNullOrWhiteSpace($runResult) -and $runResult -ne 'unknown') {
    "Pipeline run status: state=$runState result=$runResult"
  }
  else {
    "Pipeline run status: state=$runState"
  }

  if ($statusMessage -ne $lastStatusMessage) {
    Write-Host $statusMessage
    $lastStatusMessage = $statusMessage
  }

  if ($runState -eq 'notStarted') {
    if ($null -eq $notStartedSince) {
      $notStartedSince = Get-Date
    }
    $notStartedMinutes = [int]([Math]::Floor(((Get-Date) - $notStartedSince).TotalMinutes))
    if ($notStartedMinutes -ge 3) {
      $pipelinesUrl = "https://dev.azure.com/$AdoOrganization/$AdoProject/_build"
      Write-Warning ("Pipeline run has been queued for $notStartedMinutes minute(s) without starting. " +
        "This may indicate all parallel jobs are in use by other in-progress runs. " +
        "Check for stuck in-progress pipeline runs across your ADO organization and cancel them to free a parallel job slot.")
      Write-Warning "Pipelines list: $pipelinesUrl"
      if ($runUrl) {
        Write-Warning "Current run: $runUrl"
      }
      throw ("Pipeline run '$runId' was queued for $notStartedMinutes minute(s) without starting. " +
        "No parallel job slots are available. Cancel other in-progress pipeline runs and retry. " +
        "Pipelines: $pipelinesUrl")
    }
  }
  else {
    $notStartedSince = $null
  }

  if ($runState -eq 'completed') {
    break
  }

  Start-Sleep -Seconds 20
}

if ($runState -ne 'completed') {
  throw "Pipeline run '$runId' did not complete within $TimeoutMinutes minutes. Last state: $runState"
}

if ([string]::IsNullOrWhiteSpace($runResult)) {
  $runResult = 'unknown'
}

$validationPassed = $false
if ($runResult -eq 'succeeded') {
  $validationPassed = $true
}
elseif ($runResult -eq 'failed') {
  $isExpectedFailure = Test-ExpectedMaesterFinding -Organization $AdoOrganization -Project $AdoProject -RunId $runId
  if ($isExpectedFailure) {
    Write-Warning "Pipeline run '$runId' completed with result 'failed' because Maester reported test findings. Treating this as successful validation."
    $validationPassed = $true
  }
  else {
    if ($runUrl) {
      throw "Pipeline run '$runId' completed with result '$runResult'. Details: $runUrl"
    }
    throw "Pipeline run '$runId' completed with result '$runResult'."
  }
}
else {
  if ($runUrl) {
    throw "Pipeline run '$runId' completed with result '$runResult'. Details: $runUrl"
  }
  throw "Pipeline run '$runId' completed with result '$runResult'."
}

Write-Host "Pipeline validation completed successfully. Run id: $runId"
if ($runUrl) {
  Write-Host "Run URL: $runUrl"
}

$result = [pscustomobject]@{
  ValidationPassed = $validationPassed
  PipelineName     = $PipelineName
  PipelineId       = $pipelineId
  RunId            = $runId
  FinalState       = $runState
  FinalResult      = $runResult
  RunUrl           = $runUrl
  CompletedAt      = (Get-Date).ToString('o')
}

if ($PassThru) {
  return $result
}
