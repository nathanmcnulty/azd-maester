#Requires -Version 7.6
<#
Offline Maester compatibility fixture adapted from standalone Automation #80/#81.
Use verified archives and a socket-denied process. Graph responses and Mail are
synthetic. This does not run a hosted worker or qualify live publication.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$PackageDirectory,
  [switch]$Baseline,
  [ValidateSet('Automation','Container','Function','ADO','ADODrift')][string]$HostLane = 'Automation'
)
$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues["Invoke-Maester:SkipVersionCheck"] = $true
$work = [IO.Directory]::CreateTempSubdirectory('automation-locked-reads-').FullName
try {
  $pins = @{
    'Maester.2.3.0' = '95F720822D04271F5E15F4665BC017111DC72E17B97E5D0525CB4EC2FF5BD0B0'
    'Pester.6.2.0' = 'E6AC7418D4F12500269AACA58AE56CF1CAAFBBF1AFA2CEC334E289D1CF50A239'
    'Microsoft.Graph.Authentication.2.41.0' = '42E8B7A8BBA6AFD1910510D8108C1871EE5D12C5A4818CC4C36CA406369A7AFD'
  }
  foreach ($package in 'Pester.6.2.0','Microsoft.Graph.Authentication.2.41.0','Maester.2.3.0') {
    $archive = Join-Path $PackageDirectory "$package.nupkg"
    if ((Get-FileHash $archive).Hash -cne $pins[$package]) { throw "Invalid package digest for $package" }
    $destination = Join-Path $work $package
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $destination)
    Import-Module (Join-Path $destination ($package -replace '\.\d+\.\d+\.\d+$','.psd1')) -Force
  }
  $maesterModule = Get-Module Maester
  $lockedTests = Join-Path $maesterModule.ModuleBase 'maester-tests'

  $catalog = Split-Path $PSScriptRoot -Parent
  $runnerPath = Join-Path $catalog $(switch ($HostLane) {
    'Automation' { 'automation-account/scripts/Invoke-MaesterAutomationRunbook.ps1' }
    'Container' { 'container-app-job/scripts/Invoke-MaesterContainerJob.ps1' }
    'Function' { 'function-app/src/MaesterTimerTrigger/Invoke-MaesterRun.ps1' }
    'ADO' { 'azure-devops/scripts/Invoke-MaesterAzureDevOpsRun.ps1' }
    'ADODrift' { 'azure-devops/scripts/Maester.DriftRun.psm1' }
  })
  $helperPath = if ($HostLane -ceq 'Function') { Join-Path $catalog 'function-app/src/Maester.AssessmentEvidence.psm1' }
    elseif ($HostLane -ceq 'Automation') { $runnerPath }
    else { Join-Path (Split-Path $runnerPath -Parent) 'Maester.AssessmentEvidence.psm1' }
  $runnerAst = [Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$null, [ref]$null)
  $helperAst = [Management.Automation.Language.Parser]::ParseFile($helperPath, [ref]$null, [ref]$null)
  foreach ($name in 'Repair-Maester230MdiDiscovery','Assert-Maester230EntitlementReads','New-Maester230AssessmentSuite') {
    $definition = $helperAst.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }, $true)
    if ($definition) { . ([scriptblock]::Create($definition.Extent.Text)) }
    elseif (-not $Baseline) { throw "Production function $name missing" }
  }
  $invocation = $runnerAst.Find({ param($node) $node -is [Management.Automation.Language.CommandAst] -and
    $node.GetCommandName() -ceq 'Invoke-Maester' }, $true)
  if (-not $invocation -or (-not $Baseline -and $invocation.Extent.Text -notmatch '-ErrorVariable assessmentGraphErrors')) {
    throw 'Production Maester invocation must capture caught Graph errors.'
  }
  $invoke = [scriptblock]::Create($invocation.Extent.Text)
  foreach ($cmd in 'Connect-MgGraph','Connect-AzAccount','Invoke-RestMethod','Invoke-WebRequest') {
    Set-Item "function:global:$cmd" { throw 'Unexpected external transport' }
  }
  $global:LockedAutomationScopes = @(Get-MtGraphScope)
  function global:Get-MgContext {
    @{ Environment = 'Global'; AuthType = 'ManagedIdentity'; Scopes = $global:LockedAutomationScopes; TenantId = '11111111-1111-4111-8111-111111111111' }
  }
  function global:Get-MgEnvironment { param($Name) @{ GraphEndpoint = 'https://graph.microsoft.com' } }
  function global:Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string]$Method, [uri]$Uri, $Headers, $OutputType, $Body, [switch]$SkipHttpErrorCheck, $StatusCodeVariable)
    if ($Method -ceq 'POST' -and $Uri.OriginalString -ceq '/v1.0/users/fixture@example.invalid/sendMail') {
      if ($Body.message.toRecipients.Count -ne 1 -or
          $Body.message.toRecipients[0].emailAddress.address -cne 'fixture@example.invalid' -or
          $Body.message.subject -cne 'Maester Test Results') { throw 'Unexpected locked sender envelope' }
      $global:LockedAutomationMailCalls++
      if ($global:EntitlementReadCase -ceq 'mail-response-loss') {
        throw [Net.Http.HttpRequestException]::new('Synthetic response lost')
      }
      return
    }
    if ($Uri.Authority -cne 'graph.microsoft.com' -or $Method -cne 'GET') { throw "Unexpected fixture transport: $Method $Uri" }

    $path = $Uri.AbsolutePath
    $case = $global:EntitlementReadCase
    $global:EntitlementReadRequests.Add(($path + $Uri.Query))
    $status = switch ($case) {
      'service-forbidden' { if ($path -ceq '/beta/servicePrincipals/fixture-sp') { 403 } }
      'group-unauthorized' { if ($path -ceq '/beta/groups/fixture-group') { 401 } }
      'catalog-unavailable' { if ($path.EndsWith('/accessPackageCatalogs')) { 503 } }
      'objects-not-found' { if ($path -cin '/beta/servicePrincipals/fixture-sp', '/beta/groups/fixture-group') { 404 } }
      'policies-second-page' { if ($path.EndsWith('/accessPackageAssignmentPolicies') -and $Uri.Query -ceq '?page=2') { 403 } }
      'resources-second-page' { if ($path.EndsWith('/accessPackageResourceRoleScopes') -and $Uri.Query -ceq '?page=2') { 404 } }
      'approvers-second-page' { if ($path.EndsWith('/accessPackageAssignmentPolicies') -and $Uri.Query -ceq '?page=2&test=approvers') { 404 } }
    }
    if ($status) {
      $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$status)
      throw [Microsoft.Graph.PowerShell.Authentication.Helpers.HttpResponseException]::new("Synthetic Graph status $status", $response)
    }

    if ($path -ceq '/beta/directory/recommendations') { return @{ value = @() } }
    if ($path -ceq '/beta/security/identities/healthIssues') {
      $json = switch ($case) {
        'mdi-open' {
          if (-not $Uri.Query) { '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/beta/security/identities/healthIssues?page=2"}' }
          else { '{"value":[{"displayName":"Synthetic issue","status":"open","severity":"medium","domainNames":["example.invalid"],"sensorDNSNames":["sensor.example.invalid"],"recommendations":["Synthetic action"],"createdDateTime":"2026-01-01T00:00:00Z"}]}' }
        }
        'mdi-malformed' { '{"value":null}' }
        'mdi-alias-next' { '{"value":[],"@odata.NextLink":"https://graph.microsoft.com/beta/security/identities/healthIssues?page=2"}' }
        'mdi-keys-empty' { '{"value":[],"Keys":[]}' }
        'mdi-keys-paged' {
          if ($Uri.Query) { '{"value":[],"Keys":[]}' }
          else { '{"value":[],"Keys":[],"@odata.nextLink":"https://graph.microsoft.com/beta/security/identities/healthIssues?page=2"}' }
        }
        'mdi-keys-error' { '{"value":[],"Keys":[],"ERROR":{"code":"SyntheticFailure"}}' }
        'mdi-keys-alias-next' { '{"value":[],"Keys":[],"@odata.NextLink":"https://graph.microsoft.com/beta/security/identities/healthIssues?page=2"}' }
        'mdi-alias-error' { '{"value":[],"ERROR":{"code":"SyntheticFailure"}}' }
        default { '{"value":[]}' }
      }
      if ($OutputType -eq 'Hashtable') { return (ConvertFrom-Json $json -AsHashtable) }
      if ($OutputType -cne 'HttpResponseMessage' -or -not $SkipHttpErrorCheck) { throw 'Expected raw MDI HTTP response' }
      $code = if ($case -eq 'mdi-denied' -or ($case -eq 'mdi-denied-page' -and $Uri.Query)) { 403 } else { 200 }
      if ($case -eq 'mdi-denied-page' -and -not $Uri.Query) {
        $json = '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/beta/security/identities/healthIssues?page=2"}'
      }
      $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$code)
      $response.Content = [Net.Http.StringContent]::new($json)
      return $response
    }
    $base = '/beta/identityGovernance/entitlementManagement'
    switch -CaseSensitive ($path) {
      '/v1.0/organization' { return [pscustomobject]@{ value = @(@{ displayName = 'Synthetic organization' }) } }
      '/v1.0/organization/11111111-1111-4111-8111-111111111111/branding/localizations/default/bannerLogo' { return }
      '/v1.0/subscribedSkus' {
        if ($case -ceq 'no-license') { return [pscustomobject]@{ value = @() } }
        return [pscustomobject]@{ value = @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanId = 'eec0eb4f-6444-4f95-aba0-50c24d67f998' }) }) }
      }
      "$base/accessPackageCatalogs" { return [pscustomobject]@{ value = @(@{ id = 'fixture-catalog'; displayName = 'Synthetic catalog' }) } }
      "$base/accessPackages" { return [pscustomobject]@{ value = @(@{ id = 'fixture-package'; displayName = 'Synthetic package'; catalogId = 'fixture-catalog' }) } }
      "$base/accessPackageCatalogs/fixture-catalog/accessPackageResources" {
        return [pscustomobject]@{ value = @(@{ id = 'fixture-resource'; originId = 'fixture-sp'; displayName = 'Synthetic resource'; resourceType = 'Application' }) }
      }
      "$base/accessPackages/fixture-package/assignmentPolicies" {
        return [pscustomobject]@{ value = @(@{ requestApprovalSettings = @{
          approvalStages = @(@{ primaryApprovers = @(@{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = 'fixture-group' }) })
        } }) }
      }
      "$base/accessPackageAssignmentPolicies" {
        $page = @{ value = @(@{ id = 'fixture-policy'; displayName = 'Synthetic policy'; requestorSettings = @{ acceptRequests = $false } }) }
        if ($case -ceq 'policies-second-page') { $page['@odata.nextLink'] = "https://graph.microsoft.com${path}?page=2" }
        if ($Uri.Query -match 'filter') {
          if ($case -ceq 'approvers-second-page') { $page['@odata.nextLink'] = "https://graph.microsoft.com${path}?page=2&test=approvers" }
          if ($case -cin 'ordinary', 'objects-not-found') {
            $page.value[0].requestApprovalSettings = @{
              isApprovalRequired = $true
              approvalStages = @(@{ primaryApprovers = @(@{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = 'fixture-group' }) })
            }
          }
        }
        return [pscustomobject]$page
      }
      "$base/accessPackages/fixture-package/accessPackageResourceRoleScopes" {
        $page = @{ value = @(@{ accessPackageResourceScope = @{ originId = 'other-sp' } }) }
        if ($case -ceq 'resources-second-page') { $page['@odata.nextLink'] = "https://graph.microsoft.com${path}?page=2" }
        return [pscustomobject]$page
      }
      '/beta/servicePrincipals/fixture-sp' { return [pscustomobject]@{ id = 'fixture-sp'; appRoles = @() } }
      '/beta/groups/fixture-group' { return [pscustomobject]@{ id = 'fixture-group' } }
      '/beta/groups/fixture-group/members' { return [pscustomobject]@{ value = @(@{ id = 'fixture-member' }) } }
      default { throw 'Unexpected synthetic Graph route.' }
    }
  }



  $names = if ($Baseline) { 'mdi-empty','resources-second-page','approvers-second-page' } else {
    'mdi-empty','mdi-open','mdi-denied','mdi-malformed','mdi-denied-page','mdi-alias-next','mdi-alias-error',
    'mdi-keys-empty','mdi-keys-paged','mdi-keys-error','mdi-keys-alias-next',
    'ordinary','no-license','objects-not-found','service-forbidden','group-unauthorized',
    'catalog-unavailable','policies-second-page','resources-second-page','approvers-second-page'
  }
  foreach ($case in $names) {
    $global:EntitlementReadCase = $case
    $global:EntitlementReadRequests = [Collections.Generic.List[string]]::new()
    $uploads = [Collections.Generic.List[string]]::new()
    $tempRoot = Join-Path $work $case
    $testsPath = Join-Path $tempRoot 'tests'
    $relative = @()
    if ($case.StartsWith('mdi-') ) { $relative += 'Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1' }
    if (-not $case.StartsWith('mdi-')) {
      $relative += foreach ($name in 'ValidResourceRoles','DeletedGroups','InactivePolicies','OrphanedResources','ValidApprovers') {
        "Maester/Entra/Test-MtEntitlementManagement$name.Tests.ps1"
      }
    }
    foreach ($file in $relative) {
      $dest = Join-Path $testsPath $file
      $null = New-Item -ItemType Directory (Split-Path $dest) -Force
      Copy-Item (Join-Path $lockedTests $file) $dest
    }
    Set-Content (Join-Path $testsPath 'Sentinel.Tests.ps1') "Describe 'Offline sentinel' { It 'FIXTURE.1: succeeds' { 1 | Should -Be 1 } }"

    $pester = New-PesterConfiguration
    $pester.TestResult.Enabled = $true
    $pester.TestResult.OutputFormat = 'JUnitXml'
    $pester.TestResult.OutputPath = Join-Path $tempRoot 'results.xml'
    $assessmentSuite = if (-not $Baseline) { New-Maester230AssessmentSuite -TestsPath $testsPath }
    if ($assessmentSuite) { $testsPath = $assessmentSuite.TestsPath }
    $maesterInvokeParameters = @{
      Path=$testsPath; PesterConfiguration=$pester; OutputFolder=$tempRoot; OutputFolderFileName='assessment'
      PassThru=$true; NonInteractive=$true; DisableTelemetry=$true; SkipGraphConnect=$true
    }
    $global:LockedAutomationMailCalls = 0
    $assessmentGraphErrors = @()
    try {
      $result = @(. $invoke 2>&1)
      $readFailure = $null
      if (-not $Baseline) {
        try { Assert-Maester230EntitlementReads -TestsPath $testsPath -MaesterModuleBase $maesterModule.ModuleBase -InvocationErrors $assessmentGraphErrors }
        catch { $readFailure = $_.Exception.Message }
      }
      $rows = @($result | Where-Object { $_.PSObject.Properties['Tests'] } | ForEach-Object { $_.Tests } |
        ForEach-Object { "$($_.Id)=$($_.Result)" })
      $junit = [xml](Get-Content $pester.TestResult.OutputPath.Value -Raw)
      $engineErrors = [int]$junit.testsuites.errors
      $streamErrors = @($result | Where-Object { $_ -is [Management.Automation.ErrorRecord] }).Count
      $mdiCalls = @($global:EntitlementReadRequests | Where-Object { $_ -like '/beta/security/identities/healthIssues*' }).Count
      [pscustomobject]@{ MdiCalls=$mdiCalls; HostLane=$HostLane; Case=$case; ReadFailure=$readFailure; EngineErrors=$engineErrors;
        StreamErrors=$streamErrors; CapturedErrors=$assessmentGraphErrors.Count; Mail=$global:LockedAutomationMailCalls; Rows=$rows } |
        ConvertTo-Json -Compress
      if ($global:LockedAutomationMailCalls) { throw 'Inline Mail escaped the retained invocation.' }
      if (-not $Baseline) {
        if ($case -in 'service-forbidden','group-unauthorized','catalog-unavailable','policies-second-page','resources-second-page','approvers-second-page') {
          if ($readFailure -cne 'assessment.entitlementReadIncomplete') { throw "Caught read error escaped: $case" }
        } elseif ($case -in 'mdi-denied','mdi-malformed','mdi-denied-page','mdi-alias-next','mdi-alias-error','mdi-keys-error','mdi-keys-alias-next') {
          if (($engineErrors + $streamErrors) -eq 0) { throw "MDI discovery error escaped: $case" }
        } elseif ($readFailure -or $engineErrors -or $streamErrors) { throw "Healthy case rejected: $case" }
        if ($case -in 'mdi-keys-empty','mdi-keys-error','mdi-keys-alias-next' -and $mdiCalls -ne 1) {
          throw "Expected one MDI request: $case"
        }
        if ($case -ceq 'mdi-keys-paged' -and $mdiCalls -ne 2) { throw 'Valid pagination was not completed.' }
        if ($case -in 'mdi-empty','mdi-keys-empty','mdi-keys-paged' -and 'MT.1059=Skipped' -cnotin $rows) { throw 'Missing verified empty MDI outcome.' }
        if ($case -ceq 'mdi-open' -and -not ($rows -cmatch '^MT\.1059\..+=Failed$')) { throw 'Missing actual MDI policy finding.' }
        if ($case -ceq 'objects-not-found' -and 'MT.1106=Failed' -cnotin $rows) { throw 'Missing actual direct 404 finding.' }
      }
      if ($Baseline -and $case -ceq 'mdi-empty') {
        # Reproduce upstream early Mail using the same locked result generator.
        $maesterInvokeParameters.MailRecipient = 'fixture@example.invalid'
        $maesterInvokeParameters.MailUserId = 'fixture@example.invalid'
        $null = . $invoke 2>&1
        if ($global:LockedAutomationMailCalls -ne 1) { throw 'Expected one mocked early Mail dispatch.' }
        Write-Output 'With inline Mail configured, genuine Maester made one mocked POST despite the failed discovery.'
      }
    }
    finally {
      if ($assessmentSuite) { Remove-Item -LiteralPath $assessmentSuite.Root -Recurse -Force }
    }
  }
}
finally { Remove-Item -LiteralPath $work -Recurse -Force }
