Describe 'Retained Automation runbook publication' {
  BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $scriptPath = Join-Path $root 'scripts/Setup-PostDeploy.ps1'
    $wrapper = Join-Path $root 'scripts/Run-AzdPostProvision.ps1'
    $harnessPath = Join-Path $TestDrive 'runbook-publication-harness.ps1'
    @'
param([string]$LogPath, [string]$Approval, [int]$ScheduleInterval = 1, [switch]$ChangeDraft, [switch]$Existing, [switch]$ChangeRuntime, [switch]$Validate, [switch]$Parameterized, [switch]$ExposeListParameters, [switch]$ChangeFinalParameters, [switch]$ChangeListedRunOn, [switch]$WrongExactAssociation, [string]$ExactDetailShape, [string]$FreshDetail, [string]$ParameterValue = 'fixture-original', [string]$RequestedGroup = 'rg-test')
$ErrorActionPreference = 'Stop'
$global:publicationFixture = @{
  subscription = '11111111-1111-4111-8111-111111111111'; tenant = '22222222-2222-4222-8222-222222222222'
  principal = '33333333-3333-4333-8333-333333333333'; job = '44444444-4444-4444-8444-444444444444'
  log = $LogPath; detailReads = 0; interval = $ScheduleInterval; changeDraft = [bool]$ChangeDraft
  associated = [bool]$Existing; runtime = 'PowerShell-76-Maester'; changeRuntime = [bool]$ChangeRuntime; content = 'previous published runbook'; draft = ''
}
$f = $global:publicationFixture
$f.scope = "/subscriptions/$($f.subscription)/resourceGroups/rg-test"
$f.account = "$($f.scope)/providers/Microsoft.Automation/automationAccounts/aa-test"
$f.runbook = "$($f.account)/runbooks/maester-runbook"
$f.schedule = "$($f.account)/schedules/maester-weekly-sunday"
$f.jobId = "$($f.account)/jobSchedules/$($f.job)"
$f.tags = @{ workload = 'maester'; solution = 'automation-account'; environment = 'test'; managedBy = 'azd' }
$f.values = @{
  AZURE_ENV_NAME = 'test'; AZURE_SUBSCRIPTION_ID = $f.subscription; AZURE_TENANT_ID = $f.tenant; AZURE_RESOURCE_GROUP = 'rg-test'
  STORAGE_ACCOUNT_NAME = 'sttestdata'; automationAccountName = 'aa-test'; automationPrincipalId = $f.principal
  AUTOMATION_JOB_SCHEDULE_ID = $f.job; WEB_APP_ENABLED = 'false'
}

if ($Existing) {
  $f.values.AUTOMATION_EXISTING_RESOURCES = 'true'
  $f.values.AUTOMATION_OWNED_ACCOUNT_ID = $f.account
  $f.values.AUTOMATION_OWNED_PRINCIPAL_ID = $f.principal
  $f.values.AUTOMATION_OWNED_JOB_SCHEDULE_ID = $f.job
  $f.content = Get-Content -LiteralPath (Join-Path (Split-Path '__SETUP__' -Parent) 'Invoke-MaesterAutomationRunbook.ps1') -Raw
}

function global:az {
  $f = $global:publicationFixture
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'cloud' -and $args[1] -eq 'show') { return 'AzureCloud' }
  if ($args[0] -eq 'rest' -and $args -contains '--subscription' -and $args -contains $f.subscription) {
    return @{ id = "/subscriptions/$($f.subscription)"; subscriptionId = $f.subscription; tenantId = $f.tenant; state = 'Enabled'; displayName = 'Fixture' } | ConvertTo-Json
  }
  if ($args[0] -eq 'account' -and $args[1] -eq 'get-access-token' -and $args -contains $f.subscription) {
    return @{ accessToken = 'offline-only'; tenant = $f.tenant; subscription = $f.subscription } | ConvertTo-Json
  }
  throw 'Unexpected Azure CLI command.'
}
function global:azd {
  $f = $global:publicationFixture
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'env' -and $args[1] -eq 'get-values') { return $f.values | ConvertTo-Json }
  if ($args[0] -eq 'env' -and $args[1] -eq 'set') {
    Add-Content -LiteralPath $f.log -Value "azd set $($args[4])"
    return
  }
  throw 'Unexpected azd command.'
}
function global:Invoke-RestMethod {
  param($Method, $Uri, $Headers, $Body, $ContentType)
  $f = $global:publicationFixture
  if ($Headers.Authorization -cne 'Bearer offline-only') { throw 'Unexpected request identity.' }
  $path = ([uri]$Uri).AbsolutePath
  if ($Method -ne 'GET') {
    Add-Content -LiteralPath $f.log -Value "$Method $path"
    if ($Method -eq 'PUT' -and $path -ceq "$($f.runbook)/draft/content") {
      $f.draft = [Text.Encoding]::UTF8.GetString([byte[]]$Body)
      return
    }
    if ($Method -eq 'POST' -and $path -ceq "$($f.runbook)/publish") {
      $f.content = $f.draft
      if ($f.changeRuntime) { $f.runtime = 'another-runtime' }
      return
    }
    if ($Method -eq 'PUT' -and $path -ceq $f.jobId) { $f.associated = $true; return }
    throw "Unexpected write $Method $path."
  }
  $job = [pscustomobject]@{ id = $f.jobId; name = $f.job; type = 'Microsoft.Automation/automationAccounts/jobSchedules'; properties = @{
    jobScheduleId = $f.job; schedule = @{ name = 'maester-weekly-sunday' }; runbook = @{ name = 'maester-runbook' }
  } }
  if ($Parameterized) {
    $job.properties.parameters = $null
    $job.properties.runOn = if ($ChangeListedRunOn -and $path -ceq "$($f.account)/jobSchedules") { 'foreign-worker' } else { 'fixture-worker' }
    if ($path -ceq $f.jobId) {
      $f.detailReads++
      $value = if ($ChangeFinalParameters -and $f.detailReads -gt 2) { 'fixture-drifted' } else { $ParameterValue }
      $job.properties.parameters = @{ StorageAccountName = $value; DashboardContainer = 'latest'; ArchiveContainer = 'archive'; MailRecipient = '' }
    }
    elseif ($ExposeListParameters) {
      $job.properties.parameters = @{ StorageAccountName = $ParameterValue; DashboardContainer = 'latest'; ArchiveContainer = 'archive'; MailRecipient = '' }
    }
  }
  $schedule = [pscustomobject]@{ id = $f.schedule; name = 'maester-weekly-sunday'; type = 'Microsoft.Automation/automationAccounts/schedules'; properties = @{ interval = $f.interval } }
  $runbook = [pscustomobject]@{ id = $f.runbook; name = 'maester-runbook'; type = 'Microsoft.Automation/automationAccounts/runbooks'; location = 'westus2'; properties = [pscustomobject]@{
    runbookType = 'PowerShell'; state = 'Published'; runtimeEnvironment = $f.runtime
  } }
  switch ($path) {
    "$($f.scope)/providers/Microsoft.Storage/storageAccounts/sttestdata" {
      return [pscustomobject]@{ id = $path; name = 'sttestdata'; type = 'Microsoft.Storage/storageAccounts'; tags = $f.tags }
    }
    $f.account {
      return [pscustomobject]@{ id = $path; name = 'aa-test'; type = 'Microsoft.Automation/automationAccounts'; tags = $f.tags;
        identity = @{ type = 'SystemAssigned'; principalId = $f.principal } }
    }
    "$($f.account)/jobSchedules" { return [pscustomobject]@{ value = @(if ($f.associated) { $job }) } }
    "$($f.account)/schedules" { return [pscustomobject]@{ value = @($schedule) } }
    "$($f.account)/runbooks" { return [pscustomobject]@{ value = @($runbook) } }
    $f.jobId {
      if (-not $Existing) {
        $job.properties.parameters = $null
        if ($FreshDetail -ceq 'parameters') { $job.properties.parameters = @{ Unexpected = 'fixture' } }
        if ($FreshDetail -ceq 'missing') { $job.properties.Remove('parameters') }
        if ($FreshDetail -ceq 'hybrid') { $job.properties.runOn = 'fixture-worker' }
        if ($FreshDetail -ceq 'typed') { $job.properties.runOn = $false }
        if ($FreshDetail -ceq 'linkage') {
          $job.properties.schedule.name = @('maester-weekly-sunday')
          $job.properties.runbook.name = @('maester-runbook')
        }
        if ($FreshDetail -ceq 'wrapped-linkage') {
          $job.properties.schedule = @([pscustomobject]@{name='maester-weekly-sunday'})
          $job.properties.runbook = @([pscustomobject]@{name='maester-runbook'})
        }
        if ($FreshDetail -ceq 'empty') { $job.properties.parameters = @{}; $job.properties.runOn = '' }
      }
      if ($WrongExactAssociation) { $job.id = "$($f.account)/jobSchedules/55555555-5555-4555-8555-555555555555" }
      if ($ExactDetailShape -ceq 'array') { return ,@($job) }
      if ($ExactDetailShape -ceq 'partial') { $job | Add-Member -NotePropertyName nextLink -NotePropertyValue 'https://offline.invalid/partial' }
      return $job
    }
    $f.runbook { return $runbook }
    "$($f.runbook)/content" { return $f.content }
    "$($f.runbook)/draft/content" { if ($f.changeDraft) { return 'foreign draft bytes' }; return $f.draft }
    $f.schedule { return $schedule }
    default { throw "Unexpected read '$path'." }
  }
}
if ($Validate) {
  & '__WRAPPER__' -EnvironmentName 'test' -SubscriptionId $f.subscription -TenantId $f.tenant `
    -ResourceGroupName $RequestedGroup -ValidatePublishedRunbook
  return
}
$parameters = @{
  EnvironmentName = 'test'; SubscriptionId = $f.subscription; TenantId = $f.tenant
  ResourceGroupName = 'rg-test'; Publication = $true
}
if ($Approval) { $parameters.ApplyPublication = $true; $parameters.ApprovedPublicationPlanHash = $Approval }
$result = & '__SETUP__' @parameters
if ($result) { 'AUTOMATION_TEST_PLAN=' + ($result | ConvertTo-Json -Depth 30 -Compress) }
'@.Replace('__SETUP__', $scriptPath.Replace("'", "''")).Replace('__WRAPPER__', $wrapper.Replace("'", "''")) | Set-Content -LiteralPath $harnessPath
  }

  BeforeEach {
    $log = Join-Path $TestDrive "$([guid]::NewGuid()).log"
    $lines = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($lines -join "`n")
    $receipt = @($lines | Where-Object { $_ -like 'AUTOMATION_TEST_PLAN=*' })
    $receipt.Count | Should -Be 1
    $plan = $receipt[0].Substring('AUTOMATION_TEST_PLAN='.Length) | ConvertFrom-Json
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'leaves an existing matching publication and its ownership receipts alone' {
    $lines = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($lines -join "`n")
    $receipt = @($lines | Where-Object { $_ -like 'AUTOMATION_TEST_PLAN=*' })
    $existingPlan = $receipt[0].Substring('AUTOMATION_TEST_PLAN='.Length) | ConvertFrom-Json
    @($existingPlan.missing).Count | Should -Be 0
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Approval $existingPlan.planHash 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'uses exact saved association parameters when the inventory projects null' {
    $lines = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($lines -join "`n")
    $lines -join "`n" | Should -Not -Match 'fixture-original'
    $receipt = $lines | Where-Object { $_ -like 'AUTOMATION_TEST_PLAN=*' }
    $existingPlan = $receipt.Substring('AUTOMATION_TEST_PLAN='.Length) | ConvertFrom-Json
    $existingPlan.details.associationPropertiesSha256 | Should -Match '^[0-9a-f]{64}$'
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -Approval $existingPlan.planHash 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -ExposeListParameters -Approval $existingPlan.planHash 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'rejects changed exact parameters before approval and at final readback' {
    $lines = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($lines -join "`n")
    $receipt = $lines | Where-Object { $_ -like 'AUTOMATION_TEST_PLAN=*' }
    $approved = ($receipt.Substring('AUTOMATION_TEST_PLAN='.Length) | ConvertFrom-Json).planHash
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -ParameterValue fixture-changed -Approval $approved 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'approval is missing or stale'
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -ChangeFinalParameters -Approval $approved 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'association properties changed during'
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'rejects a non-parameter difference between inventory and exact association' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -ChangeListedRunOn 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'association properties disagree with'
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'rejects <shape> exact detail before writing' -ForEach @(
    @{shape='array'; diagnostic='detail must be a single object'},
    @{shape='partial'; diagnostic='detail is incomplete'}
  ) {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Existing -Parameterized -ExactDetailShape $shape 2>&1
    $LASTEXITCODE | Should -Be 1
    ($output -join "`n") | Should -Match $diagnostic
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'rejects a changed weekly schedule before any write' {
    $plan.capability | Should -BeExactly 'AutomationRunbookPublication'
    $plan.missing | Should -Contain 'Attach exact weekly schedule association'
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -ScheduleInterval 2 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'approval is missing or stale'
    Test-Path -LiteralPath $log | Should -BeFalse
  }

  It 'preserves an uncertain draft and skips publish and schedule when readback differs' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -ChangeDraft 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'draft differs from the approved source'
    @(Get-Content -LiteralPath $log).Count | Should -Be 1
    Get-Content -LiteralPath $log | Should -Match 'PUT .*/draft/content$'
  }

  It 'withholds first schedule attachment if the runbook runtime changed during publication' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -ChangeRuntime 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'runtime or metadata changed'
    @(Get-Content -LiteralPath $log).Count | Should -Be 2
    (Get-Content -LiteralPath $log) -join "`n" | Should -Not -Match 'jobSchedules|azd set'
  }

  It 'rejects validation in a different resource group or without exact published source before any job write' {
    foreach ($badGroup in @('rg-other', 'rg-test')) {
      $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Validate -RequestedGroup $badGroup 2>&1
      $LASTEXITCODE | Should -Be 1
      # CI can style each wrapped line of PowerShell's native stderr.
      ($output -join "`n") -replace '\x1B\[[0-?]*[ -/]*[@-~]' | Should -Match 'deployment target\s+scope|requires verified published local source'
      Test-Path -LiteralPath $log | Should -BeFalse
    }
  }

  It 'records no ownership if exact association readback after first creation is wrong' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -WrongExactAssociation 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'association readback does not match'
    $writes = @(Get-Content -LiteralPath $log)
    $writes.Count | Should -Be 3
    $writes[-1] | Should -Match '^PUT .*/jobSchedules/'
    $writes -join "`n" | Should -Not -Match 'azd set'
  }

  It 'refuses ownership on fresh <shape> readback' -ForEach @(
    @{shape='parameters'}, @{shape='missing'}, @{shape='hybrid'}, @{shape='typed'}, @{shape='linkage'}, @{shape='wrapped-linkage'}
  ) {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -FreshDetail $shape 2>&1
    $LASTEXITCODE | Should -Be 1
    $output -join "`n" | Should -Match 'fresh Automation association'
    $writes = @(Get-Content -LiteralPath $log)
    $writes.Count | Should -Be 3
    $writes[-1] | Should -Match '^PUT .*/jobSchedules/'
    $writes -join "`n" | Should -Not -Match 'azd set'
  }

  It 'accepts explicit empty parameters and cloud worker on first readback' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash -FreshDetail empty 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    Get-Content -LiteralPath $log | Should -Contain 'azd set AUTOMATION_OWNED_ACCOUNT_ID'
  }

  It 'publishes and confirms the approved bytes before schedule attachment and ownership receipts' {
    $output = & pwsh -NoLogo -NoProfile -File $harnessPath -LogPath $log -Approval $plan.planHash 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
    $writes = @(Get-Content -LiteralPath $log)
    $writes[0] | Should -Match '^PUT .*/draft/content$'
    $writes[1] | Should -Match '^POST .*/publish$'
    $writes[2] | Should -Match '^PUT .*/jobSchedules/44444444-4444-4444-8444-444444444444$'
    $writes[3] | Should -BeExactly 'azd set AUTOMATION_OWNED_ACCOUNT_ID'
    @($writes | Where-Object { $_ -notmatch '^(PUT|POST|azd set) ' }).Count | Should -Be 0
  }
}
