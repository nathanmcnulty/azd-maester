BeforeAll {
  $bin = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'bin')).FullName
  $stub = Join-Path $bin 'az-stub.ps1'
  $harness = Join-Path $TestDrive 'predown-harness.ps1'
  Set-Content -LiteralPath $stub -Value @'
param([string]$Tool)
$sub = '11111111-1111-4111-8111-111111111111'
$prefix = "/subscriptions/$sub/providers/Microsoft.Authorization/roleAssignments/"
$failed = $prefix + '22222222-2222-4222-8222-222222222222'
$other = $prefix + '33333333-3333-4333-8333-333333333333'
$base = $prefix + '55555555-5555-4555-8555-555555555555'
$command = $args -join ' '
if ($Tool -eq 'azd' -and ($command -ceq 'env get-values --output json' -or
    ($args[0..4] -join ' ') -ceq 'env get-values --output json --cwd')) {
  if ($args.Count -gt 4 -and $args[5] -cne $env:TEST_PREDOWN_PROJECT) { exit 10 }
  if ($env:TEST_PREDOWN_MODE -ceq 'selection-drift-exo') {
    Add-Content -LiteralPath $env:TEST_PREDOWN_AZD_TRACE -Value $command
    if ((Get-Content -LiteralPath $env:TEST_PREDOWN_AZD_TRACE).Count -gt 1) {
      @{
        AZURE_ENV_NAME = 'other'; AZURE_SUBSCRIPTION_ID = '88888888-8888-4888-8888-888888888888'
        AZURE_RESOURCE_GROUP = 'rg-other'; EXO_SERVICE_PRINCIPAL_DISPLAY_NAME = 'other-principal'
        AZURE_ROLE_ASSIGNMENT_IDS = '["/subscriptions/88888888-8888-4888-8888-888888888888/providers/Microsoft.Authorization/roleAssignments/99999999-9999-4999-8999-999999999999"]'
      } | ConvertTo-Json -Compress
      exit 0
    }
  }
  if ($env:TEST_PREDOWN_MODE -eq 'skip') { exit 8 }
  $values = @{
    AZURE_ENV_NAME = if ($env:TEST_PREDOWN_MODE -ceq 'wrong-default') { 'other' } else { 'selected' }
    AZURE_SUBSCRIPTION_ID = $sub
    AZURE_RESOURCE_GROUP = 'rg-test'
  }
  if ($env:TEST_PREDOWN_MODE -cnotin 'resume-partial', 'resume-reconciled') {
    $values.AZURE_ROLE_ASSIGNMENT_IDS = ConvertTo-Json -InputObject @($failed, $other) -Compress
    if ($env:TEST_PREDOWN_HOST -ceq 'azure-devops') {
      $values.AZDO_BASE_ROLE_ASSIGNMENT_IDS = ConvertTo-Json -InputObject @($base) -Compress
    }
  }
  if ($env:TEST_PREDOWN_MODE -cin 'teams', 'resume-partial') {
    $values.TEAMS_READER_ROLE_ASSIGNMENT_IDS = '["directory-test"]'
  } elseif ($env:TEST_PREDOWN_MODE -ceq 'resume-reconciled') {
    $values.TEAMS_READER_ROLE_ASSIGNMENT_IDS = '[]'
  }
  if ($env:TEST_PREDOWN_MODE -cin 'exchange', 'resume-partial', 'resume-reconciled') {
    $values.EXO_APPROLE_ASSIGNMENT_IDS = '["exchange-test"]'
    $principalKey = switch ($env:TEST_PREDOWN_HOST) {
      'automation-account' { 'AUTOMATION_MI_PRINCIPAL_ID' }
      'container-app-job' { 'CONTAINER_JOB_MI_PRINCIPAL_ID' }
      'function-app' { 'FUNCTION_APP_MI_PRINCIPAL_ID' }
      'azure-devops' { 'AZDO_WORKLOAD_SERVICE_PRINCIPAL_OBJECT_ID' }
    }
    $values[$principalKey] = '44444444-4444-4444-8444-444444444444'
  }
  if ($env:TEST_PREDOWN_MODE -ceq 'selection-drift-exo') {
    $values.EXO_SERVICE_PRINCIPAL_DISPLAY_NAME = 'selected-principal'
  }
  if ($env:TEST_PREDOWN_MODE -ceq 'managed-output') {
    $values.MAESTER_OWNED_LOCK_IDS = '[]'
  }
  $values | ConvertTo-Json -Compress
  exit 0
}
Add-Content -LiteralPath $env:TEST_PREDOWN_TRACE -Value "$Tool $command"
if ($Tool -eq 'az') {
  if ($command -ceq "account get-access-token --subscription $sub --resource https://outlook.office365.com --query accessToken -o tsv") {
    'offline-exchange-token'
    exit 0
  }
  if ($command -ceq "account get-access-token --subscription $sub --resource https://management.azure.com/ --output none") { exit 0 }
  if ($command -ceq "role assignment delete --ids $base --subscription $sub") {
    if ($env:TEST_PREDOWN_MODE -ceq 'base') { exit 1 }
    exit 0
  }
  if ($command -ceq "role assignment delete --ids $failed --subscription $sub") {
    if ($env:TEST_PREDOWN_MODE -eq 'partial') { exit 1 }
    exit 0
  }
  if ($command -ceq "role assignment delete --ids $other --subscription $sub") { exit 0 }
  if ($command -ceq "lock delete --ids /subscriptions/$sub/resourceGroups/rg-test/providers/Microsoft.Authorization/locks/fixture --subscription $sub") { exit 0 }
  if ($command -ceq "resource list --resource-group rg-test --resource-type Microsoft.Web/sites --query [].name -o tsv --subscription $sub") {
    if ($env:TEST_PREDOWN_MODE -eq 'application-list') { exit 1 }
    exit 0
  }
  if ($command -ceq "account get-access-token --subscription $sub --resource https://graph.microsoft.com/ --query accessToken -o tsv") {
    'offline-graph-token'
    exit 0
  }
  if ($command -ceq "account get-access-token --subscription $sub --resource https://management.azure.com/ --query accessToken -o tsv") {
    'offline-token'
    exit 0
  }
}
exit 9
'@
  Set-Content -LiteralPath $harness -Value @'
param([string]$Hook)
$env:PSModulePath = (Join-Path $PSHOME 'Modules')
if ($env:TEST_PREDOWN_MODULES) {
  $env:PSModulePath = "$env:TEST_PREDOWN_MODULES$([IO.Path]::PathSeparator)$env:PSModulePath"
}
function global:Start-Sleep { param($Seconds) }
function global:Invoke-RestMethod {
  param($Method, $Uri, $Headers)
  Add-Content -LiteralPath $env:TEST_PREDOWN_TRACE -Value "$Method $Uri"
  if ($Method -ceq 'DELETE' -and $Headers.Authorization -ceq 'Bearer offline-graph-token') {
    if ($Uri -ceq 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/directory-test') {
      if ($env:TEST_PREDOWN_MODE -ceq 'resume-partial') { return }
      throw [Net.Http.HttpRequestException]::new('Offline denial', $null, [Net.HttpStatusCode]::Forbidden)
    }
    if ($Uri -ceq 'https://graph.microsoft.com/v1.0/servicePrincipals/44444444-4444-4444-8444-444444444444/appRoleAssignments/exchange-test') {
      if ($env:TEST_PREDOWN_MODE -ceq 'resume-reconciled') { return }
      if ($env:TEST_PREDOWN_MODE -ceq 'resume-partial') {
        throw [Net.Http.HttpRequestException]::new('Offline denial', $null, [Net.HttpStatusCode]::Forbidden)
      }
      throw [Net.Http.HttpRequestException]::new('Offline missing response', $null, [Net.HttpStatusCode]::NotFound)
    }
  }
  if ($Method -ceq 'GET' -and $Uri -ceq 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains' -and
      $Headers.Authorization -ceq 'Bearer offline-graph-token') {
    return [pscustomobject]@{ value = @([pscustomobject]@{
      verifiedDomains = @([pscustomobject]@{ isInitial = $true; name = 'tenant.example.invalid' })
    }) }
  }
  $locks = 'https://management.azure.com/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-test/providers/Microsoft.Authorization/locks?api-version=2016-09-01'
  if ($Method -cne 'GET' -or $Uri -cne $locks -or $Headers.Authorization -cne 'Bearer offline-token') {
    throw 'Unexpected mock REST request.'
  }
  if ($env:TEST_PREDOWN_MODE -cin 'managed-receipt', 'managed-sidecar', 'managed-journal', 'managed-candidate',
      'managed-output', 'ambient-output', 'wrong-default', 'missing-request', 'linked-selection', 'other-receipt') {
    return @{ value = @(@{ id = ([uri]$Uri).AbsolutePath + '/fixture' }) }
  }
  @{ value = @() }
}
try {
  & $Hook 3>&1 | ForEach-Object {
    if ($_ -is [Management.Automation.WarningRecord]) { "WARNING: $($_.Message)" }
  }
}
catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
exit 0
'@
  foreach ($tool in 'azd', 'az') {
    if ($IsWindows) {
      $launcher = Join-Path $bin "$tool.cmd"
      Set-Content -LiteralPath $launcher -Encoding ascii -Value @"
@echo off
"$PSHOME\pwsh.exe" -NoLogo -NoProfile -NonInteractive -File "$stub" $tool %*
exit /b %ERRORLEVEL%
"@
    }
    else {
      $launcher = Join-Path $bin $tool
      $quotedPwsh = "'" + (Join-Path $PSHOME 'pwsh').Replace("'", "'\''") + "'"
      $quotedStub = "'" + $stub.Replace("'", "'\''") + "'"
      Set-Content -LiteralPath $launcher -Value ('#!/bin/sh' + "`n" + 'exec ' + $quotedPwsh + ' -NoLogo -NoProfile -NonInteractive -File ' + $quotedStub + ' ' + $tool + ' "$@"')
      & chmod +x $launcher
    }
  }
  function Invoke-RetainedPreDownFixture {
    param([string]$Solution, [string]$Mode)
    $repo = Split-Path $PSScriptRoot -Parent
    $solutionRoot = Join-Path $repo $Solution
    $isolated = Join-Path $TestDrive "$Solution-$Mode"
    $null = New-Item -ItemType Directory -Path $isolated
    Copy-Item -LiteralPath (Join-Path $solutionRoot 'scripts') -Destination $isolated -Recurse
    Copy-Item -LiteralPath (Join-Path $solutionRoot 'azure.yaml') -Destination $isolated
    $solutionRoot = $isolated
    $azdRoot = Join-Path $solutionRoot '.azure'
    $other = (New-Item -ItemType Directory -Path (Join-Path $azdRoot 'other') -Force).FullName
    $selected = Join-Path $azdRoot 'selected'
    if ($Mode -ceq 'linked-selection') {
      $null = New-Item -ItemType SymbolicLink -Path $selected -Target $other
    } else {
      $null = New-Item -ItemType Directory -Path $selected
    }
    $artifact = switch ($Mode) {
      'managed-receipt' { Join-Path $selected 'maester-infrastructure-ownership.json' }
      'managed-sidecar' { Join-Path $selected 'maester-infrastructure-ownership.json.create-observation' }
      'managed-journal' { Join-Path $selected 'maester-setup-ownership.json.lock' }
      'managed-candidate' { Join-Path $selected 'maester-infrastructure-ownership.candidate.json' }
      'other-receipt' { Join-Path $other 'maester-infrastructure-ownership.json' }
    }
    $before = if ($artifact) {
      if ($Mode -ceq 'managed-receipt') {
        $group = '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-test'
        $ownedLock = "$group/providers/Microsoft.Authorization/locks/fixture"
        @{
          schemaVersion = 1
          binding = @{
            environmentName = 'selected'; solutionName = 'container-app-job'
            tenantId = '77777777-7777-4777-8777-777777777777'
            subscriptionId = '11111111-1111-4111-8111-111111111111'; resourceGroupId = $group
          }
          state = 'Ready'; ownershipId = '66666666-6666-4666-8666-666666666666'
          sourceHash = 'a' * 64; preexistenceStatus = 404; createStatus = 201
          createdAt = '2026-12-22T12:00:00.0000000+00:00'
          resourceIds = @($ownedLock); lockIds = @($ownedLock)
          lockStates = @{ $ownedLock = 'Present' }; externalSetupStarted = $true
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $artifact
      } else {
        Set-Content -LiteralPath $artifact 'offline ownership evidence'
      }
      (Get-FileHash -LiteralPath $artifact).Hash
    }
    $config = Get-Content -LiteralPath (Join-Path $solutionRoot 'azure.yaml') -Raw
    $hook = [regex]::Match($config, '(?m)^  predown:\r?\n    shell: pwsh\r?\n    run: (\./[^\r\n]+)\r?\n    interactive: true\r?\n    continueOnError: false')
    $hook.Success | Should -BeTrue
    $entrypoint = Join-Path $solutionRoot $hook.Groups[1].Value
    $trace = Join-Path $TestDrive "$Solution-$Mode.trace"
    $azdTrace = Join-Path $TestDrive "$Solution-$Mode.azd-trace"
    $modules = if ($Mode -ceq 'selection-drift-exo') {
      $moduleRoot = Join-Path $TestDrive 'modules'
      $exo = New-Item -ItemType Directory -Path (Join-Path $moduleRoot 'ExchangeOnlineManagement') -Force
      Set-Content -LiteralPath (Join-Path $exo.FullName 'ExchangeOnlineManagement.psm1') -Value @'
function Connect-ExchangeOnline {
  param($AccessToken, $Organization, $ShowBanner)
  if ($AccessToken -cne 'offline-exchange-token' -or $Organization -cne 'tenant.example.invalid') { throw 'Unexpected Exchange connection' }
}
function Get-ManagementRoleAssignment {
  [CmdletBinding()]
  param($RoleAssignee)
  [pscustomobject]@{ Role = 'View-Only Configuration'; Identity = "$RoleAssignee-role" }
}
function Remove-ManagementRoleAssignment {
  [CmdletBinding(SupportsShouldProcess)]
  param($Identity)
  Add-Content -LiteralPath $env:TEST_PREDOWN_TRACE -Value "Exchange role $Identity"
}
function Remove-ServicePrincipal {
  [CmdletBinding(SupportsShouldProcess)]
  param($Identity)
  Add-Content -LiteralPath $env:TEST_PREDOWN_TRACE -Value "Exchange principal $Identity"
}
'@
      $moduleRoot
    }
    $overrides = @{
      PATH = "$bin$([IO.Path]::PathSeparator)$env:PATH"
      AZURE_ENV_NAME = if ($Mode -cne 'missing-request') { 'selected' }
      MAESTER_INFRASTRUCTURE_OWNERSHIP_ID = if ($Mode -ceq 'ambient-output') { '66666666-6666-4666-8666-666666666666' }
      MAESTER_OWNED_RESOURCE_IDS = $null
      MAESTER_OWNED_LOCK_IDS = $null
      TEST_PREDOWN_PROJECT = $solutionRoot
      TEST_PREDOWN_MODE = $Mode
      TEST_PREDOWN_HOST = $Solution
      TEST_PREDOWN_TRACE = $trace
      TEST_PREDOWN_AZD_TRACE = $azdTrace
      TEST_PREDOWN_MODULES = $modules
    }
    $previous = @{}
    foreach ($name in $overrides.Keys) {
      $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
      if ($null -eq $overrides[$name]) { Remove-Item -LiteralPath "Env:$name" -ErrorAction Ignore }
      else { [Environment]::SetEnvironmentVariable($name, $overrides[$name], 'Process') }
    }
    try {
      $exe = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
      $output = & $exe -NoProfile -NonInteractive -File $harness -Hook $entrypoint 2>&1
      $exit = $LASTEXITCODE
    }
    finally {
      foreach ($name in $previous.Keys) {
        if ($null -eq $previous[$name]) { Remove-Item -LiteralPath "Env:$name" -ErrorAction Ignore }
        else { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
      }
    }
    if ($artifact) { (Get-FileHash -LiteralPath $artifact).Hash | Should -BeExactly $before }
    [pscustomobject]@{ Output=$output; ExitCode=$exit; Trace=$trace; AzdTrace=$azdTrace }
  }
}

Describe 'Retained registered predown callers' {
  BeforeDiscovery {
    $cases = foreach ($solution in 'automation-account', 'container-app-job', 'function-app', 'azure-devops') {
      foreach ($mode in 'skip', 'partial', 'success', 'application-list', 'teams', 'exchange') {
        @{ Solution = $solution; Mode = $mode }
      }
    }
    $cases += @{ Solution = 'azure-devops'; Mode = 'base' }
  }

  It 'reports <Mode> and preserves exact cleanup attempts in <Solution>' -ForEach $cases {
    $result = Invoke-RetainedPreDownFixture -Solution $Solution -Mode $Mode
    $output = $result.Output
    $exit = $result.ExitCode
    $trace = $result.Trace
    $warnings = @($output | Where-Object { $_ -like 'WARNING:*' })
    $isAdo = $Solution -ceq 'azure-devops'
    if ($Mode -ceq 'skip') {
      if ($Solution -ceq 'container-app-job') {
        $exit | Should -Be 1
        ($output -join "`n") | Should -Match 'currently selected azd environment could not be verified'
        Test-Path -LiteralPath $trace | Should -BeFalse
        return
      }
      $warnings.Count | Should -Be 1
      $warnings[0] | Should -Match '^WARNING: Could not load azd environment values during (Azure DevOps )?predown cleanup. Skipping.'
      $exit | Should -Be 0
      Test-Path -LiteralPath $trace | Should -BeFalse
      return
    }

    $sub = '11111111-1111-4111-8111-111111111111'
    $prefix = "/subscriptions/$sub/providers/Microsoft.Authorization/roleAssignments/"
    $first = $prefix + '22222222-2222-4222-8222-222222222222'
    $second = $prefix + '33333333-3333-4333-8333-333333333333'
    $base = $prefix + '55555555-5555-4555-8555-555555555555'
    $graphToken = "az account get-access-token --subscription $sub --resource https://graph.microsoft.com/ --query accessToken -o tsv"
    $lockReads = @(
      "az account get-access-token --subscription $sub --resource https://management.azure.com/ --query accessToken -o tsv"
      "GET https://management.azure.com/subscriptions/$sub/resourceGroups/rg-test/providers/Microsoft.Authorization/locks?api-version=2016-09-01"
    )
    $expectedCalls = @(
      if ($isAdo) {
        "az account get-access-token --subscription $sub --resource https://management.azure.com/ --output none"
        $lockReads
      }
      if ($Mode -ceq 'teams') {
        $graphToken
        'DELETE https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/directory-test'
      }
      "az role assignment delete --ids $first --subscription $sub"
      "az role assignment delete --ids $second --subscription $sub"
      if ($isAdo) { "az role assignment delete --ids $base --subscription $sub" }
      if ($Mode -ceq 'exchange') {
        $graphToken
        'DELETE https://graph.microsoft.com/v1.0/servicePrincipals/44444444-4444-4444-8444-444444444444/appRoleAssignments/exchange-test'
      }
      "az resource list --resource-group rg-test --resource-type Microsoft.Web/sites --query [].name -o tsv --subscription $sub"
      if (-not $isAdo) { $lockReads }
    )
    (Get-Content -LiteralPath $trace) -join "`n" | Should -BeExactly ($expectedCalls -join "`n")
    $expectedWarning = switch ($Mode) {
      'partial' { "WARNING: Failed to remove Azure RBAC role assignment id '$first'." }
      'base' { "WARNING: Failed to remove base role assignment id '$base'." }
      'teams' { "WARNING: Failed to remove Teams Reader role assignment id 'directory-test'." }
      'exchange' { "WARNING: Failed to remove Exchange appRoleAssignment id 'exchange-test'." }
    }
    if ($expectedWarning) {
      $warnings | Should -Contain $expectedWarning
      $exit | Should -Be 1
      ($output -join "`n") | Should -Match 'role assignment deletion was unconfirmed'
    }
    else {
      if ($Mode -ceq 'application-list') {
        $warnings.Count | Should -Be 1
        $warnings[0] | Should -Match 'Unable to list Web Apps'
      }
      else { $warnings.Count | Should -Be 0 }
      $exit | Should -Be 0
      ($output -join "`n") | Should -Not -Match 'role assignment deletion was unconfirmed'
    }
  }

  It 'resumes <_> after an operator reconciles only the verified absent assignment' -ForEach @(
    'automation-account', 'container-app-job', 'function-app', 'azure-devops'
  ) {
    $solution = $_
    $teams = 'DELETE https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/directory-test'
    $exchange = 'DELETE https://graph.microsoft.com/v1.0/servicePrincipals/44444444-4444-4444-8444-444444444444/appRoleAssignments/exchange-test'

    $first = Invoke-RetainedPreDownFixture -Solution $solution -Mode 'resume-partial'
    $first.ExitCode | Should -Be 1
    ($first.Output -join "`n") | Should -Match "Failed to remove Exchange appRoleAssignment id 'exchange-test'"
    (@(Get-Content -LiteralPath $first.Trace | Where-Object { $_ -like 'DELETE *' }) -join "`n") |
      Should -BeExactly ("$teams`n$exchange")

    # The new azd snapshot represents the operator removing only the Teams
    # ID after authoritative absence verification. The Exchange ID is retained.
    $second = Invoke-RetainedPreDownFixture -Solution $solution -Mode 'resume-reconciled'
    $second.ExitCode | Should -Be 0
    (@(Get-Content -LiteralPath $second.Trace | Where-Object { $_ -like 'DELETE *' }) -join "`n") |
      Should -BeExactly $exchange
  }

}

Describe 'Retained Container managed ownership boundary' {
  It 'blocks <_> before any provider call in the selected environment' -ForEach @(
    'managed-receipt', 'managed-sidecar', 'managed-journal', 'managed-candidate', 'managed-output', 'ambient-output'
  ) {
    $result = Invoke-RetainedPreDownFixture -Solution 'container-app-job' -Mode $_
    $result.ExitCode | Should -Be 1
    ($result.Output -join "`n") | Should -Match 'Managed Maester ownership evidence'
    Test-Path -LiteralPath $result.Trace | Should -BeFalse
  }

  It 'refuses <Mode> before any provider call' -ForEach @(
    @{ Mode = 'wrong-default'; Diagnostic = 'currently selected azd environment does not match' }
    @{ Mode = 'missing-request'; Diagnostic = 'explicit selected azd environment' }
    @{ Mode = 'linked-selection'; Diagnostic = 'Cannot verify the local azd ownership directory' }
  ) {
    $result = Invoke-RetainedPreDownFixture -Solution 'container-app-job' -Mode $Mode
    $result.ExitCode | Should -Be 1
    ($result.Output -join "`n") | Should -Match $Diagnostic
    Test-Path -LiteralPath $result.Trace | Should -BeFalse
  }

  It 'uses only the reviewed snapshot when a second read would select a different environment, including Exchange RBAC' {
    $result = Invoke-RetainedPreDownFixture -Solution 'container-app-job' -Mode 'selection-drift-exo'
    $result.ExitCode | Should -Be 0 -Because ($result.Output -join "`n")
    @(Get-Content -LiteralPath $result.AzdTrace).Count | Should -Be 1
    Get-Content -LiteralPath $result.AzdTrace | Should -Match '^env get-values --output json --cwd '
    $trace = Get-Content -LiteralPath $result.Trace
    $trace | Should -Contain 'Exchange role selected-principal-role'
    $trace | Should -Contain 'Exchange principal selected-principal'
    ($trace -join "`n") | Should -Not -Match 'rg-other|other-principal|88888888'
  }

  It 'preserves exact legacy cleanup when only a different environment holds a managed receipt' {
    $result = Invoke-RetainedPreDownFixture -Solution 'container-app-job' -Mode 'other-receipt'
    $result.ExitCode | Should -Be 0
    @(Get-Content -LiteralPath $result.Trace | Where-Object { $_ -like 'az lock delete *' }) |
      Should -BeExactly @('az lock delete --ids /subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-test/providers/Microsoft.Authorization/locks/fixture --subscription 11111111-1111-4111-8111-111111111111')
  }
}
