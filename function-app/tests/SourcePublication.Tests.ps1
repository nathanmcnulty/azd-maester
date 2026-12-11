Describe 'Retained Function source publication approval' {
  BeforeAll {
    $deploy = Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts/Deploy-FunctionCode.ps1'
    $harnessPath = Join-Path $TestDrive 'publication-harness.ps1'
    @'
param([string]$Package, [string]$Approval)
function global:az {
  $global:LASTEXITCODE = 0
  $command = $args -join ' '
  if ($command -like 'rest --method get --url https://management.azure.com/subscriptions/11111111-1111-4111-8111-111111111111*api-version=2022-12-01*') {
    return '{"id":"/subscriptions/11111111-1111-4111-8111-111111111111","subscriptionId":"11111111-1111-4111-8111-111111111111","tenantId":"22222222-2222-4222-8222-222222222222","state":"Enabled","displayName":"Fixture"}'
  }
  if ($command -like 'rest --method get --url https://management.azure.com/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-test/providers/Microsoft.Web/sites/func-test*api-version=2023-12-01*') {
    return '{"id":"/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-test/providers/Microsoft.Web/sites/func-test","type":"Microsoft.Web/sites","kind":"functionapp,linux","identity":{"principalId":"33333333-3333-4333-8333-333333333333"}}'
  }
  throw 'Unexpected Azure CLI request in source publication test.'
}

function global:Get-Command {
  [CmdletBinding()]
  param($Name, $CommandType)
  if ($Name -ceq 'az' -and $CommandType -eq 'Application') {
    return [pscustomobject]@{ Source = $env:FUNCTION_TEST_FAKE_AZ }
  }
  Microsoft.PowerShell.Core\Get-Command @PSBoundParameters
}
$arguments = @{
  SubscriptionId = '11111111-1111-4111-8111-111111111111'
  TenantId = '22222222-2222-4222-8222-222222222222'
  ResourceGroupName = 'rg-test'; FunctionAppName = 'func-test'
  PreparedPackagePath = $Package; DeploymentTimeoutSeconds = 10
}
if ($Approval) {
  $arguments.Apply = $true
  $arguments.ApprovedPlanHash = $Approval
}
$result = & '__DEPLOY__' @arguments
if ($result) { 'FUNCTION_TEST_PLAN=' + ($result | ConvertTo-Json -Depth 20 -Compress) }
'@.Replace('__DEPLOY__', $deploy.Replace("'", "''")) | Set-Content -LiteralPath $harnessPath

    $fakeAz = Join-Path $TestDrive 'fake-az.ps1'
    @'
Add-Content -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG -Value ($args -join ' ')
exit 1
'@ | Set-Content -LiteralPath $fakeAz
  }

  BeforeEach {
    $savedTemp = $env:TEMP
    $savedTmpdir = $env:TMPDIR
    $savedLog = $env:FUNCTION_TEST_UPLOAD_LOG
    $savedFake = $env:FUNCTION_TEST_FAKE_AZ
    $env:TEMP = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    New-Item -Path $env:TEMP -ItemType Directory | Out-Null
    $env:TMPDIR = $env:TEMP
    $env:FUNCTION_TEST_UPLOAD_LOG = Join-Path $env:TEMP 'upload.log'
    $env:FUNCTION_TEST_FAKE_AZ = $fakeAz
    $zip = Join-Path $env:TEMP 'prepared.zip'
    $content = Join-Path $env:TEMP 'fixture.txt'
    Set-Content -LiteralPath $content -Value 'synthetic package'
    Compress-Archive -LiteralPath $content -DestinationPath $zip

    $lines = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($lines -join "`n")
    $receipt = @($lines | Where-Object { $_ -like 'FUNCTION_TEST_PLAN=*' })
    $receipt.Count | Should -Be 1
    $plan = $receipt[0].Substring('FUNCTION_TEST_PLAN='.Length) | ConvertFrom-Json
    Test-Path -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG | Should -BeFalse
  }

  AfterEach {
    $env:TEMP = $savedTemp
    $env:TMPDIR = $savedTmpdir
    $env:FUNCTION_TEST_UPLOAD_LOG = $savedLog
    $env:FUNCTION_TEST_FAKE_AZ = $savedFake
  }

  It 'binds the approval to the Function identity and exact package, rejecting changed bytes before upload' {
    $plan.capability | Should -BeExactly 'FunctionSourcePublication'
    $plan.principalObjectId | Should -BeExactly '33333333-3333-4333-8333-333333333333'
    $plan.details.resourceId | Should -Match '/resourceGroups/rg-test/providers/Microsoft.Web/sites/func-test$'
    $plan.details.packageSha256 | Should -BeExactly (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
    Add-Content -LiteralPath $zip -Value 'different bytes'
    $result = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip -Approval $plan.planHash 2>&1
    $LASTEXITCODE | Should -Be 1
    $result -join "`n" | Should -Match 'requires approval of the current plan hash'
    Test-Path -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG | Should -BeFalse
  }

  It 'submits once and preserves both packages when the CLI cannot confirm completion' {
    $result = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip -Approval $plan.planHash 2>&1
    $LASTEXITCODE | Should -Be 1
    $result -join "`n" | Should -Match 'did not confirm completion'
    $calls = @(Get-Content -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG)
    $calls.Count | Should -Be 1
    $calls[0] | Should -Match 'functionapp deployment source config-zip'
    Test-Path -LiteralPath $zip | Should -BeTrue
    $retained = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'maester-function-approved-*')
    $retained.Count | Should -Be 1
    if ($IsWindows) {
      (Get-Acl -LiteralPath $retained[0].FullName).AreAccessRulesProtected | Should -BeTrue
    } else {
      [IO.File]::GetUnixFileMode($retained[0].FullName) | Should -Be ([IO.UnixFileMode]'UserRead,UserWrite,UserExecute')
    }
    (Get-FileHash -LiteralPath (Join-Path $retained[0].FullName 'approved.zip')).Hash | Should -Be (Get-FileHash -LiteralPath $zip).Hash
  }
}
