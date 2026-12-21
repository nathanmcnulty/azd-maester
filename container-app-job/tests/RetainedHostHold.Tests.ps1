Describe 'Retained Container qualification hold' {
  It 'blocks <Case> before running the wizard' -ForEach @(
    @{ Case = 'an otherwise valid held deployment'; Selected = 'fixture'; Reason = 'Deployment on hold pending PowerShell 7.6' }
    @{ Case = 'a different selected environment'; Selected = 'foreign'; Reason = 'currently selected azd environment does not match' }
  ) {
    $root = Split-Path $PSScriptRoot -Parent
    $hook = Join-Path $root 'scripts/Run-AzdPreProvision.ps1'
    $fixture = Join-Path $TestDrive 'held-preprovision.ps1'
    @'
function global:azd {
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'env' -and $args[1] -eq 'get-values') {
    return '{"AZURE_ENV_NAME":"__SELECTED__","AZURE_SUBSCRIPTION_ID":"test-subscription","AZURE_TENANT_ID":"test-tenant"}'
  }
  throw 'Synthetic fixture rejected an azd write.'
}
function global:az { throw 'Synthetic fixture rejected an Azure CLI call.' }
function global:Invoke-MaesterPreProvision { throw 'Synthetic fixture rejected any wizard call.' }
$env:AZURE_ENV_NAME = 'fixture'
& '__HOOK__' -EnvironmentName 'fixture' -SubscriptionId 'test-subscription' -TenantId 'test-tenant'
'@.Replace('__HOOK__', $hook.Replace("'", "''")).Replace('__SELECTED__', $Selected) | Set-Content -LiteralPath $fixture
    $result = & pwsh -NoLogo -NoProfile -File $fixture 2>&1
    $LASTEXITCODE | Should -Be 1
    $result -join "`n" | Should -Match $Reason
    $result -join "`n" | Should -Not -Match 'Synthetic fixture rejected'
  }

  It 'stops nested azd up before creating the configured missing resource group' {
    $root = Split-Path $PSScriptRoot -Parent
    $manifest = Get-Content -LiteralPath (Join-Path $root 'azure.yaml') -Raw
    $preup = [regex]::Match($manifest, '(?m)^  preup:\s*\n(?:    [^\r\n]+\r?\n)*?    run: (\S+)')
    $preup.Success | Should -BeTrue
    $hook = Join-Path $root $preup.Groups[1].Value
    $fixture = Join-Path $TestDrive 'held-preup.ps1'
    @'
$env:AZURE_ENV_NAME = 'fixture'
$env:AZURE_RESOURCE_GROUP = 'fixture-missing-group'
$env:AZURE_LOCATION = 'westus'
$env:AZURE_SUBSCRIPTION_ID = '11111111-1111-4111-8111-111111111111'
$env:AZURE_TENANT_ID = '22222222-2222-4222-8222-222222222222'
function global:azd {
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'env' -and $args[1] -eq 'get-values') { return '{}' }
  throw 'Synthetic fixture rejected an azd write.'
}
function global:az {
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'rest' -and $args[2] -eq 'get') {
    return '{"subscriptionId":"11111111-1111-4111-8111-111111111111","id":"/subscriptions/11111111-1111-4111-8111-111111111111","tenantId":"22222222-2222-4222-8222-222222222222","displayName":"Fixture","state":"Enabled"}'
  }
  if ($args[0] -eq 'group' -and $args[1] -eq 'exists') { return 'false' }
  throw "Synthetic fixture rejected an Azure write or unexpected CLI call: $($args -join ' ')"
}
& '__HOOK__'
'@.Replace('__HOOK__', $hook.Replace("'", "''")) | Set-Content -LiteralPath $fixture
    $result = & pwsh -NoLogo -NoProfile -File $fixture 2>&1
    $LASTEXITCODE | Should -Be 1
    $result -join "`n" | Should -Not -Match 'Synthetic fixture rejected'
    $result -join "`n" | Should -Match 'Deployment on hold pending PowerShell 7.6'
  }
}
