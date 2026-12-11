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
}
