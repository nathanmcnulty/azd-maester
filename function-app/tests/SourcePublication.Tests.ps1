Describe 'Retained Function source publication approval' {
  BeforeAll {
    $deploy = Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts/Deploy-FunctionCode.ps1'
    $harnessPath = Join-Path $TestDrive 'publication-harness.ps1'
    @'
param([string]$Package, [string]$Approval, [string]$Plan = 'FC1')
$ErrorActionPreference = 'Stop'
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
  PreparedPackagePath = $Package; DeploymentTimeoutSeconds = 10; Plan = $Plan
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

    function Set-PreparedArchiveModes {
      param([string]$Path, [int]$FileAttributes, [int]$DirectoryAttributes, [byte]$Creator = 3, [switch]$Zip64)
      $archive = [IO.Compression.ZipFile]::Open($Path, [IO.Compression.ZipArchiveMode]::Update)
      try {
        $archive.GetEntry('fixture.txt').ExternalAttributes = $FileAttributes
        $archive.CreateEntry('fixture/').ExternalAttributes = $DirectoryAttributes
      }
      finally { $archive.Dispose() }

      # Mark both headers explicitly so these fixtures have the same meaning on every authoring OS.
      $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite)
      $reader = [IO.BinaryReader]::new($stream, [Text.Encoding]::UTF8, $true)
      $writer = [IO.BinaryWriter]::new($stream, [Text.Encoding]::UTF8, $true)
      try {
        $footer = $stream.Length - 22
        $stream.Position = $footer + 10
        $count = $reader.ReadUInt16()
        $size = $reader.ReadUInt32()
        $offset = $reader.ReadUInt32()
        $stream.Position = $offset
        for ($index = 0; $index -lt $count; $index++) {
          $header = $stream.Position
          $stream.Position = $header + 5
          $writer.Write($Creator)
          $stream.Position = $header + 28
          $length = [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16()
          $stream.Position = $header + 46 + $length
        }
        if ($Zip64) {
          $stream.Position = $footer
          $writer.Write([uint32]0x06064b50)
          $writer.Write([uint64]44)
          $writer.Write([uint32]0)
          $writer.Write([uint64]0)
          $writer.Write([uint64]$count)
          $writer.Write([uint64]$count)
          $writer.Write([uint64]$size)
          $writer.Write([uint64]$offset)
          $writer.Write([uint32]0x07064b50)
          $writer.Write([uint32]0)
          $writer.Write([uint64]$footer)
          $writer.Write([uint32]1)
          $writer.Write([uint32]0x06054b50)
          $writer.Write([uint32]0)
          $writer.Write([uint32]::MaxValue)
          $writer.Write([uint32]::MaxValue)
          $writer.Write([uint32]::MaxValue)
          $writer.Write([uint16]0)
        }
      }
      finally {
        $writer.Dispose()
        $reader.Dispose()
        $stream.Dispose()
      }
    }

    $consentModule = Join-Path (Split-Path $deploy -Parent) 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1'
    Import-Module $consentModule -Prefix Fixture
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

  It 'rejects <Name> during FC1 planning and when applying a legacy exact approval' -ForEach @(
    @{ Name = 'owner-only files'; File = 0x8180; Directory = 0x41ed }
    @{ Name = 'group-only readable files'; File = 0x81a0; Directory = 0x41ed }
    @{ Name = 'untraversable directories'; File = 0x81a4; Directory = 0x41e4 }
    @{ Name = 'explicit zero Unix permissions'; File = 0x8000; Directory = 0x41ed }
    @{ Name = 'Unix creator with a zero mode word'; File = 0; Directory = 0 }
  ) {
    Set-PreparedArchiveModes -Path $zip -FileAttributes ($File -shl 16) -DirectoryAttributes (($Directory -shl 16) -bor 0x10)
    $digest = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
    $legacyPlan = New-FixtureMaesterConsentPlan -TenantId $plan.tenantId -PrincipalObjectId $plan.principalObjectId `
      -Capability $plan.capability -ManifestVersion $plan.manifestVersion -ManifestSha256 $digest `
      -Desired $plan.desired -Missing $plan.missing `
      -Details @{ resourceId = $plan.details.resourceId; packagePath = $zip; packageSha256 = $digest }

    $result = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip 2>&1
    $planningExit = $LASTEXITCODE
    $apply = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip -Approval $legacyPlan.planHash 2>&1
    $applyExit = $LASTEXITCODE
    $planningExit | Should -Be 1
    $result -join "`n" | Should -Match 'The prepared FC1 ZIP contains an entry'
    $applyExit | Should -Be 1
    $apply -join "`n" | Should -Match 'The prepared FC1 ZIP contains an entry'
    Test-Path -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG | Should -BeFalse
    @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'maester-function-approved-*').Count | Should -Be 0
    (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant() | Should -BeExactly $digest
  }

  It 'preserves approved bytes for <Name>' -ForEach @(
    @{ Name = 'readable Unix FC1'; PlanName = 'FC1'; File = (0x81a4 -shl 16); Directory = ((0x41ed -shl 16) -bor 0x10); Creator = 3; Zip64 = $false }
    @{ Name = 'DOS attributes without Unix modes'; PlanName = 'FC1'; File = 0x20; Directory = 0x10; Creator = 0; Zip64 = $false }
    @{ Name = 'DOS attributes with a ZIP64 footer'; PlanName = 'FC1'; File = 0x20; Directory = 0x10; Creator = 0; Zip64 = $true }
    @{ Name = 'the existing B1 mode path'; PlanName = 'B1'; File = (0x8180 -shl 16); Directory = ((0x41c0 -shl 16) -bor 0x10); Creator = 3; Zip64 = $false }
  ) {
    Set-PreparedArchiveModes -Path $zip -FileAttributes $File -DirectoryAttributes $Directory -Creator $Creator -Zip64:$Zip64
    $digest = (Get-FileHash -LiteralPath $zip).Hash
    $result = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip -Plan $PlanName 2>&1
    $LASTEXITCODE | Should -Be 0 -Because ($result -join "`n")
    $receipt = @($result | Where-Object { $_ -like 'FUNCTION_TEST_PLAN=*' })
    $receipt.Count | Should -Be 1
    $approval = ($receipt[0].Substring('FUNCTION_TEST_PLAN='.Length) | ConvertFrom-Json).planHash

    $apply = & pwsh -NoLogo -NoProfile -File $harnessPath -Package $zip -Plan $PlanName -Approval $approval 2>&1
    $LASTEXITCODE | Should -Be 1
    $apply -join "`n" | Should -Match 'did not confirm completion'
    @(Get-Content -LiteralPath $env:FUNCTION_TEST_UPLOAD_LOG).Count | Should -Be 1
    $retained = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'maester-function-approved-*')
    $retained.Count | Should -Be 1
    (Get-FileHash -LiteralPath (Join-Path $retained[0].FullName 'approved.zip')).Hash | Should -BeExactly $digest
    (Get-FileHash -LiteralPath $zip).Hash | Should -BeExactly $digest
  }
}
