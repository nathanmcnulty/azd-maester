Describe 'Retained Azure DevOps predown entrypoint' {
  BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $scripts = Join-Path $TestDrive 'catalog/scripts'
    $vendor = Join-Path $scripts 'vendor/Azd.MaesterHooks'
    $null = New-Item -ItemType Directory -Path $vendor -Force
    Copy-Item "$root/scripts/Run-AzdPreDown.ps1" $scripts
    foreach ($file in Get-ChildItem "$root/scripts/vendor/Azd.MaesterHooks/*PreDownCleanup.psm1") {
      Copy-Item -LiteralPath $file.FullName -Destination $vendor
      @'
function az { $global:LASTEXITCODE = 0; 'offline-only' }
function Invoke-RestMethod {
  param($Method,$Uri,$Headers,$MaximumRedirection,[switch]$SkipHttpErrorCheck,$StatusCodeVariable,$ErrorAction,$ContentType,$Body)
  $s = $global:AdoPreDownFixture
  $status = 200
  if ($Uri -like '*/_apis/projects/project?*') {
    $body = @{ id = $s.Values.AZDO_PROJECT_ID; name = 'project' }
  } elseif ($Uri -like '*/build/definitions/9?*') {
    if ($Method -eq 'DELETE') {
      $s.DeleteCalls.Add($Uri)
      if ($s.Interrupt) { throw 'Synthetic missing acknowledgement.' }
      $s.Deleted = $true
      if ($s.FailAcknowledgementWrite) {
        [IO.File]::SetUnixFileMode($s.EnvironmentDirectory, [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserExecute)
      }
      $status = 204
    } elseif ($s.Deleted) { $status = 404 }
    else { $body = $s.Definition }
  } else { throw "Unexpected offline cleanup request $Method $Uri." }
  Set-Variable -Name $StatusCodeVariable -Scope 1 -Value $status
  if ($status -eq 200) { return ($body | ConvertTo-Json -Depth 10 | ConvertFrom-Json) }
}
'@ | Add-Content -LiteralPath (Join-Path $vendor $file.Name)
    }
    @'
function Get-AzdEnvironmentValues { $global:AdoPreDownFixture.Values }
function Get-AzdEnvironmentValue { param($Values,$Name) $Values[$Name] }
function ConvertFrom-JsonArrayOrEmpty { @() }
'@ | Set-Content "$vendor/Maester-Helpers.psm1"
    $entry = Join-Path $scripts 'Run-AzdPreDown.ps1'
  }

  BeforeEach {
    $project = '11111111-1111-4111-8111-111111111111'
    $repo = '22222222-2222-4222-8222-222222222222'
    $working = Join-Path $TestDrive ([guid]::NewGuid().ToString())
    $null = New-Item -ItemType Directory -Path (Join-Path $working '.azure/fixture') -Force
    $global:AdoPreDownFixture = @{
      DeleteCalls = [Collections.Generic.List[string]]::new(); Deleted = $false; Interrupt = $false
      FailAcknowledgementWrite = $false
      EnvironmentDirectory = Join-Path $working '.azure/fixture'
      Values = @{
        AZURE_ENV_NAME='fixture'; AZURE_SUBSCRIPTION_ID='33333333-3333-4333-8333-333333333333'
        AZDO_ORGANIZATION='org'; AZDO_PROJECT='project'; AZDO_PROJECT_ID=$project
        AZDO_PIPELINE_ID='9'; AZDO_PIPELINE_NAME='retained-definition'; AZDO_PIPELINE_REPOSITORY_ID=$repo
        AZDO_PIPELINE_YAML_PATH='/azure-pipelines.yml'; AZDO_PIPELINE_BRANCH='refs/heads/main'
        AZDO_PIPELINE_REVISION='7'; AZDO_REPOSITORY='repo'; AZDO_REPOSITORY_ID=$repo
      }
      Definition = @{ id=9; revision=7; project=@{id=$project}; process=@{yamlFilename='azure-pipelines.yml'};
        repository=@{id=$repo;defaultBranch='refs/heads/main'} }
    }
    Push-Location -LiteralPath $working
  }

  AfterEach { Pop-Location }
  AfterAll {
    Get-Module -All | Where-Object { $_.Path -and $_.Path.StartsWith("$scripts$([IO.Path]::DirectorySeparatorChar)", [StringComparison]::Ordinal) } | Remove-Module -Force
    Remove-Variable AdoPreDownFixture -Scope Global -ErrorAction SilentlyContinue
  }

  It 'preserves a legacy or adopted pipeline when the environment has no creation receipt' {
    & $entry
    $global:AdoPreDownFixture.DeleteCalls.Count | Should -Be 0
  }

  It 'preserves a definition when the saved revision has changed' {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    $s.Definition.revision++
    { & $entry } | Should -Throw '*no longer matches*'
    $s.DeleteCalls.Count | Should -Be 0
  }

  It 'preserves an adopted definition when the creation marker is not ordinal true' {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = "tr$([char]0xAD)ue"
    & $entry
    $s.DeleteCalls.Count | Should -Be 0
  }

  It 'rejects ordinal <Field> drift before changing the provider' -ForEach @(
    @{ Field = 'branch casing'; Kind = 'branch'; Value = 'refs/heads/Main' }
    @{ Field = 'branch with soft hyphen'; Kind = 'branch'; Value = "refs/heads/ma$([char]0xAD)in" }
    @{ Field = 'YAML with soft hyphen'; Kind = 'yaml'; Value = "azure-pipe$([char]0xAD)lines.yml" }
    @{ Field = 'repository ID with soft hyphen'; Kind = 'repository'; Value = "22222222$([char]0xAD)-2222-4222-8222-222222222222" }
  ) {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    switch ($Kind) {
      branch { $s.Definition.repository.defaultBranch = $Value }
      yaml { $s.Definition.process.yamlFilename = $Value }
      repository { $s.Definition.repository.id = $Value }
    }
    { & $entry } | Should -Throw '*no longer matches*'
    $s.DeleteCalls.Count | Should -Be 0
    Test-Path -LiteralPath '.azure/fixture/maester-ado-pipeline-9.delete' | Should -BeFalse
  }

  It 'rejects initial 404 without writing a deletion receipt or issuing a DELETE' {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    $s.Deleted = $true
    { & $entry } | Should -Throw '*GET HTTP 404*'
    $s.DeleteCalls.Count | Should -Be 0
    Test-Path -LiteralPath '.azure/fixture/maester-ado-pipeline-9.delete' | Should -BeFalse
  }

  It 'preserves pending intent when the acknowledged receipt cannot be written' -Skip:(-not $IsLinux) {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    $s.FailAcknowledgementWrite = $true
    $mode = [IO.File]::GetUnixFileMode($s.EnvironmentDirectory)
    try {
      { & $entry } | Should -Throw
    }
    finally {
      [IO.File]::SetUnixFileMode($s.EnvironmentDirectory, $mode)
    }
    Get-Content -LiteralPath '.azure/fixture/maester-ado-pipeline-9.delete' | Should -Match ':pending$'
    { & $entry } | Should -Throw '*without a durable acknowledgement*'
    $s.DeleteCalls.Count | Should -Be 1
  }

  It 'deletes the exact owned definition once and verifies the acknowledged restart' {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    & $entry
    $fixturePath = Join-Path $working 'restarted-provider.json'
    $workerPath = Join-Path $working 'restart-predown.ps1'
    @{ Values=$s.Values; Definition=$s.Definition; Deleted=$true; Interrupt=$false; FailAcknowledgementWrite=$false } |
      ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $fixturePath
    @'
param([string]$Entry, [string]$Fixture, [string]$WorkingDirectory)
$ErrorActionPreference = 'Stop'
$global:AdoPreDownFixture = Get-Content -LiteralPath $Fixture -Raw | ConvertFrom-Json -AsHashtable
$global:AdoPreDownFixture.DeleteCalls = [Collections.Generic.List[string]]::new()
Set-Location -LiteralPath $WorkingDirectory
& $Entry
if ($global:AdoPreDownFixture.DeleteCalls.Count -ne 0) { throw 'The restarted process repeated the DELETE.' }
Write-Output 'verified-restart'
'@ | Set-Content -LiteralPath $workerPath
    $restart = & ([Environment]::ProcessPath) -NoProfile -File $workerPath -Entry $entry -Fixture $fixturePath -WorkingDirectory $working
    $LASTEXITCODE | Should -Be 0
    $restart | Should -Contain 'verified-restart'
    $s.DeleteCalls.Count | Should -Be 1
    $s.DeleteCalls[0] | Should -BeExactly "https://dev.azure.com/org/$($s.Values.AZDO_PROJECT_ID)/_apis/build/definitions/9?api-version=7.1"
    Get-Content -LiteralPath '.azure/fixture/maester-ado-pipeline-9.delete' | Should -Match ':acknowledged:204$'
  }

  It 'does not retry a deletion without a durable provider acknowledgement' {
    $s = $global:AdoPreDownFixture
    $s.Values.AZDO_PIPELINE_CREATED = 'true'
    $s.Interrupt = $true
    { & $entry } | Should -Throw '*missing acknowledgement*'
    $s.Deleted = $true
    { & $entry } | Should -Throw '*without a durable acknowledgement*'
    $s.DeleteCalls.Count | Should -Be 1
  }
}
