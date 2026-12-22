Describe 'Legacy <Name> runner result boundary' -ForEach @(
  @{ Name = 'Automation'; RunnerPath = 'automation-account/scripts/Invoke-MaesterAutomationRunbook.ps1'; StrictAssessment = $true }
  @{ Name = 'Container Job'; RunnerPath = 'container-app-job/scripts/Invoke-MaesterContainerJob.ps1'; StrictAssessment = $true }
  @{ Name = 'Function App'; RunnerPath = 'function-app/src/MaesterTimerTrigger/Invoke-MaesterRun.ps1'; StrictAssessment = $true }
) {
  AfterAll {
    foreach ($name in 'RUNNER_TEST_TEMP_ROOT', 'RUNNER_TEST_MODE', 'RUNNER_TEST_STORAGE', 'RUNNER_TEST_FAIL_UPLOAD', 'RUNNER_TEST_MAIL') {
      [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
  }
  BeforeAll {
    $repoRoot = Split-Path $PSScriptRoot -Parent
    $runnerPath = Join-Path $repoRoot $RunnerPath
    $source = Get-Content -LiteralPath $runnerPath -Raw
    $start = $source.IndexOf('$maesterInvokeParameters = @{')
    $end = switch ($Name) {
      'Automation' { $source.IndexOf('Write-Output "Runbook finished', $start) }
      'Container Job' { $source.IndexOf('Write-Output "Container job finished', $start) }
      'Function App' { $source.IndexOf("`n}`ncatch {`n  `$runError", $start) }
    }
    if ($start -lt 0 -or $end -le $start) { throw 'Could not isolate the production Maester run and report block.' }
    $runBlock = $source.Substring($start, $end - $start)
    $ast = [Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$null, [ref]$null)
    $dispatchFunctions = $ast.FindAll({
      param($node)
      $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Get-MaesterMailExecutionKey','Invoke-MaesterMailOnce')
    }, $false).Extent.Text -join "`n"
    $gateSetup = "Import-Module '__GATE__' -Force"
    if ($Name -eq 'Automation') {
      $gateStart = $source.IndexOf('# BEGIN shared pure assessment health contract')
      $gateEnd = $source.IndexOf('# END shared pure assessment health contract')
      if ($gateStart -lt 0 -or $gateEnd -le $gateStart) { throw 'Production assessment contract missing.' }
      $gateSetup = $source.Substring($gateStart, $gateEnd - $gateStart)
    }
    $harness = @'
$ErrorActionPreference = 'Continue'
Import-Module Pester -RequiredVersion 6.2.0 -Force
$MailRecipient = $env:RUNNER_TEST_MAIL
$env:WEBSITE_SITE_NAME = 'func-offline-fixture'
$env:CONTAINER_APP_JOB_EXECUTION_NAME = 'job-offline-fixture'
$PSPrivateMetadata = @{JobId=@{Guid='33333333-3333-4333-8333-333333333333'}}
$Timer = @{ScheduleStatus=@{Next='2026-12-21T00:00:00Z'}}
$WebAppName = $null
$WebAppResourceGroupName = $null
__MAIL_FUNCTIONS__
function Test-MaesterMailCutover { $true } # Only the inert test fixture enables the protocol.
function Invoke-WebRequest {
  [CmdletBinding()]
  param($Method,$Uri,$Headers,$ContentType,$Body,[switch]$SkipHttpErrorCheck,$MaximumRedirection,$MaximumRetryCount,$TimeoutSec,$ConnectionTimeoutSeconds,$OperationTimeoutSeconds)
  if ($Method -eq 'Head') { return @{ StatusCode=200; Headers=@{} } }
  if ($Method -ne 'Put' -or $Headers['If-None-Match'] -ne '*') { throw 'Unexpected fixture transport' }
  @{ StatusCode=201; Headers=@{} }
}
function Get-MgContext { @{ Environment = 'Global' } }
function Send-MtMail {
  [CmdletBinding()]
  param($MaesterResults,$Recipient,$UserId,$TestResultsUri,$Subject,[switch]$CreateBodyOnly)
  if (-not $CreateBodyOnly) { throw 'Inline mail forbidden' }
  @{ recipient = $Recipient; resultsUri = $TestResultsUri; saveToSentItems = 'false' }
}
function Invoke-MaesterMailChild {
  param($Executable,$UserId,$Token,$Body)
  $rendered = $Body | ConvertFrom-Json
  $recipient = $rendered.recipient
  $testResultsUri = $rendered.resultsUri
  $latest = Test-Path (Join-Path $tempRoot 'latest-attempted')
  Add-Content (Join-Path $tempRoot 'mail-attempted') "$Recipient/$UserId/$TestResultsUri/$latest"
}
function Write-ValidationReceipt { param($Status) }
$strictAssessment = __STRICT__
if ($strictAssessment) {
__GATE_SETUP__
. '__FIXTURE__'
}
$tempRoot = $env:RUNNER_TEST_TEMP_ROOT
$testsPath = Join-Path $tempRoot 'tests'
$maesterModule = @{ ModuleBase = $tempRoot }
$junitPath = Join-Path $tempRoot 'pester-junit.xml'
$outputHtmlPath = Join-Path $tempRoot 'assessment.html'
$StorageAccountName = $env:RUNNER_TEST_STORAGE
$ExportContainer = 'archive'
$DashboardContainer = 'latest'
function Write-Step { param([string] $Message) }
function Invoke-Maester {
  [CmdletBinding()]
  param($Path,$OutputFolder,$OutputFolderFileName,$PassThru,$NonInteractive,$DisableTelemetry,$SkipVersionCheck,
    $PesterConfiguration,$MailRecipient,$MailUserId,$MailTestResultsUri)
  if ($env:RUNNER_TEST_MODE -eq 'throw') { throw 'simulated execution failure' }
  if ($env:RUNNER_TEST_MODE -eq 'emitted-error') { Write-Error 'simulated emitted error' }
  if ($env:RUNNER_TEST_MODE -eq 'emergency-lookup-denied') {
    Write-Verbose 'MT.1024: could not resolve emergency access accounts, evaluating recommendation without break-glass exclusion. synthetic-private-diagnostic'
  }
  if ($env:RUNNER_TEST_MODE -eq 'handled-error') {
    Write-Verbose 'unrelated-private-verbose-fixture'
    try { Write-Error 'simulated internally handled error' -ErrorAction Stop } catch {}
  }
  if ($env:RUNNER_TEST_MODE -in @('result','invalid-counts','emitted-error','handled-error','emergency-lookup-denied','engine-missing','required-skipped')) {
    $name = if ($strictAssessment) { 'assessment.html' } else { 'report.html' }
    Set-Content -LiteralPath (Join-Path $tempRoot $name) -Value '<html>security finding</html>'
    if ($strictAssessment) {
      $result = New-TestAssessmentResult $testsPath
      if ($env:RUNNER_TEST_MODE -eq 'required-skipped') {
        foreach ($entry in $result.Tests | Where-Object Id -In 'MT.1068','MT.1069') {
          $entry.Result = 'Skipped'
          $entry.ErrorRecord = @()
        }
        $result.PassedCount = 0
        $result.FailedCount = 0
        $result.SkippedCount = 3
        Set-Content $junitPath '<testsuites tests="5" errors="0" failures="0" disabled="5" />'
      }
      elseif ($env:RUNNER_TEST_MODE -ne 'engine-missing') {
        Set-Content $junitPath '<testsuites tests="5" errors="0" failures="1" disabled="3" />'
      }
      if ($env:RUNNER_TEST_MODE -eq 'invalid-counts') { $result.TotalCount = 999 }
      $result | Add-Member OutputFiles ([pscustomobject]@{ OutputHtmlFile = (Join-Path $tempRoot 'assessment.html') })
      if ($MailRecipient) {
        Send-MtMail -MaesterResults $result -Recipient $MailRecipient -UserId $MailUserId -TestResultsUri $MailTestResultsUri
      }
      return $result
    }
  }
}
function Get-PlainToken { 'test-token' }
function Compress-GzipFile { param($InputPath, $OutputPath) }
function Set-BlobContent {
  param($AccountName, $Container, $BlobName, $SourcePath, $StorageToken, $ContentType, $AccessTier, $ContentEncoding)
  if ($Container -eq 'archive') {
    Set-Content -LiteralPath (Join-Path $tempRoot 'archive-attempted') -Value 'yes'
  }
  if ($BlobName -eq 'latest.html') {
    Set-Content -LiteralPath (Join-Path $tempRoot 'latest-attempted') -Value 'yes'
    if ($env:RUNNER_TEST_FAIL_UPLOAD -eq '1') { throw 'simulated upload failure' }
  }
}
'@.Replace('__MAIL_FUNCTIONS__', $dispatchFunctions).Replace('__GATE_SETUP__', $gateSetup).Replace('__STRICT__', ('$' + $StrictAssessment.ToString().ToLowerInvariant())).Replace('__GATE__', (Join-Path $repoRoot 'function-app/src/Maester.AssessmentEvidence.psm1').Replace("'", "''")).Replace('__FIXTURE__', (Join-Path $repoRoot 'function-app/tests/fixtures/AssessmentEvidence.ps1').Replace("'", "''")) + "`n" + $runBlock + "`nWrite-Output 'RUNNER_SUCCESS'`n"
    $harnessPath = Join-Path $TestDrive 'runner-harness.ps1'
    Set-Content -LiteralPath $harnessPath -Value $harness
  }

  It 'exits nonzero and never creates success HTML when Invoke-Maester throws' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'throw'
    $env:RUNNER_TEST_MODE = 'throw'
    $env:RUNNER_TEST_STORAGE = ''
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 1
    @($output) -join "`n" | Should -Not -Match 'RUNNER_SUCCESS|Maester Run Completed'
    @(Get-ChildItem -LiteralPath $env:RUNNER_TEST_TEMP_ROOT -Filter '*.html').Count | Should -Be 0
  }

  It 'rejects malformed structured results before publishing an existing HTML report' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'invalid-counts'
    $env:RUNNER_TEST_MODE = 'invalid-counts'
    $env:RUNNER_TEST_STORAGE = 'fixture'
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 1
    @($output) -join "`n" | Should -Match 'countMismatch'
    @($output) -join "`n" | Should -Not -Match 'RUNNER_SUCCESS'
    Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'assessment.html') | Should -BeTrue
    Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'latest-attempted') | Should -BeFalse
  }
  It 'exits nonzero when Maester produces no report' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'missing'
    $env:RUNNER_TEST_MODE = 'missing'
    $env:RUNNER_TEST_STORAGE = ''
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 1
    @($output) -join "`n" | Should -Not -Match 'RUNNER_SUCCESS|Maester Run Completed'
    @(Get-ChildItem -LiteralPath $env:RUNNER_TEST_TEMP_ROOT -Filter '*.html').Count | Should -Be 0
  }

  It 'preserves genuine test findings as a successful runner result' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'finding'
    $env:RUNNER_TEST_MODE = 'result'
    $env:RUNNER_TEST_STORAGE = ''
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 0
    @($output) -join "`n" | Should -Match 'RUNNER_SUCCESS'
    Get-Content -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT $(if ($StrictAssessment) { 'assessment.html' } else { 'report.html' })) -Raw | Should -Match 'security finding'
  }

  It 'rejects an emitted error with valid evidence before either upload' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'emitted-error'
    $env:RUNNER_TEST_MODE = 'emitted-error'
    $env:RUNNER_TEST_STORAGE = 'fixture'
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $exitCode = $LASTEXITCODE
    Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'assessment.html') | Should -BeTrue
    Get-ChildItem -LiteralPath $env:RUNNER_TEST_TEMP_ROOT -Name -Filter '*-attempted' | Should -BeNullOrEmpty
    $exitCode | Should -Be 1
    @($output) -join "`n" | Should -Match 'assessment.invocationErrors'
  }

  It 'uploads both reports for a genuine finding with an internally handled error' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'handled-error'
    $env:RUNNER_TEST_MODE = 'handled-error'
    $env:RUNNER_TEST_STORAGE = 'fixture'
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 0
    @($output) -join "`n" | Should -Match 'RUNNER_SUCCESS'
    @($output) -join "`n" | Should -Not -Match 'unrelated-private-verbose-fixture'
    Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'archive-attempted') | Should -BeTrue
    Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'latest-attempted') | Should -BeTrue
  }

  It 'does not claim, send, or publish for <mode> with mail configured' -ForEach @(
    @{mode='emitted-error'}, @{mode='emergency-lookup-denied'}, @{mode='invalid-counts'}, @{mode='engine-missing'}, @{mode='required-skipped'}
  ) {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive "mail-$mode"
    $env:RUNNER_TEST_MODE = $mode
    $env:RUNNER_TEST_STORAGE = 'fixture'
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    $env:RUNNER_TEST_MAIL = 'recipient@example.invalid'
    try {
      New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
      $output = & pwsh -NoProfile -File $harnessPath 2>&1
      $LASTEXITCODE | Should -Be 1 -Because ($output -join "`n")
      @(Get-ChildItem $env:RUNNER_TEST_TEMP_ROOT -Filter '*-attempted').Count | Should -Be 0
      if ($mode -ceq 'emergency-lookup-denied') {
        Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'assessment.html') | Should -BeTrue
        ($output -join "`n") | Should -Match 'assessment.emergencyAccountLookupUnverified'
        ($output -join "`n") | Should -Not -Match 'synthetic-private-diagnostic|RUNNER_SUCCESS'
      }
    } finally { $env:RUNNER_TEST_MAIL = $null }
  }

  It 'sends once with the configured sender and recipient after a healthy policy report' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'mail-healthy'
    $env:RUNNER_TEST_MODE = 'result'
    $env:RUNNER_TEST_STORAGE = 'fixture'
    $env:RUNNER_TEST_FAIL_UPLOAD = '0'
    $env:RUNNER_TEST_MAIL = 'recipient@example.invalid'
    try {
      New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
      $output = & pwsh -NoProfile -File $harnessPath 2>&1
      $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
      @(Get-Content (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'mail-attempted')) |
        Should -Be @('recipient@example.invalid/recipient@example.invalid//True')
      ($output -join "`n") | Should -Match 'Mail dispatch: UpstreamUnverified'
    } finally { $env:RUNNER_TEST_MAIL = $null }
  }

  It 'exits nonzero when publishing the latest report fails' {
    $env:RUNNER_TEST_TEMP_ROOT = Join-Path $TestDrive 'upload'
    $env:RUNNER_TEST_MODE = 'result'
    $env:RUNNER_TEST_STORAGE = 'test-account'
    $env:RUNNER_TEST_FAIL_UPLOAD = '1'
    New-Item -ItemType Directory -Path $env:RUNNER_TEST_TEMP_ROOT | Out-Null
    $output = & pwsh -NoProfile -File $harnessPath 2>&1
    $LASTEXITCODE | Should -Be 1
    (Test-Path -LiteralPath (Join-Path $env:RUNNER_TEST_TEMP_ROOT 'latest-attempted')) | Should -BeTrue
    @($output) -join "`n" | Should -Not -Match 'RUNNER_SUCCESS'
  }
}
