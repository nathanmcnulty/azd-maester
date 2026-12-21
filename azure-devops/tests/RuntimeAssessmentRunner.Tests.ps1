BeforeAll {
  Remove-Module Maester.AssessmentEvidence -Force -ErrorAction SilentlyContinue
  $repo = Split-Path $PSScriptRoot -Parent
  $importModuleCommand = Get-Command Import-Module -CommandType Cmdlet
  . (Join-Path $PSScriptRoot 'fixtures/RuntimeAssessmentEvidence.ps1')
  $staged = Join-Path $TestDrive 'staged'
  $stagedScripts = Join-Path $staged 'scripts'
  $null = New-Item -ItemType Directory $stagedScripts -Force
  foreach ($name in 'Invoke-MaesterAzureDevOpsRun.ps1','Maester.AssessmentEvidence.psm1') { Copy-Item (Join-Path $repo "scripts/$name") $stagedScripts }
  # Stub only the child process boundary in the copied production entrypoint.
  $stagedRunner = Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1'
  $entrypoint = Get-Content -LiteralPath $stagedRunner -Raw
  $ast = [Management.Automation.Language.Parser]::ParseInput($entrypoint, [ref]$null, [ref]$null)
  $child = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-MaesterMailChild'
  }, $false)
  if (-not $child) { throw 'Mail child boundary missing in staged runner.' }
  $entrypoint = $entrypoint.Replace($child.Extent.Text, @'
function Invoke-MaesterMailChild {
  param($Executable,$UserId,$Token,$Body)
  $global:RuntimeAssessmentHarness.Mail++
  if ($global:RuntimeAssessmentHarness.Mode -ceq 'mail-response-lost') { throw 'Synthetic lost send response.' }
}
'@)
  $cutover = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Test-MaesterMailCutover'
  }, $false)
  if (-not $cutover) { throw 'Mail cutover hold missing in staged runner.' }
  $entrypoint = $entrypoint.Replace($cutover.Extent.Text, 'function Test-MaesterMailCutover { $true }')
  Set-Content -LiteralPath $stagedRunner -Value $entrypoint -NoNewline
  Copy-Item (Join-Path $repo 'runtime-packages.lock.json') $staged
  Set-Content (Join-Path $stagedScripts 'Install-LockedModules.ps1') 'param($LockPath,$DestinationRoot); $global:RuntimeAssessmentHarness.Installs++'
  $fixtureModuleBase = Join-Path $TestDrive 'Maester'
  $null = New-Item -ItemType Directory (Join-Path $fixtureModuleBase 'maester-tests/Maester/Entra') -Force
  Set-Content (Join-Path $fixtureModuleBase 'maester-tests/fixture.Tests.ps1') '# offline fixture, never executed'
  $fixtureVersions = @{}
  (Get-Content (Join-Path $staged 'runtime-packages.lock.json') -Raw | ConvertFrom-Json).packages | ForEach-Object { $fixtureVersions[$_.name]=$_.version }
  $envNames = @('idToken','servicePrincipalId','tenantId','AGENT_TEMPDIRECTORY','PSModulePath','BUILD_BUILDID','SYSTEM_TEAMPROJECTID','MAESTER_FOLDER_DRIFT','TF_BUILD')
  $savedEnv = @{}
  foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }
  $savedFunctions = @{}
  foreach ($name in 'az','Connect-AzAccount','Get-AzContext','Get-AzAccessToken','Connect-MgGraph','Get-MgContext','Invoke-Maester','New-AzStorageContext','Set-AzStorageBlobContent','Send-MtMail') {
    $savedFunctions[$name] = (Get-Command $name -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
  }
  function global:az { $global:LASTEXITCODE = 0; 'offline-subscription' }
  function global:Connect-AzAccount { param([switch]$ServicePrincipal,$ApplicationId,$Tenant,$FederatedToken,$Subscription) throw 'Unmocked authentication forbidden' }
  function global:Get-AzContext { throw 'Unmocked Azure forbidden' }
  function global:Get-AzAccessToken { param($ResourceUrl,$TenantId,[switch]$AsSecureString) throw 'Unmocked token forbidden' }
  function global:Connect-MgGraph { param($AccessToken,[switch]$NoWelcome) throw 'Unmocked Graph authentication forbidden' }
  function global:Get-MgContext { throw 'Unmocked Graph forbidden' }
  function global:Invoke-Maester { [CmdletBinding()] param($Path,$OutputFolder,$PesterConfiguration,[switch]$NonInteractive,[switch]$PassThru,$OutputFolderFileName,[switch]$DisableTelemetry,[switch]$SkipVersionCheck) throw 'Unmocked assessment forbidden' }
  function global:New-AzStorageContext { param($StorageAccountName,[switch]$UseConnectedAccount) throw 'Unmocked storage forbidden' }
  function global:Set-AzStorageBlobContent { param($File,$Container,$Blob,$Context,[switch]$Force) throw 'Unmocked upload forbidden' }
  function global:Send-MtMail { [CmdletBinding()] param($MaesterResults,$Recipient,$UserId,$Subject,[switch]$CreateBodyOnly) throw 'Unmocked mail forbidden' }
}
Describe 'Complete Azure DevOps runner assessment boundary (offline)' {
  BeforeEach {
    $global:RuntimeAssessmentHarness = @{ Mode='good'; Installs=0; Uploads=0; Mail=0; Claims=0; Auth=0; Scopes=@('Directory.Read.All') }
    $working = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory $working
    Push-Location $working
    $env:idToken='offline-federated-token'; $env:servicePrincipalId='offline-client'; $env:tenantId='offline-tenant'
    $env:AGENT_TEMPDIRECTORY=$working; $env:BUILD_BUILDID='12345'; $env:SYSTEM_TEAMPROJECTID='11111111-1111-4111-8111-111111111111'; $env:MAESTER_FOLDER_DRIFT='unapproved-inherited-folder'
    $run = @{ TenantId='offline-tenant'; SubscriptionId='offline-subscription'; ClientId='offline-client'; StorageAccountName='offlinestorage' }
    Mock Import-Module {
      if ([string]$Name -ne (Join-Path $stagedScripts 'Maester.AssessmentEvidence.psm1')) { throw 'Unexpected module import' }
      & $importModuleCommand -Name $Name -Force -Global -ErrorAction Stop
    }
    Mock Import-Module {} -ParameterFilter { $Name -in @('PackageManagement','PowerShellGet','Az.Accounts','Az.Storage','Microsoft.Graph.Authentication','Pester','Maester') }
    Mock Get-Module { [pscustomobject]@{ Name=$Name; Version=[version]$fixtureVersions[([string]$Name[0])]; Path=(Join-Path $fixtureModuleBase 'Maester.psd1') } }
    Mock Connect-AzAccount { $global:RuntimeAssessmentHarness.Auth++ }
    Mock Get-AzContext { $null }
    Mock Get-AzAccessToken { [pscustomobject]@{Token=(ConvertTo-SecureString 'offline-token' -AsPlainText -Force)} }
    Mock Connect-MgGraph { $global:RuntimeAssessmentHarness.Auth++ }
    Mock Get-MgContext { [pscustomobject]@{Scopes=$global:RuntimeAssessmentHarness.Scopes; Environment='Global'} }
    Mock New-AzStorageContext { 'offline-context' }
    Mock Set-AzStorageBlobContent {
      $global:RuntimeAssessmentHarness.Uploads++
      if ($Container -eq 'latest') { $global:RuntimeAssessmentHarness.LatestBytes = [IO.File]::ReadAllText($File) }
      if ($global:RuntimeAssessmentHarness.Mode -eq 'publication-error') { throw 'offline publication error' }
    }
    Mock Invoke-WebRequest {
      if ($Method -eq 'Head') {
        $Uri.AbsoluteUri | Should -BeExactly 'https://offlinestorage.blob.core.windows.net/latest?restype=container'
        return @{StatusCode=200;Headers=@{}}
      }
      $Uri.AbsolutePath | Should -Match '^/latest/maester-mail-dispatch/azure-devops/'
      $Headers['If-None-Match'] | Should -BeExactly '*'
      $Headers.Authorization | Should -BeExactly 'Bearer offline-token'
      $global:RuntimeAssessmentHarness.Claims++
      @{StatusCode=201;Headers=@{}}
    }
    Mock Send-MtMail {
      $CreateBodyOnly | Should -BeTrue
      $Subject | Should -BeExactly 'Maester Test Results'
      @{ saveToSentItems = 'false' }
    }
    Mock Invoke-Maester {
      $PassThru | Should -BeTrue
      $DisableTelemetry | Should -BeTrue
      $SkipVersionCheck | Should -BeTrue
      $NonInteractive | Should -BeTrue
      $PesterConfiguration.TestResult.OutputFormat.Value | Should -Be 'JUnitXml'
      $PesterConfiguration.Run.ExcludePath.Value | Should -HaveCount 1
      $env:MAESTER_FOLDER_DRIFT | Should -BeNullOrEmpty
      $global:RuntimeAssessmentHarness.OutputFolder = $OutputFolder
      $report = Join-Path $OutputFolder 'assessment.html'
      $r = New-TestAssessmentResult $Path
      $r | Add-Member OutputFiles ([pscustomobject]@{OutputHtmlFile=$report})
      switch ($global:RuntimeAssessmentHarness.Mode) {
        'emitted-authorization-error' {
          Write-Error -Message 'Synthetic entitlement management request forbidden' -ErrorId Authorization_RequestDenied -ErrorAction Continue
        }
        'emergency-account-lookup-failed' {
          Write-Verbose 'MT.1024: could not resolve emergency access accounts, evaluating recommendation without break-glass exclusion. synthetic-private-lookup-detail'
        }
        'unrelated-diagnostic' { Write-Verbose 'Synthetic unrelated Graph diagnostic' }
        'handled-error' {
          try { Write-Error 'Synthetic internally handled test control flow' -ErrorAction Stop } catch {}
        }
        'maester-error' { $r.Tests[0].Result='Error'; $r.PassedCount=0; $r.ErrorCount=1 }
        'permission-error' { $r.Tests[1].ErrorRecord=@([pscustomobject]@{FullyQualifiedErrorId='Authorization_RequestDenied'}) }
        'core-skipped' { $r.Tests[0].Result='Skipped'; $r.PassedCount=0; $r.SkippedCount=2 }
        'duplicate-output' { $r }
      }
      if ($global:RuntimeAssessmentHarness.Mode -ne 'no-report') { Set-Content $report '<html>private fixture</html>' }
      $errors = if ($global:RuntimeAssessmentHarness.Mode -eq 'engine-error') {1} else {0}
      $disabled = if ($global:RuntimeAssessmentHarness.Mode -eq 'core-skipped') {4} else {3}
      if ($global:RuntimeAssessmentHarness.Mode -eq 'late-stale-junit') {
        $rawXml = '<testsuites tests="5" errors="0" failures="1" disabled="3" />'
        Set-Content (Join-Path $working 'test-results/test-results.xml') $rawXml
      } elseif ($global:RuntimeAssessmentHarness.Mode -ne 'no-witness') {
        Set-Content $PesterConfiguration.TestResult.OutputPath.Value "<testsuites tests=`"5`" errors=`"$errors`" failures=`"1`" disabled=`"$disabled`" />"
      }
      $r
    }
  }
  AfterEach {
    Pop-Location
    foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name,$savedEnv[$name]) }
  }
  AfterAll {
    foreach ($name in $savedFunctions.Keys) {
      Remove-Item "function:$name" -ErrorAction SilentlyContinue
      if ($savedFunctions[$name]) { Set-Item "function:global:$name" $savedFunctions[$name] }
    }
    Remove-Module Maester.AssessmentEvidence -Force -ErrorAction SilentlyContinue
    Remove-Variable RuntimeAssessmentHarness -Scope Global
  }
  It 'writes source-bound sanitized evidence after healthy policy findings and federation' {
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run
    $r = Get-Content (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') -Raw | ConvertFrom-Json
    $r.Kind | Should -Be 'MaesterAzureDevOpsAssessment'
    $r.BuildId | Should -Be '12345'
    $r.Runtime.Modules.Maester | Should -Be '2.3.0'
    $r.Source.RunnerSha256 | Should -Be ((Get-FileHash (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1')).Hash.ToLowerInvariant())
    $r.Assessment.Counts.FailedCount | Should -Be 1
    $r.Assessment.Counts.NotRunCount | Should -Be 2
    $r.Permissions.DeclaredReadRoleCount | Should -Be 27
    $r.Publication.Mail | Should -Be 'Disabled'
    $r.Publication.Latest | Should -Be 'Published'
    ($r | ConvertTo-Json -Depth 10) | Should -Not -Match 'offline-token|offline-tenant|private fixture'
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 2
    $global:RuntimeAssessmentHarness.Auth | Should -Be 2
    $env:MAESTER_FOLDER_DRIFT | Should -Be 'unapproved-inherited-folder'
    Should -Invoke Connect-AzAccount -Times 1 -Exactly -ParameterFilter { $FederatedToken -eq 'offline-federated-token' -and $ApplicationId -eq 'offline-client' }
  }
  It 'keeps Minimal8 visible without removing any tests' {
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -PermissionProfile Minimal
    $r = Get-Content (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') -Raw | ConvertFrom-Json
    $r.Permissions.DeclaredReadRoleCount | Should -Be 8
    $r.Assessment.Counts.TotalCount | Should -Be 5
  }
  It 'rejects <_> before any publication, mail or successful receipt' -ForEach @('maester-error','permission-error','engine-error','core-skipped','no-report','duplicate-output','no-witness') {
    $global:RuntimeAssessmentHarness.Mode=$_
    $global:RuntimeAssessmentHarness.LatestBytes = 'previous private report'
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -IncludeMailSend true -MailRecipient 'recipient@example.invalid' -FailOnTestFailures false } | Should -Throw '*assessment.*'
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 0
    $global:RuntimeAssessmentHarness.LatestBytes | Should -BeExactly 'previous private report'
    $global:RuntimeAssessmentHarness.Claims | Should -Be 0
    $global:RuntimeAssessmentHarness.Mail | Should -Be 0
    Test-Path (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') | Should -BeFalse
    $env:MAESTER_FOLDER_DRIFT | Should -Be 'unapproved-inherited-folder'
  }
  It 'preserves the last-good report when Maester emits an authorization error alongside valid evidence' {
    $global:RuntimeAssessmentHarness.Mode = 'emitted-authorization-error'
    $global:RuntimeAssessmentHarness.LatestBytes = 'previous private report'
    $caught = $null
    try { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run 2>$null | Out-Null }
    catch { $caught = $_ }
    $global:RuntimeAssessmentHarness.LatestBytes | Should -BeExactly 'previous private report'
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 0
    $caught.Exception.Message | Should -BeExactly 'assessment.invocationErrors'
    Test-Path (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') | Should -BeFalse
  }

  It 'preserves last-good publication when locked MT.1024 catches an emergency-account lookup failure' {
    $global:RuntimeAssessmentHarness.Mode = 'emergency-account-lookup-failed'
    $global:RuntimeAssessmentHarness.LatestBytes = 'previous private report'
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    $env:TF_BUILD = 'True'
    $caught = $null
    $lines = @(try {
      & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -IncludeMailSend true -MailRecipient 'recipient@example.invalid' 4>&1 6>&1
    } catch { $caught = $_ })
    $caught.Exception.Message | Should -BeExactly 'assessment.emergencyAccountLookupUnverified'
    $global:RuntimeAssessmentHarness.LatestBytes | Should -BeExactly 'previous private report'
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 0
    $global:RuntimeAssessmentHarness.Mail | Should -Be 0
    Test-Path (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') | Should -BeFalse
    ($lines -join "`n") | Should -Not -Match 'variable=AssessmentReady|synthetic-private-lookup-detail'
  }

  It 'accepts genuine policy findings with unrelated verbose diagnostics' {
    $global:RuntimeAssessmentHarness.Mode = 'unrelated-diagnostic'
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 2
    $r = Get-Content (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') -Raw | ConvertFrom-Json
    $r.Assessment.Counts.FailedCount | Should -Be 1
  }

  It 'publishes genuine policy findings when test control flow handles an internal error' {
    $global:RuntimeAssessmentHarness.Mode = 'handled-error'
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 2
    $r = Get-Content (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') -Raw | ConvertFrom-Json
    $r.Assessment.Counts.FailedCount | Should -Be 1
  }

  It 'rejects workspace XML written by another request after this request starts' {
    $global:RuntimeAssessmentHarness.Mode='late-stale-junit'
    $global:RuntimeAssessmentHarness.LatestBytes='previous private report'
    $env:TF_BUILD='True'
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    $caught = $null
    $lines = @(try { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -IncludeMailSend true -MailRecipient 'recipient@example.invalid' 6>&1 } catch { $caught = $_ })
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 0
    $global:RuntimeAssessmentHarness.Claims | Should -Be 0
    $global:RuntimeAssessmentHarness.Mail | Should -Be 0
    $global:RuntimeAssessmentHarness.LatestBytes | Should -BeExactly 'previous private report'
    $caught.Exception.Message | Should -BeExactly 'assessment.junitInvalid'
    ($lines -join "`n") | Should -Not -Match 'variable=AssessmentReady'
  }

  It 'rejects missing request-local HTML while preserving a previous workspace report' {
    $null = New-Item -ItemType Directory (Join-Path $working 'test-results')
    Set-Content (Join-Path $working 'test-results/assessment.html') 'old report'
    $global:RuntimeAssessmentHarness.Mode='no-report'
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run } | Should -Throw '*reportMissing*'
    $global:RuntimeAssessmentHarness.Uploads | Should -Be 0
  }
  It 'uses distinct evidence directories for requests sharing a workspace' {
    $env:TF_BUILD='True'
    $first = @(& (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run 6>&1)
    $firstPath = $global:RuntimeAssessmentHarness.OutputFolder
    $firstReceipt = Join-Path $firstPath 'assessment-evidence.json'
    $hash = (Get-FileHash $firstReceipt).Hash
    $second = @(& (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run 6>&1)
    $secondPath = $global:RuntimeAssessmentHarness.OutputFolder
    $secondPath | Should -Not -Be $firstPath
    foreach ($pair in @(@{Output=$first;Directory=$firstPath},@{Output=$second;Directory=$secondPath})) {
      ($pair.Output -join "`n") | Should -Match ([regex]::Escape("##vso[task.setvariable variable=AssessmentDirectory;isOutput=true;isReadOnly=true]$($pair.Directory)"))
      ($pair.Output -join "`n") | Should -Match ([regex]::Escape('##vso[task.setvariable variable=AssessmentReady;isOutput=true;isReadOnly=true]true'))
    }
    (Get-FileHash $firstReceipt).Hash | Should -BeExactly $hash
  }

  It 'does not send for a configured recipient or existing grant without explicit opt-in' {
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -MailRecipient 'recipient@example.invalid'
    $global:RuntimeAssessmentHarness.Mail | Should -Be 0
  }
  It 'sends only after health and publication with explicit opt-in' {
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    $null = & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -IncludeMailSend true -MailRecipient 'recipient@example.invalid'
    $global:RuntimeAssessmentHarness.Mail | Should -Be 1
    (Get-Content (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') -Raw | ConvertFrom-Json).Publication.Mail | Should -Be 'UpstreamUnverified'
  }
  It 'does not resend or produce a success receipt after an uncertain email response' {
    $global:RuntimeAssessmentHarness.Mode='mail-response-lost'
    $global:RuntimeAssessmentHarness.Scopes += 'Mail.Send'
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -IncludeMailSend true -MailRecipient 'recipient@example.invalid' } |
      Should -Throw '*mail.DispatchUncertain*'
    $global:RuntimeAssessmentHarness.Claims | Should -Be 1
    $global:RuntimeAssessmentHarness.Mail | Should -Be 1
    Test-Path (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') | Should -BeFalse
  }

  It 'fails a requested publication instead of emitting findings-only evidence' {
    $global:RuntimeAssessmentHarness.Mode='publication-error'
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -FailOnTestFailures true } | Should -Throw '*offline publication error*'
    Test-Path (Join-Path $global:RuntimeAssessmentHarness.OutputFolder 'assessment-evidence.json') | Should -BeFalse
  }
  It 'blocks existing report-settings-write access before assessment unless explicitly enabled' {
    $global:RuntimeAssessmentHarness.Scopes += 'ReportSettings.ReadWrite.All'
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run } | Should -Throw '*reportSettingsWriteRequiresExplicitOptIn*'
    Should -Invoke Invoke-Maester -Times 0 -Exactly
  }
  It 'never allows optional capabilities on isolated approved drift' {
    { & (Join-Path $stagedScripts 'Invoke-MaesterAzureDevOpsRun.ps1') @run -EnableApprovedDrift -IncludeReportSettingsWrite true } | Should -Throw '*drift.optionalCapabilitiesUnsupported*'
    $global:RuntimeAssessmentHarness.Auth | Should -Be 0
    $global:RuntimeAssessmentHarness.Installs | Should -Be 0
  }
}
