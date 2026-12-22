#Requires -Version 7.6
param(
  [Parameter(Mandatory = $false)]
  [string]$StorageAccountName,

  [Parameter(Mandatory = $false)]
  [string]$WebAppName,

  [Parameter(Mandatory = $false)]
  [string]$WebAppResourceGroupName,

  [Parameter(Mandatory = $false)]
  [string]$MailRecipient,

  [Parameter(Mandatory = $false)]
  [string]$ExportContainer = 'archive',

  [Parameter(Mandatory = $false)]
  [string]$DashboardContainer = 'latest'
)

$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'

# Azure Automation currently accepts a package contentLink with an incorrect
# contentHash. Verify the bytes again in the runbook before importing modules.
$runtimePackages = @{
  'Az.Accounts' = @{ Version = '5.5.3'; Sha256 = '5A8BE006E80A7CA66134DF1F28E0EAD93EF4BC437685B647B6720583CB58E615' }
  'Maester' = @{ Version = '2.3.0'; Sha256 = '95F720822D04271F5E15F4665BC017111DC72E17B97E5D0525CB4EC2FF5BD0B0' }
  'Pester' = @{ Version = '6.2.0'; Sha256 = 'E6AC7418D4F12500269AACA58AE56CF1CAAFBBF1AFA2CEC334E289D1CF50A239' }
  'NuGet' = @{ Version = '1.3.3'; Sha256 = 'FCF1A37925C235159AB1C23249F016E65456EA3A36D0EA42DB85F4F15BF7C033' }
  'PackageManagement' = @{ Version = '1.4.8.1'; Sha256 = '7E1F8A75B6BC8A83D8ABFF79F6690FC1DFBD534FD3E5733D97E19BCB5954C13E' }
  'PowerShellGet' = @{ Version = '2.2.5'; Sha256 = '6B8CEBF2A464EAEB31B0A6D627355C30D9D1899DBA0CE3BDD0D4E7AFCA148673' }
  'Microsoft.Graph.Authentication' = @{ Version = '2.41.0'; Sha256 = '42E8B7A8BBA6AFD1910510D8108C1871EE5D12C5A4818CC4C36CA406369A7AFD' }
  'ExchangeOnlineManagement' = @{ Version = '3.10.1'; Sha256 = '545FB0FDF65B96ABED37F4F5B5D7DB661276DDC7DE48A742BB6E7199AB9414A3' }
  'MicrosoftTeams' = @{ Version = '8.0.0'; Sha256 = '6AA426D37913DEE78628AD36DFC26E40161702018479F110F396712E896F2882' }
}

function Import-LockedRuntimeModule {
  param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][hashtable]$PackageLock,
    [Parameter(Mandatory)][string]$DestinationRoot,
    [string]$PackageDirectory
  )

  if (-not $PackageLock.ContainsKey($Name)) { throw "Runtime package '$Name' is not locked." }
  $version = [string]$PackageLock[$Name].Version
  $expectedHash = [string]$PackageLock[$Name].Sha256
  if ($Name -notmatch '^[A-Za-z][A-Za-z0-9.-]*$' -or $version -notmatch '^\d+(\.\d+){1,3}$' -or
      $expectedHash -notmatch '^[A-Fa-f0-9]{64}$') { throw "Invalid runtime package lock for '$Name'." }

  $packagePath = if ($PackageDirectory) { Join-Path $PackageDirectory "$Name.$version.nupkg" }
    else { Join-Path $DestinationRoot "$Name.$version.nupkg" }
  if (-not $PackageDirectory) {
    Invoke-WebRequest -Uri "https://www.powershellgallery.com/api/v2/package/$Name/$version" -OutFile $packagePath -ErrorAction Stop
  }
  if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) { throw "Locked runtime package '$Name/$version' is missing." }
  if ((Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "Locked runtime package '$Name/$version' failed SHA-256 verification."
  }

  $target = Join-Path (Join-Path $DestinationRoot $Name) $version
  New-Item -ItemType Directory -Path $target -Force | Out-Null
  try {
    [IO.Compression.ZipFile]::ExtractToDirectory($packagePath, $target)
    $manifest = Join-Path $target "$Name.psd1"
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Locked runtime package '$Name/$version' has no manifest." }
    $imported = Import-Module -Name $manifest -Force -PassThru -ErrorAction Stop |
      Where-Object { $_.Name -eq $Name -and $_.ModuleBase -eq $target -and $_.Version -eq [version]$version }
    if (-not $imported) { throw "Locked runtime package '$Name/$version' was not imported from its verified path." }
  }
  catch {
    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
    throw
  }
  if (-not $PackageDirectory) { Remove-Item -LiteralPath $packagePath -Force }
}

$verifiedModuleRoot = Join-Path ([IO.Path]::GetTempPath()) "maester-verified-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $verifiedModuleRoot -Force | Out-Null
$env:PSModulePath = "$verifiedModuleRoot$([IO.Path]::PathSeparator)$env:PSModulePath"

function ConvertTo-BoolOrDefault {
  param(
    [Parameter(Mandatory = $false)]
    [string]$Value,
    [Parameter(Mandatory = $true)]
    [bool]$Default
  )

  if ([string]::IsNullOrWhiteSpace($Value)) {
    return $Default
  }

  switch ($Value.Trim().ToLower()) {
    'true' { return $true }
    'false' { return $false }
    default { return $Default }
  }
}

function Get-PlainToken {
  param([Parameter(Mandatory = $true)][string]$ResourceUrl)

  $tokenResponse = Get-AzAccessToken -ResourceUrl $ResourceUrl -AsSecureString
  $ssPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($tokenResponse.Token)
  try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ssPtr) }
  finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ssPtr) }
}

function Get-MaesterMailExecutionKey {
  $jobId = [guid]::Empty
  if ([guid]::TryParse([string]$PSPrivateMetadata.JobId.Guid, [ref]$jobId) -and $jobId -ne [guid]::Empty) {
    $jobId.ToString('D')
  }
}

function Get-MaesterMailChildScript {
  return {
    $ErrorActionPreference = 'Stop'
    try {
      $request = [Console]::In.ReadToEnd() | ConvertFrom-Json -AsHashtable
      $userId = [uri]::EscapeDataString([string]$request.UserId)
      $secureToken = ConvertTo-SecureString -String $request.Token -AsPlainText -Force
      $response = Invoke-WebRequest -Uri "https://graph.microsoft.com/v1.0/users/$userId/sendMail" -Method Post `
        -Authentication Bearer -Token $secureToken -Body $request.Body -ContentType 'application/json; charset=utf-8' `
        -SkipHttpErrorCheck -MaximumRedirection 0 -MaximumRetryCount 0 -HttpVersion 1.1 -DisableKeepAlive `
        -ConnectionTimeoutSeconds 15 -OperationTimeoutSeconds 45 -ErrorAction Stop
      if ($response.StatusCode -is [int] -and $response.StatusCode -eq 202) {
        [Console]::Out.WriteLine('UpstreamUnverified')
        exit 0
      }
    }
    catch {
      # Responses and errors may contain sensitive request details.
    }
    exit 1
  }
}

function Invoke-MaesterMailChild {
  param([string]$Executable, [string]$UserId, [string]$Token, [string]$Body)

  $child = (Get-MaesterMailChildScript).ToString()
  $process = [Diagnostics.Process]::new()
  try {
    $start = $process.StartInfo
    $start.FileName = $Executable
    foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child)))) {
      $start.ArgumentList.Add($argument)
    }
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    if (-not $process.Start()) { throw 'mail.workerStartFailed' }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $request = @{ UserId = $UserId; Token = $Token; Body = $Body } | ConvertTo-Json -Compress
    $inputWrite = $process.StandardInput.WriteAsync($request)
    if (-not $inputWrite.Wait(10000)) { throw 'mail.workerInputTimeout' }
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(65000)) { throw 'mail.workerTimeout' }
    if ($process.ExitCode -ne 0 -or $stderr.GetAwaiter().GetResult().Length -gt 0 -or
        $stdout.GetAwaiter().GetResult().Trim() -cne 'UpstreamUnverified') {
      throw 'mail.workerResponseUnverified'
    }
  }
  finally {
    # Never start a second process even if the first process produced no acknowledgement.
    try {
      if (-not $process.HasExited) { $process.Kill($true) }
    }
    catch [InvalidOperationException] {}
    finally { $process.Dispose() }
  }
}

function Test-MaesterMailCutover {
  # An empty durable claim location cannot establish dispatch history for an
  # execution that may have used the earlier archive claim and expired.
  return $false
}

function Invoke-MaesterMailOnce {
  param(
    [Parameter(Mandatory)]$AssessmentResult,
    [string]$Recipient,
    [string]$Lane,
    [string]$ExecutionKey,
    [string]$StorageAccountName,
    [string]$ClaimContainer,
    [string]$StorageToken,
    [scriptblock]$GetGraphToken
  )

  if ([string]::IsNullOrWhiteSpace($Recipient)) { return 'Disabled' }
  if (-not (Test-MaesterMailCutover)) {
    Write-Warning 'Mail dispatch is held pending reviewed cutover and legacy execution evidence.'
    return 'CutoverHeld'
  }
  if ($Lane -cnotin @('automation-account','container-app-job','function-app','azure-devops') -or
      [string]::IsNullOrWhiteSpace($ExecutionKey) -or $StorageAccountName -cnotmatch '^[a-z0-9]{3,24}\z' -or
      $ClaimContainer -cne 'latest' -or
      [string]::IsNullOrWhiteSpace($StorageToken)) {
    Write-Warning 'Mail dispatch blocked because the stable execution identity or private claim authorization is unavailable.'
    return 'DispatchBlocked'
  }

  try {
    if ((Get-MgContext -ErrorAction Stop).Environment -cne 'Global' -or $null -eq $GetGraphToken) {
      throw 'mail.graphEnvironmentUnverified'
    }
    $executable = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    if (-not [IO.File]::Exists($executable)) { throw 'mail.workerUnavailable' }
    $graphToken = & $GetGraphToken
    if ($graphToken -isnot [string] -or [string]::IsNullOrWhiteSpace($graphToken)) { throw 'mail.graphTokenUnavailable' }
    $mail = @(Send-MtMail -MaesterResults $AssessmentResult -Recipient $Recipient -UserId $Recipient `
      -Subject 'Maester Test Results' -CreateBodyOnly -ErrorAction Stop 2>&1)
    if ($mail.Count -ne 1 -or $mail[0] -isnot [hashtable] -or
        [string]$mail[0].saveToSentItems -ine 'false') { throw 'mail.renderUnverified' }
    $mail[0].saveToSentItems = $false
    $body = ConvertTo-Json -InputObject $mail[0] -Depth 10 -Compress -ErrorAction Stop
  }
  catch {
    Write-Warning 'Mail dispatch could not prepare a message for the configured Graph environment.'
    return 'DispatchBlocked'
  }

  # The private latest container is outside the archive retention policy.
  # The claim survives worker retries. Never release or retry the claim:
  # a crash after creation can suppress an unsent notification.
  $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
      [Text.Encoding]::UTF8.GetBytes("$Lane/$ExecutionKey"))).ToLowerInvariant()
  $containerUri = "https://$StorageAccountName.blob.core.windows.net/$ClaimContainer"
  $uri = "$containerUri/maester-mail-dispatch/$Lane/$key.json"
  $headers = @{
    Authorization = "Bearer $StorageToken"
    'x-ms-version' = '2023-11-03'
    'x-ms-date' = [datetime]::UtcNow.ToString('R', [Globalization.CultureInfo]::InvariantCulture)
  }
  try {
    $container = Invoke-WebRequest -Method Head -Uri "${containerUri}?restype=container" -Headers $headers `
      -SkipHttpErrorCheck -MaximumRedirection 0 -MaximumRetryCount 0 -ConnectionTimeoutSeconds 15 `
      -OperationTimeoutSeconds 45 -ErrorAction Stop
    if ($container.StatusCode -isnot [int] -or $container.StatusCode -ne 200 -or
        $container.Headers -isnot [Collections.IDictionary] -or
        $container.Headers.Keys -icontains 'x-ms-blob-public-access') {
      throw 'mail.claimContainerPrivacyUnverified'
    }
  }
  catch {
    Write-Warning 'Mail claim container privacy could not be verified. Send withheld.'
    return 'DispatchBlocked'
  }

  $headers['x-ms-blob-type'] = 'BlockBlob'
  $headers['If-None-Match'] = '*'
  try {
    $claim = Invoke-WebRequest -Method Put -Uri $uri -Headers $headers -ContentType 'application/json' `
      -Body '{"kind":"MaesterMailDispatchClaim","version":1}' -SkipHttpErrorCheck -MaximumRedirection 0 -MaximumRetryCount 0 `
      -TimeoutSec 60 -OperationTimeoutSeconds 60 -ErrorAction Stop
    $claimStatus = $claim.StatusCode
    $claimHeaders = $claim.Headers
  }
  catch {
    Write-Warning 'Mail dispatch claim response is unknown. Send withheld.'
    return 'ClaimUnverified'
  }
  if ($claimStatus -isnot [int] -or $claimHeaders -isnot [Collections.IDictionary]) {
    Write-Warning 'Mail dispatch claim response has an unexpected shape. Send withheld.'
    return 'ClaimUnverified'
  }
  $errorKeys = @($claimHeaders.Keys | Where-Object { $_ -is [string] -and $_ -ieq 'x-ms-error-code' })
  $claimErrors = if ($errorKeys.Count -eq 1) { ,@($claimHeaders[$errorKeys[0]]) }
  if ($errorKeys.Count -eq 1 -and $claimErrors.Count -eq 1 -and $claimErrors[0] -is [string] -and
      (($claimStatus -eq 412 -and $claimErrors[0] -ceq 'ConditionNotMet') -or
       ($claimStatus -eq 409 -and $claimErrors[0] -ceq 'BlobAlreadyExists'))) {
    Write-Warning 'Mail dispatch was already claimed for this execution. Delivery remains unverified.'
    return 'AlreadyClaimed'
  }
  if ($claimStatus -ne 201 -or $errorKeys.Count -ne 0) {
    Write-Warning "Mail dispatch claim failed with HTTP $claimStatus. Send withheld."
    return 'ClaimUnverified'
  }

  try {
    Invoke-MaesterMailChild -Executable $executable -UserId $Recipient -Token $graphToken -Body $body
  }
  catch {
    Write-Warning 'Mail dispatch did not confirm its response. Delivery remains unverified.'
    return 'DispatchUncertain'
  }
  Write-Output 'UpstreamUnverified'
}

function Set-BlobContent {
  param(
    [Parameter(Mandatory = $true)][string]$AccountName,
    [Parameter(Mandatory = $true)][string]$Container,
    [Parameter(Mandatory = $true)][string]$BlobName,
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$StorageToken,
    [Parameter(Mandatory = $true)][string]$ContentType,
    [string]$AccessTier = 'Cool',
    [string]$ContentEncoding
  )

  $uri = "https://$AccountName.blob.core.windows.net/$Container/$BlobName"
  $headers = @{
    'Authorization' = "Bearer $StorageToken"
    'x-ms-version' = '2021-12-02'
    'x-ms-date' = [datetime]::UtcNow.ToString('R', [Globalization.CultureInfo]::InvariantCulture)
    'x-ms-blob-type' = 'BlockBlob'
    'x-ms-access-tier' = $AccessTier
  }

  if (-not [string]::IsNullOrWhiteSpace($ContentEncoding)) {
    $headers['x-ms-blob-content-encoding'] = $ContentEncoding
  }

  Invoke-RestMethod -Method Put -Uri $uri -Headers $headers -InFile $SourcePath -ContentType $ContentType | Out-Null
}

function Compress-GzipFile {
  param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputPath
  )

  $inputStream = [System.IO.File]::OpenRead($InputPath)
  try {
    $outputStream = [System.IO.File]::Create($OutputPath)
    try {
      $gzipStream = [System.IO.Compression.GzipStream]::new($outputStream, [System.IO.Compression.CompressionMode]::Compress)
      try {
        $inputStream.CopyTo($gzipStream)
      }
      finally {
        $gzipStream.Dispose()
      }
    }
    finally {
      $outputStream.Dispose()
    }
  }
  finally {
    $inputStream.Dispose()
  }
}

function Publish-WebAppContent {
  param(
    [Parameter(Mandatory = $true)][string]$AppName,
    [Parameter(Mandatory = $true)][string]$AppResourceGroupName,
    [Parameter(Mandatory = $true)][string]$SourcePath
  )

  # Use ARM bearer token for Kudu VFS API (works with SCM basic auth disabled)
  $armToken = Get-PlainToken -ResourceUrl 'https://management.azure.com/'
  $kuduHeaders = @{
    'Authorization' = "Bearer $armToken"
    'If-Match'      = '*'
  }

  $kuduUri = "https://$AppName.scm.azurewebsites.net/api/vfs/site/wwwroot/index.html"
  Invoke-RestMethod -Method Put -Uri $kuduUri -Headers $kuduHeaders -InFile $SourcePath -ContentType 'text/html' -ErrorAction Stop | Out-Null

  Write-Output "Published latest report to Web App '$AppName' as index.html"
}

# BEGIN shared pure assessment health contract (Container PR #51).
# Deliberately separate framework health from policy compliance. These are two
# unconditional core tests in the locked Maester 2.3.0 suite, not a coverage claim.
$script:CoreCases = [ordered]@{
  'MT.1068' = 'Maester/Entra/Test-MtTenantCreationRestricted.Tests.ps1'
  'MT.1069' = 'Maester/Entra/Test-MtSecurityGroupCreationRestricted.Tests.ps1'
}

function Get-EvidenceCount {
  param($Value)
  if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string] -or
      $Value -isnot [ValueType] -or $Value -lt 0 -or $Value -gt [int]::MaxValue -or
      [decimal]$Value -ne [math]::Truncate([decimal]$Value)) { throw 'assessment.invalidCount' }
  [int]$Value
}

function Select-MaesterAssessmentInvocationOutput {
  param([AllowEmptyCollection()][object[]]$Output)

  # Locked Maester 2.3.0 MT.1024 catches this lookup failure and emits only a
  # verbose record before evaluating without the configured exclusions.
  $lookupFailure = 'MT.1024: could not resolve emergency access accounts, evaluating recommendation without break-glass exclusion. '
  foreach ($record in $Output) {
    if ($record -is [Management.Automation.VerboseRecord] -and
        $record.Message.StartsWith($lookupFailure, [StringComparison]::Ordinal)) {
      throw 'assessment.emergencyAccountLookupUnverified'
    }
  }
  $Output | Where-Object { $_ -isnot [Management.Automation.VerboseRecord] }
}

function Get-MaesterAssessmentEvidence {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][object[]]$Output,
    [Parameter(Mandatory)][string]$JunitPath,
    [Parameter(Mandatory)][string]$TestsPath,
    [Parameter(Mandatory)][string]$ReportPath
  )
  $ErrorActionPreference = 'Stop'
  # Ignore incidental success-stream strings, but never select one of multiple
  # result objects. No HTML/JavaScript is evaluated to recover missing evidence.
  $results = @($Output | Where-Object { $null -ne $_ -and $_.PSObject.Properties['Tests'] })
  if ($results.Count -ne 1) { throw 'assessment.resultMissingOrAmbiguous' }
  $result = $results[0]
  if ($result.EndOfJson -isnot [string] -or $result.EndOfJson -cne 'EndOfJson' -or
      ($result.CurrentVersion -isnot [string] -and $result.CurrentVersion -isnot [version]) -or
      [string]$result.CurrentVersion -cne '2.3.0') { throw 'assessment.resultInvalid' }
  $tests = @($result.Tests)
  foreach ($test in $tests) {
    if ($null -eq $test -or $test.Result -isnot [string]) { throw 'assessment.resultInvalid' }
  }
  $counts = [ordered]@{}
  foreach ($state in 'Passed','Failed','Error','Investigate','Skipped','NotRun') {
    $name = $state + 'Count'
    $counts[$name] = Get-EvidenceCount $result.$name
    if ($counts[$name] -ne @($tests | Where-Object Result -CEQ $state).Count) { throw 'assessment.countMismatch' }
  }
  $counts.TotalCount = Get-EvidenceCount $result.TotalCount
  $sum = 0L
  foreach ($state in 'Passed','Failed','Error','Investigate','Skipped','NotRun') { $sum += $counts[$state + 'Count'] }
  if ($sum -ne $counts.TotalCount -or $tests.Count -ne $counts.TotalCount -or $sum -eq 0) { throw 'assessment.countMismatch' }
  if ($counts.ErrorCount -ne 0) { throw 'assessment.maesterErrors' }
  # Maester reclassifies only selected exception types. An IOException or a
  # mixed assertion/runtime error can still be labelled Failed (or Investigate).
  # Check every record, never only the first, using Pester's stable marker IDs.
  foreach ($test in $tests) {
    if (-not $test.PSObject.Properties['ErrorRecord']) { throw 'assessment.errorRecordsMissing' }
    $records = @($test.ErrorRecord | Where-Object { $null -ne $_ })
    $allowed = switch ($test.Result) {
      'Failed' { @('PesterAssertionFailed') }
      'Skipped' { @('PesterTestSkipped') }
      'Investigate' { @('PesterAssertionFailed','PesterTestSkipped','PesterTestInconclusive') }
      default { @() }
    }
    if ($test.Result -ceq 'Failed' -and $records.Count -eq 0) { throw 'assessment.unclassifiedFailure' }
    foreach ($record in $records) {
      if ($record.FullyQualifiedErrorId -isnot [string] -or $record.FullyQualifiedErrorId -cnotin $allowed) { throw 'assessment.unclassifiedFailure' }
    }
  }
  $core = [ordered]@{}
  foreach ($id in $script:CoreCases.Keys) {
    $matches = @($tests | Where-Object Id -CEQ $id)
    $expectedPath = [IO.Path]::GetFullPath((Join-Path $TestsPath $script:CoreCases[$id]))
    if ($matches.Count -ne 1 -or $matches[0].Result -cnotin @('Passed','Failed') -or
        [string]::IsNullOrWhiteSpace($matches[0].ScriptBlockFile) -or
        [IO.Path]::GetFullPath($matches[0].ScriptBlockFile) -cne $expectedPath) { throw 'assessment.coreNotExecuted' }
    $core[$id] = $matches[0].Result
  }
  $reader = $null
  try {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 16777216
    $reader = [Xml.XmlReader]::Create($JunitPath, $settings)
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $document.Load($reader)
    $root = $document.DocumentElement
    if ($null -eq $root -or $root.get_Name() -cne 'testsuites') { throw 'assessment.junitInvalid' }
    $junit = [ordered]@{}
    foreach ($name in 'tests','errors','failures','disabled') {
      $n = 0
      if (-not $root.HasAttribute($name) -or $root.GetAttribute($name) -cnotmatch '^(0|[1-9][0-9]*)\z' -or
          -not [int]::TryParse($root.GetAttribute($name), [ref]$n)) { throw 'assessment.junitInvalid' }
      $junit[$name] = $n
    }
  }
  catch { throw 'assessment.junitInvalid' }
  finally { if ($null -ne $reader) { $reader.Dispose() } }
  # Pester 6.2.0 root errors = FailedContainersCount + FailedBlocksCount.
  # Maester can reclassify Pester failures/skips as Investigate, so do not equate
  # every Pester failure with a policy finding or reject expected exclusions.
  if ($junit.errors -ne 0) { throw 'assessment.junitErrors' }
  if ($junit.tests -ne $counts.TotalCount -or
      $junit.failures -lt $counts.FailedCount -or $junit.failures -gt ($counts.FailedCount + $counts.InvestigateCount) -or
      $junit.disabled -lt ($counts.SkippedCount + $counts.NotRunCount) -or
      $junit.disabled -gt ($counts.SkippedCount + $counts.NotRunCount + $counts.InvestigateCount) -or
      (($junit.failures - $counts.FailedCount) + ($junit.disabled - $counts.SkippedCount - $counts.NotRunCount)) -gt $counts.InvestigateCount -or
      ($junit.failures + $junit.disabled) -gt $junit.tests) { throw 'assessment.junitCountMismatch' }
  if ([string]::IsNullOrWhiteSpace($result.OutputFiles.OutputHtmlFile) -or [IO.Path]::GetFullPath($result.OutputFiles.OutputHtmlFile) -cne [IO.Path]::GetFullPath($ReportPath)) { throw 'assessment.reportMismatch' }
  if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf) -or (Get-Item -LiteralPath $ReportPath).Length -le 0) { throw 'assessment.reportMissing' }
  [ordered]@{
    Outcome = 'Completed'; Counts = $counts; CoreCases = $core
    JunitErrors = $junit.errors; JunitTests = $junit.tests
    ReportSha256 = (Get-FileHash -LiteralPath $ReportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    JunitSha256 = (Get-FileHash -LiteralPath $JunitPath -Algorithm SHA256).Hash.ToLowerInvariant()
  }
}

function Assert-Maester230EntitlementReads {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$TestsPath,
    [Parameter(Mandatory)][string]$MaesterModuleBase,
    [AllowNull()][AllowEmptyCollection()][object[]]$InvocationErrors
  )

  if (-not $InvocationErrors) { return }
  $suitePath = [IO.Path]::GetFullPath((Join-Path $TestsPath 'Maester/Entra'))
  $modulePath = [regex]::Escape((Join-Path $MaesterModuleBase 'Maester.psm1'))
  $suitePrefix = [regex]::Escape($suitePath + [IO.Path]::DirectorySeparatorChar)
  $pathOptions = if ($IsWindows) { '(?im)' } else { '(?m)' }
  $testName = 'Test-MtEntitlementManagement(?:ValidResourceRoles|DeletedGroups|InactivePolicies|OrphanedResources|ValidApprovers)'
  $wrapperFrame = "$pathOptions^at <ScriptBlock>, $suitePrefix(?<test>$testName)\.Tests\.ps1: line 3\r?$"
  $requestFrame = "$pathOptions^at (?:Invoke-MtGraphRequestCache|Invoke-MtGraphRequest), ${modulePath}: line \d+\r?$"
  $pagingFrame = "$pathOptions^at Complete-Result, ${modulePath}: line \d+\r?$"
  # These exact Maester 2.3.0 lines read a single object the test can report
  # as missing. A missing collection or continuation is incomplete evidence.
  $missingObjectLines = @{
    'Test-MtEntitlementManagementValidResourceRoles' = @(67036, 67115)
    'Test-MtEntitlementManagementDeletedGroups' = @(65830, 65883, 65890, 65951, 65957)
    'Test-MtEntitlementManagementValidApprovers' = @(66713, 66767)
  }

  foreach ($record in $InvocationErrors) {
    if ($record -isnot [Management.Automation.ErrorRecord] -or $record.ScriptStackTrace -cnotmatch $requestFrame) { continue }
    $wrapper = [regex]::Match($record.ScriptStackTrace, $wrapperFrame)
    if (-not $wrapper.Success) { continue }
    $test = $wrapper.Groups['test'].Value
    $exception = $record.Exception
    $status = if ($exception -is [Net.Http.HttpRequestException]) { $exception.StatusCode }
    if ($null -eq $status -and $exception.GetType().FullName -ceq 'Microsoft.Graph.PowerShell.Authentication.Helpers.HttpResponseException') {
      $status = $exception.Response?.StatusCode
    }
    if ($status -eq [Net.HttpStatusCode]::NotFound -and $missingObjectLines.ContainsKey($test) -and
        $record.ScriptStackTrace -cnotmatch $pagingFrame -and
        $record.ScriptStackTrace -cmatch "$pathOptions^at ${test}, ${modulePath}: line (?<line>\d+)\r?$" -and
        [int]$Matches.line -in $missingObjectLines[$test]) { continue }
    throw 'assessment.entitlementReadIncomplete'
  }
}

function Repair-Maester230MdiDiscovery {
  param([Parameter(Mandatory)][string]$TestsPath)
  $ErrorActionPreference = 'Stop'
  # Patch only the reviewed Maester 2.3.0 test in the invocation-owned copy.
  $mdi = 'Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1'
  $original = '06af99bfdced6f7f04528d40100e30da2a098ad249b51a22543ab6abde4fc21d'
  $effective = '0dd3fc690146be7418f22d49a109234b1252c37f912e1af36e586cf0251ad47a'
  $mdiPath = Join-Path $TestsPath $mdi
  $file = Get-Item -LiteralPath $mdiPath
  if ($file -isnot [IO.FileInfo] -or $file.LinkType -or $file.Length -gt 1MB) { throw 'assessment.mdiSourceInvalid' }
  $bytes = [IO.File]::ReadAllBytes($mdiPath)
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $original) {
    throw 'assessment.mdiSourceUnrecognized'
  }
  $encoding = [Text.UTF8Encoding]::new($false)
  $mdiSource = $encoding.GetString($bytes)

  # Invoke-MtGraphRequest enumerates value, so its output cannot distinguish a
  # successful empty collection from an absent response. Read the same Graph
  # resource as HTTP, keeping paging and the populated test body.
  $mdiDiscovery = @'
BeforeDiscovery {
    function Stop-MdiDiscovery([string]$Reason) {
        Write-Host "custom.mdiDiagnostic reason=$Reason"
        throw "custom.mdi.$Reason"
    }

    function Assert-MdiJsonKeys([System.Text.Json.JsonElement]$Element) {
        if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
            $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($property in $Element.EnumerateObject()) {
                if (-not $keys.Add($property.Name)) { throw 'ambiguousObject' }
                Assert-MdiJsonKeys $property.Value
            }
        } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
            foreach ($member in $Element.EnumerateArray()) { Assert-MdiJsonKeys $member }
        }
    }

    try {
        $environment = (Get-MgContext -ErrorAction Stop).Environment
        if ($environment -isnot [string] -or [string]::IsNullOrWhiteSpace($environment)) { throw 'invalidGraphEnvironment' }
        $graphEndpoint = (Get-MgEnvironment -Name $environment -ErrorAction Stop).GraphEndpoint
        $endpoint = $null
        if ($graphEndpoint -isnot [string] -or -not [uri]::TryCreate($graphEndpoint, [UriKind]::Absolute, [ref]$endpoint) -or
            $endpoint.Scheme -cne 'https' -or $endpoint.UserInfo -or $endpoint.Query -or
            $endpoint.Fragment -or $endpoint.AbsolutePath -cne '/') { throw 'invalidGraphEndpoint' }
        $path = '/beta/security/identities/healthIssues'
        $uri = [uri]::new($endpoint, $path)
    } catch {
        Stop-MdiDiscovery 'graphContext'
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $MdiAllHealthIssues = [System.Collections.Generic.List[object]]::new()
    do {
        if ($seen.Count -ge 256) { Stop-MdiDiscovery 'pageLimit' }
        if (-not $seen.Add($uri.AbsoluteUri)) { Stop-MdiDiscovery 'invalidNextLink' }
        $httpStatus = $null
        try {
            $response = Invoke-MgGraphRequest -Method GET -Uri $uri -Headers @{ ConsistencyLevel = 'eventual' } `
                -OutputType HttpResponseMessage -StatusCodeVariable httpStatus -SkipHttpErrorCheck -Verbose:$false -Debug:$false -ErrorAction Stop
        } catch [System.Net.Http.HttpRequestException], [System.OperationCanceledException], [System.TimeoutException] {
            Stop-MdiDiscovery 'transport'
        } catch {
            if ($_.CategoryInfo.Category -eq 'AuthenticationError') { Stop-MdiDiscovery 'sdkAuthentication' }
            Stop-MdiDiscovery 'request'
        }
        try {
            # The SDK can return a string for text/plain even in raw response mode.
            if ($response -is [System.Net.Http.HttpResponseMessage]) { $httpStatus = [int]$response.StatusCode }
            $reason = switch ($httpStatus) {
                200 { $null }
                401 { 'http401' }
                403 { 'http403' }
                404 { 'http404' }
                429 { 'http429' }
                { $_ -ge 500 -and $_ -le 599 } { 'http5xx' }
                $null { 'missingResponse' }
                default { 'httpUnexpected' }
            }
            if ($reason) { Stop-MdiDiscovery $reason }
            if ($response -isnot [System.Net.Http.HttpResponseMessage]) { Stop-MdiDiscovery 'invalidResponseType' }
            try { $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            catch { Stop-MdiDiscovery 'responseRead' }
            $document = $null
            try {
                $document = [System.Text.Json.JsonDocument]::Parse($body)
                Assert-MdiJsonKeys $document.RootElement
                $page = ConvertFrom-Json -InputObject $body -AsHashtable -NoEnumerate -ErrorAction Stop
            } catch { Stop-MdiDiscovery 'invalidJson' }
            finally { if ($document) { $document.Dispose() } }
        } finally {
            if ($response -is [System.Net.Http.HttpResponseMessage]) { $response.Dispose() }
        }
        if ($page -isnot [System.Collections.IDictionary] -or $page['value'] -isnot [array]) {
            Stop-MdiDiscovery 'invalidCollection'
        }
        # Enumerate entries because a JSON Keys property shadows .Keys in PowerShell.
        foreach ($property in $page.GetEnumerator()) {
            $key = $property.Key
            if ([string]::Equals($key, 'error', [StringComparison]::OrdinalIgnoreCase) -or
                ([string]::Equals($key, '@odata.nextLink', [StringComparison]::OrdinalIgnoreCase) -and
                 -not [string]::Equals($key, '@odata.nextLink', [StringComparison]::Ordinal))) {
                Stop-MdiDiscovery 'invalidCollection'
            }
        }
        foreach ($issue in $page['value']) {
            if ($issue -isnot [System.Collections.IDictionary] -or
                $issue['displayName'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['displayName']) -or
                $issue['status'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['status']) -or
                $issue['severity'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['severity'])) {
                Stop-MdiDiscovery 'invalidIssue'
            }
            $MdiAllHealthIssues.Add($issue)
        }
        $next = $null
        if ($page.Contains('@odata.nextLink') -and
            ($page['@odata.nextLink'] -isnot [string] -or
             -not [uri]::TryCreate($page['@odata.nextLink'], [UriKind]::Absolute, [ref]$next) -or
             $next.Scheme -cne 'https' -or $next.Authority -ine $endpoint.Authority -or
             $next.AbsolutePath -cne $path -or $next.UserInfo -or $next.Fragment)) {
            Stop-MdiDiscovery 'invalidNextLink'
        }
        $uri = $next
    } while ($uri)

'@
  $mdiEmpty = @'
if ($MdiAllHealthIssues.Count -eq 0) {
    Write-Host 'custom.mdiDiagnostic reason=confirmedEmpty'
    Describe "Defender for Identity health issues" -Tag "Maester", "Defender", "MDI", "MT.1059" {
        It "MT.1059: MDI Health Issues - empty collection" -Tag "MT.1059" {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned an empty Defender for Identity health issues collection.'
        }
    }
}
'@
  $bodyStart = $mdiSource.IndexOf('    $MdiHealthIssues =', [StringComparison]::Ordinal)
  $crlf = "`r`n"
  $mdiBody = $mdiSource.Substring($bodyStart).Replace('-ForEach $MdiHealthIssuesGrouped {',
    '-ForEach $MdiHealthIssuesGrouped -AllowNullOrEmptyForEach:($MdiAllHealthIssues.Count -eq 0) {')
  $resultStart = '        #region Add detailed test description'
  $unknownStatus = @'
        # Graph can return a future status. Preserve a genuine open finding, but
        # do not report an issue resolved when its only unresolved state is unknown.
        if ('Open' -notin $_.Group.status -and
            @($_.Group.status | Where-Object { $_ -notin @('Open', 'Closed', 'Dismissed', 'Suppressed') }).Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned an unrecognized Defender for Identity health issue status.'
            return
        }

'@
  $mdiBody = $mdiBody.Replace($resultStart, $unknownStatus.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf + $resultStart)
  $mdiSource = $mdiDiscovery.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf + $mdiBody +
    $crlf + $mdiEmpty.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf

  $patched = $encoding.GetBytes($mdiSource)
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($patched)) -ine $effective) {
    throw 'assessment.mdiPatchInvalid'
  }
  if ($file.IsReadOnly) { $file.IsReadOnly = $false }
  [IO.File]::WriteAllBytes($mdiPath, $patched)
}

function New-Maester230AssessmentSuite {
  param([Parameter(Mandatory)][string]$TestsPath)
  $relative = 'Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1'
  if (-not (Test-Path -LiteralPath (Join-Path $TestsPath $relative))) { return }
  $directory = [IO.Directory]::CreateTempSubdirectory('maester-mdi-').FullName
  try {
    $stage = Join-Path $directory 'tests'
    Copy-Item -LiteralPath $TestsPath -Destination $stage -Recurse -ErrorAction Stop
    Repair-Maester230MdiDiscovery -TestsPath $stage
    [pscustomobject]@{ Root = $directory; TestsPath = $stage }
  }
  catch {
    Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop
    throw
  }
}

# END shared pure assessment health contract.

Write-Output "Starting Maester automation runbook at $(Get-Date -Format 'u')"

foreach ($name in @('NuGet', 'PackageManagement', 'PowerShellGet', 'Az.Accounts', 'Microsoft.Graph.Authentication', 'Pester', 'Maester')) {
  Import-LockedRuntimeModule -Name $name -PackageLock $runtimePackages -DestinationRoot $verifiedModuleRoot
}

Connect-AzAccount -Identity | Out-Null
Connect-MgGraph -Identity -NoWelcome | Out-Null

$tenantId = $null
try {
  $ctx = Get-MgContext
  if ($ctx -and $ctx.TenantId) {
    $tenantId = $ctx.TenantId
  }
}
catch {
}

$includeExchange = $false
$includeTeams = $false
$includeAzure = $false

try {
  $includeExchange = ConvertTo-BoolOrDefault -Value (Get-AutomationVariable -Name 'IncludeExchange') -Default $false
}
catch {
}

try {
  $includeTeams = ConvertTo-BoolOrDefault -Value (Get-AutomationVariable -Name 'IncludeTeams') -Default $false
}
catch {
}

try {
  $includeAzure = ConvertTo-BoolOrDefault -Value (Get-AutomationVariable -Name 'IncludeAzure') -Default $false
}
catch {
}

$moera = $null
if ($includeExchange) {
  Write-Output 'IncludeExchange enabled. Attempting Exchange Online connection using managed identity.'
  Import-LockedRuntimeModule -Name 'ExchangeOnlineManagement' -PackageLock $runtimePackages -DestinationRoot $verifiedModuleRoot
  try {

    # Resolve tenant initial domain (MOERA) for Organization parameter
    try {
      $domains = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/domains'
      if ($domains -and $domains.value) {
        $initial = @($domains.value | Where-Object { $_.isInitial -eq $true }) | Select-Object -First 1
        if ($initial -and $initial.id) {
          $moera = $initial.id
        }
      }
    }
    catch {
      Write-Warning ("Could not resolve tenant initial domain for Exchange. Error: {0}" -f $_.Exception.Message)
    }

    # Retry Exchange connection with backoff to handle permission replication delays.
    # Exchange.ManageAsApp and directory roles can take 5-30+ minutes to propagate.
    $exoConnected = $false
    $exoMaxAttempts = 3
    $exoRetryDelay = 30
    for ($exoAttempt = 1; $exoAttempt -le $exoMaxAttempts; $exoAttempt++) {
      try {
        try {
          Connect-ExchangeOnline -ManagedIdentity -ShowBanner:$false | Out-Null
        }
        catch {
          if ($moera) {
            Connect-ExchangeOnline -ManagedIdentity -Organization $moera -ShowBanner:$false | Out-Null
          }
          else {
            throw
          }
        }
        $exoConnected = $true
        break
      }
      catch {
        if ($exoAttempt -lt $exoMaxAttempts) {
          Write-Warning ("Exchange Online connection attempt {0}/{1} failed: {2}. Retrying in {3}s (permissions may still be replicating)..." -f $exoAttempt, $exoMaxAttempts, $_.Exception.Message, $exoRetryDelay)
          Start-Sleep -Seconds $exoRetryDelay
          $exoRetryDelay = [Math]::Min($exoRetryDelay * 2, 120)
        }
        else {
          throw
        }
      }
    }

    if ($exoConnected) {
      Write-Output 'Exchange Online connection established.'

      # Connect to Security & Compliance PowerShell (IPPS) using managed identity
      try {
        $ippsConnectionUri = 'https://ps.compliance.protection.outlook.com/powershell-liveid/'
        $ippsConnectArgs = @{
          ManagedIdentity = $true
          ConnectionUri   = $ippsConnectionUri
          ShowBanner      = $false
        }
        if ($moera) {
          $ippsConnectArgs['Organization'] = $moera
        }
        Connect-ExchangeOnline @ippsConnectArgs | Out-Null
        Write-Output 'Security & Compliance (IPPS) connection established.'
      }
      catch {
        Write-Warning ("Security & Compliance (IPPS) connection failed. Compliance-related tests may be skipped. Error: {0}" -f $_.Exception.Message)
      }
    }
  }
  catch {
    Write-Warning ("Exchange Online connection failed. Exchange-related tests may be skipped. Error: {0}" -f $_.Exception.Message)
  }
}

if ($includeTeams) {
  Import-LockedRuntimeModule -Name 'MicrosoftTeams' -PackageLock $runtimePackages -DestinationRoot $verifiedModuleRoot
  Write-Output 'IncludeTeams enabled. Attempting Microsoft Teams connection using managed identity.'

  # Retry Teams connection with backoff to handle Entra directory role replication delays.
  $teamsMaxAttempts = 3
  $teamsRetryDelay = 30
  for ($teamsAttempt = 1; $teamsAttempt -le $teamsMaxAttempts; $teamsAttempt++) {
    try {
      try {
        Connect-MicrosoftTeams -Identity | Out-Null
      }
      catch {
        if ($tenantId) {
          Connect-MicrosoftTeams -Identity -TenantId $tenantId | Out-Null
        }
        else {
          throw
        }
      }
      Write-Output 'Microsoft Teams connection established.'
      break
    }
    catch {
      if ($teamsAttempt -lt $teamsMaxAttempts) {
        Write-Warning ("Microsoft Teams connection attempt {0}/{1} failed: {2}. Retrying in {3}s (permissions may still be replicating)..." -f $teamsAttempt, $teamsMaxAttempts, $_.Exception.Message, $teamsRetryDelay)
        Start-Sleep -Seconds $teamsRetryDelay
        $teamsRetryDelay = [Math]::Min($teamsRetryDelay * 2, 120)
      }
      else {
        Write-Warning ("Microsoft Teams connection failed after {0} attempts. Teams-related tests will be skipped. Last error: {1}" -f $teamsMaxAttempts, $_.Exception.Message)
      }
    }
  }
}

if ($includeAzure) {
  Write-Output 'IncludeAzure enabled. Azure connection is already established via Connect-AzAccount -Identity.'
}

if (-not $StorageAccountName) {
  try {
    $StorageAccountName = Get-AutomationVariable -Name 'StorageAccountName'
  }
  catch {
    Write-Warning "Automation variable 'StorageAccountName' not found. Results will stay in temporary storage only."
  }
}

if (-not $WebAppName) {
  try {
    $WebAppName = Get-AutomationVariable -Name 'WebAppName'
    if ([string]::IsNullOrWhiteSpace($WebAppName)) {
      $WebAppName = $null
    }
  }
  catch {
    Write-Verbose "Automation variable 'WebAppName' not found. Web App publishing disabled."
  }
}

if (-not $WebAppResourceGroupName) {
  try {
    $WebAppResourceGroupName = Get-AutomationVariable -Name 'WebAppResourceGroupName'
    if ([string]::IsNullOrWhiteSpace($WebAppResourceGroupName)) {
      $WebAppResourceGroupName = $null
    }
  }
  catch {
    Write-Verbose "Automation variable 'WebAppResourceGroupName' not found. Web App publishing disabled."
  }
}

if (-not $MailRecipient) {
  try {
    $MailRecipient = Get-AutomationVariable -Name 'MailRecipient'
    if ([string]::IsNullOrWhiteSpace($MailRecipient)) {
      $MailRecipient = $null
    }
  }
  catch {
    Write-Verbose "Automation variable 'MailRecipient' not found. Email notifications disabled."
  }
}

$tempRoot = Join-Path -Path $env:TEMP -ChildPath ("maester-{0}-{1}" -f (Get-Date -Format 'yyyyMMddHHmmss'), [guid]::NewGuid().ToString('N'))
New-Item -Path $tempRoot -ItemType Directory -Force | Out-Null

$maesterModule = Get-Module -Name Maester |
  Where-Object { $_.Version -eq [version]'2.3.0' -and $_.Path.StartsWith($verifiedModuleRoot, [StringComparison]::OrdinalIgnoreCase) } |
  Select-Object -First 1
if (-not $maesterModule) {
  throw 'Maester module version 2.3.0 was not found after import.'
}

$moduleRoot = Split-Path -Path $maesterModule.Path -Parent
$testsCandidates = @(
  (Join-Path -Path $moduleRoot -ChildPath 'maester-tests')
  (Join-Path -Path $moduleRoot -ChildPath 'tests')
)

$testsPath = $null
foreach ($candidate in $testsCandidates) {
  if (-not (Test-Path -Path $candidate -PathType Container)) {
    continue
  }

  $testFile = Get-ChildItem -Path $candidate -Recurse -Filter '*.Tests.ps1' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($testFile) {
    $testsPath = $candidate
    break
  }
}

if (-not $testsPath) {
  throw "Could not locate Maester test files under module path '$moduleRoot'."
}

Write-Output "Using Maester test path: $testsPath"

Write-Output "Running Invoke-Maester assessment."
$outputHtmlPath = Join-Path $tempRoot 'assessment.html'
$junitPath = Join-Path $tempRoot 'pester-junit.xml'

$pesterConfig = [PesterConfiguration]@{
  Run = @{
    # Drift is not an enabled host feature; exclude it before discovery.
    ExcludePath = @((Join-Path $testsPath 'Maester/Drift/MT1060Drift.tests.ps1'))
  }
  TestResult = @{ Enabled = $true; OutputFormat = 'JUnitXml'; OutputPath = $junitPath; OutputEncoding = 'UTF8' }
  Output = @{ Verbosity = 'None' }
  TestRegistry = @{
    Enabled = $false
  }
}

$maesterInvokeParameters = @{
  Path                = $testsPath
  OutputFolder        = $tempRoot
  OutputFolderFileName = 'assessment'
  PassThru            = $true
  NonInteractive      = $true
  DisableTelemetry    = $true
  SkipVersionCheck    = $true
  PesterConfiguration = $pesterConfig
}

$assessmentSuite = $null
$assessmentGraphErrors = @()
$previousDriftRoot = [Environment]::GetEnvironmentVariable('MAESTER_FOLDER_DRIFT', 'Process')
try {
  $assessmentSuite = New-Maester230AssessmentSuite -TestsPath $testsPath
  if ($assessmentSuite) {
    $testsPath = $assessmentSuite.TestsPath
    $maesterInvokeParameters.Path = $testsPath
    $maesterInvokeParameters.PesterConfiguration.Run.ExcludePath = @((Join-Path $testsPath 'Maester/Drift/MT1060Drift.tests.ps1'))
  }
  [Environment]::SetEnvironmentVariable('MAESTER_FOLDER_DRIFT', [System.Management.Automation.Language.NullString]::Value, 'Process')
  $ErrorActionPreference = 'Continue'
  # Keep stream errors separate from caught entitlement reads.
  $invocationOutput = @(Invoke-Maester @maesterInvokeParameters -ErrorVariable assessmentGraphErrors -Verbose 2>&1 3>$null 4>&1 5>$null 6>$null)
}
catch {
  throw 'assessment.invokeFailed'
}
finally {
  $ErrorActionPreference = 'Stop'
  $restoreDriftRoot = if ($null -eq $previousDriftRoot) {
    [System.Management.Automation.Language.NullString]::Value
  } else {
    $previousDriftRoot
  }
  [Environment]::SetEnvironmentVariable('MAESTER_FOLDER_DRIFT', $restoreDriftRoot, 'Process')
  if ($assessmentSuite) { Remove-Item -LiteralPath $assessmentSuite.Root -Recurse -Force -ErrorAction Stop }
}
$invocationOutput = @(Select-MaesterAssessmentInvocationOutput -Output $invocationOutput)
$invocationErrors = @($invocationOutput | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
$maesterOutput = @($invocationOutput | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
if ($assessmentGraphErrors) {
  Assert-Maester230EntitlementReads -TestsPath $testsPath -MaesterModuleBase $maesterModule.ModuleBase -InvocationErrors $assessmentGraphErrors
}
if ($invocationErrors.Count -gt 0) { throw 'assessment.invocationErrors' }
$assessmentEvidence = Get-MaesterAssessmentEvidence -Output $maesterOutput -JunitPath $junitPath -TestsPath $testsPath -ReportPath $outputHtmlPath
Write-Output 'Maester assessment health verified; policy findings may remain.'
Write-Output 'Invoke-Maester execution completed.'
Write-Output 'Maester run completed. Report generated successfully.'

# ──────────────────────────────────────────────
# Upload results to storage
# ──────────────────────────────────────────────

$storageToken = $null
if (-not [string]::IsNullOrWhiteSpace($StorageAccountName)) {
  $storageToken = Get-PlainToken -ResourceUrl 'https://storage.azure.com/'
  $timestamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'

  $datedArchiveBlob = "maester-report-$timestamp.html.gz"
  $compressedArchivePath = Join-Path -Path $tempRoot -ChildPath $datedArchiveBlob
  try {
    Compress-GzipFile -InputPath $outputHtmlPath -OutputPath $compressedArchivePath
    Set-BlobContent -AccountName $StorageAccountName -Container $ExportContainer -BlobName $datedArchiveBlob -SourcePath $compressedArchivePath -StorageToken $storageToken -ContentType 'application/gzip' -AccessTier 'Cool' -ContentEncoding 'gzip'
    Write-Output "Uploaded archived report (gzip): $datedArchiveBlob"
  }
  catch {
    Write-Warning "Archive upload failed: $($_.Exception.Message)"
  }

  try {
    Set-BlobContent -AccountName $StorageAccountName -Container $DashboardContainer -BlobName 'latest.html' -SourcePath $outputHtmlPath -StorageToken $storageToken -ContentType 'text/html' -AccessTier 'Cool'
    Write-Output "Uploaded latest report pointer: latest.html"
  }
  catch {
    throw "Latest report upload failed: $($_.Exception.Message)"
  }
}

# ──────────────────────────────────────────────
# Publish to web app (optional)
# ──────────────────────────────────────────────

if (-not [string]::IsNullOrWhiteSpace($WebAppName) -and -not [string]::IsNullOrWhiteSpace($WebAppResourceGroupName)) {
  Publish-WebAppContent -AppName $WebAppName -AppResourceGroupName $WebAppResourceGroupName -SourcePath $outputHtmlPath
}
elseif (-not [string]::IsNullOrWhiteSpace($WebAppName)) {
  Write-Warning "WebAppName is set to '$WebAppName' but WebAppResourceGroupName is missing. Skipping Web App content publish."
}

if (-not [string]::IsNullOrWhiteSpace($MailRecipient)) {
  $assessmentResult = @($maesterOutput | Where-Object { $null -ne $_ -and $_.PSObject.Properties['Tests'] })[0]
  $mailState = Invoke-MaesterMailOnce -AssessmentResult $assessmentResult -Recipient $MailRecipient `
    -Lane 'automation-account' -ExecutionKey (Get-MaesterMailExecutionKey) `
    -StorageAccountName $StorageAccountName -ClaimContainer $DashboardContainer -StorageToken $storageToken `
    -GetGraphToken { Get-PlainToken -ResourceUrl 'https://graph.microsoft.com/' }
  Write-Output "Mail dispatch: $mailState. Delivery remains unverified."
}

Write-Output "Runbook finished at $(Get-Date -Format 'u')"
