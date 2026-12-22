#Requires -Version 7.6
# MaesterTimerTrigger/run.ps1
# Timer-triggered Azure Function that runs Maester assessments.
# Reads configuration from Function App application settings (environment variables).

param($Timer, $TriggerMetadata, [string]$ValidationId)

$ErrorActionPreference = 'Continue'
$ConfirmPreference = 'None'

# Global stopwatch for timing diagnostics
$script:sw = [System.Diagnostics.Stopwatch]::StartNew()

function Write-Step {
  param([Parameter(Mandatory = $true)][string]$Message)
  $elapsed = $script:sw.Elapsed.ToString('mm\:ss')
  Write-Output "[$elapsed] $Message"
}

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
  param($Timer, [string]$ValidationId)

  $site = $env:WEBSITE_SITE_NAME
  if ($site -notmatch '^[a-z0-9][a-z0-9-]{0,62}\z') { return }
  $site = $site.ToLowerInvariant()
  if ($ValidationId) {
    $request = [guid]::Empty
    if ([guid]::TryParse($ValidationId, [ref]$request) -and $request -ne [guid]::Empty) {
      "$site/validation/$($request.ToString('D'))"
    }
    return
  }

  # The monitored event carries the due occurrence in Next until the timer
  # listener records the next scheduled occurrence after invocation.
  $due = $Timer.ScheduleStatus.Next
  $occurrence = [datetimeoffset]::MinValue
  if ($due -is [datetimeoffset]) {
    $occurrence = $due
  }
  elseif ($due -is [datetime] -and $due.Kind -ne [DateTimeKind]::Unspecified) {
    $occurrence = [datetimeoffset]$due
  }
  elseif ($due -is [string] -and $due -match '(?:Z|[+-][0-9]{2}:[0-9]{2})\z') {
    [void][datetimeoffset]::TryParse($due, [Globalization.CultureInfo]::InvariantCulture,
      [Globalization.DateTimeStyles]::None, [ref]$occurrence)
  }
  if ($occurrence -ne [datetimeoffset]::MinValue) {
    "$site/timer/$($occurrence.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture))"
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
    'Authorization'    = "Bearer $StorageToken"
    'x-ms-version'     = '2021-12-02'
    'x-ms-date'        = [datetime]::UtcNow.ToString('R', [Globalization.CultureInfo]::InvariantCulture)
    'x-ms-blob-type'   = 'BlockBlob'
    'x-ms-access-tier' = $AccessTier
  }

  if (-not [string]::IsNullOrWhiteSpace($ContentEncoding)) {
    $headers['x-ms-blob-content-encoding'] = $ContentEncoding
  }

  Invoke-RestMethod -Method Put -Uri $uri -Headers $headers -InFile $SourcePath -ContentType $ContentType -ErrorAction Stop | Out-Null
}

function Write-ValidationReceipt {
  param([Parameter(Mandatory)][ValidateSet('Succeeded', 'Failed')][string]$Status)
  if (-not $ValidationId) { return }
  if ([string]::IsNullOrWhiteSpace($StorageAccountName)) {
    throw 'Validation receipt cannot be written without STORAGE_ACCOUNT_NAME.'
  }
  $receiptPath = [IO.Path]::GetTempFileName()
  try {
    [pscustomobject]@{
      schemaVersion = 1
      validationId = $ValidationId
      invocationId = $validationInvocationId
      status = $Status
      completedAt = (Get-Date).ToUniversalTime().ToString('o')
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath $receiptPath -Encoding utf8
    $token = Get-PlainToken -ResourceUrl 'https://storage.azure.com/'
    Set-BlobContent -AccountName $StorageAccountName -Container 'validation' -BlobName "$ValidationId.json" `
      -SourcePath $receiptPath -StorageToken $token -ContentType 'application/json' -AccessTier 'Hot'
  }
  finally { Remove-Item -LiteralPath $receiptPath -Force -ErrorAction SilentlyContinue }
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

  $armToken = Get-PlainToken -ResourceUrl 'https://management.azure.com/'
  $kuduHeaders = @{
    'Authorization' = "Bearer $armToken"
    'If-Match'      = '*'
  }

  $kuduUri = "https://$AppName.scm.azurewebsites.net/api/vfs/site/wwwroot/index.html"
  Invoke-RestMethod -Method Put -Uri $kuduUri -Headers $kuduHeaders -InFile $SourcePath -ContentType 'text/html' -ErrorAction Stop | Out-Null

  Write-Output "Published latest report to Web App '$AppName' as index.html"
}

function Import-LockedModule {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Version)
  $moduleRoot = Join-Path (Split-Path $PSScriptRoot -Parent) 'Modules'
  $moduleDirectory = Join-Path (Join-Path $moduleRoot $Name) $Version
  $manifest = Join-Path $moduleDirectory "$Name.psd1"
  $stopwatch = [Diagnostics.Stopwatch]::StartNew()
  $stage = 'Failed'
  Write-Information "MaesterImport module=$Name version=$Version stage=Started" -InformationAction Continue
  try {
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
      throw "Required locked module '$Name/$Version' is missing from the function package."
    }
    $pathComparer = if ($IsWindows) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
    $loaded = Import-Module -Name $manifest -Force -PassThru -ErrorAction Stop |
      Where-Object {
        $_.Name -eq $Name -and $_.Version -eq [version]$Version -and $pathComparer.Equals($_.ModuleBase, $moduleDirectory)
      } |
      Select-Object -First 1
    if (-not $loaded) {
      throw "Required locked module '$Name/$Version' did not import from its locked package directory."
    }
    $stage = 'Completed'
  }
  finally {
    Write-Information "MaesterImport module=$Name version=$Version stage=$stage elapsedMs=$($stopwatch.ElapsedMilliseconds)" -InformationAction Continue
  }
}

# ──────────────────────────────────────────────
# Read configuration from app settings
# ──────────────────────────────────────────────

Write-Step "Starting Maester function trigger"

$validationInvocationId = $null
if ($ValidationId) {
  $requestGuid = [guid]::Empty
  $invocationGuid = [guid]::Empty
  # The PowerShell worker adds these fields from its invocation request and
  # loaded function, including for an admin-triggered execution.
  if (-not [guid]::TryParse($ValidationId, [ref]$requestGuid) -or $requestGuid -eq [guid]::Empty -or
      $TriggerMetadata -isnot [Collections.IDictionary] -or
      $TriggerMetadata.FunctionName -isnot [string] -or $TriggerMetadata.FunctionName -cne 'MaesterValidationTrigger' -or
      $TriggerMetadata.InvocationId -isnot [string] -or
      -not [guid]::TryParse($TriggerMetadata.InvocationId, [ref]$invocationGuid) -or $invocationGuid -eq [guid]::Empty) {
    throw 'Validation invocation metadata is missing or invalid.'
  }
  $ValidationId = $requestGuid.ToString('D')
  $validationInvocationId = $invocationGuid.ToString('D')
}

if ($Timer.IsPastDue) {
  Write-Step 'Timer trigger is past due. Running immediately.'
}

try {

$StorageAccountName = $env:STORAGE_ACCOUNT_NAME
$includeExchange = ConvertTo-BoolOrDefault -Value $env:INCLUDE_EXCHANGE -Default $false
$includeTeams = ConvertTo-BoolOrDefault -Value $env:INCLUDE_TEAMS -Default $false
$includeAzure = ConvertTo-BoolOrDefault -Value $env:INCLUDE_AZURE -Default $false
$MailRecipient = $env:MAIL_RECIPIENT
$WebAppName = $env:WEB_APP_NAME
$WebAppResourceGroupName = $env:WEB_APP_RESOURCE_GROUP_NAME
$ExportContainer = 'archive'
$DashboardContainer = 'latest'

Write-Step "Config: Exchange=$includeExchange, Teams=$includeTeams, Azure=$includeAzure, Storage=$StorageAccountName"

# ──────────────────────────────────────────────
# Authenticate and connect
# ──────────────────────────────────────────────

Write-Step 'Importing core modules'
Import-LockedModule -Name 'Az.Accounts' -Version '5.5.3'
Import-LockedModule -Name 'Microsoft.Graph.Authentication' -Version '2.41.0'
Import-LockedModule -Name 'Pester' -Version '6.2.0'
Import-LockedModule -Name 'Maester' -Version '2.3.0'
Write-Information 'MaesterImport module=Maester.AssessmentEvidence version=local stage=Started' -InformationAction Continue
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'Maester.AssessmentEvidence.psm1') -Force -ErrorAction Stop
Write-Information 'MaesterImport module=Maester.AssessmentEvidence version=local stage=Completed' -InformationAction Continue
Import-LockedModule -Name 'DnsClient-PS' -Version '1.2.1'
if ($includeExchange) {
  Import-LockedModule -Name 'PackageManagement' -Version '1.4.8.1'
  Import-LockedModule -Name 'PowerShellGet' -Version '2.2.5'
  Import-LockedModule -Name 'ExchangeOnlineManagement' -Version '3.10.1'
}
if ($includeTeams) { Import-LockedModule -Name 'MicrosoftTeams' -Version '8.0.0' }
Write-Step 'Core modules imported'

# Ensure context autosave is disabled (profile.ps1 should do this, but guard against
# edge cases where the profile check did not fire).
Disable-AzContextAutosave -Scope Process -ErrorAction SilentlyContinue | Out-Null

# Connect with managed identity (profile.ps1 may already have done this)
$azCtx = Get-AzContext -ErrorAction SilentlyContinue
if (-not $azCtx) {
  Write-Step 'No Az context found. Connecting with managed identity...'
  Connect-AzAccount -Identity -ErrorAction Stop | Out-Null
}
else {
  Write-Step "Az context already established (Account: $($azCtx.Account.Id))"
}

Write-Step 'Connecting to Microsoft Graph with managed identity'
Connect-MgGraph -Identity -NoWelcome -ErrorAction Stop | Out-Null
Write-Step 'Microsoft Graph connection established'

$tenantId = $null
try {
  $ctx = Get-MgContext
  if ($ctx -and $ctx.TenantId) {
    $tenantId = $ctx.TenantId
  }
}
catch {
}

$moera = $null
if ($includeExchange) {
  Write-Step 'IncludeExchange enabled. Attempting Exchange Online connection using managed identity.'
  try {

    # Resolve tenant initial domain (MOERA) for Organization parameter
    try {
      $domains = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/domains'
      if ($domains -and $domains.value) {
        $initial = @($domains.value | Where-Object { $_.isInitial -eq $true }) | Select-Object -First 1
        if ($initial -and $initial.id) {
          $moera = $initial.id
          Write-Step "Resolved MOERA domain: $moera"
        }
      }
    }
    catch {
      Write-Warning ("Could not resolve tenant initial domain for Exchange. Error: {0}" -f $_.Exception.Message)
    }

    # Retry Exchange connection with backoff to handle permission replication delays.
    # After initial provisioning, Exchange.ManageAsApp and View-Only Configuration
    # role assignments can take 10-30+ minutes to propagate.
    $exoConnected = $false
    $exoMaxAttempts = 3
    $exoRetryDelay = 10
    for ($exoAttempt = 1; $exoAttempt -le $exoMaxAttempts; $exoAttempt++) {
      try {
        Write-Step "Exchange connection attempt $exoAttempt/$exoMaxAttempts"
        try {
          Connect-ExchangeOnline -ManagedIdentity -ShowBanner:$false | Out-Null
        }
        catch {
          if ($moera) {
            Write-Step "Retrying Exchange connection with Organization parameter"
            Connect-ExchangeOnline -ManagedIdentity -Organization $moera -ShowBanner:$false | Out-Null
          }
          else {
            throw
          }
        }
        $exoConnected = $true
        Write-Step 'Exchange Online connection established.'
        break
      }
      catch {
        if ($exoAttempt -lt $exoMaxAttempts) {
          Write-Warning ("Exchange Online connection attempt {0}/{1} failed: {2}. Retrying in {3}s (permissions may still be replicating)..." -f $exoAttempt, $exoMaxAttempts, $_.Exception.Message, $exoRetryDelay)
          Start-Sleep -Seconds $exoRetryDelay
          $exoRetryDelay = [Math]::Min($exoRetryDelay * 2, 30)
        }
        else {
          Write-Warning ("Exchange Online connection failed after {0} attempts. Exchange-related tests will be skipped. Last error: {1}" -f $exoMaxAttempts, $_.Exception.Message)
        }
      }
    }

    # Connect to Security & Compliance PowerShell (IPPS) using managed identity
    if ($exoConnected) {
      try {
        Write-Step 'Connecting to Security & Compliance (IPPS)'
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
        Write-Step 'Security & Compliance (IPPS) connection established.'
      }
      catch {
        Write-Warning ("Security & Compliance (IPPS) connection failed. Compliance-related tests may be skipped. Error: {0}" -f $_.Exception.Message)
      }
    }
  }
  catch {
    Write-Warning ("Exchange Online setup failed. Exchange-related tests will be skipped. Error: {0}" -f $_.Exception.Message)
  }
}

if ($includeTeams) {
  Write-Step 'IncludeTeams enabled. Attempting Microsoft Teams connection using managed identity.'

  # Retry Teams connection with backoff to handle Entra directory role replication delays.
  $teamsConnected = $false
  $teamsMaxAttempts = 3
  $teamsRetryDelay = 10
  for ($teamsAttempt = 1; $teamsAttempt -le $teamsMaxAttempts; $teamsAttempt++) {
    try {
      Write-Step "Teams connection attempt $teamsAttempt/$teamsMaxAttempts"
      try {
        Connect-MicrosoftTeams -Identity | Out-Null
      }
      catch {
        if ($tenantId) {
          Write-Step "Retrying Teams connection with TenantId parameter"
          Connect-MicrosoftTeams -Identity -TenantId $tenantId | Out-Null
        }
        else {
          throw
        }
      }
      $teamsConnected = $true
      Write-Step 'Microsoft Teams connection established.'
      break
    }
    catch {
      if ($teamsAttempt -lt $teamsMaxAttempts) {
        Write-Warning ("Microsoft Teams connection attempt {0}/{1} failed: {2}. Retrying in {3}s (permissions may still be replicating)..." -f $teamsAttempt, $teamsMaxAttempts, $_.Exception.Message, $teamsRetryDelay)
        Start-Sleep -Seconds $teamsRetryDelay
        $teamsRetryDelay = [Math]::Min($teamsRetryDelay * 2, 30)
      }
      else {
        Write-Warning ("Microsoft Teams connection failed after {0} attempts. Teams-related tests will be skipped. Last error: {1}" -f $teamsMaxAttempts, $_.Exception.Message)
      }
    }
  }
}

if ($includeAzure) {
  Write-Step 'IncludeAzure enabled. Azure connection is already established via Connect-AzAccount -Identity.'
}

# ──────────────────────────────────────────────
# Run Maester tests
# ──────────────────────────────────────────────

$tempBase = [System.IO.Path]::GetTempPath()
$tempRoot = Join-Path -Path $tempBase -ChildPath ("maester-{0}-{1}" -f (Get-Date -Format 'yyyyMMddHHmmss'), [guid]::NewGuid().ToString('N'))
New-Item -Path $tempRoot -ItemType Directory -Force | Out-Null
Write-Step "Temp output folder: $tempRoot"

$maesterModule = Get-Module -Name Maester |
  Where-Object { $_.Version -eq [version]'2.3.0' } |
  Select-Object -First 1
if (-not $maesterModule) {
  throw 'Maester module version 2.3.0 was not found after import.'
}
Write-Step "Maester module version: $($maesterModule.Version) at $($maesterModule.ModuleBase)"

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

Write-Step "Using Maester test path: $testsPath"

$testFileCount = (Get-ChildItem -Path $testsPath -Recurse -Filter '*.Tests.ps1' -ErrorAction SilentlyContinue).Count
Write-Step "Found $testFileCount test file(s)"

$junitPath = Join-Path $tempRoot 'pester-junit.xml'
$pesterConfig = [PesterConfiguration]@{
  Run = @{
    # Drift is not enabled by this host; exclude it before input discovery.
    ExcludePath = @((Join-Path $testsPath 'Maester/Drift/MT1060Drift.tests.ps1'))
  }
  TestResult = @{ Enabled = $true; OutputFormat = 'JUnitXml'; OutputPath = $junitPath; OutputEncoding = 'UTF8' }
  TestRegistry = @{
    Enabled = $false
  }
}

$maesterInvokeParameters = @{
  Path                = $testsPath
  OutputFolder        = $tempRoot
  NonInteractive      = $true
  PassThru            = $true
  OutputFolderFileName = 'assessment'
  DisableTelemetry    = $true
  SkipVersionCheck    = $true
  PesterConfiguration = $pesterConfig
}

Write-Step "Running Invoke-Maester from test path '$testsPath'"
$assessmentSuite = $null
$assessmentGraphErrors = @()
$previousDriftRoot = [Environment]::GetEnvironmentVariable('MAESTER_FOLDER_DRIFT', 'Process')
$previousErrorActionPreference = $ErrorActionPreference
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
  $invocationOutput = @(Invoke-Maester @maesterInvokeParameters -ErrorVariable assessmentGraphErrors -Verbose 2>&1 4>&1)
}
catch {
  throw "Invoke-Maester failed: $($_.Exception.Message)"
}
finally {
  $ErrorActionPreference = $previousErrorActionPreference
  $restoreDriftRoot = if ($null -eq $previousDriftRoot) { [System.Management.Automation.Language.NullString]::Value } else { $previousDriftRoot }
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
Write-Step 'Invoke-Maester execution completed'

# ──────────────────────────────────────────────
# Locate generated report
# ──────────────────────────────────────────────

$outputHtmlPath = Join-Path $tempRoot 'assessment.html'
$assessmentEvidence = Get-MaesterAssessmentEvidence -Output $maesterOutput -JunitPath $junitPath -TestsPath $testsPath -ReportPath $outputHtmlPath -ErrorAction Stop
Write-Step ("Assessment counts: {0}" -f ($assessmentEvidence.Counts | ConvertTo-Json -Compress))
Write-Step 'Assessment health verified. Policy findings and service coverage are reported separately; mail delivery is unverified.'

Write-Step 'Maester run completed. Report generated successfully.'

# ──────────────────────────────────────────────
# Upload results to storage
# ──────────────────────────────────────────────

$storageToken = $null
if (-not [string]::IsNullOrWhiteSpace($StorageAccountName)) {
  Write-Step 'Acquiring storage token'
  $storageToken = Get-PlainToken -ResourceUrl 'https://storage.azure.com/'
  $timestamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'

  $datedArchiveBlob = "maester-report-$timestamp.html.gz"
  $compressedArchivePath = Join-Path -Path $tempRoot -ChildPath $datedArchiveBlob
  try {
    Write-Step "Uploading archive blob: $datedArchiveBlob"
    Compress-GzipFile -InputPath $outputHtmlPath -OutputPath $compressedArchivePath
    Set-BlobContent -AccountName $StorageAccountName -Container $ExportContainer -BlobName $datedArchiveBlob -SourcePath $compressedArchivePath -StorageToken $storageToken -ContentType 'application/gzip' -AccessTier 'Cool' -ContentEncoding 'gzip'
    Write-Step "Uploaded archived report (gzip): $datedArchiveBlob"
  }
  catch {
    Write-Warning "Archive upload failed: $($_.Exception.Message)"
  }

  try {
    Write-Step 'Uploading latest.html'
    Set-BlobContent -AccountName $StorageAccountName -Container $DashboardContainer -BlobName 'latest.html' -SourcePath $outputHtmlPath -StorageToken $storageToken -ContentType 'text/html' -AccessTier 'Cool'
    Write-Step 'Uploaded latest report pointer: latest.html'
  }
  catch {
    throw "Latest report upload failed: $($_.Exception.Message)"
  }
}

# ──────────────────────────────────────────────
# Publish to web app (optional)
# ──────────────────────────────────────────────

if (-not [string]::IsNullOrWhiteSpace($WebAppName) -and -not [string]::IsNullOrWhiteSpace($WebAppResourceGroupName)) {
  Write-Step "Publishing report to Web App '$WebAppName'"
  Publish-WebAppContent -AppName $WebAppName -AppResourceGroupName $WebAppResourceGroupName -SourcePath $outputHtmlPath
}
elseif (-not [string]::IsNullOrWhiteSpace($WebAppName)) {
  Write-Warning "WEB_APP_NAME is set to '$WebAppName' but WEB_APP_RESOURCE_GROUP_NAME is missing. Skipping Web App content publish."
}

Write-Step "Function trigger completed successfully"
Write-ValidationReceipt -Status 'Succeeded'

if (-not [string]::IsNullOrWhiteSpace($MailRecipient)) {
  $assessmentResult = @($maesterOutput | Where-Object { $null -ne $_ -and $_.PSObject.Properties['Tests'] })[0]
  $mailState = Invoke-MaesterMailOnce -AssessmentResult $assessmentResult -Recipient $MailRecipient `
    -Lane 'function-app' -ExecutionKey (Get-MaesterMailExecutionKey -Timer $Timer -ValidationId $ValidationId) `
    -StorageAccountName $StorageAccountName -ClaimContainer $DashboardContainer -StorageToken $storageToken `
    -GetGraphToken { Get-PlainToken -ResourceUrl 'https://graph.microsoft.com/' }
  Write-Output "Mail dispatch: $mailState. Delivery remains unverified."
}

}
catch {
  $runError = $_
  if ($ValidationId) {
    try { Write-ValidationReceipt -Status 'Failed' }
    catch { Write-Warning "Could not write failed validation receipt: $($_.Exception.Message)" }
  }
  Write-Step "FATAL ERROR: $($runError.Exception.Message)"
  Write-Step "Error details: $($runError.ScriptStackTrace)"
  throw $runError
}
