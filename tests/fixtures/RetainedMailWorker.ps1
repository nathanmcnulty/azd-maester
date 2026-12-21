#Requires -Version 7.6
param([string]$Path,[string]$Lane,[string]$Trigger,[int]$Execution,[string]$Backend,[string]$Mode)
$ErrorActionPreference = 'Stop'
$env:CONTAINER_APP_JOB_EXECUTION_NAME = "job-execution-$Execution"
$env:WEBSITE_SITE_NAME = 'func-offline-mail-fixture'
$env:SYSTEM_TEAMPROJECTID = '11111111-1111-4111-8111-111111111111'
$env:BUILD_BUILDID = "$Execution"
$env:SYSTEM_JOBATTEMPT = if ($Mode -eq 'LostSendReply') { '1' } else { '2' }
$fixtureId = "33333333-3333-4333-8333-33333333333$Execution"
$PSPrivateMetadata = @{JobId=@{Guid=$fixtureId}}
$timer = @{ScheduleStatus=@{Next="2026-12-0${Execution}T00:00:00Z"}}
$validation = if ($Trigger -eq 'validation') { $fixtureId } else { '' }
if ($Mode -eq 'NoExecutionIdentity') {
  $env:CONTAINER_APP_JOB_EXECUTION_NAME = ''
  $env:WEBSITE_SITE_NAME = ''
  $env:BUILD_BUILDID = ''
  $PSPrivateMetadata = @{}
}
$ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
foreach ($name in 'Get-MaesterMailExecutionKey','Test-MaesterMailCutover','Invoke-MaesterMailOnce') {
  $function = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
  }, $false)
  if (-not $function) { throw "Missing production function: $name" }
  . ([scriptblock]::Create($function.Extent.Text))
}
if ($Mode -cne 'CutoverHeld') {
  function Test-MaesterMailCutover { $true } # Exercise the underlying protocol with inert transports.
}
$script:authorized = $false
function Invoke-WebRequest {
  [CmdletBinding()]
  param($Method,[uri]$Uri,$Headers,$ContentType,$Body,[switch]$SkipHttpErrorCheck,$MaximumRedirection,$MaximumRetryCount,$TimeoutSec,$ConnectionTimeoutSeconds,$OperationTimeoutSeconds)
  if ($Mode -ceq 'CutoverHeld') { Add-Content (Join-Path $Backend 'held-attempts.log') 'unexpected'; throw 'Mail cutover must precede storage requests.' }
  if ($Method -ceq 'Head') {
    if ($Uri.AbsoluteUri -cne 'https://fixturemail.blob.core.windows.net/latest?restype=container' -or
        $Headers.Authorization -cne 'Bearer fixture-token' -or $MaximumRedirection -ne 0 -or $MaximumRetryCount -ne 0) {
      throw 'unexpected container privacy request'
    }
    $privacyHeaders = if ($Mode -ceq 'PublicClaimContainer') { @{ 'x-ms-blob-public-access' = 'blob' } } else { @{} }
    $status = if ($Mode -ceq 'UntypedHead') { '200' } else { 200 }
    return @{ StatusCode = $status; Headers = $privacyHeaders }
  }
  if ($Method -cne 'Put' -or $Uri.AbsoluteUri -cnotmatch "^https://fixturemail[.]blob[.]core[.]windows[.]net/latest/maester-mail-dispatch/$Lane/[a-f0-9]{64}[.]json$" -or
      $Headers['If-None-Match'] -cne '*' -or $Headers.Authorization -cne 'Bearer fixture-token' -or
      $Headers['x-ms-blob-type'] -cne 'BlockBlob' -or $MaximumRedirection -ne 0 -or $MaximumRetryCount -ne 0) {
    throw 'unexpected claim transport'
  }
  Add-Content (Join-Path $Backend 'claims.log') $Uri.AbsolutePath
  if ($Mode -eq 'Denied') { return @{StatusCode=403;Headers=@{'x-ms-error-code'='AuthorizationPermissionMismatch'}} }
  $container = $Uri.Segments[1].TrimEnd('/')
  $claimsPath = Join-Path $Backend "claim-store/$container"
  $null = [IO.Directory]::CreateDirectory($claimsPath)
  $file = Join-Path $claimsPath ([IO.Path]::GetFileName($Uri.AbsolutePath))
  try {
    $claim = [IO.File]::Open($file, [IO.FileMode]::CreateNew)
    try { $claim.Write([Text.Encoding]::UTF8.GetBytes($Body)) } finally { $claim.Dispose() }
  }
  catch [IO.IOException] {
    if (-not [IO.File]::Exists($file)) { throw }
    if ($Mode -ceq 'BlobExists') { return @{StatusCode=409;Headers=@{'x-ms-error-code'='BlobAlreadyExists'}} }
    if ($Mode -ceq 'DuplicateConflict') { return @{StatusCode=409;Headers=@{'x-ms-error-code'=@('BlobAlreadyExists','LeaseAlreadyPresent')}} }
    if ($Mode -ceq 'UntypedConflict') { return @{StatusCode='409';Headers=@{'x-ms-error-code'='BlobAlreadyExists'}} }
    if ($Mode -ceq 'OtherConflict') { return @{StatusCode=409;Headers=@{'x-ms-error-code'='LeaseAlreadyPresent'}} }
    if ($Mode -ceq 'WrongStatus') { return @{StatusCode=412;Headers=@{'x-ms-error-code'='BlobAlreadyExists'}} }
    return @{StatusCode=412;Headers=@{'x-ms-error-code'='ConditionNotMet'}}
  }
  if ($Mode -eq 'LostClaimReply') { throw [TimeoutException]::new('Claim accepted, response lost.') }
  $script:authorized = $true
  if ($Mode -ceq 'UntypedCreate') { return @{StatusCode='201';Headers=@{}} }
  if ($Mode -ceq 'ContradictoryCreate') { return @{StatusCode=201;Headers=@{'x-ms-error-code'='BlobAlreadyExists'}} }
  @{StatusCode=201;Headers=@{}}
}
function Get-MgContext {
  if ($Mode -ceq 'CutoverHeld') { Add-Content (Join-Path $Backend 'held-attempts.log') 'unexpected'; throw 'Mail cutover must precede Graph context lookup.' }
  $graphEnvironment = if ($Mode -ceq 'NonGlobalGraph') { 'USGov' } else { 'Global' }
  [pscustomobject]@{ Environment = $graphEnvironment }
}
function Send-MtMail {
  [CmdletBinding()]
  param($MaesterResults,$Recipient,$UserId,$TestResultsUri,$Subject,[switch]$CreateBodyOnly)
  if ($Mode -ceq 'CutoverHeld') { Add-Content (Join-Path $Backend 'held-attempts.log') 'unexpected'; throw 'Mail cutover must precede render.' }
  if (-not $CreateBodyOnly -or $Recipient -cne 'recipient@example.invalid' -or $Subject -cne 'Maester Test Results' -or
      $UserId -cne $Recipient -or $PSBoundParameters.ContainsKey('TestResultsUri') -or
      $MaesterResults.FailedCount -ne 1) { throw 'unexpected mail render request' }
  if ($Mode -ceq 'EmittedRenderError') { Write-Error 'Synthetic render diagnostic.' -ErrorAction Continue }
  @{ message = @{ subject = $Subject; body = @{ contentType = 'HTML'; content = '<html>fixture</html>' }
      toRecipients = @(@{ emailAddress = @{ address = $Recipient } }) }; saveToSentItems = 'false' }
}
function Invoke-MaesterMailChild {
  param($Executable,$UserId,$Token,$Body)
  $message = $Body | ConvertFrom-Json
  if (-not $script:authorized -or $UserId -cne 'recipient@example.invalid' -or $Token -cne 'fixture-graph-token' -or
      $message.message.subject -cne 'Maester Test Results' -or $message.message.body.content -cne '<html>fixture</html>' -or
      $message.saveToSentItems -isnot [bool] -or $message.saveToSentItems) { throw 'unexpected isolated dispatch' }
  Add-Content (Join-Path $Backend 'dispatches.log') "$Execution"
  if ($Mode -eq 'LostSendReply') { throw [TimeoutException]::new('Dispatch accepted, response lost.') }
  if ($Mode -eq 'RejectedSend') { throw 'Synthetic HTTP 403 response.' }
}
$key = if ($Lane -eq 'function-app') { Get-MaesterMailExecutionKey -Timer $timer -ValidationId $validation } else { Get-MaesterMailExecutionKey }
$recipient = if ($Mode -eq 'Disabled') { '' } else { 'recipient@example.invalid' }
$result = Invoke-MaesterMailOnce -AssessmentResult @{ FailedCount=1 } -Recipient $recipient -Lane $Lane `
  -ExecutionKey $key -StorageAccountName fixturemail -ClaimContainer $(if ($Mode -ceq 'ArchiveClaimContainer') { 'archive' } else { 'latest' }) `
  -StorageToken fixture-token -GetGraphToken {
    if ($Mode -ceq 'CutoverHeld') { Add-Content (Join-Path $Backend 'held-attempts.log') 'unexpected'; throw 'Mail cutover must precede Graph token.' }
    'fixture-graph-token'
  }
Write-Output "MAIL_STATE=$result"
