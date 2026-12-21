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
foreach ($name in 'Get-MaesterMailExecutionKey','Invoke-MaesterMailOnce') {
  $function = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
  }, $false)
  if (-not $function) { throw "Missing production function: $name" }
  . ([scriptblock]::Create($function.Extent.Text))
}
$script:authorized = $false
function Invoke-WebRequest {
  [CmdletBinding()]
  param($Method,[uri]$Uri,$Headers,$ContentType,$Body,[switch]$SkipHttpErrorCheck,$MaximumRedirection,$MaximumRetryCount,$TimeoutSec,$OperationTimeoutSeconds)
  if ($Method -cne 'Put' -or $Uri.AbsoluteUri -cnotmatch "^https://fixturemail[.]blob[.]core[.]windows[.]net/archive/maester-mail-dispatch/$Lane/[a-f0-9]{64}[.]json$" -or
      $Headers['If-None-Match'] -cne '*' -or $Headers.Authorization -cne 'Bearer fixture-token' -or
      $Headers['x-ms-blob-type'] -cne 'BlockBlob' -or $MaximumRedirection -ne 0 -or $MaximumRetryCount -ne 0) {
    throw 'unexpected claim transport'
  }
  Add-Content (Join-Path $Backend 'claims.log') $Uri.AbsolutePath
  if ($Mode -eq 'Denied') { return @{StatusCode=403;Headers=@{'x-ms-error-code'='AuthorizationPermissionMismatch'}} }
  $file = Join-Path $Backend ([IO.Path]::GetFileName($Uri.AbsolutePath))
  try {
    $claim = [IO.File]::Open($file, [IO.FileMode]::CreateNew)
    $claim.Dispose()
  }
  catch [IO.IOException] {
    if (-not [IO.File]::Exists($file)) { throw }
    return @{StatusCode=412;Headers=@{'x-ms-error-code'='ConditionNotMet'}}
  }
  if ($Mode -eq 'LostClaimReply') { throw [TimeoutException]::new('Claim accepted, response lost.') }
  $script:authorized = $true
  @{StatusCode=201;Headers=@{}}
}
function Send-MtMail {
  [CmdletBinding()]
  param($MaesterResults,$Recipient,$UserId,$TestResultsUri)
  if (-not $script:authorized -or $Recipient -cne 'recipient@example.invalid' -or
      $UserId -cne $Recipient -or $PSBoundParameters.ContainsKey('TestResultsUri') -or
      $MaesterResults.FailedCount -ne 1) { throw 'unexpected sender invocation' }
  Add-Content (Join-Path $Backend 'dispatches.log') "$Execution"
  if ($Mode -eq 'LostSendReply') { throw [TimeoutException]::new('Dispatch accepted, response lost.') }
  if ($Mode -eq 'EmittedSendError') { Write-Error 'Synthetic send error.' -ErrorAction Continue }
}
$key = if ($Lane -eq 'function-app') { Get-MaesterMailExecutionKey -Timer $timer -ValidationId $validation } else { Get-MaesterMailExecutionKey }
$recipient = if ($Mode -eq 'Disabled') { '' } else { 'recipient@example.invalid' }
$result = Invoke-MaesterMailOnce -AssessmentResult @{ FailedCount=1 } -Recipient $recipient -Lane $Lane `
  -ExecutionKey $key -StorageAccountName fixturemail -ArchiveContainer archive -StorageToken fixture-token
Write-Output "MAIL_STATE=$result"
