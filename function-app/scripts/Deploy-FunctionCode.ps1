#Requires -Version 7.6
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$SubscriptionId,

  [Parameter(Mandatory = $false)]
  [string]$TenantId,

  [Parameter(Mandatory = $true)]
  [string]$ResourceGroupName,

  [Parameter(Mandatory = $true)]
  [string]$FunctionAppName,

  [Parameter(Mandatory = $false)]
  [switch]$IncludeExchange,

  [Parameter(Mandatory = $false)]
  [switch]$IncludeTeams,

  [Parameter(Mandatory = $false)]
  [ValidateSet('FC1', 'B1')]
  [string]$Plan = 'FC1',

  [Parameter(Mandatory = $false)]
  [ValidateRange(1, 3600)]
  [int]$DeploymentTimeoutSeconds = 600,

  [string]$PreparedPackagePath,
  [switch]$Apply,
  [string]$ApprovedPlanHash
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-SetupHelpers.psm1')
Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1')
if ([string]::IsNullOrWhiteSpace($TenantId)) { $TenantId = $env:AZURE_TENANT_ID }
if ([string]::IsNullOrWhiteSpace($TenantId)) {
  throw 'TenantId is required. Pass -TenantId or set AZURE_TENANT_ID to the expected tenant.'
}
# Fail before package preparation or module downloads, independently of the caller.
$target = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
$SubscriptionId = $target.id
$TenantId = $target.tenantId

if ($ResourceGroupName -notmatch '^[A-Za-z0-9_().-]{1,90}$' -or $FunctionAppName -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{1,58}[A-Za-z0-9]$') {
  throw 'Specify an exact Function app and resource group name.'
}
if ($Apply -and ([string]::IsNullOrWhiteSpace($PreparedPackagePath) -or $ApprovedPlanHash -cnotmatch '^[a-f0-9]{64}$')) {
  throw 'Applying source publication requires the prepared ZIP and its approved plan hash.'
}

function Set-FunctionFlexArchivePermissions {
  param([Parameter(Mandatory)][string]$Path)

  # Flex mounts the ZIP under another identity. Adjust entries without changing
  # source or staging permissions, before calculating the approval hash.
  $archive = [IO.Compression.ZipFile]::Open($Path, [IO.Compression.ZipArchiveMode]::Update)
  try {
    foreach ($entry in $archive.Entries) {
      $mode = $entry.ExternalAttributes -shr 16
      $permissions = [IO.UnixFileMode]'GroupRead,OtherRead'
      if ($entry.FullName.EndsWith('/') -or ($mode -band [int][IO.UnixFileMode]::UserExecute)) {
        $permissions = $permissions -bor [IO.UnixFileMode]'GroupExecute,OtherExecute'
      }
      $entry.ExternalAttributes = $entry.ExternalAttributes -bor ([int]$permissions -shl 16)
    }
  } finally {
    $archive.Dispose()
  }
}

function Get-FunctionZipCreatorPlatforms {
  param([IO.Stream]$Stream, $Entries)

  # ZipArchive exposes the attributes but not the central-directory creator OS.
  # Read that metadata from the same stream, using the single-disk ZIP/ZIP64 footer.
  $invalid = 'The prepared FC1 ZIP creator metadata could not be verified.'
  $tail = [byte[]]::new([int][Math]::Min($Stream.Length, 65557))
  $tailOffset = $Stream.Length - $tail.Length
  $Stream.Position = $tailOffset
  $Stream.ReadExactly($tail, 0, $tail.Length)
  $end = $tail.Length - 22
  while ($end -ge 0 -and (
      $tail[$end] -ne 0x50 -or $tail[$end + 1] -ne 0x4b -or
      $tail[$end + 2] -ne 0x05 -or $tail[$end + 3] -ne 0x06 -or
      $end + 22 + $tail[$end + 20] + ([int]$tail[$end + 21] -shl 8) -ne $tail.Length)) {
    $end--
  }
  if ($end -lt 0) { throw $invalid }

  $footerOffset = $tailOffset + $end
  $reader = [IO.BinaryReader]::new($Stream, [Text.Encoding]::UTF8, $true)
  try {
    $Stream.Position = $footerOffset + 4
    if ($reader.ReadUInt32() -ne 0) { throw $invalid }
    $onDisk = $reader.ReadUInt16()
    $total = $reader.ReadUInt16()
    $size = [uint64]$reader.ReadUInt32()
    $offset = [uint64]$reader.ReadUInt32()
    if ($size -eq [uint32]::MaxValue -or $offset -eq [uint32]::MaxValue -or $total -ne $Entries.Count) {
      if ($footerOffset -lt 20) { throw $invalid }
      $Stream.Position = $footerOffset - 20
      if ($reader.ReadUInt32() -ne 0x07064b50 -or $reader.ReadUInt32() -ne 0) { throw $invalid }
      $zip64Offset = $reader.ReadUInt64()
      if ($reader.ReadUInt32() -ne 1 -or $footerOffset -lt 76 -or $zip64Offset -gt ($footerOffset - 76)) {
        throw $invalid
      }
      $Stream.Position = [long]$zip64Offset
      if ($reader.ReadUInt32() -ne 0x06064b50) { throw $invalid }
      $Stream.Position += 12 # Record size and version fields.
      if ($reader.ReadUInt64() -ne 0) { throw $invalid }
      $onDisk = $reader.ReadUInt64()
      $total = $reader.ReadUInt64()
      $size = $reader.ReadUInt64()
      $offset = $reader.ReadUInt64()
      $footerOffset = [long]$zip64Offset
    }
    if ($onDisk -ne $total -or $total -ne $Entries.Count -or $offset -gt $footerOffset -or
        $size -gt ($footerOffset - $offset)) {
      throw $invalid
    }

    $directoryEnd = [long]($offset + $size)
    $Stream.Position = [long]$offset
    $platforms = [byte[]]::new($Entries.Count)
    for ($index = 0; $index -lt $Entries.Count; $index++) {
      if ($directoryEnd - $Stream.Position -lt 46 -or $reader.ReadUInt32() -ne 0x02014b50) { throw $invalid }
      $platforms[$index] = $reader.ReadUInt16() -shr 8
      $Stream.Position += 22
      $variableBytes = [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16()
      $Stream.Position += 4
      if ($reader.ReadInt32() -ne $Entries[$index].ExternalAttributes -or
          $directoryEnd - $Stream.Position -lt (4 + $variableBytes)) {
        throw $invalid
      }
      $Stream.Position += 4 + $variableBytes
    }
    return ,$platforms
  } finally {
    $reader.Dispose()
  }
}

function Assert-PreparedFunctionFlexArchivePermissions {
  param([Parameter(Mandatory)][string]$Path)

  $read = [int][IO.UnixFileMode]'GroupRead,OtherRead'
  $traverse = [int][IO.UnixFileMode]'GroupExecute,OtherExecute'
  $stream = [IO.File]::OpenRead($Path)
  try {
    $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
      $entries = $archive.Entries
      $platforms = $null
      for ($index = 0; $index -lt $entries.Count; $index++) {
        $entry = $entries[$index]
        $attributes = $entry.ExternalAttributes
        $mode = ($attributes -shr 16) -band 0xffff
        if ($mode -eq 0) {
          if ($null -eq $platforms) { $platforms = Get-FunctionZipCreatorPlatforms -Stream $stream -Entries $entries }
          # DOS, NTFS and VFAT can omit the mode. A zero Unix mode is explicit and unreadable.
          if ($platforms[$index] -in 0, 10, 14) { continue }
        }
        $isDirectory = $entry.FullName.EndsWith('/') -or ($attributes -band 0x10) -or ($mode -band 0xf000) -eq 0x4000
        $required = $read
        if ($isDirectory -or ($mode -band [int][IO.UnixFileMode]::UserExecute)) {
          $required = $required -bor $traverse
        }
        if (($mode -band $required) -ne $required) {
          throw 'The prepared FC1 ZIP contains an entry without portable access permissions. Rebuild the archive and review the new plan.'
        }
      }
    } finally {
      $archive.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
}

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$temporaryRoot = (Resolve-Path -LiteralPath $env:TEMP -ErrorAction Stop).ProviderPath
if ($PreparedPackagePath) {
  $package = Get-Item -LiteralPath $PreparedPackagePath -ErrorAction Stop
  if ($package.PSIsContainer -or $package.Extension -ine '.zip') { throw 'The prepared package must be an existing ZIP file.' }
  $zipPath = $package.FullName
  if ($Plan -eq 'FC1' -and -not $Apply) {
    Assert-PreparedFunctionFlexArchivePermissions -Path $zipPath
  }
} else {
  $srcPath = Join-Path -Path $projectRoot -ChildPath 'src'

  if (-not (Test-Path -Path $srcPath -PathType Container)) {
    throw "Function app source directory was not found: $srcPath"
  }

  $requiredFiles = @('host.json', 'requirements.psd1', 'profile.ps1')
  foreach ($file in $requiredFiles) {
    $filePath = Join-Path -Path $srcPath -ChildPath $file
    if (-not (Test-Path -Path $filePath)) {
      throw "Required function app file is missing: $filePath"
    }
  }

  $triggerPath = Join-Path -Path $srcPath -ChildPath 'MaesterTimerTrigger'
  if (-not (Test-Path -Path $triggerPath -PathType Container)) {
    throw "Timer trigger function directory was not found: $triggerPath"
  }

  # Create a unique staging copy without modifying the source tree.
  $stagingPath = Join-Path -Path $temporaryRoot -ChildPath "func-staging-$([guid]::NewGuid().ToString('N'))"
  Copy-Item -Path $srcPath -Destination $stagingPath -Recurse -Force

  $hostJsonPath = Join-Path -Path $stagingPath -ChildPath 'host.json'

  # Bundle exact, SHA-256 verified modules for every hosting plan. Managed
  # dependencies and Save-Module can otherwise drift between deployments.
  $hostJson = Get-Content -LiteralPath $hostJsonPath -Raw | ConvertFrom-Json
  $hostJson.managedDependency = [pscustomobject]@{ enabled = $false }
  $hostJson | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $hostJsonPath -Encoding utf8
  Set-Content -LiteralPath (Join-Path $stagingPath 'requirements.psd1') -Value '@{}' -Encoding utf8

  $moduleNames = @('Az.Accounts', 'Microsoft.Graph.Authentication', 'Maester', 'Pester', 'DnsClient-PS')
  if ($IncludeExchange) { $moduleNames += @('ExchangeOnlineManagement', 'PackageManagement', 'PowerShellGet') }
  if ($IncludeTeams) { $moduleNames += 'MicrosoftTeams' }
  $modulesPath = Join-Path $stagingPath 'Modules'
  New-Item -ItemType Directory -Path $modulesPath -Force | Out-Null
  & (Join-Path $PSScriptRoot 'Install-LockedModules.ps1') -LockPath (Join-Path $projectRoot 'runtime-packages.lock.json') -DestinationRoot $modulesPath -PackageNames $moduleNames
  if (-not $?) { throw 'Locked module installer did not complete.' }

  $zipFileName = "function-app-deploy-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N')).zip"
  $zipPath = Join-Path -Path $temporaryRoot -ChildPath $zipFileName

  Write-Host "Creating deployment package from staging directory"

  if (Test-Path -LiteralPath $zipPath) {
    throw "Refusing to overwrite an existing deployment package: $zipPath"
  }

  # Use .NET compression to create the zip reliably
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingPath, $zipPath)
  if ($Plan -eq 'FC1' -and ($IsLinux -or $IsMacOS)) {
    Set-FunctionFlexArchivePermissions -Path $zipPath
  }

  $zipSizeKB = [math]::Round((Get-Item $zipPath).Length / 1024, 1)
  Write-Host "Deployment package created: $zipPath ($zipSizeKB KB)"

  Remove-Item -LiteralPath $stagingPath -Recurse -Force
}

$resourceId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Web/sites/$FunctionAppName"
function Get-FunctionPublicationTarget {
  $null = Get-AzCliSubscriptionContext -SubscriptionId $SubscriptionId -TenantId $TenantId
  $json = & az rest --method get --url "https://management.azure.com${resourceId}?api-version=2023-12-01" --subscription $SubscriptionId --output json
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($json)) { throw 'Cannot verify the Function publication target.' }
  $site = $json | ConvertFrom-Json -AsHashtable -ErrorAction Stop
  $principal = [guid]::Empty
  if ($site.id -ine $resourceId -or $site.type -ine 'Microsoft.Web/sites' -or
      'functionapp' -notin ($site.kind -split ',') -or
      -not [guid]::TryParse([string]$site.identity.principalId, [ref]$principal) -or $principal -eq [guid]::Empty) {
    throw 'The selected resource is not the expected Function app with a managed identity.'
  }
  return $principal
}

$principalId = Get-FunctionPublicationTarget
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$publication = New-MaesterConsentPlan -TenantId $TenantId -PrincipalObjectId $principalId `
  -Capability 'FunctionSourcePublication' -ManifestVersion '1.0' -ManifestSha256 $zipHash `
  -Desired @('Publish exact ZIP') -Missing @('Publish exact ZIP') `
  -Details @{ resourceId = $resourceId; packagePath = $zipPath; packageSha256 = $zipHash }
if (-not $Apply) {
  Write-Host ($publication | ConvertTo-Json -Depth 20)
  return $publication
}
Assert-MaesterConsentPlanApproval -Plan $publication -ApprovedPlanHash $ApprovedPlanHash

# Publish a private copy of the approved bytes, preserving the operator's package.
function New-FunctionPrivateSubmissionDirectory {
  if ($IsLinux -or $IsMacOS) {
    $directory = [IO.Directory]::CreateTempSubdirectory('maester-function-approved-')
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint -or
        [IO.File]::GetUnixFileMode($directory.FullName) -ne [IO.UnixFileMode]'UserRead,UserWrite,UserExecute') {
      throw 'The ZIP submission directory is not private.'
    }
    return $directory.FullName
  }
  if (-not $IsWindows) { throw 'Source publication requires a supported PowerShell host.' }
  # The native allocator gives us an exclusive, empty directory. Apply and
  # verify the ACL before any package or report bytes are written.
  $directory = [IO.Directory]::CreateTempSubdirectory('maester-function-approved-')
  try {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl)
    $directory.Refresh()
    $observed = [IO.FileSystemAclExtensions]::GetAccessControl($directory)
    $rules = @($observed.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (-not $directory.Exists -or $directory.Attributes -band [IO.FileAttributes]::ReparsePoint -or
        -not $observed.AreAccessRulesProtected -or $observed.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or $rules[0].AccessControlType -ne 'Allow' -or
        $rules[0].FileSystemRights -ne 'FullControl') { throw 'The ZIP submission directory is not private.' }
    $directory.FullName
  }
  catch {
    $directory.Refresh()
    if ($directory.Exists -and -not ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      $directory.Delete($false)
    }
    throw
  }
}

$submissionDirectory = New-FunctionPrivateSubmissionDirectory
$submissionPath = Join-Path $submissionDirectory 'approved.zip'
[IO.File]::Copy($zipPath, $submissionPath, $false)
if ((Get-FileHash -LiteralPath $submissionPath -Algorithm SHA256).Hash -ine $zipHash) {
  throw "The prepared package changed during staging. Inspect the staged copy at '$submissionPath'."
}
if ($Plan -eq 'FC1') {
  try {
    Assert-PreparedFunctionFlexArchivePermissions -Path $submissionPath
  } catch {
    [IO.Directory]::Delete($submissionDirectory, $true)
    throw
  }
}
$zipPath = $submissionPath

function ConvertTo-PowerShellLiteral {
  param([Parameter(Mandatory = $true)][string]$Value)
  "'" + $Value.Replace("'", "''") + "'"
}

function Invoke-BoundedAzDeployment {
  param(
    [Parameter(Mandatory = $true)][string]$AzPath,
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][ValidateRange(1, 3600)][int]$TimeoutSeconds
  )

  $pwshName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
  $pwshPath = Join-Path -Path $PSHOME -ChildPath $pwshName
  if (-not (Test-Path -LiteralPath $pwshPath -PathType Leaf)) {
    throw 'The current PowerShell executable could not be found.'
  }
  $useMsiPython = $false
  if ([IO.Path]::GetExtension($AzPath) -in '.cmd', '.bat') {
    $cliPython = [IO.Path]::GetFullPath((Join-Path (Split-Path $AzPath) '../python.exe'))
    if (Test-Path -LiteralPath $cliPython -PathType Leaf) {
      # Match the MSI launcher without passing deployment arguments through cmd.exe.
      $AzPath = $cliPython
      $Arguments = @('-IBm', 'azure.cli') + $Arguments
      $useMsiPython = $true
    }
    elseif ($AzPath -match '["%&|<>^!\r\n]' -or @($Arguments | Where-Object { $_ -match '["%&|<>^!()\r\n]' }).Count -gt 0) {
      # Parentheses remain valid in executable paths such as Program Files (x86).
      throw 'Azure CLI batch launcher or argument contains unsupported shell-expansion characters.'
    }
  }

  $literalArguments = @($Arguments | ForEach-Object { ConvertTo-PowerShellLiteral -Value $_ }) -join ' '
  $encodedScript = "`$ErrorActionPreference = 'Stop'`n& " + (ConvertTo-PowerShellLiteral -Value $AzPath) + ' ' + $literalArguments + "`n`$exitCode = `$LASTEXITCODE`nif (`$null -eq `$exitCode) { exit 1 }`nexit `$exitCode"
  $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($encodedScript))

  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = $pwshPath
  foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedCommand)) {
    [void]$startInfo.ArgumentList.Add($argument)
  }
  if ($useMsiPython) { $startInfo.Environment['AZ_INSTALLER'] = 'MSI' }
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $startInfo.WorkingDirectory = (Get-Location).Path

  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $startInfo
  $started = $false
  $exited = $false
  $timedOut = $false
  $streamsDrained = $false
  $stdoutTask = $null
  $stderrTask = $null
  try {
    if (-not $process.Start()) { throw 'The Azure CLI deployment process could not be started.' }
    $started = $true
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $deadline = [Diagnostics.Stopwatch]::GetTimestamp() + [int64]($TimeoutSeconds * [Diagnostics.Stopwatch]::Frequency)
    while (-not $process.HasExited -and [Diagnostics.Stopwatch]::GetTimestamp() -lt $deadline) {
      Start-Sleep -Milliseconds 100
    }
    if (-not $process.HasExited) {
      $timedOut = $true
      try { $process.Kill($true) } catch { }
      $exited = $process.WaitForExit(5000)
    }
    else {
      $exited = $true
    }
    $stdoutComplete = $stdoutTask.Wait(5000)
    $stderrComplete = $stderrTask.Wait(5000)
    $streamsDrained = $stdoutComplete -and $stderrComplete
    $stdout = if ($stdoutComplete) { $stdoutTask.GetAwaiter().GetResult() } else { '' }
    $stderr = if ($stderrComplete) { $stderrTask.GetAwaiter().GetResult() } else { '' }
    [pscustomobject]@{
      ExitCode = if ($exited) { $process.ExitCode } else { $null }
      TimedOut = $timedOut
      StreamsTimedOut = -not $streamsDrained
      Output = @($stdout -split "`r?`n", 0) + @($stderr -split "`r?`n", 0)
    }
  }
  finally {
    if ($started -and -not $process.HasExited) {
      try { $process.Kill($true) } catch { }
      try { [void]$process.WaitForExit(2000) } catch { }
    }
    $process.Dispose()
  }
}

Write-Host "Deploying function code to '$FunctionAppName'..."
$azCommand = Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1
$azPath = [IO.Path]::GetFullPath([string]$azCommand.Source)
# Packaging can take time. Re-read ARM immediately before the ZIP mutation.
if ((Get-FunctionPublicationTarget) -ne $principalId) { throw 'Function identity changed after publication approval.' }
if ((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash -ine $zipHash) { throw 'Approved package bytes changed before submission.' }
$deployResult = Invoke-BoundedAzDeployment -AzPath $azPath -Arguments @(
  'functionapp', 'deployment', 'source', 'config-zip',
  '--subscription', $SubscriptionId,
  '--resource-group', $ResourceGroupName,
  '--name', $FunctionAppName,
  '--src', $zipPath,
  '--timeout', '300',
  '--output', 'none',
  '--only-show-errors'
) -TimeoutSeconds $DeploymentTimeoutSeconds
$deployOutput = $deployResult.Output
$deployExitCode = $deployResult.ExitCode
foreach ($line in $deployOutput) {
  $text = "$line"
  if ($text -match '^WARNING:\s*(.+)') {
    Write-Host "Deployment status: $($Matches[1])"
  } elseif ($text) {
    Write-Host $text
  }
}
if ($deployResult.TimedOut -or $deployResult.StreamsTimedOut -or $null -eq $deployExitCode) {
  throw "Function app ZIP deployment did not confirm completion before the local deadline. The remote deployment may still be active. Inspect its existing deployment before submitting another package. Preserved package: $zipPath"
}
if ($deployExitCode -ne 0) {
  # A CLI timeout can leave an active server deployment. Never upload another
  # package until that operation's actual result has been established.
  throw "Function app ZIP deployment did not confirm completion for '$FunctionAppName'. Inspect its existing deployment before submitting another package. Preserved package: $zipPath"
}

Write-Host "Function code deployed successfully to '$FunctionAppName'."

# The prepared package remains available to the operator. Only this invocation's
# private submission copy is removed after confirmed success.
Remove-Item -LiteralPath $submissionPath -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $submissionDirectory -ErrorAction SilentlyContinue
