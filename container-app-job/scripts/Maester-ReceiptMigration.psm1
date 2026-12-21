# Path, source-hash, and receipt-schema validation from the canonical
# ownership component (standalone 9e8dbeb7). No Azure mutations are exported here.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1')

function Assert-MaesterInfrastructurePath {
  param([string]$Path)
  $current = [IO.Path]::GetFullPath($Path)
  while ($current) {
    try { $attributes = [IO.File]::GetAttributes($current) }
    catch [IO.FileNotFoundException] { $attributes = $null }
    catch [IO.DirectoryNotFoundException] { $attributes = $null }
    if ($null -ne $attributes -and ($attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Infrastructure ownership paths cannot contain symbolic links or reparse points.' }
    $parent = [IO.Path]::GetDirectoryName($current)
    if ($parent -eq $current) { break }
    $current = $parent
  }
}

function Get-MaesterInfrastructureHash {
  param([string]$Value)
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Value))).ToLowerInvariant()
}

function Get-MaesterInfrastructureSourceHash {
  param([string]$ProjectRoot)
  $infra = Join-Path $ProjectRoot 'infra'
  Assert-MaesterInfrastructurePath $infra
  $files = @(Get-ChildItem -LiteralPath $infra -Recurse -File | Where-Object { $_.Extension -eq '.bicep' -or $_.Name -eq 'main.parameters.json' } | Sort-Object FullName)
  if ($files.Count -eq 0 -or -not (Test-Path -LiteralPath (Join-Path $infra 'main.bicep') -PathType Leaf)) { throw 'The exact infrastructure sources are required for ownership verification.' }
  $lines = foreach ($file in $files) {
    Assert-MaesterInfrastructurePath $file.FullName
    '{0}:{1}' -f [IO.Path]::GetRelativePath($infra, $file.FullName).Replace('\', '/'), (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  Get-MaesterInfrastructureHash ($lines -join "`n")
}

function Assert-MaesterInfrastructureFields {
  param($Value, [string[]]$Fields)
  if ($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Fields.Count) { throw 'Infrastructure receipt schema is invalid.' }
  foreach ($key in $Value.Keys) { if ($key -cnotin $Fields) { throw 'Infrastructure receipt has unsupported fields.' } }
}

function Assert-MaesterInfrastructureId {
  param($Id, [string]$GroupId)
  if ($Id -isnot [string] -or $Id.Length -gt 2048 -or -not $Id.StartsWith("$GroupId/providers/", [StringComparison]::OrdinalIgnoreCase) -or
      $Id -notmatch '^/subscriptions/[0-9a-f-]{36}/resourceGroups/[A-Za-z0-9_().-]+/providers/[A-Za-z0-9.-]+(?:/[A-Za-z0-9_().-]+)+$' -or
      $Id -match '(^|/)\.{1,2}(/|$)') { throw 'Infrastructure inventory contains an invalid or out-of-group resource ID.' }
}

function Assert-MaesterInfrastructureReceipt {
  param($Receipt, $Context)
  Assert-MaesterInfrastructureFields $Receipt @('schemaVersion', 'binding', 'state', 'ownershipId', 'sourceHash', 'preexistenceStatus', 'createStatus', 'createdAt', 'resourceIds', 'lockIds', 'lockStates', 'externalSetupStarted')
  $timestamp = [DateTimeOffset]::MinValue
  if ($Receipt.schemaVersion -isnot [int] -and $Receipt.schemaVersion -isnot [long]) { throw 'Infrastructure receipt schemaVersion must be an integer.' }
  foreach ($field in @('state', 'ownershipId', 'sourceHash', 'createdAt')) { if ($Receipt[$field] -isnot [string]) { throw 'Infrastructure receipt metadata must be text.' } }
  if (-not [DateTimeOffset]::TryParseExact($Receipt.createdAt, 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$timestamp)) { throw 'Infrastructure receipt timestamp is invalid.' }
  if ($Receipt.externalSetupStarted -isnot [bool]) { throw 'Infrastructure external-setup marker must be a boolean.' }
  if ($Receipt.schemaVersion -ne 1 -or $Receipt.state -cnotin @('Pending', 'Created', 'Ready') -or
      $Receipt.preexistenceStatus -ne 404 -or $Receipt.createStatus -notin @(0, 201) -or
      ($Receipt.state -ne 'Pending' -and $Receipt.createStatus -ne 201) -or
      $Receipt.ownershipId -cnotmatch '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or
      $Receipt.sourceHash -cnotmatch '^[0-9a-f]{64}$' -or $Receipt.createdAt -isnot [string]) { throw 'Infrastructure ownership proof is malformed or incomplete.' }
  Assert-MaesterInfrastructureFields $Receipt.binding @('environmentName', 'solutionName', 'tenantId', 'subscriptionId', 'resourceGroupId')
  foreach ($key in $Context.binding.Keys) { if ($Receipt.binding[$key] -ine $Context.binding[$key]) { throw 'Infrastructure receipt target binding differs from the selected environment.' } }
  foreach ($field in @('resourceIds', 'lockIds')) {
    if ($Receipt[$field] -isnot [Collections.IList] -or $Receipt[$field].Count -gt 256) { throw 'Infrastructure receipt inventory is invalid.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $Receipt[$field]) {
      Assert-MaesterInfrastructureId $id $Context.binding.resourceGroupId
      if (-not $seen.Add($id)) { throw 'Infrastructure receipt contains duplicate resource IDs.' }
    }
  }
  if ($Receipt.lockStates -isnot [Collections.IDictionary] -or $Receipt.lockStates.Count -ne $Receipt.lockIds.Count) { throw 'Infrastructure lock states are malformed.' }
  foreach ($id in $Receipt.lockIds) {
    if ($id -notmatch '/providers/Microsoft.Authorization/locks/[^/]+$' -or $id -inotIn $Receipt.resourceIds -or
        $Receipt.lockStates[$id] -cnotin @('Present', 'PendingRemoval', 'Removed')) { throw 'Infrastructure lock ownership is invalid.' }
  }
  if ($Receipt.state -ne 'Ready' -and ($Receipt.resourceIds.Count -ne 0 -or $Receipt.lockIds.Count -ne 0)) { throw 'Unfinished infrastructure ownership cannot contain an adopted inventory.' }
  if ($Receipt.state -eq 'Ready' -and $Receipt.resourceIds.Count -eq 0) { throw 'Infrastructure ownership has no declared resources.' }
}

function Read-MaesterInfrastructureReceipt {
  param($Session)
  Assert-MaesterInfrastructurePath $Session.path
  if (-not [IO.File]::Exists($Session.path)) { throw "A proven prior infrastructure receipt is required." }
  if ((Get-Item -LiteralPath $Session.path).Length -gt 256KB) { throw 'Infrastructure ownership receipt is too large.' }
  $json = [IO.File]::ReadAllText($Session.path)
  $document = [Text.Json.JsonDocument]::Parse($json)
  try {
    function Assert-UniqueKeys($Element) {
      if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $Element.EnumerateObject()) {
          if (-not $names.Add($property.Name)) { throw 'Infrastructure receipt has duplicate JSON keys.' }
          Assert-UniqueKeys $property.Value
        }
      } elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($elementValue in $Element.EnumerateArray()) { Assert-UniqueKeys $elementValue } }
    }
    Assert-UniqueKeys $document.RootElement
  } finally { $document.Dispose() }
  $receipt = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -Depth 12 -ErrorAction Stop
  Assert-MaesterInfrastructureReceipt $receipt $Session.context
  return $receipt
}

function New-MaesterRetainedReceiptMigration {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$ReceiptPath,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Binding,
    [Parameter(Mandatory)][string]$PreviousProjectRoot,
    [Parameter(Mandatory)][string]$CandidateProjectRoot,
    [Parameter(Mandatory)][System.Collections.IDictionary]$LiveGroup,
    [Parameter(Mandatory)][AllowEmptyCollection()][array]$LiveResources,
    [Parameter(Mandatory)][AllowEmptyCollection()][array]$LiveLocks
  )
  $path = [IO.Path]::GetFullPath($ReceiptPath)
  Assert-MaesterInfrastructurePath $path
  $before = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  $receipt = Read-MaesterInfrastructureReceipt @{ path = $path; context = @{ binding = $Binding } }
  if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $before) { throw 'The predecessor receipt changed while being read.' }
  $oldHash = Get-MaesterInfrastructureSourceHash $PreviousProjectRoot
  $newHash = Get-MaesterInfrastructureSourceHash $CandidateProjectRoot
  if ($Binding.solutionName -cne 'container-app-job' -or $receipt.state -cne 'Ready' -or
      $receipt.sourceHash -cne $oldHash -or $newHash -ceq $oldHash) {
    throw 'A Ready retained Container receipt and distinct, exact predecessor and successor sources are required.'
  }
  if ($LiveGroup['id'] -ine $Binding.resourceGroupId -or
      $LiveGroup['tags']['maester-ownership-id'] -cne $receipt.ownershipId -or
      $LiveGroup['properties']['provisioningState'] -cne 'Succeeded') {
    throw 'The live group does not match its predecessor receipt ownership marker.'
  }
  $observed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($item in $LiveResources) {
    $id = $item['id']
    Assert-MaesterInfrastructureId $id $Binding.resourceGroupId
    if ($id -inotIn $receipt.resourceIds -or -not $observed.Add($id)) {
      throw 'An unowned or duplicate live resource blocks receipt migration.'
    }
  }
  if ($observed.Count -eq 0) { throw 'Receipt migration requires a live, previously-owned resource inventory.' }

  $presentLocks = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($item in $LiveLocks) {
    $id = $item['id']
    Assert-MaesterInfrastructureId $id $Binding.resourceGroupId
    if ($id -inotIn $receipt.lockIds -or -not $presentLocks.Add($id) -or
        $item['properties']['level'] -cne 'CanNotDelete' -or $receipt.lockStates[$id] -cne 'Present') {
      throw 'A new, changed, or unexpectedly present lock blocks receipt migration.'
    }
  }
  foreach ($id in $receipt.lockIds) {
    if ($receipt.lockStates[$id] -ceq 'PendingRemoval' -or
        ($receipt.lockStates[$id] -ceq 'Present' -and -not $presentLocks.Contains($id))) {
      throw 'Unreconciled lock history blocks receipt migration.'
    }
  }

  $plan = New-MaesterConsentPlan -TenantId $Binding.tenantId -PrincipalObjectId $receipt.ownershipId `
    -Capability 'RetainedContainerOwnershipReceiptMigration' -ManifestVersion '1.0' -ManifestSha256 $newHash `
    -Desired @() -Missing @() -Details @{
      binding = $Binding
      predecessorReceiptSha256 = $before
      predecessorSourceHash = $oldHash
      observedResourceIds = @($observed | Sort-Object)
      presentLockIds = @($presentLocks | Sort-Object)
      preservedResourceIds = @($receipt.resourceIds)
      preservedLockStates = $receipt.lockStates
    }
  # Retain historical IDs. Live inventory is verification, never adoption.
  $receipt.sourceHash = $newHash
  [pscustomobject]@{ Plan = $plan; Successor = $receipt; PredecessorPath = $path }
}

function Write-MaesterRetainedReceiptSuccessor {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Migration,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovedPlanHash,
    [Parameter(Mandatory)][string]$OutputPath
  )
  $path = [IO.Path]::GetFullPath($OutputPath)
  Assert-MaesterInfrastructurePath $path
  if ($path -notmatch '\.candidate\.json$' -or $path -ieq $Migration.PredecessorPath) { throw 'Use a separate .candidate.json path for the successor.' }
  if ($Migration.Plan.planHash -cne $ApprovedPlanHash -or
      (Get-FileHash -LiteralPath $Migration.PredecessorPath -Algorithm SHA256).Hash -ine $Migration.Plan.details.predecessorReceiptSha256) {
    throw 'The approved plan does not match the current predecessor receipt.'
  }
  Assert-MaesterConsentPlanApproval -Plan $Migration.Plan -ApprovedPlanHash $ApprovedPlanHash
  $context = @{ binding = $Migration.Plan.details.binding }
  Assert-MaesterInfrastructureReceipt $Migration.Successor $context
  $original = Read-MaesterInfrastructureReceipt @{ path = $Migration.PredecessorPath; context = $context }
  $original.sourceHash = $Migration.Plan.manifestSha256
  if (($original | ConvertTo-Json -Depth 12 -Compress) -cne ($Migration.Successor | ConvertTo-Json -Depth 12 -Compress)) {
    throw 'The successor may change only the reviewed source hash.'
  }
  $temporary = "$path.$([guid]::NewGuid().ToString('N')).tmp"
  try {
    $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
      if (-not $IsWindows) { [IO.File]::SetUnixFileMode($temporary, [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite) }
      $bytes = [Text.Encoding]::UTF8.GetBytes(($Migration.Successor | ConvertTo-Json -Depth 12 -Compress))
      $stream.Write($bytes, 0, $bytes.Length)
      $stream.Flush($true)
    } finally { $stream.Dispose() }
    [IO.File]::Move($temporary, $path, $false)
  } finally {
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
  }
  Get-Item -LiteralPath $path
}

Export-ModuleMember -Function New-MaesterRetainedReceiptMigration, Write-MaesterRetainedReceiptSuccessor
