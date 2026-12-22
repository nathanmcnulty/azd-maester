[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$environmentName = $env:AZURE_ENV_NAME
if ($environmentName -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z') {
  throw 'An explicit selected azd environment is required for retained Container predown.'
}

$projectRoot = Split-Path $PSScriptRoot -Parent
Push-Location -LiteralPath $projectRoot
try {
  Import-Module (Join-Path $PSScriptRoot 'Resolve-DeploymentTarget.psm1') -Force
  $values = Assert-MaesterAzdSelectedEnvironment -EnvironmentName $environmentName -ProjectRoot $projectRoot

  $azdRoot = Join-Path $projectRoot '.azure'
  $environmentPath = Join-Path $azdRoot $environmentName
  foreach ($path in $azdRoot, $environmentPath) {
    try { $directory = Get-Item -LiteralPath $path -Force -ErrorAction Stop }
    catch [Management.Automation.ItemNotFoundException] { continue }
    if ($directory -isnot [IO.DirectoryInfo] -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Cannot verify the local azd ownership directory for legacy predown.'
    }
  }

  $artifact = if ([IO.Directory]::Exists($environmentPath)) {
    Get-ChildItem -LiteralPath $environmentPath -Force | Where-Object {
      $_.Name -imatch '\Amaester-(?:infrastructure|setup)-ownership(?:\.json(?:\.|\z)|\.candidate\.json\z)'
    } | Select-Object -First 1
  }
  $ownershipOutputs = 'MAESTER_INFRASTRUCTURE_OWNERSHIP_ID', 'MAESTER_OWNED_RESOURCE_IDS', 'MAESTER_OWNED_LOCK_IDS'
  if ($artifact -or ($ownershipOutputs | Where-Object {
      $values.Contains($_) -or $null -ne [Environment]::GetEnvironmentVariable($_)
    } | Select-Object -First 1)) {
    throw 'Managed Maester ownership evidence is present. Legacy predown is blocked. Preserve the ownership records and use the reviewed ownership workflow for this environment.'
  }

  $subscription = [guid]::Empty
  if (-not [guid]::TryParse($values['AZURE_SUBSCRIPTION_ID'], [ref]$subscription) -or $subscription -eq [guid]::Empty) {
    throw 'The selected azd environment must include a valid subscription for legacy predown.'
  }

  $cleanup = Import-Module (Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Maester-PreDownCleanup.psm1') -Force -PassThru

  & $cleanup {
    param([hashtable]$ReviewedEnvironment)

    # Bind the legacy helper's local lookup without changing its Exchange RBAC
    # behavior. Its scoped-cleanup parameter has different Exchange semantics.
    function Get-AzdEnvironmentValues { $ReviewedEnvironment }

    Invoke-MaesterStandardPreDownCleanup -ManagedIdentityPrincipalEnvName 'CONTAINER_JOB_MI_PRINCIPAL_ID' -WarningVariable cleanupWarnings
    $failedRoleDeletion = $cleanupWarnings | Where-Object {
      $_.Message -cmatch "^Failed to remove (Azure RBAC role assignment|Teams Reader role assignment|Exchange appRoleAssignment) id '"
    } | Select-Object -First 1
    if ($failedRoleDeletion) {
      throw 'Predown role assignment deletion was unconfirmed. Verify the listed assignment IDs in Azure or Entra and resolve any remaining assignments before continuing teardown.'
    }
  } $values
} finally { Pop-Location }
