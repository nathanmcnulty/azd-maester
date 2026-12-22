[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-AdoPreDownCleanup.psm1') -Force

# Preserve the pinned hook's attempts and warnings, then report tracked failures.
Invoke-MaesterAzureDevOpsPreDownCleanup -WarningVariable cleanupWarnings

$failedRoleDeletion = $cleanupWarnings | Where-Object {
  $_.Message -cmatch "^Failed to remove (Azure RBAC role assignment|Teams Reader role assignment|Exchange appRoleAssignment|base role assignment) id '"
} | Select-Object -First 1
if ($failedRoleDeletion) {
  throw 'Predown role assignment deletion was unconfirmed. Verify the listed assignment IDs in Azure or Entra and resolve any remaining assignments before continuing teardown.'
}
