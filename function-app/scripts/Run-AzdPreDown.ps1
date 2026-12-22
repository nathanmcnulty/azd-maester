#Requires -Version 7.6
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-PreDownCleanup.psm1') -Force

# Preserve the pinned hook's attempts and warnings, then report tracked failures.
Invoke-MaesterStandardPreDownCleanup -ManagedIdentityPrincipalEnvName 'FUNCTION_APP_MI_PRINCIPAL_ID' -WarningVariable cleanupWarnings

$failedRoleDeletion = $cleanupWarnings | Where-Object {
  $_.Message -cmatch "^Failed to remove (Azure RBAC role assignment|Teams Reader role assignment|Exchange appRoleAssignment) id '"
} | Select-Object -First 1
if ($failedRoleDeletion) {
  throw 'Predown role assignment deletion was unconfirmed. Verify the listed assignment IDs in Azure or Entra and resolve any remaining assignments before continuing teardown.'
}
