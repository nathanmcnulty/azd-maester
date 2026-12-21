[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'vendor\Azd.MaesterHooks\Maester-AdoPreDownCleanup.psm1') -Force

Invoke-MaesterAzureDevOpsPreDownCleanup
