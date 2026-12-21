#Requires -Version 7.6
param($Timer, $TriggerMetadata)

& (Join-Path $PSScriptRoot 'Invoke-MaesterRun.ps1') -Timer $Timer -TriggerMetadata $TriggerMetadata
