[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Write-Host 'Start a new Maester deployment from a standalone template:' -ForegroundColor Yellow
Write-Host '  Azure Automation:   azd init -t nathanmcnulty/azd-maester-azureautomation'
Write-Host '  Container Apps Job: azd init -t nathanmcnulty/azd-maester-containerappjob'
Write-Host '  Function App:       azd init -t nathanmcnulty/azd-maester-functionapp'
Write-Host '  Azure DevOps:       azd init -t nathanmcnulty/azd-maester-azuredevops'
Write-Host 'For an existing catalog deployment, see the retained checkout guidance in README.md.'

throw 'The aggregate catalog root cannot provision resources.'
