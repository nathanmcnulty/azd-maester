[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$solutions = @(
  'automation-account'
  'function-app'
  'azure-devops'
)

Write-Host ''
Write-Host 'This template repository contains multiple azd solutions.' -ForegroundColor Yellow
Write-Host 'Run azd commands from one of these folders:' -ForegroundColor Yellow
Write-Host ''

foreach ($solution in $solutions) {
  Write-Host "  cd $solution" -ForegroundColor Cyan
  Write-Host '  azd up' -ForegroundColor Cyan
  Write-Host ''
}

Write-Host '  container-app-job: Deployment on hold pending PowerShell 7.6 image, bootstrap, and delivery qualification.' -ForegroundColor Yellow
Write-Host ''

throw "No deployable infra is defined at the repository root. Choose a solution folder and rerun 'azd up'."
