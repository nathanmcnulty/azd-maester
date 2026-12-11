# Shared preup helpers for azd-maester solutions.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Maester-Helpers.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Maester-SetupHelpers.psm1') -Force

function Get-ValueFromEnvironmentOrAzd {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [hashtable]$AzdValues,

    [switch]$SelectedOnly
  )

  if (-not $SelectedOnly) {
    $fromEnvironment = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($fromEnvironment)) {
      return $fromEnvironment
    }
  }

  return (Get-AzdEnvironmentValue -Values $AzdValues -Name $Name)
}

function Invoke-MaesterPreUp {
  [CmdletBinding()]
  param(
    [ValidateNotNullOrEmpty()]
    [hashtable]$SelectedEnvironmentValues
  )

  $hasSnapshot = $PSBoundParameters.ContainsKey('SelectedEnvironmentValues')
  $envValues = if ($hasSnapshot) { $SelectedEnvironmentValues } else { Get-AzdEnvironmentValues }
  if ($hasSnapshot -and $envValues.Count -eq 0) {
    throw 'The selected azd environment snapshot is empty.'
  }

  $resourceGroupName = Get-ValueFromEnvironmentOrAzd -Name 'AZURE_RESOURCE_GROUP' -AzdValues $envValues -SelectedOnly:$hasSnapshot
  if ([string]::IsNullOrWhiteSpace($resourceGroupName)) {
    return
  }

  $subscriptionId = Get-ValueFromEnvironmentOrAzd -Name 'AZURE_SUBSCRIPTION_ID' -AzdValues $envValues -SelectedOnly:$hasSnapshot
  if ([string]::IsNullOrWhiteSpace($subscriptionId)) {
    throw "AZURE_SUBSCRIPTION_ID is required to resolve resource group '$resourceGroupName'."
  }

  $tenantId = Get-ValueFromEnvironmentOrAzd -Name 'AZURE_TENANT_ID' -AzdValues $envValues -SelectedOnly:$hasSnapshot
  if ([string]::IsNullOrWhiteSpace($tenantId)) {
    throw "AZURE_TENANT_ID is required to resolve resource group '$resourceGroupName'."
  }
  $context = Get-AzCliSubscriptionContext -SubscriptionId $subscriptionId -TenantId $tenantId
  $subscriptionId = $context.id

  $exists = (& az group exists --name $resourceGroupName --subscription $subscriptionId -o tsv 2>$null)
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($exists)) {
    throw "Failed to check whether resource group '$resourceGroupName' exists."
  }

  if ($exists.Trim().ToLowerInvariant() -eq 'true') {
    Write-Host "Using existing resource group '$resourceGroupName'."
    return
  }

  if ($exists.Trim().ToLowerInvariant() -ne 'false') {
    throw "Invalid existence response for resource group '$resourceGroupName'."
  }

  $location = Get-ValueFromEnvironmentOrAzd -Name 'AZURE_LOCATION' -AzdValues $envValues -SelectedOnly:$hasSnapshot
  if ([string]::IsNullOrWhiteSpace($location)) {
    throw "AZURE_LOCATION is required to create resource group '$resourceGroupName'."
  }

  Write-Host "Creating resource group '$resourceGroupName' in '$location'..."
  & az group create --name $resourceGroupName --location $location --subscription $subscriptionId --output none
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to create resource group '$resourceGroupName'."
  }

  Write-Host "Created resource group '$resourceGroupName'."
}

Export-ModuleMember -Function Invoke-MaesterPreUp
