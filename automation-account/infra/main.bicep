targetScope = 'resourceGroup'

@description('Deployment location')
@metadata({
  azd: {
    type: 'location'
    default: 'eastus2'
  }
})
param location string = resourceGroup().location

@description('Environment name from azd')
param environmentName string = 'dev'

@description('Optional user-assigned managed identity resource id')
param userAssignedIdentityResourceId string = ''

@description('Optional mail recipient address for Maester report notifications')
param mailRecipient string = ''

@description('Deploy optional Web App hosting component')
@allowed([
  'true'
  'false'
])
@metadata({
  azd: {
    default: 'false'
  }
})
param includeWebAppOption string = 'false'

@description('Enable Exchange Online connectivity and permissions for Maester')
@allowed([
  'true'
  'false'
])
@metadata({
  azd: {
    default: 'false'
  }
})
param includeExchangeOption string = 'false'

@description('Enable Microsoft Teams connectivity and permissions for Maester')
@allowed([
  'true'
  'false'
])
@metadata({
  azd: {
    default: 'false'
  }
})
param includeTeamsOption string = 'false'

@description('Enable Azure RBAC role assignments for Maester')
@allowed([
  'true'
  'false'
])
@metadata({
  azd: {
    default: 'false'
  }
})
param includeAzureOption string = 'false'

@description('JSON array string of Azure scopes for RBAC assignments (management groups and/or subscriptions)')
param azureRbacScopes string = '[]'

@description('Optional Web App SKU for hosting report access portal')
param webAppSkuName string = 'F1'

@description('Enable can-not-delete locks on key resources')
param enableResourceLocks bool = true

@description('Optional custom tags merged onto top-level resources')
param customTags object = {}

@description('Deployment timestamp used to compute a future schedule start time')
param deploymentTimestamp string = utcNow()

@description('Stable GUID for the Automation Account jobSchedule. Managed by preprovision to avoid Azure Automation ghost-state conflicts after resource group deletion.')
param jobScheduleId string = newGuid()

// Standardized parameters and tags for consistency with function-app and container-app-job
var automationAccountName = 'aa-${toLower(environmentName)}'
var scheduleName = 'maester-weekly-sunday'
@allowed(['true', 'false'])
param preserveRunbookOption string = 'true'

@allowed(['true', 'false'])
param preserveScheduleOption string = 'true'

var runbookName = 'maester-runbook'
var runtimeEnvironmentName = 'PowerShell-76-Maester'
var resourceSuffix = toLower(uniqueString(resourceGroup().id, environmentName))
var storageAccountName = 'stmaester${resourceSuffix}'
var storageBlobDataContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var appServicePlanName = 'asp-${toLower(environmentName)}'
var webAppName = 'app-maester-${resourceSuffix}'
var includeWebApp = toLower(includeWebAppOption) == 'true'
var includeExchange = toLower(includeExchangeOption) == 'true'
var includeTeams = toLower(includeTeamsOption) == 'true'
var defaultTags = {
  workload: 'maester'
  solution: 'automation-account'
  environment: toLower(environmentName)
  managedBy: 'azd'
}
var resourceTags = union(defaultTags, customTags)

resource automationAccount 'Microsoft.Automation/automationAccounts@2024-10-23' = {
  name: automationAccountName
  location: location
  tags: resourceTags
  identity: empty(userAssignedIdentityResourceId)
    ? {
        type: 'SystemAssigned'
      }
    : {
        type: 'SystemAssigned, UserAssigned'
        userAssignedIdentities: {
          '${userAssignedIdentityResourceId}': {}
        }
      }
  properties: {
    sku: {
      name: 'Basic'
    }
    disableLocalAuth: true
    publicNetworkAccess: true
  }
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: resourceTags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    accessTier: 'Hot'
  }
  dependsOn: [
    automationAccount
  ]
}

module maesterWebApp './vendor/Azd.MaesterReportWebApp/maester-report-webapp.bicep' = if (includeWebApp) {
  name: 'maester-report-webapp'
  params: {
    location: location
    environmentName: environmentName
    solutionName: 'automation-account'
    appServicePlanName: appServicePlanName
    webAppName: webAppName
    storageAccountName: storageAccount.name
    webAppSkuName: webAppSkuName
    customTags: resourceTags
    enableResourceLocks: enableResourceLocks
    systemAssignedIdentity: true
    publisherPrincipalId: automationAccount.identity.principalId
    publisherResourceId: automationAccount.id
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  name: 'default'
  parent: storageAccount
  properties: {
    deleteRetentionPolicy: {
      enabled: true
      days: 1
      allowPermanentDelete: true
    }
    isVersioningEnabled: false
  }
}

resource containerArchive 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: 'archive'
  parent: blobService
  properties: {
    publicAccess: 'None'
  }
}

resource containerLatest 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: 'latest'
  parent: blobService
  properties: {
    publicAccess: 'None'
  }
}

resource storageManagementPolicy 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = {
  name: 'default'
  parent: storageAccount
  properties: {
    policy: {
      rules: [
        {
          name: 'archiveTieringPolicy'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: [
                'blockBlob'
              ]
              prefixMatch: [
                'archive/'
              ]
            }
            actions: {
              baseBlob: {
                tierToCold: {
                  daysAfterModificationGreaterThan: 180
                }
                delete: {
                  daysAfterModificationGreaterThan: 365
                }
              }
            }
          }
        }
      ]
    }
  }
}

resource automationStorageBlobContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, automationAccount.id, 'StorageBlobDataContributor')
  scope: storageAccount
  properties: {
    roleDefinitionId: storageBlobDataContributorRoleId
    principalId: automationAccount.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource storageDeleteLock 'Microsoft.Authorization/locks@2020-05-01' = if (enableResourceLocks) {
  name: 'lock-cannot-delete-storage'
  scope: storageAccount
  properties: {
    level: 'CanNotDelete'
    notes: 'Prevents accidental deletion of Maester storage resources.'
  }
}

resource automationDeleteLock 'Microsoft.Authorization/locks@2020-05-01' = if (enableResourceLocks) {
  name: 'lock-cannot-delete-automation'
  scope: automationAccount
  properties: {
    level: 'CanNotDelete'
    notes: 'Prevents accidental deletion of Maester automation resources.'
  }
}

resource runtime76 'Microsoft.Automation/automationAccounts/runtimeEnvironments@2024-10-23' = {
  name: runtimeEnvironmentName
  parent: automationAccount
  location: location
  properties: {
    runtime: {
      language: 'PowerShell'
      version: '7.6'
    }
    defaultPackages: {}
    description: 'PowerShell 7.6 custom runtime environment for Maester runbooks'
  }
}

resource runtimePackageAzAccounts 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'Az.Accounts'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/Az.Accounts/5.5.3'
      contentHash: { algorithm: 'sha256', value: '5A8BE006E80A7CA66134DF1F28E0EAD93EF4BC437685B647B6720583CB58E615' }
    }
  }
}

resource runtimePackageMaester 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'Maester'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/Maester/2.3.0'
      contentHash: { algorithm: 'sha256', value: '95F720822D04271F5E15F4665BC017111DC72E17B97E5D0525CB4EC2FF5BD0B0' }
    }
  }
}

resource runtimePackagePester 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'Pester'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/Pester/6.2.0'
      contentHash: { algorithm: 'sha256', value: 'E6AC7418D4F12500269AACA58AE56CF1CAAFBBF1AFA2CEC334E289D1CF50A239' }
    }
  }
}

resource runtimePackageNuGet 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'NuGet'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/NuGet/1.3.3'
      contentHash: { algorithm: 'sha256', value: 'FCF1A37925C235159AB1C23249F016E65456EA3A36D0EA42DB85F4F15BF7C033' }
    }
  }
}

resource runtimePackagePackageManagement 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'PackageManagement'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/PackageManagement/1.4.8.1'
      contentHash: { algorithm: 'sha256', value: '7E1F8A75B6BC8A83D8ABFF79F6690FC1DFBD534FD3E5733D97E19BCB5954C13E' }
    }
  }
}

resource runtimePackagePowerShellGet 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'PowerShellGet'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/PowerShellGet/2.2.5'
      contentHash: { algorithm: 'sha256', value: '6B8CEBF2A464EAEB31B0A6D627355C30D9D1899DBA0CE3BDD0D4E7AFCA148673' }
    }
  }
}

resource runtimePackageGraphAuth 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  name: 'Microsoft.Graph.Authentication'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/2.41.0'
      contentHash: { algorithm: 'sha256', value: '42E8B7A8BBA6AFD1910510D8108C1871EE5D12C5A4818CC4C36CA406369A7AFD' }
    }
  }
}

resource runtimePackageExchangeOnlineManagement 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = if (includeExchange) {
  name: 'ExchangeOnlineManagement'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/ExchangeOnlineManagement/3.10.1'
      contentHash: { algorithm: 'sha256', value: '545FB0FDF65B96ABED37F4F5B5D7DB661276DDC7DE48A742BB6E7199AB9414A3' }
    }
  }
}

resource runtimePackageMicrosoftTeams 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = if (includeTeams) {
  name: 'MicrosoftTeams'
  parent: runtime76
  properties: {
    contentLink: {
      uri: 'https://www.powershellgallery.com/api/v2/package/MicrosoftTeams/8.0.0'
      contentHash: { algorithm: 'sha256', value: '6AA426D37913DEE78628AD36DFC26E40161702018479F110F396712E896F2882' }
    }
  }
}

resource runbook 'Microsoft.Automation/automationAccounts/runbooks@2024-10-23' = if (preserveRunbookOption == 'false') {
  name: runbookName
  parent: automationAccount
  location: location
  properties: {
    runbookType: 'PowerShell'
    logProgress: true
    logVerbose: false
    description: 'Runbook to execute Maester report workflow'
    publishContentLink: {
      uri: 'https://raw.githubusercontent.com/maester365/maester/7413c42d3fcc724dfea94d2726e690ddd364d914/powershell/public/Invoke-Maester.ps1'
      contentHash: { algorithm: 'sha256', value: '87CEB74D50309360C592816BFC963A6D370B66C51AE71D45A01117651BF7F5A8' }
    }
    runtimeEnvironment: runtime76.name
  }
  dependsOn: [
    runtimePackageAzAccounts
    runtimePackageMaester
    runtimePackagePester
    runtimePackageNuGet
    runtimePackagePackageManagement
    runtimePackagePowerShellGet
    runtimePackageGraphAuth
    runtimePackageExchangeOnlineManagement
    runtimePackageMicrosoftTeams
  ]
}

resource variableStorageAccountName 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'StorageAccountName'
  parent: automationAccount
  properties: {
    description: 'Storage account name for persisted Maester outputs'
    isEncrypted: false
    value: '"${storageAccount.name}"'
  }
}

resource variableMailRecipient 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'MailRecipient'
  parent: automationAccount
  properties: {
    description: 'Optional recipient for Maester email notifications'
    isEncrypted: false
    value: '"${mailRecipient}"'
  }
}

resource variableIncludeExchange 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'IncludeExchange'
  parent: automationAccount
  properties: {
    description: 'Whether the runbook should attempt to connect to Exchange Online'
    isEncrypted: false
    value: '"${includeExchangeOption}"'
  }
}

resource variableIncludeTeams 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'IncludeTeams'
  parent: automationAccount
  properties: {
    description: 'Whether the runbook should attempt to connect to Microsoft Teams'
    isEncrypted: false
    value: '"${includeTeamsOption}"'
  }
}

resource variableIncludeAzure 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'IncludeAzure'
  parent: automationAccount
  properties: {
    description: 'Whether setup should grant Azure RBAC at the requested scopes'
    isEncrypted: false
    value: '"${includeAzureOption}"'
  }
}

resource variableAzureRbacScopes 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  name: 'AzureRbacScopes'
  parent: automationAccount
  properties: {
    description: 'JSON array string of Azure RBAC scopes requested for the managed identity'
    isEncrypted: false
    value: '"${azureRbacScopes}"'
  }
}

resource variableWebAppName 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = if (includeWebApp) {
  name: 'WebAppName'
  parent: automationAccount
  properties: {
    description: 'Optional Web App name for publishing latest Maester dashboard as default content'
    isEncrypted: false
    value: '"${webAppName}"'
  }
}

resource variableWebAppResourceGroupName 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = if (includeWebApp) {
  name: 'WebAppResourceGroupName'
  parent: automationAccount
  properties: {
    description: 'Resource group for optional Web App hosting latest Maester dashboard'
    isEncrypted: false
    value: '"${resourceGroup().name}"'
  }
}

resource schedule 'Microsoft.Automation/automationAccounts/schedules@2023-11-01' = if (preserveScheduleOption == 'false') {
  name: scheduleName
  parent: automationAccount
  properties: {
    startTime: dateTimeAdd(deploymentTimestamp, 'P7D')
    expiryTime: '2099-12-31T23:59:00Z'
    interval: 1
    frequency: 'Week'
    timeZone: 'UTC'
    advancedSchedule: {
      weekDays: [
        'Sunday'
      ]
    }
  }
}

output automationAccountName string = automationAccount.name
output jobScheduleId string = jobScheduleId
output automationPrincipalId string = automationAccount.identity.principalId
output storageAccountName string = storageAccount.name
output webAppName string = includeWebApp ? maesterWebApp!.outputs.webAppName : ''
output STORAGE_ACCOUNT_NAME string = storageAccount.name
output WEB_APP_NAME string = includeWebApp ? maesterWebApp!.outputs.webAppName : ''
output WEB_APP_ENABLED string = includeWebApp ? 'true' : 'false'
output webAppDefaultHostName string = includeWebApp ? maesterWebApp!.outputs.webAppDefaultHostName : ''
