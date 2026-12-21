#Requires -Version 7.6
# Read-only access planning and exact-plan application for deployment operators.
# Hosted runners never import this module or grant their own access.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-MaesterSetupCollection {
  param([Parameter(Mandatory)][string]$Uri, [hashtable]$ArmHeaders)
  $response = if ($ArmHeaders) {
    Invoke-RestMethod -Method GET -Uri $Uri -Headers $ArmHeaders
  } else { Invoke-GraphRestRequest -Method GET -Uri $Uri }
  if ($null -eq $response -or -not $response.PSObject.Properties['value'] -or $response.value -isnot [array]) {
    throw "Incomplete access inventory: $Uri"
  }
  foreach ($property in @('nextLink', '@odata.nextLink')) {
    if ($response.PSObject.Properties[$property] -and $response.$property) {
      throw "Paginated access inventory requires a complete read before setup: $Uri"
    }
  }
  return @($response.value)
}

function Get-MaesterSetupProperty {
  param($Object, [string]$Name, $Default = $null)
  if ($null -eq $Object) { return $Default }
  if ($Object -is [Collections.IDictionary]) {
    if ($Object.Contains($Name)) { return $Object[$Name] }
  } elseif ($Object.PSObject.Properties[$Name]) { return $Object.$Name }
  return $Default
}

function Test-MaesterSetupDesiredState {
  param($Actual, $Desired)
  if ($null -eq $Desired) { return $null -eq $Actual }
  if ($Desired -is [Collections.IDictionary]) {
    if ($null -eq $Actual) { return $false }
    foreach ($key in $Desired.Keys) {
      if (-not (Test-MaesterSetupDesiredState -Actual (Get-MaesterSetupProperty $Actual $key) -Desired $Desired[$key])) { return $false }
    }
    return $true
  }
  if ($Desired -is [Collections.IEnumerable] -and $Desired -isnot [string]) {
    $actualValues = @($Actual); $desiredValues = @($Desired)
    if ($actualValues.Count -ne $desiredValues.Count) { return $false }
    for ($i = 0; $i -lt $desiredValues.Count; $i++) {
      if (-not (Test-MaesterSetupDesiredState $actualValues[$i] $desiredValues[$i])) { return $false }
    }
    return $true
  }
  return $Actual -ceq $Desired
}

function New-MaesterSetupOperation {
  param([string]$Category, [string]$Method, [string]$Uri, $Body, [string]$Receipt)
  [pscustomobject][ordered]@{ category = $Category; method = $Method; uri = $Uri; body = $Body; receipt = $Receipt }
}

function Get-MaesterSetupAccessPlan {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$PrincipalObjectId,
    [Parameter(Mandatory)][string]$ResourceId,
    [Parameter(Mandatory)][hashtable]$AdoParameters,
    [Parameter(Mandatory)][guid]$SetupClientId,
    [Parameter(Mandatory)][string]$SetupAccount,
    [Parameter(Mandatory)]$StorageAccount,
    $WebApp,
    [string]$SecurityGroupObjectId,
    [string]$SecurityGroupDisplayName,
    [Parameter(Mandatory)][hashtable]$ArmHeaders,
    [ValidateSet('Minimal', 'Full', 'Extended')][string]$PermissionProfile = 'Full',
    [bool]$IncludeMailSend = $false,
    [bool]$IncludeReportSettingsWrite = $false,
    [switch]$IncludeExchange,
    [switch]$IncludeTeams,
    [switch]$IncludeAzure,
    [string[]]$AzureScopes
  )
  if ($SetupClientId -eq [guid]::Empty -or $SetupClientId -ne [guid](Get-MaesterGraphSetupClientId -TenantId $TenantId)) {
    throw 'Deployment access requires the exact verified setup client.'
  }
  $ado = Get-MaesterAdoIdentity @AdoParameters
  if ($ado.principalId -ine $PrincipalObjectId) { throw 'ADO identity differs from the reviewed runtime principal.' }
  $grantTarget = $ado.grantTarget
  $grantScript = Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Grant-MaesterGraphPermissions.ps1'
  $graphPlan = & $grantScript -TenantId $TenantId -PrincipalObjectId $PrincipalObjectId `
    -PermissionProfile $PermissionProfile -IncludeMailSend $IncludeMailSend -IncludeReportSettingsWrite $IncludeReportSettingsWrite @grantTarget
  if (-not $graphPlan -or $graphPlan.schemaVersion -cne '1.0' -or $graphPlan.planHash -notmatch '^[a-f0-9]{64}$') {
    throw 'The canonical Graph permission planner did not return a versioned plan.'
  }
  $operations = [Collections.Generic.List[object]]::new()
  $inventory = [ordered]@{}
  $principal = $ado.principal
  $inventory['principal'] = [ordered]@{ id = $principal.id; appId = $principal.appId; displayName = $principal.displayName }
  $inventory['adoIdentity'] = $ado.inventory
  # Runtime Azure access is separate from Graph assessment access and is planned
  # at exact already-validated deployment resource IDs.
  $baseRoles = @(
    @{ scope = $ResourceId; role = 'acdd72a7-3385-48ef-bd42-f606fba81ae7' }
    @{ scope = $StorageAccount.id; role = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe' }
  )
  if ($WebApp) { $baseRoles += @{ scope = $WebApp.id; role = 'de139f84-1756-47ae-9be6-808fbbe84772' } }
  $baseInventory = [ordered]@{}
  foreach ($role in $baseRoles) {
    $roleId = "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$($role.role)"
    $assignments = @(Get-MaesterSetupCollection -Uri "https://management.azure.com$($role.scope)/providers/Microsoft.Authorization/roleAssignments?`$filter=atScope()&api-version=2022-04-01" -ArmHeaders $ArmHeaders)
    $matches = @($assignments | Where-Object { $_.properties.principalId -eq $PrincipalObjectId -and $_.properties.roleDefinitionId -eq $roleId })
    if ($matches.Count -gt 1) { throw 'Ambiguous runtime Azure role assignment inventory.' }
    $baseInventory["$($role.scope):$($role.role)"] = @($matches | ForEach-Object id | Sort-Object)
    if ($matches.Count -eq 0) {
      $operations.Add((New-MaesterSetupOperation 'RuntimeAzureAccess' 'PUT' "$($role.scope)/providers/Microsoft.Authorization/roleAssignments/{assignmentId}?api-version=2022-04-01" `
        ([ordered]@{ properties = [ordered]@{ roleDefinitionId = $roleId; principalId = $PrincipalObjectId; principalType = 'ServicePrincipal' } }) 'AZDO_BASE_ROLE_ASSIGNMENT_IDS'))
    }
  }
  $inventory['runtimeAzureAccess'] = $baseInventory

  $user = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
  if (-not $user.id -or $user.userPrincipalName -ine $SetupAccount) {
    throw 'Storage reader access requires the explicitly selected setup account.'
  }
  $inventory['operator'] = [ordered]@{ id = $user.id; userPrincipalName = $user.userPrincipalName }
  $storageRoleId = "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
  $storageAssignments = @(Get-MaesterSetupCollection -Uri "https://management.azure.com$($StorageAccount.id)/providers/Microsoft.Authorization/roleAssignments?`$filter=atScope()&api-version=2022-04-01" -ArmHeaders $ArmHeaders)
  $storageMatches = @($storageAssignments | Where-Object { $_.properties.principalId -eq $user.id -and $_.properties.roleDefinitionId -eq $storageRoleId })
  $inventory['storageReader'] = @($storageMatches | ForEach-Object id | Sort-Object)
  if ($storageMatches.Count -eq 0) {
    $operations.Add((New-MaesterSetupOperation 'StorageReader' 'PUT' "$($StorageAccount.id)/providers/Microsoft.Authorization/roleAssignments/{assignmentId}?api-version=2022-04-01" `
      ([ordered]@{ properties = [ordered]@{ roleDefinitionId = $storageRoleId; principalId = $user.id; principalType = 'User' } }) ''))
  }

  if ($IncludeExchange) {
    $exchange = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '00000002-0000-0ff1-ce00-000000000000'&`$select=id,appId,appRoles")
    if ($exchange.Count -ne 1 -or (Get-MaesterSetupProperty $exchange[0] 'appId') -cne '00000002-0000-0ff1-ce00-000000000000' -or
        [string]::IsNullOrWhiteSpace([string](Get-MaesterSetupProperty $exchange[0] 'id'))) {
      throw 'Exactly one verified Exchange resource service principal is required.'
    }
    $roleId = 'dc50a0fb-09a3-484d-be87-e023b12c6440'
    $roles = @($exchange[0].appRoles | Where-Object { $_.id -eq $roleId -and $_.value -eq 'Exchange.ManageAsApp' -and $_.isEnabled -eq $true -and 'Application' -in $_.allowedMemberTypes })
    if ($roles.Count -ne 1) { throw 'Exchange.ManageAsApp must be an enabled application role.' }
    $assignments = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$PrincipalObjectId/appRoleAssignments?`$top=999")
    $matches = @($assignments | Where-Object { $_.principalId -eq $PrincipalObjectId -and $_.resourceId -eq $exchange[0].id -and $_.appRoleId -eq $roleId })
    $inventory['exchangeApplicationRole'] = @($matches | ForEach-Object id | Sort-Object)
    if ($matches.Count -eq 0) {
      $operations.Add((New-MaesterSetupOperation 'Exchange' 'POST' "https://graph.microsoft.com/v1.0/servicePrincipals/$PrincipalObjectId/appRoleAssignments" `
        ([ordered]@{ principalId = $PrincipalObjectId; resourceId = $exchange[0].id; appRoleId = $roleId }) 'EXO_APPROLE_ASSIGNMENT_IDS'))
    }
    # The Exchange session is established by the entrypoint before planning. A
    # failed or unavailable inventory is never treated as permission to grant.
    $exchangePrincipals = @(Get-ServicePrincipal -ErrorAction Stop | Where-Object { $_.ObjectId -eq $PrincipalObjectId -or $_.AppId -eq $principal.appId })
    if ($exchangePrincipals.Count -gt 1 -or ($exchangePrincipals.Count -eq 1 -and
        ($exchangePrincipals[0].ObjectId -ne $PrincipalObjectId -or $exchangePrincipals[0].AppId -ne $principal.appId))) {
      throw 'Exchange service principal identity is ambiguous or does not match the federated runtime application.'
    }
    $exchangeRoles = @()
    if ($exchangePrincipals.Count -eq 1) {
      $exchangeRoles = @(Get-ManagementRoleAssignment -RoleAssignee $PrincipalObjectId -ErrorAction Stop | Where-Object { [string]$_.Role -eq 'View-Only Configuration' })
    } else {
      $operations.Add((New-MaesterSetupOperation 'Exchange' 'New-ServicePrincipal' $PrincipalObjectId `
        ([ordered]@{ AppId = $principal.appId; ObjectId = $PrincipalObjectId; DisplayName = $principal.displayName }) ''))
    }
    $inventory['exchangeServicePrincipal'] = @($exchangePrincipals | ForEach-Object { [ordered]@{ ObjectId = [string]$_.ObjectId; AppId = [string]$_.AppId } })
    $inventory['exchangeRbac'] = @($exchangeRoles | ForEach-Object { [string]$_.Identity } | Sort-Object)
    if ($exchangeRoles.Count -eq 0) {
      $operations.Add((New-MaesterSetupOperation 'Exchange' 'New-ManagementRoleAssignment' $PrincipalObjectId `
        ([ordered]@{ Role = 'View-Only Configuration'; App = $PrincipalObjectId }) ''))
    }
  }
  if ($IncludeTeams) {
    $definitions = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Teams Reader'&`$select=id,displayName,isBuiltIn")
    if ($definitions.Count -ne 1 -or $definitions[0].displayName -cne 'Teams Reader' -or $definitions[0].isBuiltIn -ne $true) { throw 'Exactly one built-in Teams Reader role definition is required.' }
    $definitionId = $definitions[0].id
    $assignments = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$PrincipalObjectId' and roleDefinitionId eq '$definitionId' and directoryScopeId eq '/'&`$select=id,principalId,roleDefinitionId,directoryScopeId")
    if (@($assignments | Where-Object { $_.principalId -ne $PrincipalObjectId -or $_.roleDefinitionId -ne $definitionId -or $_.directoryScopeId -ne '/' }).Count) { throw 'Unexpected Teams role assignment inventory.' }
    $inventory['teams'] = @($assignments | ForEach-Object id | Sort-Object)
    if ($assignments.Count -eq 0) {
      $operations.Add((New-MaesterSetupOperation 'Teams' 'POST' 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' `
        ([ordered]@{ principalId = $PrincipalObjectId; roleDefinitionId = $definitionId; directoryScopeId = '/' }) 'TEAMS_READER_ROLE_ASSIGNMENT_IDS'))
    }
  }
  $azureInventory = [ordered]@{}
  if ($IncludeAzure) {
    foreach ($scope in @($AzureScopes | Sort-Object -Unique)) {
      if ($scope -notmatch '^/subscriptions/[0-9a-fA-F-]{36}$' -and $scope -notmatch '^/providers/Microsoft.Management/managementGroups/[A-Za-z0-9_.()-]+$') {
        throw "Azure Reader scope must be an explicit subscription or management group: $scope"
      }
      $roleRoot = if ($scope -like '/subscriptions/*') { $scope } else { '' }
      $roleId = "$roleRoot/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
      $assignments = @(Get-MaesterSetupCollection -Uri "https://management.azure.com$scope/providers/Microsoft.Authorization/roleAssignments?`$filter=atScope()&api-version=2022-04-01" -ArmHeaders $ArmHeaders)
      $matches = @($assignments | Where-Object { $_.properties.principalId -eq $PrincipalObjectId -and $_.properties.roleDefinitionId -eq $roleId })
      $azureInventory[$scope] = @($matches | ForEach-Object id | Sort-Object)
      if ($matches.Count -eq 0) {
        $operations.Add((New-MaesterSetupOperation 'AzureReader' 'PUT' "$scope/providers/Microsoft.Authorization/roleAssignments/{assignmentId}?api-version=2022-04-01" `
          ([ordered]@{ properties = [ordered]@{ roleDefinitionId = $roleId; principalId = $PrincipalObjectId; principalType = 'ServicePrincipal' } }) 'AZURE_ROLE_ASSIGNMENT_IDS'))
      }
    }
  }
  $inventory['azureReader'] = $azureInventory

  $easyAuth = $null
  if ($WebApp) {
    if (-not $SecurityGroupObjectId) {
      if (-not $SecurityGroupDisplayName) { throw 'An explicit Easy Auth security group is required before planning.' }
      $escaped = [uri]::EscapeDataString("'$($SecurityGroupDisplayName.Replace("'", "''"))'")
      $groups = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq $escaped&`$select=id,securityEnabled")
      if ($groups.Count -ne 1) { throw 'Security group name is missing or ambiguous; provide its exact object ID.' }
      $SecurityGroupObjectId = [string]$groups[0].id
    }
    $groupGuid = [guid]::Empty
    if (-not [guid]::TryParse($SecurityGroupObjectId, [ref]$groupGuid) -or $groupGuid -eq [guid]::Empty) { throw 'SecurityGroupObjectId must be a non-empty GUID.' }
    $group = Invoke-GraphRestRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/${SecurityGroupObjectId}?`$select=id,securityEnabled"
    if ($group.id -ine $SecurityGroupObjectId -or $group.securityEnabled -ne $true) { throw 'Easy Auth requires the exact enabled security group.' }
    $displayName = "maester-easyauth-$($WebApp.name)"
    $escapedName = [uri]::EscapeDataString("'$($displayName.Replace("'", "''"))'")
    $apps = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=displayName eq $escapedName")
    if ($apps.Count -gt 1) { throw 'Easy Auth application name is ambiguous; do not consent a first match.' }
    $app = if ($apps.Count -eq 1) { $apps[0] } else { $null }
    if ($app -and ($app.displayName -cne $displayName -or $app.signInAudience -cne 'AzureADMyOrg')) { throw 'Easy Auth application must be the exact single-tenant application.' }
    $appId = if ($app) { [string]$app.appId } else { '{easyAuthClientId}' }
    $redirectUri = "https://$($WebApp.properties.defaultHostName)/.auth/login/aad/callback"
    $redirects = @(@(Get-MaesterSetupProperty (Get-MaesterSetupProperty $app 'web') 'redirectUris' @()) + $redirectUri | Sort-Object -Unique)
    $appBody = [ordered]@{ groupMembershipClaims = 'SecurityGroup'; web = [ordered]@{ redirectUris = $redirects; implicitGrantSettings = [ordered]@{ enableIdTokenIssuance = $true; enableAccessTokenIssuance = $false } } }
    $inventory['easyAuthApplication'] = if ($app) { [ordered]@{ id = $app.id; appId = $app.appId; groupMembershipClaims = (Get-MaesterSetupProperty $app 'groupMembershipClaims'); web = (Get-MaesterSetupProperty $app 'web') } } else { $null }
    if (-not $app) {
      $appBody['displayName'] = $displayName; $appBody['signInAudience'] = 'AzureADMyOrg'
      $operations.Add((New-MaesterSetupOperation 'EasyAuth' 'POST' 'https://graph.microsoft.com/v1.0/applications' $appBody 'EasyAuthApplication'))
    } else {
      $web = Get-MaesterSetupProperty $app 'web'
      $implicit = Get-MaesterSetupProperty $web 'implicitGrantSettings'
      if ((Get-MaesterSetupProperty $app 'groupMembershipClaims') -cne 'SecurityGroup' -or
          (Get-MaesterSetupProperty $implicit 'enableIdTokenIssuance') -ne $true -or
          (Get-MaesterSetupProperty $implicit 'enableAccessTokenIssuance') -ne $false -or
          $redirectUri -notin @(Get-MaesterSetupProperty $web 'redirectUris' @())) {
        $operations.Add((New-MaesterSetupOperation 'EasyAuth' 'PATCH' "https://graph.microsoft.com/v1.0/applications/$($app.id)" $appBody ''))
      }
    }
    $servicePrincipals = @(if ($app) { @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$appId'") } else { @() })
    if ($servicePrincipals.Count -gt 1) { throw 'Easy Auth service principal is ambiguous.' }
    $sp = if ($servicePrincipals.Count -eq 1) { $servicePrincipals[0] } else { $null }
    if ($sp -and ($sp.appId -ine $appId -or $sp.appOwnerOrganizationId -ine $TenantId)) { throw 'Easy Auth service principal is not owned by the selected tenant.' }
    $spId = if ($sp) { [string]$sp.id } else { '{easyAuthPrincipalId}' }
    $inventory['easyAuthPrincipal'] = if ($sp) { [string]$sp.id } else { $null }
    if (-not $sp) {
      $operations.Add((New-MaesterSetupOperation 'EasyAuth' 'POST' 'https://graph.microsoft.com/v1.0/servicePrincipals' ([ordered]@{ appId = $appId }) 'EasyAuthPrincipal'))
    }
    $graph = @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appId")
    if ($graph.Count -ne 1 -or $graph[0].appId -ne '00000003-0000-0000-c000-000000000000') { throw 'Exactly one Microsoft Graph resource is required for Easy Auth.' }
    $grants = @(if ($sp) { @(Get-MaesterSetupCollection -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$spId' and resourceId eq '$($graph[0].id)' and consentType eq 'AllPrincipals'") } else { @() })
    if ($grants.Count -gt 1) { throw 'Easy Auth tenant-wide delegated grant is ambiguous.' }
    $grant = if ($grants.Count -eq 1) { $grants[0] } else { $null }
    if ($grant -and ($grant.clientId -ne $spId -or $grant.resourceId -ne $graph[0].id -or $grant.consentType -cne 'AllPrincipals')) { throw 'Unexpected Easy Auth delegated grant target.' }
    $currentScopes = if ($grant) { @($grant.scope -split '\s+' | Where-Object { $_ }) } else { @() }
    $desiredScopes = @($currentScopes + @('openid', 'profile', 'email', 'User.Read') | Sort-Object -Unique)
    $missingScopes = @('openid', 'profile', 'email', 'User.Read' | Where-Object { $_ -notin $currentScopes })
    $inventory['easyAuthGrant'] = if ($grant) { [ordered]@{ id = $grant.id; scope = ($currentScopes | Sort-Object) -join ' ' } } else { $null }
    if ($missingScopes.Count -gt 0) {
      if ($grant) {
        $operations.Add((New-MaesterSetupOperation 'EasyAuthConsent' 'PATCH' "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($grant.id)" ([ordered]@{ scope = $desiredScopes -join ' ' }) ''))
      } else {
        $operations.Add((New-MaesterSetupOperation 'EasyAuthConsent' 'POST' 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' ([ordered]@{ clientId = $spId; consentType = 'AllPrincipals'; resourceId = $graph[0].id; scope = $desiredScopes -join ' ' }) ''))
      }
    }
    $authUri = "$($WebApp.id)/config/authsettingsV2?api-version=2023-12-01"
    $currentAuth = Invoke-RestMethod -Method GET -Uri "https://management.azure.com$authUri" -Headers $ArmHeaders
    if ($null -eq $currentAuth -or -not $currentAuth.PSObject.Properties['properties']) { throw 'Easy Auth current settings could not be read.' }
    $inventory['easyAuthSettings'] = $currentAuth.properties
    $authBody = [ordered]@{ properties = [ordered]@{
      platform = [ordered]@{ enabled = $true }
      globalValidation = [ordered]@{ requireAuthentication = $true; unauthenticatedClientAction = 'RedirectToLoginPage' }
      httpSettings = [ordered]@{ requireHttps = $true }
      identityProviders = [ordered]@{ azureActiveDirectory = [ordered]@{
        enabled = $true
        registration = [ordered]@{ clientId = $appId; openIdIssuer = "https://login.microsoftonline.com/$TenantId/v2.0" }
        validation = [ordered]@{ allowedAudiences = @("https://$($WebApp.properties.defaultHostName)"); defaultAuthorizationPolicy = [ordered]@{ allowedPrincipals = [ordered]@{ groups = @($SecurityGroupObjectId) } } }
      } }
      login = [ordered]@{ routes = @{} }
    } }
    # A matching configuration is reused without another write or consent.
    if (-not (Test-MaesterSetupDesiredState -Actual $currentAuth -Desired $authBody)) {
      $operations.Add((New-MaesterSetupOperation 'EasyAuthConfiguration' 'PUT' $authUri $authBody ''))
    }
    $easyAuth = [ordered]@{ objectId = $(if ($app) { [string]$app.id } else { '' }); clientId = $appId; principalId = $spId; displayName = $displayName; securityGroupId = $SecurityGroupObjectId; missingDelegatedScopes = $missingScopes }
  }
  $details = @{
    subscriptionId = $SubscriptionId; resourceId = $ResourceId; storageAccountId = $StorageAccount.id
    setupClientId = $SetupClientId; setupAccount = $SetupAccount
    graphPlanHash = $graphPlan.planHash; graphPlan = $graphPlan; grantTarget = $grantTarget
    includeExchange = [bool]$IncludeExchange; includeTeams = [bool]$IncludeTeams; includeAzure = [bool]$IncludeAzure
    includeMailSend = $IncludeMailSend; includeReportSettingsWrite = $IncludeReportSettingsWrite
    azureScopes = @($AzureScopes | Sort-Object -Unique); easyAuth = $easyAuth; inventory = $inventory; operations = @($operations.ToArray())
  }
  $adoAccess = Get-MaesterAdoAccessDelta -Identity $ado -Parameters $AdoParameters
  $details['adoAccess'] = $adoAccess
  $operationValues = @($operations | ForEach-Object { "$($_.method):$($_.uri)" })
  $operationValues += @($adoAccess.operations | ForEach-Object { "$($_.method):$($_.uri)" })
  $missing = @($graphPlan.missing | ForEach-Object { "Graph:$_" }) + $operationValues
  $desired = @($graphPlan.desired | ForEach-Object { "Graph:$_" }) + $operationValues
  New-MaesterConsentPlan -TenantId $TenantId -PrincipalObjectId $PrincipalObjectId -Capability 'DeploymentSetupAccess' `
    -ManifestVersion $graphPlan.manifestVersion -ManifestSha256 $graphPlan.manifestSha256 `
    -Desired $desired -Missing $missing -Details $details
}

function Invoke-MaesterSetupAccessPlan {
  [CmdletBinding()]
  param([Parameter(Mandatory)][hashtable]$PlanParameters, [Parameter(Mandatory)][string]$ApprovedPlanHash)
  # Read every selected authority again before the first write; stale reviews do
  # not authorize new roles, identities, applications, groups, or consent scopes.
  $plan = Get-MaesterSetupAccessPlan @PlanParameters
  if ($ApprovedPlanHash -cne $plan.planHash) { throw 'Setup access changed after review. Generate and approve the new plan before applying.' }
  Assert-MaesterConsentPlanApproval -Plan $plan -ApprovedPlanHash $ApprovedPlanHash
  if (@($plan.details.adoAccess.operations).Count) {
    $ado = $PlanParameters.AdoParameters
    $accessToken = Get-AzCliAccessToken -Resource '499b84ac-1321-427f-aa17-267ca6975798' -SubscriptionId $ado.SubscriptionId -TenantId $ado.TenantId
    $tokenIdentity = @{
      Organization = $ado.Organization; OrganizationId = $plan.details.inventory.adoIdentity.organization.id
      TenantId = $ado.TenantId; OperatorId = $plan.details.inventory.operator.id; AccessToken = $accessToken
    }
    Assert-MaesterAdoTokenOperator @tokenIdentity
  }
  $graphPlan = $plan.details.graphPlan
  $grantScript = Join-Path $PSScriptRoot 'vendor/Azd.MaesterHooks/Grant-MaesterGraphPermissions.ps1'
  $grantTarget = @{}; foreach ($key in $plan.details.grantTarget.Keys) { $grantTarget[$key] = $plan.details.grantTarget[$key] }
  $null = & $grantScript -TenantId $PlanParameters.TenantId -PrincipalObjectId $PlanParameters.PrincipalObjectId `
    -PermissionProfile $PlanParameters.PermissionProfile -IncludeMailSend $PlanParameters.IncludeMailSend `
    -IncludeReportSettingsWrite $PlanParameters.IncludeReportSettingsWrite -Apply -ApprovedPlanHash $graphPlan.planHash @grantTarget
  $receipts = @{ AZDO_BASE_ROLE_ASSIGNMENT_IDS = @(); EXO_APPROLE_ASSIGNMENT_IDS = @(); TEAMS_READER_ROLE_ASSIGNMENT_IDS = @(); AZURE_ROLE_ASSIGNMENT_IDS = @() }
  # Keep the reviewed, hashed plan immutable; resolved IDs are execution output.
  $easyAuth = if ($plan.details.easyAuth) { $plan.details.easyAuth | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable } else { $null }
  foreach ($plannedOperation in @($plan.details.operations)) {
    $operation = $plannedOperation | ConvertTo-Json -Depth 30 -Compress | ConvertFrom-Json -AsHashtable
    $body = $operation.body | ConvertTo-Json -Depth 30 -Compress
    if ($easyAuth) {
      $body = $body.Replace('{easyAuthClientId}', [string]$easyAuth.clientId).Replace('{easyAuthPrincipalId}', [string]$easyAuth.principalId)
    }
    if ($body -match '\{easyAuth(Client|Principal)Id\}') { throw 'Easy Auth creation did not return the expected exact identifiers.' }
    $response = $null
    switch ($operation.method) {
      'New-ServicePrincipal' { $parameters = $operation.body; $response = New-ServicePrincipal @parameters -ErrorAction Stop }
      'New-ManagementRoleAssignment' { $parameters = $operation.body; $response = New-ManagementRoleAssignment @parameters -ErrorAction Stop }
      default {
        if ($operation.uri.StartsWith('https://graph.microsoft.com/')) {
          $response = Invoke-GraphRestRequest -Method $operation.method -Uri $operation.uri -Body $body -ContentType 'application/json'
        } else {
          $uri = $operation.uri.Replace('{assignmentId}', [guid]::NewGuid().ToString())
          $response = Invoke-RestMethod -Method $operation.method -Uri "https://management.azure.com$uri" -Headers $PlanParameters.ArmHeaders -Body $body -ContentType 'application/json'
        }
      }
    }
    switch ($operation.receipt) {
      'EasyAuthApplication' {
        if (-not $response.id -or -not $response.appId) { throw 'Easy Auth application creation returned no identifiers.' }
        $easyAuth.objectId = [string]$response.id; $easyAuth.clientId = [string]$response.appId
      }
      'EasyAuthPrincipal' {
        if (-not $response.id -or $response.appId -ine $easyAuth.clientId) { throw 'Easy Auth service principal creation returned the wrong application.' }
        $easyAuth.principalId = [string]$response.id
      }
      { $_ -in $receipts.Keys } {
        if (-not $response.id) { throw 'Permission write returned no assignment receipt.' }
        $receipts[$operation.receipt] += [string]$response.id
      }
    }
  }
  if (@($plan.details.adoAccess.operations).Count) {
    Invoke-MaesterAdoAccessDelta -Delta $plan.details.adoAccess -Parameters $PlanParameters.AdoParameters -AccessToken $accessToken
  }
  [pscustomobject]@{ Plan = $plan; Receipts = $receipts; EasyAuth = $easyAuth; PrincipalDisplayName = $plan.details.inventory.principal.displayName }
}

Export-ModuleMember -Function Get-MaesterSetupAccessPlan, Invoke-MaesterSetupAccessPlan
