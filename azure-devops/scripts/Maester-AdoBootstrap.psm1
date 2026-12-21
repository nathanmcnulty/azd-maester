#Requires -Version 7.6
# Setup-only helpers. Never copied into the federated assessment runtime.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-PlainTextToken {
  param(
    [Parameter(Mandatory = $true)]
    $TokenValue
  )

  if ($TokenValue -is [string]) {
    return $TokenValue
  }

  if ($TokenValue -is [System.Security.SecureString]) {
    $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($TokenValue)
    try {
      return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    }
    finally {
      [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
  }

  return [string]$TokenValue
}

function Get-AzureDevOpsAccessToken {
  param(
    [Parameter(Mandatory = $false)]
    [string]$TenantId
  )

  $cliToken = Get-AzCliAccessToken -Resource '499b84ac-1321-427f-aa17-267ca6975798' -TenantId $TenantId
  if (-not [string]::IsNullOrWhiteSpace($cliToken)) {
    return $cliToken.Trim()
  }

  try {
    $tokenParams = @{ ResourceUrl = '499b84ac-1321-427f-aa17-267ca6975798' }
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
      $tokenParams['TenantId'] = $TenantId
    }
    $tokenResponse = Get-AzAccessToken @tokenParams
    $azToken = ConvertTo-PlainTextToken -TokenValue $tokenResponse.Token
    if (-not [string]::IsNullOrWhiteSpace($azToken)) {
      return $azToken.Trim()
    }
  }
  catch {
    Write-Verbose "Azure PowerShell Azure DevOps token acquisition failed: $($_.Exception.Message)"
  }

  throw 'Could not acquire an Azure DevOps token. Ensure the selected Azure CLI or Azure PowerShell account is authenticated for the target tenant.'
}

function Invoke-AdoRestMethod {
  param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
    [string]$Method,

    [Parameter(Mandatory = $true)]
    [string]$Uri,

    [Parameter(Mandatory = $false)]
    [string]$Payload,

    [Parameter(Mandatory = $false)]
    [string]$TenantId,

    [string]$AccessToken
  )

  $token = if ($AccessToken) { $AccessToken } else { Get-AzureDevOpsAccessToken -TenantId $TenantId }
  $invokeParams = @{
    Method  = $Method
    Uri     = $Uri
    Headers = @{ Authorization = "Bearer $token" }
  }
  if ($PSBoundParameters.ContainsKey('Payload') -and $null -ne $Payload) {
    $invokeParams['Body'] = $Payload
    $invokeParams['ContentType'] = 'application/json'
  }

  $responseStatus = 0
  $responseHeaders = $null
  $response = Invoke-RestMethod @invokeParams -MaximumRedirection 0 -SkipHttpErrorCheck -StatusCodeVariable responseStatus -ResponseHeadersVariable responseHeaders
  $content = if ($null -eq $response) {
    ''
  }
  elseif ($response -is [string]) {
    $response
  }
  else {
    $response | ConvertTo-Json -Depth 50
  }

  return [pscustomobject]@{
    StatusCode = [int]$responseStatus
    Content    = $content
    ContinuationToken = $(if ($responseHeaders) { $responseHeaders['x-ms-continuationtoken'] } else { $null })
  }
}


function Get-MaesterAdoProperty {
  param($Object, [string]$Name, $Default = $null)
  if ($null -eq $Object) { return $Default }
  if ($Object -is [Collections.IDictionary]) { if ($Object.Contains($Name)) { return ,$Object[$Name] } }
  elseif ($Object.PSObject.Properties[$Name]) { return ,$Object.$Name }
  return $Default
}
function Assert-MaesterAdoGuid {
  param([string]$Value, [string]$Name)
  $guid = [guid]::Empty
  if (-not [guid]::TryParse($Value, [ref]$guid) -or $guid -eq [guid]::Empty) { throw "$Name must be a non-empty GUID." }
}
function Invoke-MaesterAdoRequest {
  param([string]$Uri, [string]$TenantId, [string]$Method = 'GET', $Body, [switch]$AllowMissing, [string]$AccessToken)
  $parameters = @{ Method = $Method; Uri = $Uri; TenantId = $TenantId }
  if ($AccessToken) { $parameters.AccessToken = $AccessToken }
  if ($null -ne $Body) { $parameters.Payload = $Body | ConvertTo-Json -Depth 40 -Compress }
  $response = Invoke-AdoRestMethod @parameters
  if ($AllowMissing -and $Method -ceq 'GET' -and $response.StatusCode -eq 404) { return $null }
  if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300 -or [string]::IsNullOrWhiteSpace($response.Content)) {
    throw "Azure DevOps $Method failed or returned no inventory: $Uri (HTTP $($response.StatusCode))."
  }
  if ((Get-MaesterAdoProperty $response 'ContinuationToken')) { throw 'Azure DevOps inventory is incomplete; continuation must be resolved before planning.' }
  return ($response.Content | ConvertFrom-Json)
}
function Get-MaesterAdoCollection {
  param([string]$Uri, [string]$TenantId, [switch]$Graph, [string]$AccessToken)
  $response = if ($Graph) { Invoke-GraphRestRequest -Method GET -Uri $Uri } else { Invoke-MaesterAdoRequest -Uri $Uri -TenantId $TenantId -AccessToken $AccessToken }
  if ($null -eq $response -or -not $response.PSObject.Properties['value'] -or $response.value -isnot [array]) { throw "Incomplete identity inventory: $Uri" }
  foreach ($name in @('@odata.nextLink', 'nextLink', 'continuationToken')) {
    if (Get-MaesterAdoProperty $response $name) { throw "Paginated identity inventory must be completed before planning: $Uri" }
  }
  return @($response.value)
}
function Get-MaesterAdoCredentialMetadata {
  param($Object, [string]$OwnerType)
  foreach ($type in @('keyCredentials', 'passwordCredentials')) {
    if ($null -eq $Object -or -not $Object.PSObject.Properties[$type] -or $Object.$type -isnot [array]) {
      throw "Runtime $OwnerType response is missing its $type inventory."
    }
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($credential in $Object.$type) {
      $keyId = [guid]::Empty
      if ($null -eq $credential -or -not $credential.PSObject.Properties['keyId'] -or
          $credential.keyId -isnot [string] -or
          -not [guid]::TryParse($credential.keyId, [ref]$keyId) -or $keyId -eq [guid]::Empty -or
          -not $ids.Add($keyId.ToString())) {
        throw "Runtime $OwnerType $type inventory contains a missing, invalid or duplicate keyId."
      }
      foreach ($dateName in @('startDateTime', 'endDateTime')) {
        $parsedDate = [DateTimeOffset]::MinValue
        if (-not $credential.PSObject.Properties[$dateName] -or
            ($credential.$dateName -isnot [string] -and $credential.$dateName -isnot [datetime] -and $credential.$dateName -isnot [DateTimeOffset]) -or
            -not [DateTimeOffset]::TryParse([string]$credential.$dateName, [ref]$parsedDate)) {
          throw "Runtime $OwnerType $type inventory contains a missing or invalid $dateName."
        }
      }
      # Deliberately exclude secretText, certificate material, hints and display names.
      [ordered]@{
        ownerType = $OwnerType; type = $type; keyId = $keyId.ToString()
        startDateTime = ([DateTimeOffset]::Parse([string]$credential.startDateTime)).ToUniversalTime().ToString('o')
        endDateTime = ([DateTimeOffset]::Parse([string]$credential.endDateTime)).ToUniversalTime().ToString('o')
      }
    }
  }
}

function Get-MaesterAdoBootstrapSnapshot {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroupName, [Parameter(Mandatory)][string]$EnvironmentName,
    [Parameter(Mandatory)][string]$Organization, [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][string]$RepositoryName, [Parameter(Mandatory)][string]$ServiceConnectionName,
    [string]$ExpectedServiceConnectionId, [string]$ExpectedApplicationId,
    [string]$ExpectedApplicationObjectId, [string]$ExpectedPrincipalObjectId, [string]$ExpectedRepositoryId,
    [string]$SubscriptionName, [string[]]$SetupScopes = @('Application.Read.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All','Application.ReadWrite.All'), [bool]$CreateRepositoryIfMissing = $true
  )
  Assert-MaesterAdoGuid $TenantId TenantId; Assert-MaesterAdoGuid $SubscriptionId SubscriptionId
  foreach ($name in @('ExpectedServiceConnectionId','ExpectedApplicationId','ExpectedApplicationObjectId','ExpectedPrincipalObjectId','ExpectedRepositoryId')) {
    $value = Get-Variable -Name $name -ValueOnly
    if ($value) { Assert-MaesterAdoGuid $value $name }
  }
  if ($Organization -notmatch '^[A-Za-z0-9][A-Za-z0-9-]*$') { throw 'Use an exact Azure DevOps organization name.' }
  foreach ($value in @($Project, $RepositoryName, $ServiceConnectionName, $ResourceGroupName, $EnvironmentName)) {
    if ([string]::IsNullOrWhiteSpace($value) -or $value -match '[\r\n]') { throw 'Explicit single-line bootstrap target names are required.' }
  }
  # Resolve the organization independently of endpoint-provided trust strings.
  # ConnectionData.instanceId is the authoritative host instance identifier.
  $connectionData = Invoke-MaesterAdoRequest -Uri "https://dev.azure.com/$Organization/_apis/connectionData?api-version=7.1-preview.1" -TenantId $TenantId
  Assert-MaesterAdoGuid ([string](Get-MaesterAdoProperty $connectionData 'instanceId' '')) OrganizationId
  $organizationId = ([guid]$connectionData.instanceId).ToString()
  $projectEncoded = [uri]::EscapeDataString($Project)
  $projectInfo = Invoke-MaesterAdoRequest -Uri "https://dev.azure.com/$Organization/_apis/projects/${projectEncoded}?api-version=7.1" -TenantId $TenantId
  Assert-MaesterAdoGuid ([string]$projectInfo.id) ProjectId
  if ($projectInfo.name -cne $Project -or $projectInfo.state -ine 'wellFormed') { throw 'The exact Azure DevOps project must exist and be well formed.' }
  $root = "https://dev.azure.com/$Organization/$($projectInfo.id)/_apis"
  $repositories = @(Get-MaesterAdoCollection -Uri "$root/git/repositories?api-version=7.1" -TenantId $TenantId | Where-Object { $_.name -ceq $RepositoryName })
  $connections = @(Get-MaesterAdoCollection -Uri "$root/serviceendpoint/endpoints?endpointNames=$([uri]::EscapeDataString($ServiceConnectionName))&api-version=7.1" -TenantId $TenantId)
  if ($repositories.Count -gt 1 -or $connections.Count -gt 1) { throw 'Repository or service connection inventory is ambiguous.' }
  $repository = if ($repositories.Count) { $repositories[0] } else { $null }
  $endpoint = if ($connections.Count) { $connections[0] } else { $null }
  if ($ExpectedRepositoryId -and (-not $repository -or $repository.id -ine $ExpectedRepositoryId)) {
    throw 'The selected repository differs from the recorded exact repository.'
  }
  if ($repository) {
    Assert-MaesterAdoGuid ([string]$repository.id) RepositoryId
    if ($repository.project.id -ine $projectInfo.id) { throw 'Repository does not belong to the selected project.' }
    $cloneUri = $null
    if (-not [uri]::TryCreate([string]$repository.remoteUrl, [UriKind]::Absolute, [ref]$cloneUri) -or
        $cloneUri.Scheme -cne 'https' -or $cloneUri.Host -cne 'dev.azure.com' -or $cloneUri.Port -ne 443 -or
        $cloneUri.UserInfo -or $cloneUri.Query -or $cloneUri.Fragment) { throw 'Repository clone URL is not the selected official Azure DevOps destination.' }
    $segments = @($cloneUri.AbsolutePath.Trim('/').Split('/') | ForEach-Object { [uri]::UnescapeDataString($_) })
    if ($segments.Count -ne 4 -or $segments[0] -cne $Organization -or $segments[1] -notin @($Project, [string]$projectInfo.id) -or
        $segments[2] -cne '_git' -or $segments[3] -notin @($RepositoryName, [string]$repository.id)) { throw 'Repository clone URL differs from the selected organization, project or repository.' }

  }
  if ($ExpectedServiceConnectionId -and (-not $endpoint -or $endpoint.id -ine $ExpectedServiceConnectionId)) { throw 'The selected service connection differs from the recorded exact endpoint.' }
  $clientId = ''
  if ($endpoint) {
    Assert-MaesterAdoGuid ([string]$endpoint.id) ServiceConnectionId
    if ($endpoint.name -cne $ServiceConnectionName -or $endpoint.type -ine 'azurerm' -or
        $endpoint.authorization.scheme -cne 'WorkloadIdentityFederation' -or
        $endpoint.authorization.parameters.tenantid -ine $TenantId -or $endpoint.data.subscriptionId -ine $SubscriptionId -or
        $endpoint.url -cne 'https://management.azure.com/') { throw 'Service connection type, scheme, tenant or subscription differs from the selected target.' }
    if ((Get-MaesterAdoProperty $endpoint 'isShared') -isnot [bool] -or $endpoint.isShared -ne $false) { throw 'The runtime service connection must be explicitly nonshared.' }
    $refs = @($endpoint.serviceEndpointProjectReferences)
    if ($refs.Count -ne 1 -or $refs[0].projectReference.id -ine $projectInfo.id) { throw 'The runtime service connection must belong only to the selected project.' }
    $clientId = [string](Get-MaesterAdoProperty $endpoint.authorization.parameters 'serviceprincipalid' '')
    if ($clientId) { Assert-MaesterAdoGuid $clientId RuntimeApplicationId }
  }
  if ($ExpectedApplicationId -and $clientId -and $clientId -ine $ExpectedApplicationId) { throw 'The service connection references a different runtime application.' }
  $displayName = "sc-app-maester-$($EnvironmentName.ToLowerInvariant())"
  $appFilter = if ($clientId) { "appId eq '$clientId'" } elseif ($ExpectedApplicationId) { "appId eq '$ExpectedApplicationId'" } else { "displayName eq '$($displayName.Replace("'", "''"))'" }
  $apps = @(Get-MaesterAdoCollection -Graph -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=$([uri]::EscapeDataString($appFilter))&`$select=id,appId,displayName,signInAudience,passwordCredentials,keyCredentials")
  if ($apps.Count -gt 1) { throw 'Runtime application inventory is ambiguous.' }
  $app = if ($apps.Count) { $apps[0] } else { $null }
  if (($clientId -or $ExpectedApplicationId -or $ExpectedApplicationObjectId) -and -not $app) { throw 'The recorded runtime application is missing; never replace it by display name.' }
  if ($app) {
    Assert-MaesterAdoGuid ([string]$app.id) ApplicationObjectId; Assert-MaesterAdoGuid ([string]$app.appId) ApplicationId
    if ($app.appId -ieq (Get-MaesterGraphSetupClientId -TenantId $TenantId)) { throw 'The runtime application must be separate from the authenticated setup client.' }
    if ($app.signInAudience -cne 'AzureADMyOrg' -or
        ($clientId -and $app.appId -ine $clientId) -or
        ($ExpectedApplicationId -and $app.appId -ine $ExpectedApplicationId) -or
        ($ExpectedApplicationObjectId -and $app.id -ine $ExpectedApplicationObjectId)) { throw 'Runtime application is not the exact selected single-tenant application.' }
  }
  $principals = @(if ($app) { Get-MaesterAdoCollection -Graph -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$($app.appId)'&`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,passwordCredentials,keyCredentials" })
  if ($principals.Count -gt 1) { throw 'Runtime service principal inventory is ambiguous.' }
  $principal = if ($principals.Count) { $principals[0] } else { $null }
  if ($ExpectedPrincipalObjectId -and (-not $principal -or $principal.id -ine $ExpectedPrincipalObjectId)) { throw 'Runtime principal differs from the recorded exact identity.' }
  if ($principal) {
    Assert-MaesterAdoGuid ([string]$principal.id) PrincipalObjectId
    if ($principal.appId -ine $app.appId -or $principal.appOwnerOrganizationId -ine $TenantId -or $principal.servicePrincipalType -cne 'Application') { throw 'Runtime principal must be the tenant-owned Application service principal.' }
  }
  $credentialMetadata = @(
    if ($app) { Get-MaesterAdoCredentialMetadata -Object $app -OwnerType application }
    if ($principal) { Get-MaesterAdoCredentialMetadata -Object $principal -OwnerType servicePrincipal }
  )
  $existingAppRoles = @(); $existingDirectoryRoles = @()
  if ($principal) {
    $existingAppRoles = @(Get-MaesterAdoCollection -Graph -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($principal.id)/appRoleAssignments?`$top=999")
    foreach ($assignment in $existingAppRoles) {
      if ($assignment.principalId -ine $principal.id -or -not $assignment.id -or -not $assignment.resourceId -or -not $assignment.appRoleId) { throw 'Incomplete or unexpected existing application role assignment.' }
      $resource = Invoke-GraphRestRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($assignment.resourceId)?`$select=id,appId,displayName,appRoles"
      if ($resource.id -ine $assignment.resourceId) { throw 'Existing application role resource could not be verified.' }
      $roles = @($resource.appRoles | Where-Object { $_.id -ieq $assignment.appRoleId })
      if ($roles.Count -ne 1) { throw 'Existing application role cannot be resolved for bootstrap review.' }
      $assignment | Add-Member -NotePropertyName resolvedPermission -NotePropertyValue ([ordered]@{ resource = $resource.displayName; resourceAppId = $resource.appId; role = $roles[0].value }) -Force
    }
    $existingDirectoryRoles = @(Get-MaesterAdoCollection -Graph -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($principal.id)'&`$expand=roleDefinition")
    foreach ($role in $existingDirectoryRoles) {
      if ($role.principalId -ine $principal.id -or -not $role.id -or -not $role.roleDefinitionId -or -not $role.directoryScopeId -or -not $role.roleDefinition.displayName) { throw 'Incomplete directory-role inventory for bootstrap review.' }
    }
  }
  $federations = @(if ($app) { Get-MaesterAdoCollection -Graph -Uri "https://graph.microsoft.com/v1.0/applications/$($app.id)/federatedIdentityCredentials?`$select=id,name,issuer,subject,audiences" })
  $issuer = if ($endpoint) { [string](Get-MaesterAdoProperty $endpoint.authorization.parameters 'workloadIdentityFederationIssuer' '') } else { '' }
  $subject = if ($endpoint) { [string](Get-MaesterAdoProperty $endpoint.authorization.parameters 'workloadIdentityFederationSubject' '') } else { '' }
  if ($endpoint -and ([string]::IsNullOrWhiteSpace($issuer) -or [string]::IsNullOrWhiteSpace($subject))) { throw 'The selected endpoint did not return a complete federation issuer and subject.' }
  if ($endpoint) {
    $issuerUri = $null
    if (-not [uri]::TryCreate($issuer, [UriKind]::Absolute, [ref]$issuerUri) -or $issuerUri.Scheme -cne 'https' -or
        $issuerUri.Port -ne 443 -or $issuerUri.UserInfo -or $issuerUri.Query -or $issuerUri.Fragment -or
        $issuerUri.Host -notin @('vstoken.dev.azure.com', 'login.microsoftonline.com')) { throw 'Unrecognized Azure DevOps workload federation issuer.' }
    if ($issuerUri.Host -ceq 'vstoken.dev.azure.com') {
      if ($issuer -cne "https://vstoken.dev.azure.com/$organizationId" -or $subject -cne "sc://$Organization/$Project/$ServiceConnectionName") {
        throw 'Legacy federation does not bind the selected organization, project and service connection.'
      }
    } else {
      # Microsoft Entra owns the opaque prefix. Bind its stable ADO suffix to the
      # independently read organization and exact endpoint; never synthesize it.
      $suffix = "/sc/$organizationId/$(([guid]$endpoint.id).ToString())"
      if ($issuer -cne "https://login.microsoftonline.com/$(([guid]$TenantId).ToString())/v2.0" -or
          $subject -match '[\s\x00-\x1f\x7f]' -or -not $subject.EndsWith($suffix, [StringComparison]::Ordinal) -or
          $subject.Length -le $suffix.Length) {
        throw 'Microsoft Entra federation does not bind the selected tenant, organization and exact service connection.'
      }
    }
  }
  $safeFederations = @(); $federationIds = @{}; $federationNames = @{}; $federationTrusts = @{}
  foreach ($f in $federations) {
    foreach ($property in @('id','name','issuer','subject')) {
      if ((Get-MaesterAdoProperty $f $property) -isnot [string] -or [string]::IsNullOrWhiteSpace($f.$property)) { throw 'Malformed existing federation inventory.' }
    }
    if ($f.audiences -isnot [array] -or $f.audiences.Count -ne 1 -or $f.audiences[0] -isnot [string] -or [string]::IsNullOrWhiteSpace($f.audiences[0])) { throw 'Malformed existing federation audience inventory.' }
    $trust = $f.issuer + [char]0 + $f.subject
    if ($federationIds.ContainsKey($f.id) -or $federationNames.ContainsKey($f.name) -or $federationTrusts.ContainsKey($trust)) { throw 'Ambiguous duplicate existing federation inventory.' }
    $federationIds[$f.id] = $true; $federationNames[$f.name] = $true; $federationTrusts[$trust] = $true
    $safeFederations += [pscustomobject][ordered]@{ id = $f.id; name = $f.name; issuer = $f.issuer; subject = $f.subject; audiences = @($f.audiences) }
  }
  $federations = @($safeFederations | Sort-Object id)
  $matching = @($federations | Where-Object { $_.issuer -ceq $issuer -and $_.subject -ceq $subject })
  if ($matching.Count -gt 1 -or ($matching.Count -eq 1 -and (@($matching[0].audiences).Count -ne 1 -or $matching[0].audiences[0] -cne 'api://AzureADTokenExchange'))) { throw 'Federated trust is ambiguous or has an unexpected audience.' }
  # Only nonsecret identity/binding fields may enter a displayed approval plan.
  $safeProject = [pscustomobject][ordered]@{ id = $projectInfo.id; name = $projectInfo.name; state = $projectInfo.state }
  $safeRepository = if ($repository) { [pscustomobject][ordered]@{ id = $repository.id; name = $repository.name; project = $safeProject; remoteUrl = $repository.remoteUrl; defaultBranch = (Get-MaesterAdoProperty $repository 'defaultBranch' '') } } else { $null }
  $safeApplication = if ($app) { [pscustomobject][ordered]@{ id = $app.id; appId = $app.appId; displayName = $app.displayName; signInAudience = $app.signInAudience } } else { $null }
  $safePrincipal = if ($principal) { [pscustomobject][ordered]@{ id = $principal.id; appId = $principal.appId; displayName = $principal.displayName; servicePrincipalType = $principal.servicePrincipalType; appOwnerOrganizationId = $principal.appOwnerOrganizationId } } else { $null }
  $safeEndpoint = if ($endpoint) {
    $data = [ordered]@{}
    foreach ($field in @('subscriptionId','subscriptionName','environment','scopeLevel','creationMode','isDraft')) {
      if ($endpoint.data.PSObject.Properties[$field]) { $data[$field] = $endpoint.data.$field }
    }
    [pscustomobject][ordered]@{
      id = $endpoint.id; name = $endpoint.name; type = $endpoint.type; url = $endpoint.url
      isReady = $endpoint.isReady; isShared = $endpoint.isShared; data = [pscustomobject]$data
      authorization = [pscustomobject][ordered]@{ scheme = $endpoint.authorization.scheme; parameters = [pscustomobject][ordered]@{
        tenantid = $TenantId; serviceprincipalid = $clientId; scope = [string](Get-MaesterAdoProperty $endpoint.authorization.parameters 'scope' '')
        workloadIdentityFederationIssuer = $issuer; workloadIdentityFederationSubject = $subject
      } }
      serviceEndpointProjectReferences = @([pscustomobject]@{ name = $ServiceConnectionName; projectReference = [pscustomobject]@{ id = $projectInfo.id; name = $projectInfo.name } })
    }
  } else { $null }
  [pscustomobject][ordered]@{ organization = [pscustomobject][ordered]@{ id = $organizationId; name = $Organization }; project = $safeProject; repository = $safeRepository; endpoint = $safeEndpoint; application = $safeApplication; principal = $safePrincipal
    credentialMetadata = @($credentialMetadata | Sort-Object ownerType,type,keyId)
    existingAppRoles = @($existingAppRoles | ForEach-Object { [ordered]@{ id = $_.id; principalId = $_.principalId; resourceId = $_.resourceId; appRoleId = $_.appRoleId; resolvedPermission = $_.resolvedPermission } } | Sort-Object { $_.id })
    existingDirectoryRoles = @($existingDirectoryRoles | ForEach-Object { [ordered]@{ id = $_.id; principalId = $_.principalId; roleDefinitionId = $_.roleDefinitionId; directoryScopeId = $_.directoryScopeId; roleName = $_.roleDefinition.displayName } } | Sort-Object { $_.id })
    inventoryLimits = @('Inherited/group-based directory access, Azure RBAC outside the selected deployment scope and workload-specific Exchange/Teams RBAC are not fully enumerated here. New federation can exercise every existing permission of this application, including those outside the inventoried Graph roles. All existing passwords, keys and federations retain access.')
    federations = $federations; matchingFederation = $matching; issuer = $issuer; subject = $subject; root = $root
    scope = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"; displayName = $displayName
  }
}
function Get-MaesterAdoBootstrapPlan {
  param([Parameter(Mandatory)][hashtable]$Parameters, [Parameter(Mandatory)][guid]$SetupClientId,
    [Parameter(Mandatory)][string]$SetupAccount)
  if ($SetupClientId -eq [guid]::Empty -or $SetupClientId -ne [guid](Get-MaesterGraphSetupClientId -TenantId $Parameters.TenantId)) {
    throw 'Runtime bootstrap requires the exact verified setup client.'
  }
  $s = Get-MaesterAdoBootstrapSnapshot @Parameters
  $operator = Invoke-GraphRestRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
  if (-not $operator.id -or $operator.userPrincipalName -ine $SetupAccount) { throw 'Bootstrap requires the explicitly selected setup account.' }
  $ops = [Collections.Generic.List[object]]::new()
  if (-not $s.repository) {
    if (-not $Parameters.CreateRepositoryIfMissing) { throw 'The selected repository is missing and repository creation is disabled.' }
    $ops.Add(@{ method = 'POST'; uri = "$($s.root)/git/repositories?api-version=7.1"; body = @{ name = $Parameters.RepositoryName; project = @{ id = $s.project.id } }; kind = 'Repository' })
  }
  if (-not $s.endpoint) {
    $body = @{ name = $Parameters.ServiceConnectionName; type = 'AzureRM'; url = 'https://management.azure.com/'; isShared = $false; isReady = $true
      data = @{ subscriptionId = $Parameters.SubscriptionId; subscriptionName = $Parameters.SubscriptionName; environment = 'AzureCloud'; scopeLevel = 'Subscription'; creationMode = 'Manual'; isDraft = $true }
      authorization = @{ scheme = 'WorkloadIdentityFederation'; parameters = @{ tenantid = $Parameters.TenantId; scope = $s.scope } }
      serviceEndpointProjectReferences = @(@{ name = $Parameters.ServiceConnectionName; projectReference = @{ id = $s.project.id; name = $s.project.name } }) }
    $ops.Add(@{ method = 'POST'; uri = "$($s.root)/serviceendpoint/endpoints?api-version=7.1"; body = $body; kind = 'Endpoint' })
  }
  if (-not $s.application) {
    $ops.Add(@{ method = 'POST'; uri = 'https://graph.microsoft.com/v1.0/applications'; body = @{ displayName = $s.displayName; signInAudience = 'AzureADMyOrg' }; kind = 'Application' })
  } elseif (-not $s.principal) {
    $ops.Add(@{ method = 'POST'; uri = 'https://graph.microsoft.com/v1.0/servicePrincipals'; body = @{ appId = $s.application.appId }; kind = 'Principal' })
  }
  # Trust is planned only after endpoint, app and principal IDs exist. Newly
  # created identifiers never authorize an unreviewed federation or rebind.
  if ($s.endpoint -and $s.application -and $s.principal) {
    if ($s.matchingFederation.Count -eq 0) {
      $name = "ado-$($Parameters.EnvironmentName.ToLowerInvariant())"
      if (@($s.federations | Where-Object name -eq $name).Count) { throw 'The planned federation name already identifies another trust.' }
      $ops.Add(@{ method = 'POST'; uri = "https://graph.microsoft.com/v1.0/applications/$($s.application.id)/federatedIdentityCredentials"; body = @{ name = $name; issuer = $s.issuer; subject = $s.subject; audiences = @('api://AzureADTokenExchange') }; kind = 'Federation' })
    }
    $ep = $s.endpoint
    $needsBinding = ([string](Get-MaesterAdoProperty $ep.authorization.parameters 'serviceprincipalid' '') -ine $s.application.appId) -or
      ([string](Get-MaesterAdoProperty $ep.authorization.parameters 'scope' '') -ine $s.scope) -or
      ((Get-MaesterAdoProperty $ep.data 'isDraft' $false) -eq $true) -or $ep.isReady -ne $true
    if ($needsBinding) {
      $body = $ep | ConvertTo-Json -Depth 40 | ConvertFrom-Json -AsHashtable
      $body.authorization.parameters.serviceprincipalid = $s.application.appId
      $body.authorization.parameters.scope = $s.scope
      $body.data.isDraft = $false
      $body.isReady = $true
      $ops.Add(@{ method = 'PUT'; uri = "$($s.root)/serviceendpoint/endpoints/$($ep.id)?api-version=7.1"; body = $body; kind = 'EndpointBinding' })
    }
  }
  $requested = @{}; foreach ($k in $Parameters.Keys) { $requested[$k] = $Parameters[$k] }
  $values = @($ops | ForEach-Object { "$($_.kind):$($_.method):$($_.uri)" })
  New-MaesterConsentPlan -TenantId $Parameters.TenantId -PrincipalObjectId $operator.id -Capability 'AzureDevOpsRuntimeBootstrap' `
    -ManifestVersion '1.0' -ManifestSha256 ((Get-FileHash $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()) `
    -Desired $values -Missing $values -Details @{ setupClientId = $SetupClientId; setupAccount = $SetupAccount; parameters = $requested; setupScopes = $Parameters.SetupScopes; inventory = $s; operations = @($ops.ToArray()); nextStep = 'Stop after these exact operations. Regenerate a fresh bootstrap plan for newly resolved identities or a separate setup access plan. No Graph grants, RBAC, pipeline permissions or assessment run is authorized here.' }
}
function Invoke-MaesterAdoBootstrapPlan {
  param([Parameter(Mandatory)][hashtable]$Parameters, [Parameter(Mandatory)][string]$ApprovedPlanHash,
    [Parameter(Mandatory)][guid]$SetupClientId, [Parameter(Mandatory)][string]$SetupAccount)
  $plan = Get-MaesterAdoBootstrapPlan -Parameters $Parameters -SetupClientId $SetupClientId -SetupAccount $SetupAccount
  if ($plan.planHash -cne $ApprovedPlanHash) { throw 'Bootstrap inventory changed. Review and approve a fresh bootstrap plan.' }
  Assert-MaesterConsentPlanApproval -Plan $plan -ApprovedPlanHash $ApprovedPlanHash
  $accessToken = $null
  if (@($plan.details.operations | Where-Object { $_.uri.StartsWith('https://dev.azure.com/') }).Count) {
    $accessToken = Get-AzCliAccessToken -Resource '499b84ac-1321-427f-aa17-267ca6975798' -SubscriptionId $Parameters.SubscriptionId -TenantId $Parameters.TenantId
    $tokenIdentity = @{
      Organization = $Parameters.Organization; OrganizationId = $plan.details.inventory.organization.id
      TenantId = $Parameters.TenantId; OperatorId = $plan.principalObjectId; AccessToken = $accessToken
    }
    Assert-MaesterAdoTokenOperator @tokenIdentity
  }
  $receipts = [Collections.Generic.List[object]]::new()
  foreach ($op in $plan.details.operations) {
    $response = if ($op.uri.StartsWith('https://graph.microsoft.com/')) {
      Invoke-GraphRestRequest -Method $op.method -Uri $op.uri -Body ($op.body | ConvertTo-Json -Depth 40 -Compress) -ContentType 'application/json'
    } else { Invoke-MaesterAdoRequest -Uri $op.uri -TenantId $Parameters.TenantId -Method $op.method -Body $op.body -AccessToken $accessToken }
    if (-not $response.id) { throw "Bootstrap $($op.kind) returned no exact identifier; stop and inspect before retrying." }
    $receipts.Add([pscustomobject]@{ kind = $op.kind; id = [string]$response.id })
  }
  # Fresh service inventories verify all outputs and reveal any next-stage delta.
  $result = Get-MaesterAdoBootstrapPlan -Parameters $Parameters -SetupClientId $SetupClientId -SetupAccount $SetupAccount
  $snapshot = $result.details.inventory
  foreach ($receipt in $receipts) {
    $actualId = switch ($receipt.kind) {
      Repository { [string]$snapshot.repository.id }
      Endpoint { [string]$snapshot.endpoint.id }
      EndpointBinding { [string]$snapshot.endpoint.id }
      Application { [string]$snapshot.application.id }
      Principal { [string]$snapshot.principal.id }
      Federation { if (@($snapshot.matchingFederation).Count -eq 1) { [string]$snapshot.matchingFederation[0].id } else { '' } }
    }
    if ($receipt.kind -eq 'EndpointBinding' -and ($snapshot.endpoint.authorization.parameters.serviceprincipalid -ine $snapshot.application.appId -or
        $snapshot.endpoint.authorization.parameters.scope -ine $snapshot.scope -or
        (Get-MaesterAdoProperty $snapshot.endpoint.data 'isDraft' $false) -eq $true -or $snapshot.endpoint.isReady -ne $true)) {
      throw 'Bootstrap endpoint binding readback differs from the approved exact application, scope, draft state or readiness.'
    }
    if ($receipt.id -ine $actualId) { throw "Bootstrap $($receipt.kind) exact readback could not be verified. Stop and inspect before retrying." }
  }
  [pscustomobject]@{ AppliedPlan = $plan; NextPlan = $result; Snapshot = $result.details.inventory }
}
function Get-MaesterAdoIdentity {
  param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroupName, [Parameter(Mandatory)][string]$EnvironmentName,
    [Parameter(Mandatory)][string]$Organization, [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][string]$RepositoryName, [Parameter(Mandatory)][string]$ServiceConnectionName,
    [string]$ExpectedServiceConnectionId, [string]$ExpectedApplicationId, [string]$ExpectedApplicationObjectId,
    [string]$ExpectedPrincipalObjectId, [string]$ExpectedRepositoryId, [string]$SubscriptionName, [string[]]$SetupScopes = @('Application.Read.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All','Application.ReadWrite.All'), [bool]$CreateRepositoryIfMissing = $true)
  $s = Get-MaesterAdoBootstrapSnapshot @PSBoundParameters
  if (-not $s.repository -or -not $s.endpoint -or -not $s.application -or -not $s.principal -or $s.matchingFederation.Count -ne 1) { throw 'Runtime bootstrap is incomplete. Review a -Bootstrap plan before setup access.' }
  if ($s.endpoint.authorization.parameters.serviceprincipalid -ine $s.application.appId -or
      [string](Get-MaesterAdoProperty $s.endpoint.authorization.parameters 'scope' '') -ine $s.scope -or
      (Get-MaesterAdoProperty $s.endpoint.data 'isDraft' $false) -eq $true -or $s.endpoint.isReady -ne $true) { throw 'The exact endpoint binding or resource-group scope requires a reviewed -Bootstrap update.' }
  [pscustomobject]@{ principalId = $s.principal.id; principal = $s.principal; snapshot = $s; inventory = $s
    grantTarget = @{ TargetType = 'FederatedApplication'; ExpectedApplicationId = $s.application.appId; ExpectedApplicationObjectId = $s.application.id; ExpectedFederatedCredentialIssuer = $s.issuer; ExpectedFederatedCredentialSubject = $s.subject } }
}
function Get-MaesterAdoPipelineInventory {
  param($Identity, [hashtable]$Configuration, [hashtable]$Parameters, [string]$AccessToken)
  $s = $Identity.snapshot
  if (-not $Configuration.pipelineName -or -not $Configuration.yamlPath -or -not $Configuration.branch) { throw 'Exact pipeline name, YAML path and branch are required for setup planning.' }
  if ($Configuration.branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or $Configuration.branch.Contains('..') -or $Configuration.branch.EndsWith('/')) { throw 'Unsupported pipeline branch name.' }
  if ($Configuration.yamlPath -match '(^/|[\\:\x00-\x1f\x7f]|(^|/)\.\.?(/|$))') { throw 'Pipeline YAML must be a repository-relative path without traversal.' }
  $expectedBranch = "refs/heads/$($Configuration.branch)"
  $definitions = @(Get-MaesterAdoCollection -Uri "$($s.root)/build/definitions?name=$([uri]::EscapeDataString($Configuration.pipelineName))&api-version=7.1" -TenantId $Parameters.TenantId -AccessToken $AccessToken)
  if ($definitions.Count -gt 1) { throw 'Pipeline name is ambiguous.' }
  $pipeline = $null
  if ($definitions.Count -eq 1) {
    $id = [string]$definitions[0].id
    if ($id -notmatch '^[1-9][0-9]*$') { throw 'Pipeline inventory returned an invalid exact definition ID.' }
    $definition = Invoke-MaesterAdoRequest -Uri "$($s.root)/build/definitions/${id}?api-version=7.1" -TenantId $Parameters.TenantId -AccessToken $AccessToken
    if ([string]$definition.revision -cnotmatch '^[1-9][0-9]*$') { throw 'Pipeline inventory returned no valid definition revision.' }
    $definitionYaml = [string]$definition.process.yamlFilename
    if (-not $definitionYaml.StartsWith('/', [StringComparison]::Ordinal)) { $definitionYaml = '/' + $definitionYaml }
    if (-not [string]::Equals([string]$definition.id, $id, [StringComparison]::Ordinal) -or
        -not [string]::Equals($definition.name, $Configuration.pipelineName, [StringComparison]::Ordinal) -or
        -not [string]::Equals($definition.project.id, $s.project.id, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals($definition.repository.id, $s.repository.id, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals($definitionYaml, '/' + $Configuration.yamlPath, [StringComparison]::Ordinal) -or
        -not [string]::Equals($definition.repository.defaultBranch, $expectedBranch, [StringComparison]::Ordinal)) {
      throw 'Existing pipeline does not match the exact selected project, repository, YAML path and branch.'
    }
    $pipeline = [ordered]@{ id = $definition.id; name = $definition.name; revision = $definition.revision; projectId = $s.project.id; repositoryId = $definition.repository.id; yamlPath = $definition.process.yamlFilename; branch = $definition.repository.defaultBranch }
  }
  $refsUri = "$($s.root)/git/repositories/$($s.repository.id)/refs"
  $refs = @(Get-MaesterAdoCollection -Uri "${refsUri}?filter=$([uri]::EscapeDataString('heads/' + $Configuration.branch))&api-version=7.1" -TenantId $Parameters.TenantId -AccessToken $AccessToken | Where-Object { [string]::Equals($_.name, $expectedBranch, [StringComparison]::Ordinal) })
  if ($refs.Count -gt 1 -or ($refs.Count -eq 1 -and $refs[0].objectId -cnotmatch '^[a-f0-9]{40}$')) { throw 'Selected branch inventory is ambiguous or malformed.' }
  if (-not $refs.Count) {
    $existingRefs = @(Get-MaesterAdoCollection -Uri "${refsUri}?api-version=7.1" -TenantId $Parameters.TenantId -AccessToken $AccessToken)
    if ($existingRefs.Count -or (Get-MaesterAdoProperty $s.repository 'defaultBranch')) {
      throw 'The selected branch is absent from an existing non-empty repository. Create and review it separately before setup.'
    }
  }
  [ordered]@{ pipeline = $pipeline; branchObjectId = $(if ($refs.Count) { $refs[0].objectId } else { '' }) }
}
function Assert-MaesterAdoPipelineBinding {
  param([Parameter(Mandatory)]$Identity, [Parameter(Mandatory)][hashtable]$Configuration,
    [Parameter(Mandatory)][hashtable]$Parameters, $ExpectedPipeline, [string]$CreatedPipelineId, [string]$AccessToken)
  $current = (Get-MaesterAdoPipelineInventory -Identity $Identity -Configuration $Configuration -Parameters $Parameters -AccessToken $AccessToken).pipeline
  if ($CreatedPipelineId) {
    if ($CreatedPipelineId -notmatch '^[1-9][0-9]*$' -or -not $current -or -not [string]::Equals([string]$current.id, $CreatedPipelineId, [StringComparison]::Ordinal)) {
      throw 'Created pipeline could not be read back against the approved exact targets.'
    }
  } elseif ($ExpectedPipeline) {
    if (-not $current -or -not [string]::Equals([string]$current.id, [string]$ExpectedPipeline.id, [StringComparison]::Ordinal) -or
        -not [string]::Equals([string]$current.revision, [string]$ExpectedPipeline.revision, [StringComparison]::Ordinal)) {
      throw 'Pipeline identity or definition revision changed after approval.'
    }
  } elseif ($current) { throw 'A pipeline appeared after the reviewed creation plan; review a fresh plan.' }
  return $current
}
function Get-MaesterAdoPipelinePermission {
  param([string]$Uri, [string]$ResourceType, [string]$ResourceId, [string]$TenantId, [string]$AccessToken)
  $response = Invoke-MaesterAdoRequest -Uri $Uri -TenantId $TenantId -AccessToken $AccessToken
  $resource = Get-MaesterAdoProperty $response 'resource'
  $all = Get-MaesterAdoProperty $response 'allPipelines'
  $pipelines = Get-MaesterAdoProperty $response 'pipelines'
  if ((Get-MaesterAdoProperty $resource 'id') -ine $ResourceId -or (Get-MaesterAdoProperty $resource 'type') -ine $ResourceType -or
      $pipelines -isnot [Collections.IList] -or
      ($null -ne $all -and (Get-MaesterAdoProperty $all 'authorized') -isnot [bool])) {
    throw "Unreadable Azure DevOps $ResourceType authorization for the exact selected resource."
  }
  $seen = [Collections.Generic.HashSet[int]]::new()
  foreach ($entry in $pipelines) {
    $id = 0
    if ([string](Get-MaesterAdoProperty $entry 'id') -cnotmatch '^[1-9][0-9]*$' -or
        -not [int]::TryParse([string]$entry.id, [ref]$id) -or -not $seen.Add($id) -or
        (Get-MaesterAdoProperty $entry 'authorized') -isnot [bool]) {
      throw "Malformed or duplicate Azure DevOps $ResourceType pipeline authorization."
    }
  }
  [ordered]@{ allPipelines = $all; pipelines = @($pipelines | Sort-Object { [int]$_.id }) }
}

function Get-MaesterAdoAccessDelta {
  param($Identity, [hashtable]$Parameters, $Pipeline, [switch]$Owned, [string]$AccessToken)
  $s = $Identity.snapshot
  foreach ($guid in @($s.project.id, $s.repository.id, $s.endpoint.id)) { Assert-MaesterAdoGuid ([string]$guid) ResourceId }
  $root = "https://dev.azure.com/$($Parameters.Organization)/$($s.project.id)/_apis"
  foreach ($resource in @(@{ type = 'repository'; id = "$($s.project.id).$($s.repository.id)" }, @{ type = 'endpoint'; id = $s.endpoint.id })) {
    $uri = "$root/pipelines/pipelinePermissions/$($resource.type)/$($resource.id)?api-version=7.1-preview.1"
    $before = Get-MaesterAdoPipelinePermission -Uri $uri -ResourceType $resource.type -ResourceId $resource.id -TenantId $Parameters.TenantId -AccessToken $AccessToken
    $authorized = (Get-MaesterAdoProperty $before.allPipelines 'authorized') -eq $true -or
      ($Pipeline -and @($before.pipelines | Where-Object { $_.id -eq $Pipeline.id -and $_.authorized }).Count -eq 1)
    if ($Pipeline -and -not $Owned -and -not $authorized) {
      throw "Existing pipeline $($Pipeline.id) has no authorized access to the selected $($resource.type)."
    }
    [ordered]@{ uri = $uri; type = $resource.type; id = $resource.id; before = $before; grantRequired = -not $authorized }
  }
}

function Test-MaesterAdoPermissionMatch {
  param($First, $Second)
  $firstJson = ConvertTo-Json -InputObject $First -Depth 15 -Compress -WarningAction Stop
  $secondJson = ConvertTo-Json -InputObject $Second -Depth 15 -Compress -WarningAction Stop
  [System.Text.Json.Nodes.JsonNode]::DeepEquals(
    [System.Text.Json.Nodes.JsonNode]::Parse($firstJson),
    [System.Text.Json.Nodes.JsonNode]::Parse($secondJson))
}

function Invoke-MaesterAdoAccessDelta {
  param([object[]]$Delta, $Pipeline, [bool]$Owned, [hashtable]$Parameters, [Parameter(Mandatory)][string]$AccessToken)
  foreach ($entry in $Delta) {
    $read = @{ Uri = $entry.uri; ResourceType = $entry.type; ResourceId = $entry.id; TenantId = $Parameters.TenantId; AccessToken = $AccessToken }
    $before = Get-MaesterAdoPipelinePermission @read
    if (-not (Test-MaesterAdoPermissionMatch $before $entry.before)) {
      throw 'Azure DevOps pipeline access changed. Review a fresh publication plan before granting access.'
    }
    if (-not $entry.grantRequired) { continue }
    if (-not $Owned -or [string]$Pipeline.id -cnotmatch '^[1-9][0-9]*$') { throw 'A pipeline grant requires the exact owned definition.' }
    if (@($before.pipelines | Where-Object { $_.id -eq $Pipeline.id -and $_.authorized }).Count) { continue }
    $payload = @{ pipelines = @(@{ id = [int]$Pipeline.id; authorized = $true }) } | ConvertTo-Json -Depth 5 -Compress
    $response = Invoke-AdoRestMethod -Method PATCH -Uri $entry.uri -TenantId $Parameters.TenantId -Payload $payload -AccessToken $AccessToken
    if ($response.StatusCode -notin @(200,204)) { throw "Azure DevOps rejected the selected $($entry.type) grant (HTTP $($response.StatusCode))." }
    $after = Get-MaesterAdoPipelinePermission @read
    $beforeOther = @($before.pipelines | Where-Object id -ne $Pipeline.id)
    $afterOther = @($after.pipelines | Where-Object id -ne $Pipeline.id)
    if (@($after.pipelines | Where-Object { $_.id -eq $Pipeline.id -and $_.authorized }).Count -ne 1 -or
        -not (Test-MaesterAdoPermissionMatch $before.allPipelines $after.allPipelines) -or
        -not (Test-MaesterAdoPermissionMatch $beforeOther $afterOther)) {
      throw 'Azure DevOps permission readback did not preserve the previous grants and acknowledge the selected definition.'
    }
  }
}
function Assert-MaesterAdoTokenOperator {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]*$')][string]$Organization,
    [Parameter(Mandatory)][guid]$OrganizationId,
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$OperatorId,
    [Parameter(Mandatory)][string]$AccessToken
  )
  if ([guid]::Empty -in @($OrganizationId, $TenantId, $OperatorId)) {
    throw 'The approved Azure DevOps organization and operator identities are required.'
  }
  $http = @{ Method = 'GET'; Headers = @{ Authorization = "Bearer $AccessToken" }; MaximumRedirection = 0 }
  $connection = Invoke-RestMethod @http -Uri "https://dev.azure.com/$Organization/_apis/connectionData?api-version=7.1-preview.1"
  if ($connection.instanceId -ine $OrganizationId) { throw 'Azure DevOps organization identity changed after approval.' }
  foreach ($identity in @($connection.authenticatedUser, $connection.authorizedUser)) {
    Assert-MaesterAdoGuid ([string]$identity.id) AzureDevOpsIdentity
  }
  if ($connection.authenticatedUser.id -ine $connection.authorizedUser.id) {
    throw 'The Azure DevOps token uses a different authorized identity.'
  }
  $origin = "https://vssps.dev.azure.com/$Organization/_apis/graph"
  $descriptor = Invoke-RestMethod @http -Uri "$origin/descriptors/$($connection.authenticatedUser.id)?api-version=7.1-preview.1"
  if ([string]$descriptor.value -cnotmatch '^aad[.][A-Za-z0-9_-]+$') { throw 'Azure DevOps did not resolve an Entra user descriptor.' }
  $user = Invoke-RestMethod @http -Uri "$origin/users/$($descriptor.value)?api-version=7.1-preview.1"
  if ($user.descriptor -cne $descriptor.value -or $user.origin -ine 'aad' -or $user.domain -ine $TenantId -or $user.originId -ine $OperatorId) {
    throw 'The Azure DevOps token belongs to a different setup operator or tenant.'
  }
}

function Get-MaesterAdoPublicationEdits {
  param([string]$RepositoryApi, [string]$TenantId, [string]$CommitId, [object[]]$Files, [string]$AccessToken)
  foreach ($file in $Files) {
    $path = "/$($file.Path)"
    $bytes = [Text.Encoding]::UTF8.GetBytes($file.Content)
    $change = 'add'
    if ($CommitId) {
      $encoded = [uri]::EscapeDataString($path)
      $uri = "$RepositoryApi/items?path=$encoded&versionDescriptor.versionType=commit&versionDescriptor.version=$CommitId&api-version=7.1"
      $item = Invoke-MaesterAdoRequest -Uri $uri -TenantId $TenantId -AllowMissing -AccessToken $AccessToken
      if ($item) {
        $isLink = Get-MaesterAdoProperty $item 'isSymLink' $false
        if ($item.path -cne $path -or $item.gitObjectType -cne 'blob' -or $item.objectId -cnotmatch '^[0-9a-f]{40}$' -or
            $isLink -isnot [bool] -or $isLink) {
          throw "Publication path is not an ordinary repository file: $path"
        }
        $header = [Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)$([char]0)")
        $blob = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]($header + $bytes))).ToLowerInvariant()
        if ($item.objectId -ceq $blob) { continue }
        $change = 'edit'
      }
    }
    @{
      changeType = $change; item = @{ path = $path }
      newContent = @{ contentType = 'base64encoded'; content = [Convert]::ToBase64String($bytes) }
    }
  }
}

function Push-MaesterAdoPublication {
  param([string]$Organization, [guid]$ProjectId, [guid]$RepositoryId, [string]$TenantId,
    [string]$Branch, [string]$ExpectedBranchObjectId, [object[]]$Files, [Parameter(Mandatory)][string]$AccessToken)
  Assert-MaesterAdoGuid ([string]$ProjectId) ProjectId
  Assert-MaesterAdoGuid ([string]$RepositoryId) RepositoryId
  if ($Organization -notmatch '^[A-Za-z0-9][A-Za-z0-9-]*$' -or [string]::IsNullOrWhiteSpace($Branch) -or
      ($ExpectedBranchObjectId -and $ExpectedBranchObjectId -cnotmatch '^[0-9a-f]{40}$')) {
    throw 'Publication requires an exact repository and base ref.'
  }
  $repositoryApi = "https://dev.azure.com/$Organization/$ProjectId/_apis/git/repositories/$RepositoryId"
  $changes = @(Get-MaesterAdoPublicationEdits -RepositoryApi $repositoryApi -TenantId $TenantId -CommitId $ExpectedBranchObjectId -Files $Files -AccessToken $AccessToken)
  if (-not $changes.Count) { return [pscustomobject]@{ Pushed = $false; CommitId = $ExpectedBranchObjectId } }
  $old = if ($ExpectedBranchObjectId) { $ExpectedBranchObjectId } else { '0' * 40 }
  $ref = "refs/heads/$Branch"
  $body = @{
    refUpdates = @(@{ name = $ref; oldObjectId = $old })
    commits = @(@{ comment = 'chore: bootstrap maester pipeline files'; changes = $changes })
  }
  $response = Invoke-MaesterAdoRequest -Method POST -Uri "$repositoryApi/pushes?api-version=7.1" -TenantId $TenantId -Body $body -AccessToken $AccessToken
  $updates = @($response.refUpdates)
  if ($updates.Count -ne 1 -or $updates[0].repositoryId -ine $RepositoryId -or $updates[0].name -cne $ref -or $updates[0].oldObjectId -cne $old -or
      $updates[0].newObjectId -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Publication response did not verify the exact repository and ref update. Inspect before retrying.'
  }
  $commitId = [string]$updates[0].newObjectId
  if (@(Get-MaesterAdoPublicationEdits -RepositoryApi $repositoryApi -TenantId $TenantId -CommitId $commitId -Files $Files -AccessToken $AccessToken).Count) {
    throw 'The published commit did not contain all reviewed bytes. Inspect before retrying.'
  }
  [pscustomobject]@{ Pushed = $true; CommitId = $commitId }
}

Export-ModuleMember -Function Assert-MaesterAdoTokenOperator, Push-MaesterAdoPublication, Invoke-MaesterAdoRequest, Get-MaesterAdoBootstrapPlan, Invoke-MaesterAdoBootstrapPlan, Get-MaesterAdoIdentity, Get-MaesterAdoAccessDelta, Invoke-MaesterAdoAccessDelta, Get-MaesterAdoPipelineInventory, Assert-MaesterAdoPipelineBinding
