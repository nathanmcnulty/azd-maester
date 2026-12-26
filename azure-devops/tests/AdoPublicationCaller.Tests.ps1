BeforeAll {
  $root = Split-Path $PSScriptRoot -Parent
  $fixture = Join-Path $TestDrive 'catalog'
  $scripts = Join-Path $fixture 'scripts'
  $vendor = Join-Path $scripts 'vendor/Azd.MaesterHooks'
  $null = New-Item -ItemType Directory -Path $vendor -Force
  Copy-Item -Path "$root/scripts/*.ps1","$root/scripts/*.psm1" -Destination $scripts
  Copy-Item "$root/scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1" $vendor
  Copy-Item "$root/pipelines" "$fixture/pipelines" -Recurse
  Copy-Item "$root/runtime-packages.lock.json" $fixture
  @'
function Assert-MaesterAzdSelectedEnvironment { $global:AdoPublication.Values.Clone() }
function Assert-MaesterAzdTarget { $global:AdoPublication.Values.Clone() }
function Set-MaesterAzdValue {
  param($EnvironmentName,$ProjectRoot,$Name,$Value)
  if ($Name -eq $global:AdoPublication.FailReceipt) { throw 'Synthetic receipt write failed.' }
  $global:AdoPublication.Values[$Name] = $Value
  $global:AdoPublication.ReceiptWrites.Add([pscustomobject]@{ Name=$Name; Value=$Value })
}
'@ | Set-Content "$scripts/Resolve-DeploymentTarget.psm1"
  @'
function Resolve-MaesterDeploymentTargets {
  param($EnvironmentValues,$SubscriptionId,$ResourceGroupName,$EnvironmentName,$SolutionName,$GetResource)
  @{StorageAccount = @{ id = 'fixture-only'; name = 'fixturestorage' }; WebApp = $null}
}
'@ | Set-Content "$scripts/Resolve-DeploymentTargets.ps1"
  @'
function Get-AzCliSubscriptionContext { @{ name = 'offline-only' } }
function Get-AzCliAccessToken { 'offline-only' }
function Get-MaesterSetupScopes { @() }
function Assert-GraphAccess {}
function Get-MaesterGraphSetupClientId { $global:AdoPublication.Values.MAESTER_SETUP_CLIENT_ID }
function Invoke-GraphRestRequest {
  param($Method, $Uri)
  if ($Method -ne 'GET') { throw "Unexpected Graph write $Method $Uri" }
  $s = $global:AdoPublication
  switch -Wildcard ($Uri) {
    '*/me?*' { return @{ id='22222222-2222-4222-8222-222222222222'; userPrincipalName='operator@example.test' } }
    '*/applications/*/federatedIdentityCredentials?*' { return [pscustomobject]@{ value=@($s.Federation) } }
    '*/applications?*' { return [pscustomobject]@{ value=@($s.Application) } }
    '*/appRoleAssignments?*' { return [pscustomobject]@{ value=@() } }
    '*/roleManagement/directory/roleAssignments?*' { return [pscustomobject]@{ value=@() } }
    '*/servicePrincipals?*' { return [pscustomobject]@{ value=@($s.Principal) } }
    default { throw "Unexpected Graph read $Uri" }
  }
}
'@ | Set-Content "$vendor/Maester-SetupHelpers.psm1"
  @'
function Assert-MaesterAdoTokenOperator {}
function Invoke-AdoRestMethod {
  param($Method, $Uri, $TenantId, $AccessToken, $Payload)
  $s = $global:AdoPublication
  $status = 200
  $request = if ($Payload) { $Payload | ConvertFrom-Json -AsHashtable }
  if ($Uri -match '/git/repositories/([^/?]+)' -and $Matches[1] -cne $s.Requested.id) {
    throw 'Unexpected repository request.'
  }
  if ($Method -ne 'GET') { $s.Writes.Add([pscustomobject]@{ Method=$Method; Uri=$Uri; Body=$request }) }
  $root = "https://dev.azure.com/org/$($s.Project.id)/_apis"
  if ($Uri -like '*/_apis/connectionData?*') {
    $body = @{ instanceId=$s.OrganizationId }
  } elseif ($Uri -like '*/_apis/projects/project?*') {
    $body = $s.Project
  } elseif ($Uri -ceq "$root/git/repositories?api-version=7.1") {
    if ($Method -eq 'GET') {
      $body = @{ value=$s.Repositories }
    } elseif ($Method -eq 'POST' -and $request.name -ceq $s.Requested.name -and $request.project.id -ceq $s.Project.id) {
      $s.Repositories += $s.Requested
      $body = $s.Requested
    } else { throw 'Unexpected repository creation.' }
  } elseif ($Uri -ceq "$root/serviceendpoint/endpoints?endpointNames=endpoint&api-version=7.1") {
    $body = @{ value=@($s.Endpoint) }
  } elseif ($Uri -like '*/refs?*') {
    $body = @{ value = @() }
    if ($s.Commit) { $body.value += @{ name = 'refs/heads/main'; objectId = $s.Commit } }
    if ($s.ForeignBranch -and $Uri -notmatch 'filter=') { $body.value += @{ name = 'refs/heads/other'; objectId = 'b' * 40 } }
  } elseif ($Uri -like '*/build/definitions?name=*') {
    $body = @{ value = @() }
    if ($s.Definition) { $body.value += @{ id = $s.Definition.id } }
  } elseif ($Uri -like '*/build/definitions/9?*') {
    $body = $s.Definition
  } elseif ($Uri -like '*/items?*') {
    $query = [uri]$Uri
    $path = [uri]::UnescapeDataString(($query.Query -split '&' | Where-Object { $_ -match '^\?path=' }).Substring(6))
    $body = @{ path=$path; gitObjectType='blob'; objectId='c' * 40 }
    if ($s.Published.ContainsKey($path)) {
      $bytes = $s.Published[$path]
      $header = [Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)$([char]0)")
      $body.objectId = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]($header + $bytes))).ToLowerInvariant()
    } else { $status = 404 }
  } elseif ($Uri -like '*/pushes?*' -and $Method -eq 'POST') {
    foreach ($file in $request.commits[0].changes) {
      $s.Published[$file.item.path] = [Convert]::FromBase64String($file.newContent.content)
    }
    $ref = $request.refUpdates[0]
    $s.Commit = 'a' * 40
    $ackRepository = if ($s.PushReceiptRepository) { $s.PushReceiptRepository } else { $s.Requested.id }
    $body = @{ refUpdates = @(@{ repositoryId=$ackRepository; name=$ref.name; oldObjectId=$ref.oldObjectId; newObjectId=$s.Commit }) }
  } elseif ($Uri -like '*/_apis/pipelines?*' -and $Method -eq 'POST') {
    $s.Definition = $s.NewDefinition
    $body = @{ id = $s.Definition.id }
  } elseif ($Uri -match '/pipelinePermissions/(repository|endpoint)/([^?]+)') {
    $kind = $Matches[1]; $id = $Matches[2]
    $expected = if ($kind -eq 'repository') { "$($s.Project.id).$($s.Requested.id)" } else { $s.Endpoint.id }
    if ($id -cne $expected) { throw 'Unexpected resource authorization identifier.' }
    $body = $s.Permissions[$kind]
    if ($Method -eq 'PATCH') {
      if ($request.Contains('allPipelines')) { throw 'Unexpected project-wide grant.' }
      $body.pipelines = @($body.pipelines | Where-Object id -ne $request.pipelines[0].id) + @($request.pipelines[0])
    }
  } else { throw "Unexpected offline request $Method $Uri" }
  [pscustomobject]@{ StatusCode=$status; Content=($body | ConvertTo-Json -Depth 30 -Compress); ContinuationToken=$null }
}
Export-ModuleMember -Function Assert-MaesterAdoTokenOperator
'@ | Add-Content "$scripts/Maester-AdoBootstrap.psm1"
  $setup = Join-Path $scripts 'Run-AzdPostProvision.ps1'
}
Describe 'Retained postprovision publication caller' {
  BeforeEach {
    $project = '11111111-1111-4111-8111-111111111111'
    $repo = '33333333-3333-4333-8333-333333333333'
    $endpoint = '44444444-4444-4444-8444-444444444444'
    $values = @{
      AZURE_ENV_NAME='fixture'; AZURE_SUBSCRIPTION_ID='55555555-5555-4555-8555-555555555555'
      AZURE_TENANT_ID='66666666-6666-4666-8666-666666666666'; AZURE_RESOURCE_GROUP='rg-fixture'
      MAESTER_SETUP_CLIENT_ID='77777777-7777-4777-8777-777777777777'; MAESTER_SETUP_ACCOUNT='operator@example.test'
      AZDO_ORGANIZATION='org'; AZDO_PROJECT='project'; AZDO_REPOSITORY='repo'
      AZDO_PIPELINE_NAME='pipeline'; AZDO_SERVICE_CONNECTION_NAME='endpoint'
    }
    # Keep the real bootstrap, repository selection and identity readback in the caller.
    $organization = '88888888-8888-4888-8888-888888888888'
    $projectInfo = @{ id=$project; name='project'; state='wellFormed' }
    $requested = @{ id=$repo; name='repo'; project=$projectInfo; remoteUrl='https://dev.azure.com/org/project/_git/repo'; defaultBranch='' }
    $appId = '99999999-9999-4999-8999-999999999999'
    $issuer = "https://vstoken.dev.azure.com/$organization"
    $subject = 'sc://org/project/endpoint'
    $global:AdoPublication = @{
      Values=$values; Writes=[Collections.Generic.List[object]]::new(); ReceiptWrites=[Collections.Generic.List[object]]::new()
      OrganizationId=$organization; Project=$projectInfo; Requested=$requested; Repositories=@($requested)
      Endpoint=@{
        id=$endpoint; name='endpoint'; type='AzureRM'; url='https://management.azure.com/'; isReady=$true; isShared=$false
        data=@{subscriptionId=$values.AZURE_SUBSCRIPTION_ID; isDraft=$false}
        serviceEndpointProjectReferences=@(@{projectReference=$projectInfo})
        authorization=@{scheme='WorkloadIdentityFederation'; parameters=@{
          tenantid=$values.AZURE_TENANT_ID; serviceprincipalid=$appId
          scope="/subscriptions/$($values.AZURE_SUBSCRIPTION_ID)/resourceGroups/rg-fixture"
          workloadIdentityFederationIssuer=$issuer; workloadIdentityFederationSubject=$subject
        }}
      }
      Application=[pscustomobject]@{id='cccccccc-cccc-4ccc-8ccc-cccccccccccc'; appId=$appId; displayName='sc-app-maester-fixture'
        signInAudience='AzureADMyOrg'; passwordCredentials=@(); keyCredentials=@()}
      Principal=[pscustomobject]@{id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; appId=$appId; displayName='sc-app-maester-fixture'
        servicePrincipalType='Application'; appOwnerOrganizationId=$values.AZURE_TENANT_ID; passwordCredentials=@(); keyCredentials=@()}
      Federation=[pscustomobject]@{id='dddddddd-dddd-4ddd-8ddd-dddddddddddd'; name='ado-fixture'; issuer=$issuer
        subject=$subject; audiences=@('api://AzureADTokenExchange')}
      Permissions=@{
        endpoint=@{resource=@{id=$endpoint;type='endpoint'};allPipelines=@{authorized=$false};pipelines=@(@{id=31;authorized=$true})}
        repository=@{resource=@{id="$project.$repo";type='repository'};allPipelines=@{authorized=$false};pipelines=@(@{id=31;authorized=$true})}
      }
      Commit=''; Published=@{}; Definition=$null; ForeignBranch=$false; FailReceipt=''; PushReceiptRepository=''
      NewDefinition=@{id=9;name='pipeline';revision=1;project=@{id=$project};process=@{yamlFilename='/azure-pipelines.yml'};
        repository=@{id=$repo;defaultBranch='refs/heads/main'}}
    }
  }
  AfterAll {
    Get-Module -All | Where-Object { $_.Path -and $_.Path.StartsWith("$fixture$([IO.Path]::DirectorySeparatorChar)", [StringComparison]::Ordinal) } | Remove-Module -Force
    Remove-Variable AdoPublication -Scope Global -ErrorAction SilentlyContinue
  }

  Context 'Explicit repository selection beside an unrelated empty project repository' {
    BeforeEach {
      $s = $global:AdoPublication
      $other = @{ id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'; name='project'; project=$s.Project
        remoteUrl='https://dev.azure.com/org/project/_git/project'; defaultBranch='' }
      $s.Repositories = @($other)
    }

    It 'refuses to substitute the project repository when creation is disabled' {
      $s.Values.AZDO_CREATE_REPO_IF_MISSING = 'false'
      { & $setup -EnvironmentName fixture -Bootstrap } | Should -Throw '*repository creation is disabled*'
      $s.Writes.Count | Should -Be 0
      $s.ReceiptWrites.Count | Should -Be 0
    }

    It 'requires approval of the exact creation plan before writing' {
      $s.Values.AZDO_CREATE_REPO_IF_MISSING = 'true'
      { & $setup -EnvironmentName fixture -ApplyBootstrap -ApprovedBootstrapPlanHash ('0' * 64) } |
        Should -Throw '*Bootstrap inventory changed*'
      $s.Writes.Count | Should -Be 0
      $s.ReceiptWrites.Count | Should -Be 0
    }

    It '<Action> the requested repository and binds only that ID through publication' -ForEach @(
      @{ Action='reuses'; Create=$false }
      @{ Action='creates'; Create=$true }
    ) {
      if (!$Create) { $s.Repositories += $s.Requested }
      $s.Values.AZDO_CREATE_REPO_IF_MISSING = $Create.ToString().ToLowerInvariant()
      $root = "https://dev.azure.com/org/$project/_apis"
      $plan = & $setup -EnvironmentName fixture -Bootstrap
      $s.Writes.Count | Should -Be 0
      $s.ReceiptWrites.Count | Should -Be 0
      if ($Create) {
        $plan.details.inventory.repository | Should -BeNullOrEmpty
        $plan.details.operations.Count | Should -Be 1
        $plan.details.operations[0].kind | Should -BeExactly 'Repository'
        $plan.details.operations[0].body.name | Should -BeExactly 'repo'
        $plan.details.operations[0].body.project.id | Should -BeExactly $project
      } else {
        $plan.details.inventory.repository.id | Should -BeExactly $repo
        $plan.details.operations.Count | Should -Be 0
      }

      $bootstrap = & $setup -EnvironmentName fixture -ApplyBootstrap -ApprovedBootstrapPlanHash $plan.planHash
      $bootstrap.Snapshot.repository.id | Should -BeExactly $repo
      $s.Values.AZDO_REPOSITORY_ID | Should -BeExactly $repo
      $s.Writes.Count | Should -Be ([int]$Create)
      if ($Create) {
        $s.Writes[0].Method | Should -BeExactly 'POST'
        $s.Writes[0].Uri | Should -BeExactly "$root/git/repositories?api-version=7.1"
        $s.Values.AZDO_REPOSITORY_CREATED | Should -BeExactly 'true'
      } else {
        $s.Values.ContainsKey('AZDO_REPOSITORY_CREATED') | Should -BeFalse
      }

      $publication = & $setup -EnvironmentName fixture -PublishPipeline
      $publication.details.repositoryId | Should -BeExactly $repo
      $s.Writes.Count | Should -Be ([int]$Create)
      $result = & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $publication.planHash
      $result.Publication.Pushed | Should -BeTrue
      $result.Pipeline.repositoryId | Should -BeExactly $repo
      $s.Values.AZDO_PIPELINE_REPOSITORY_ID | Should -BeExactly $repo
      $writes = @($s.Writes | Select-Object -Skip ([int]$Create))
      $writes.Count | Should -Be 4
      $writes[0].Method | Should -BeExactly 'POST'
      $writes[0].Uri | Should -BeExactly "$root/git/repositories/$repo/pushes?api-version=7.1"
      $writes[0].Body.refUpdates[0].oldObjectId | Should -BeExactly ('0' * 40)
      $writes[1].Method | Should -BeExactly 'POST'
      $writes[1].Uri | Should -BeExactly "$root/pipelines?api-version=7.1"
      $writes[1].Body.configuration.repository.id | Should -BeExactly $repo
      $writes[1].Body.configuration.path | Should -BeExactly 'azure-pipelines.yml'
      $grants = @($writes | Where-Object Method -eq 'PATCH')
      $grants.Count | Should -Be 2
      $grants.Uri | Should -Contain "$root/pipelines/pipelinePermissions/repository/$project.$($repo)?api-version=7.1-preview.1"
      $grants.Uri | Should -Contain "$root/pipelines/pipelinePermissions/endpoint/$($endpoint)?api-version=7.1-preview.1"
      foreach ($grant in $grants) {
        $grant.Body.pipelines.Count | Should -Be 1
        $grant.Body.pipelines[0].id | Should -Be $result.Pipeline.id
      }
      @($publication.details, $s.Writes, $s.ReceiptWrites) | ConvertTo-Json -Depth 30 | Should -Not -Match $other.id
    }
  }

  It 'rejects a nonempty repository missing the approved branch before any writes' {
    $global:AdoPublication.ForeignBranch = $true
    { & $setup -EnvironmentName fixture -PublishPipeline } | Should -Throw '*non-empty repository*'
    $global:AdoPublication.Writes.Count | Should -Be 0
  }

  It 'rejects a provider <Field> which equals the approved value only linguistically' -ForEach @(
    @{ Field = 'branch'; Value = "refs/heads/ma$([char]0xAD)in" }
    @{ Field = 'YAML path'; Value = "/azure-pipe$([char]0xAD)lines.yml" }
  ) {
    $s = $global:AdoPublication
    $s.Commit = 'b' * 40
    $s.Definition = $s.NewDefinition
    foreach ($inventory in $s.Permissions.Values) { $inventory.pipelines += @{id=9;authorized=$true} }
    if ($Field -eq 'branch') { $s.Definition.repository.defaultBranch = $Value }
    else { $s.Definition.process.yamlFilename = $Value }
    { & $setup -EnvironmentName fixture -PublishPipeline } | Should -Throw '*does not match the exact selected*'
    $s.Writes.Count | Should -Be 0
  }

  It 'rejects a reused definition without preexisting access before any publication' {
    $global:AdoPublication.Commit = 'b' * 40
    $global:AdoPublication.Definition = $global:AdoPublication.NewDefinition
    { & $setup -EnvironmentName fixture -PublishPipeline } | Should -Throw '*no authorized access*'
    $global:AdoPublication.Writes.Count | Should -Be 0
  }

  It 'publishes an empty branch and grants only the created definition, then replays without writes' {
    $s = $global:AdoPublication
    $plan = & $setup -EnvironmentName fixture -PublishPipeline
    $s.Writes.Count | Should -Be 0
    $result = & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $plan.planHash
    $result.Publication.Pushed | Should -BeTrue
    $push = @($s.Writes | Where-Object Uri -like '*/pushes?*')
    $push.Count | Should -Be 1
    $push[0].Uri | Should -BeExactly "https://dev.azure.com/org/$project/_apis/git/repositories/$repo/pushes?api-version=7.1"
    $push[0].Body.refUpdates[0].oldObjectId | Should -BeExactly ('0' * 40)
    $push[0].Body.refUpdates[0].name | Should -BeExactly 'refs/heads/main'
    $s.Published.ContainsKey('/azure-pipelines.yml') | Should -BeTrue
    $definition = @($s.Writes | Where-Object Uri -CEQ "https://dev.azure.com/org/$project/_apis/pipelines?api-version=7.1")
    $definition.Count | Should -Be 1
    $definition[0].Body.configuration.repository.id | Should -BeExactly $repo
    @($s.Writes | Where-Object Method -eq 'PATCH').Count | Should -Be 2
    foreach ($inventory in $s.Permissions.Values) {
      $inventory.allPipelines.authorized | Should -BeFalse
      @($inventory.pipelines | Where-Object authorized | ForEach-Object id | Sort-Object) | Should -Be @(9,31)
    }
    $s.Values.AZDO_PIPELINE_CREATED | Should -BeExactly 'true'
    $s.Values.AZDO_PIPELINE_BRANCH | Should -BeExactly 'refs/heads/main'
    $s.Values.AZDO_PIPELINE_REVISION | Should -BeExactly '1'
    $s.Writes.Clear()
    $repeat = & $setup -EnvironmentName fixture -PublishPipeline
    (& $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $repeat.planHash).Publication.Pushed | Should -BeFalse
    $s.Writes.Count | Should -Be 0
    $s.Values.AZDO_PIPELINE_CREATED | Should -BeExactly 'true'
  }
  It 'stops before pipeline creation or grants if the push acknowledges a different repository' {
    $s = $global:AdoPublication
    $s.PushReceiptRepository = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    $plan = & $setup -EnvironmentName fixture -PublishPipeline
    { & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $plan.planHash } |
      Should -Throw '*did not verify the exact repository and ref update*'
    $s.Writes.Count | Should -Be 1
    $s.Writes[0].Uri | Should -Match '/pushes\?'
    $s.Definition | Should -BeNullOrEmpty
    $s.ReceiptWrites.Count | Should -Be 0
  }

  It 'leaves a new definition unclaimed if saving its creation receipt fails' {
    $s = $global:AdoPublication
    $s.FailReceipt = 'AZDO_PIPELINE_REVISION'
    $plan = & $setup -EnvironmentName fixture -PublishPipeline
    { & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $plan.planHash } |
      Should -Throw '*Synthetic receipt write failed*'
    $s.Definition.id | Should -Be 9
    $s.Values.AZDO_PIPELINE_CREATED | Should -BeExactly 'false'
    @($s.ReceiptWrites | Where-Object { $_.Name -ceq 'AZDO_PIPELINE_CREATED' -and $_.Value -ceq 'true' }).Count | Should -Be 0
    @($s.Writes | Where-Object Method -eq 'PATCH').Count | Should -Be 0
  }

  It 'publishes a seeded repo on its exact parent and preserves the unrelated content and grants' {
    $s = $global:AdoPublication
    $s.Commit = 'b' * 40
    $s.Published['/unrelated.txt'] = [Text.Encoding]::UTF8.GetBytes('keep this file')
    $s.Permissions.endpoint.allPipelines = $null

    $plan = & $setup -EnvironmentName fixture -PublishPipeline
    $result = & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $plan.planHash
    $result.Publication.CommitId | Should -BeExactly ('a' * 40)
    $push = @($s.Writes | Where-Object Uri -like '*/pushes?*')
    $push.Count | Should -Be 1
    $push[0].Body.refUpdates[0].oldObjectId | Should -BeExactly ('b' * 40)
    $push[0].Body.refUpdates[0].name | Should -BeExactly 'refs/heads/main'
    @($push[0].Body.commits[0].changes.item.path) | Should -Not -Contain '/unrelated.txt'
    [Text.Encoding]::UTF8.GetString($s.Published['/unrelated.txt']) | Should -BeExactly 'keep this file'
    $s.Permissions.endpoint.allPipelines | Should -BeNullOrEmpty
    $s.Values.ContainsKey('AZDO_REPOSITORY_CREATED') | Should -BeFalse
  }

  It 'preserves an authorized adopted definition and never writes provider permissions for it' {
    $s = $global:AdoPublication
    $s.Commit = 'b' * 40
    $s.Definition = $s.NewDefinition
    foreach ($inventory in $s.Permissions.Values) { $inventory.pipelines += @{id=9;authorized=$true} }
    $plan = & $setup -EnvironmentName fixture -PublishPipeline
    $null = & $setup -EnvironmentName fixture -ApplyPublication -ApprovedPublicationPlanHash $plan.planHash
    @($s.Writes | Where-Object Method -eq 'PATCH').Count | Should -Be 0
    $s.Values.AZDO_PIPELINE_CREATED | Should -BeExactly 'false'
  }

}
