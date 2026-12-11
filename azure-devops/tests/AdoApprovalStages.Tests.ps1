BeforeAll {
  $adoRoot = Split-Path $PSScriptRoot -Parent
  $setupPath = Join-Path $adoRoot 'scripts/Setup-PostDeploy.ps1'
  $validatorPath = Join-Path $adoRoot 'scripts/Invoke-PipelineValidation.ps1'
  Import-Module (Join-Path $adoRoot 'scripts/Maester-AdoBootstrap.psm1') -Force
  Import-Module (Join-Path $adoRoot 'scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
}

Describe 'Separate Azure DevOps approvals' {
  It 'rejects combining access with publication or validation before resolving a target' {
    { & $setupPath -Apply -ApprovedPlanHash ('a' * 64) -PublishPipeline } |
      Should -Throw '*own stage and approval*'
    { & $setupPath -ApplyPublication -ValidatePipeline } | Should -Throw '*own stage and approval*'
    { & $setupPath -ApplyBootstrap -ApprovedBootstrapPlanHash ('a' * 64) -ValidatePipeline } |
      Should -Throw '*own stage and approval*'
  }

  It 'rejects an access grant approval at the pipeline execution entrypoint' {
    $tenant = '11111111-1111-4111-8111-111111111111'
    $plan = New-MaesterConsentPlan -TenantId $tenant -PrincipalObjectId '22222222-2222-4222-8222-222222222222' -Capability 'DeploymentSetupAccess' -ManifestVersion '1.0' -ManifestSha256 ('a' * 64) -Desired @('Read') -Missing @('Read')
    $parameters = @{
      AdoOrganization = 'org'; AdoProject = 'project'; PipelineName = 'pipeline'; ExecutionPlan = $plan
      TenantId = $tenant; SubscriptionId = '33333333-3333-4333-8333-333333333333'; ApprovedPlanHash = $plan.planHash
    }
    { & $validatorPath @parameters } | Should -Throw '*does not match*'
  }

  It 'binds the atomic request to project and repo IDs and reads back exact bytes' -ForEach @('initial', 'edit', 'unchanged', 'stale', 'wrongRepo', 'symlink') {
    InModuleScope Maester-AdoBootstrap -Parameters @{ mode = $_ } {
      $project = [guid]'11111111-1111-4111-8111-111111111111'
      $repo = [guid]'22222222-2222-4222-8222-222222222222'
      $fixture = @{
        Organization = 'org'; ProjectId = $project; RepositoryId = $repo; TenantId = '33333333-3333-4333-8333-333333333333'
        Branch = 'main'; AccessToken = 'test-token'; ExpectedBranchObjectId = $(if ($mode -ne 'initial') { 'b' * 40 } else { '' })
        Files = @([pscustomobject]@{ Path = 'pipeline.yml'; Content = "trigger: none`n" })
      }
      $script:receipt = @{ Project = $project; Repo = $repo; Mode = $mode; Posts = 0 }
      Mock Invoke-MaesterAdoRequest {
        param($Method, $Uri, $Body, $AccessToken)
        $AccessToken | Should -BeExactly 'test-token'
        if ($Method -eq 'POST') {
          $script:receipt.Posts++
          $Uri | Should -BeExactly "https://dev.azure.com/org/$($script:receipt.Project)/_apis/git/repositories/$($script:receipt.Repo)/pushes?api-version=7.1"
          $delta = $Body.refUpdates[0]
          $delta.name | Should -BeExactly 'refs/heads/main'
          $old = if ($script:receipt.Mode -eq 'initial') { '0' * 40 } else { 'b' * 40 }
          $delta.oldObjectId | Should -BeExactly $old
          $file = $Body.commits[0].changes[0]
          $file.item.path | Should -BeExactly '/pipeline.yml'
          $change = if ($script:receipt.Mode -eq 'initial') { 'add' } else { 'edit' }
          $file.changeType | Should -BeExactly $change
          [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($file.newContent.content)) | Should -BeExactly "trigger: none`n"
          if ($script:receipt.Mode -eq 'stale') { throw 'Provider rejected a stale oldObjectId.' }
          $id = if ($script:receipt.Mode -eq 'wrongRepo') { [guid]::NewGuid() } else { $script:receipt.Repo }
          return @{ refUpdates = @(@{ repositoryId = $id; name = $delta.name; oldObjectId = $old; newObjectId = 'a' * 40 }) }
        }
        $Uri | Should -BeLike "https://dev.azure.com/org/$($script:receipt.Project)/_apis/git/repositories/$($script:receipt.Repo)/items?*"
        $blob = '069606e9430ceb4ae3174d0997436bb63a0327f0'
        if ($script:receipt.Mode -ne 'unchanged' -and $Uri -like "*version=$('b' * 40)*") { $blob = 'c' * 40 }
        @{ objectId = $blob; gitObjectType = 'blob'; isSymLink = ($script:receipt.Mode -eq 'symlink'); path = '/pipeline.yml' }
      }
      switch ($mode) {
        stale { { Push-MaesterAdoPublication @fixture } | Should -Throw '*stale oldObjectId*' }
        symlink { { Push-MaesterAdoPublication @fixture } | Should -Throw '*ordinary repository file*' }
        wrongRepo { { Push-MaesterAdoPublication @fixture } | Should -Throw '*exact repository and ref update*' }
        unchanged { (Push-MaesterAdoPublication @fixture).Pushed | Should -BeFalse }
        default { (Push-MaesterAdoPublication @fixture).CommitId | Should -BeExactly ('a' * 40) }
      }
      $expectedPosts = if ($mode -in @('unchanged','symlink')) { 0 } else { 1 }
      $script:receipt.Posts | Should -Be $expectedPosts
    }
  }

  It 'rejects a same-tenant mismatch in the <boundary> session before any queue request' -ForEach @(@{ boundary = 'Graph' }, @{ boundary = 'Azure DevOps' }) {
    $fixture = Join-Path $TestDrive 'validator'
    $modulePath = Join-Path $fixture 'vendor/Azd.MaesterHooks'
    New-Item -ItemType Directory -Path $modulePath -Force | Out-Null
    Copy-Item -LiteralPath $validatorPath -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $adoRoot 'scripts/PipelineValidation.Core.psm1') -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $adoRoot 'scripts/Maester-AdoBootstrap.psm1') -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $adoRoot 'scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Destination $modulePath
    $stub = @'
function Assert-GraphAccess { param($TenantId, $ClientId, $ExpectedAccount, $Scopes) }
function Invoke-GraphRestRequest {
  param($Method, $Uri)
  @{ id = '__GRAPH_ID__'; userPrincipalName = '__GRAPH_UPN__' }
}
function Get-AzCliAccessToken { param($Resource,$TenantId,$SubscriptionId) 'cli-graph-mismatch-test-token' }
function Get-AzCliSubscriptionContext { param($SubscriptionId,$TenantId) @{ id=$SubscriptionId; tenantId=$TenantId } }
'@
    if ($boundary -eq 'Graph') {
      $stub = $stub.Replace('__GRAPH_ID__','55555555-5555-4555-8555-555555555555').Replace('__GRAPH_UPN__','another@example.test')
    } else {
      $stub = $stub.Replace('__GRAPH_ID__','22222222-2222-4222-8222-222222222222').Replace('__GRAPH_UPN__','operator@example.test')
    }
    $stub | Set-Content -LiteralPath (Join-Path $modulePath 'Maester-SetupHelpers.psm1')
    @'
function Invoke-RestMethod {
      param($Method,$Uri,$Headers,$MaximumRedirection)
      if ($Headers.Authorization -cne 'Bearer cli-graph-mismatch-test-token') { throw 'Unexpected Azure DevOps token.' }
      if ($Method -ne 'GET') { throw 'Unexpected pipeline queue.' }
      switch -Wildcard ($Uri) {
        'https://dev.azure.com/org/_apis/connectionData?*' {
          $identity = @{ id = '66666666-6666-4666-8666-666666666666' }
          return @{ instanceId = '77777777-7777-4777-8777-777777777777'; authenticatedUser = $identity; authorizedUser = $identity }
        }
        'https://vssps.dev.azure.com/org/_apis/graph/descriptors/66666666-6666-4666-8666-666666666666?*' { return @{ value = 'aad.synthetic' } }
        'https://vssps.dev.azure.com/org/_apis/graph/users/aad.synthetic?*' {
          return @{ descriptor = 'aad.synthetic'; origin = 'aad'; domain = '11111111-1111-4111-8111-111111111111'; originId = '55555555-5555-4555-8555-555555555555' }
        }
        default { throw "Unexpected Azure DevOps URI: $Uri" }
      }
    }
'@ | Add-Content -LiteralPath (Join-Path $fixture 'Maester-AdoBootstrap.psm1')
    Import-Module (Join-Path $adoRoot 'scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Force
    $tenant = '11111111-1111-4111-8111-111111111111'
    $subscription = '33333333-3333-4333-8333-333333333333'
    $details = @{
      organization = 'org'; project = 'project'; subscriptionId = $subscription; organizationId = '77777777-7777-4777-8777-777777777777'
      setupClientId = '44444444-4444-4444-8444-444444444444'; setupAccount = 'operator@example.test'; setupScopes = @('Directory.Read.All')
      inventory = @{ pipeline = @{ id = 12; revision = 3 }; branchObjectId = 'b' * 40 }
    }
    $plan = New-MaesterConsentPlan -TenantId $tenant -PrincipalObjectId '22222222-2222-4222-8222-222222222222' -Capability 'AzureDevOpsPipelineExecution' -ManifestVersion '1.0' -ManifestSha256 ('a' * 64) -Desired @('Queue') -Missing @('Queue') -Details $details
    $parameters = @{
      AdoOrganization = 'org'; AdoProject = 'project'; PipelineName = 'pipeline'; ExecutionPlan = $plan
      TenantId = $tenant; SubscriptionId = $subscription; ApprovedPlanHash = $plan.planHash
    }
    try {
      $expected = if ($boundary -eq 'Graph') { '*active setup operator differs*' } else { '*token belongs to a different setup operator*' }
      { & (Join-Path $fixture 'Invoke-PipelineValidation.ps1') @parameters } | Should -Throw $expected
    } finally {
      Get-Module -All | Where-Object Path -Like "$fixture*" | Remove-Module -Force
    }
  }
}
