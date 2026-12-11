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

  It 'binds the atomic request to project and repo IDs and reads back exact bytes' -ForEach @('initial', 'edit', 'unchanged', 'stale', 'wrongRepo') {
    InModuleScope Maester-AdoBootstrap -Parameters @{ mode = $_ } {
      $project = [guid]'11111111-1111-4111-8111-111111111111'
      $repo = [guid]'22222222-2222-4222-8222-222222222222'
      $fixture = @{
        Organization = 'org'; ProjectId = $project; RepositoryId = $repo; TenantId = '33333333-3333-4333-8333-333333333333'
        Branch = 'main'; ExpectedBranchObjectId = $(if ($mode -ne 'initial') { 'b' * 40 } else { '' })
        Files = @([pscustomobject]@{ Path = 'pipeline.yml'; Content = "trigger: none`n" })
      }
      $script:receipt = @{ Project = $project; Repo = $repo; Mode = $mode; Posts = 0 }
      Mock Invoke-MaesterAdoRequest {
        param($Method, $Uri, $Body)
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
        @{ objectId = $blob; gitObjectType = 'blob'; path = '/pipeline.yml' }
      }
      switch ($mode) {
        stale { { Push-MaesterAdoPublication @fixture } | Should -Throw '*stale oldObjectId*' }
        wrongRepo { { Push-MaesterAdoPublication @fixture } | Should -Throw '*exact repository and ref update*' }
        unchanged { (Push-MaesterAdoPublication @fixture).Pushed | Should -BeFalse }
        default { (Push-MaesterAdoPublication @fixture).CommitId | Should -BeExactly ('a' * 40) }
      }
      $expectedPosts = if ($mode -eq 'unchanged') { 0 } else { 1 }
      $script:receipt.Posts | Should -Be $expectedPosts
    }
  }

  It 'rejects a different same-tenant operator before opening the Azure DevOps transport' {
    $fixture = Join-Path $TestDrive 'validator'
    $modulePath = Join-Path $fixture 'vendor/Azd.MaesterHooks'
    New-Item -ItemType Directory -Path $modulePath -Force | Out-Null
    Copy-Item -LiteralPath $validatorPath -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $adoRoot 'scripts/PipelineValidation.Core.psm1') -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $adoRoot 'scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Destination $modulePath
    @'
function Assert-GraphAccess { param($TenantId, $ClientId, $ExpectedAccount, $Scopes) }
function Invoke-GraphRestRequest {
  param($Method, $Uri)
  @{ id = '55555555-5555-4555-8555-555555555555'; userPrincipalName = 'another@example.test' }
}
function Get-AzCliAccessToken { throw 'Unexpected Azure DevOps token acquisition.' }
'@ | Set-Content -LiteralPath (Join-Path $modulePath 'Maester-SetupHelpers.psm1')
    $tenant = '11111111-1111-4111-8111-111111111111'
    $subscription = '33333333-3333-4333-8333-333333333333'
    $details = @{
      organization = 'org'; project = 'project'; subscriptionId = $subscription
      setupClientId = '44444444-4444-4444-8444-444444444444'; setupAccount = 'operator@example.test'; setupScopes = @('Directory.Read.All')
      inventory = @{ pipeline = @{ id = 12; revision = 3 }; branchObjectId = 'b' * 40 }
    }
    $plan = New-MaesterConsentPlan -TenantId $tenant -PrincipalObjectId '22222222-2222-4222-8222-222222222222' -Capability 'AzureDevOpsPipelineExecution' -ManifestVersion '1.0' -ManifestSha256 ('a' * 64) -Desired @('Queue') -Missing @('Queue') -Details $details
    $parameters = @{
      AdoOrganization = 'org'; AdoProject = 'project'; PipelineName = 'pipeline'; ExecutionPlan = $plan
      TenantId = $tenant; SubscriptionId = $subscription; ApprovedPlanHash = $plan.planHash
    }
    try {
      { & (Join-Path $fixture 'Invoke-PipelineValidation.ps1') @parameters } |
        Should -Throw '*active setup operator differs*'
    } finally {
      Get-Module -All | Where-Object Path -Like "$fixture*" | Remove-Module -Force
    }
  }
}
