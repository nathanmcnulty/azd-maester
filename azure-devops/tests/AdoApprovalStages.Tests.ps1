BeforeAll {
  $adoRoot = Split-Path $PSScriptRoot -Parent
  $setupPath = Join-Path $adoRoot 'scripts/Setup-PostDeploy.ps1'
  $validatorPath = Join-Path $adoRoot 'scripts/Invoke-PipelineValidation.ps1'
  $tokens = $null
  $errors = $null
  $setupAst = [Management.Automation.Language.Parser]::ParseFile($setupPath, [ref]$tokens, [ref]$errors)
  if ($errors) { throw ($errors -join [Environment]::NewLine) }
  foreach ($name in @('Push-RepositoryFiles', 'Remove-DirectoryQuiet')) {
    $definition = $setupAst.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
      }, $false)
    . ([scriptblock]::Create($definition.Extent.Text))
  }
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

  It 'publishes exact initial bytes locally and rejects a stale approved branch' {
    $repo = Join-Path $TestDrive 'ado-publication.git'
    & git init --quiet --bare --initial-branch=main $repo
    $LASTEXITCODE | Should -Be 0
    $params = @{
      RepositoryUrl = $repo; Branch = 'main'; BearerToken = 'local-fixture'
      Files = @([pscustomobject]@{ Path = 'pipeline.yml'; Content = "trigger: none`n" })
    }
    $first = Push-RepositoryFiles @params -ExpectedBranchObjectId ''
    $first.Pushed | Should -BeTrue
    $first.CommitId | Should -Match '^[a-f0-9]{40}$'
    (& git -C $repo show 'main:pipeline.yml') | Should -BeExactly 'trigger: none'
    $unchanged = Push-RepositoryFiles @params -ExpectedBranchObjectId $first.CommitId
    $unchanged.Pushed | Should -BeFalse
    $unchanged.CommitId | Should -BeExactly $first.CommitId
    $params.Files[0].Content = "trigger: none`npr: none`n"
    $second = Push-RepositoryFiles @params -ExpectedBranchObjectId $first.CommitId
    $second.CommitId | Should -Not -Be $first.CommitId
    { Push-RepositoryFiles @params -ExpectedBranchObjectId $first.CommitId } | Should -Throw '*branch changed*'
    (& git -C $repo rev-parse main) | Should -BeExactly $second.CommitId
  }
}
