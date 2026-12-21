Describe 'Maester ACR image target' {
  BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/vendor/Azd.MaesterHooks/Maester-SetupHelpers.psm1') -Force
    $buildScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/Build-MaesterImage.ps1'
    $subscriptionId = '11111111-1111-1111-1111-111111111111'
    $tenantId = '22222222-2222-2222-2222-222222222222'
    $resourceGroupName = 'rg-maester-test'
    $deployedJobName = 'caj-maester-verylongen-abc123'
    $deployedJobId = "/subscriptions/$subscriptionId/resourceGroups/$resourceGroupName/providers/Microsoft.App/jobs/$deployedJobName"
    $jobIdentity = [pscustomobject]@{ principalId = '33333333-3333-4333-8333-333333333333' }
  }

  BeforeEach {
    Mock Import-Module {} -ParameterFilter { $Name -like '*Maester-SetupHelpers.psm1' }
    $global:maesterContextCalls = 0
    $global:maesterDisableContextAt = 0
    $global:maesterTokenTenant = $tenantId
    Mock az -ModuleName Maester-SetupHelpers {
      $global:LASTEXITCODE = 0
      if ($args[0] -eq 'rest') {
        $global:maesterContextCalls++
        $state = if ($global:maesterContextCalls -eq $global:maesterDisableContextAt) { 'Disabled' } else { 'Enabled' }
        return '{"id":"/subscriptions/11111111-1111-1111-1111-111111111111","subscriptionId":"11111111-1111-1111-1111-111111111111","tenantId":"22222222-2222-2222-2222-222222222222","displayName":"Selected","state":"__STATE__"}'.Replace('__STATE__', $state)
      }
      if ($args[0] -eq 'account' -and $args[1] -eq 'get-access-token') {
        return '{"accessToken":"local-test-token","tenant":"__TENANT__","subscription":"11111111-1111-1111-1111-111111111111"}'.Replace('__TENANT__', $global:maesterTokenTenant)
      }
      throw "Unexpected setup helper CLI command: $($args[0])"
    }
    $global:maesterBuildCalls = 0
    $global:maesterBuildDockerfile = $null
    $global:maesterDigest = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    $global:maesterAcrListResponse = '[{"name":"crmaestertest","loginServer":"crmaestertest.azurecr.io","tags":{"environment":"verylongenvironment","managedBy":"azd","workload":"maester","solution":"container-app-job"}}]'
    Mock az {
      $global:LASTEXITCODE = 0
      if ($args[0] -eq 'acr' -and $args[1] -eq 'list') {
        return $global:maesterAcrListResponse
      }
      if ($args[0] -eq 'acr' -and $args[1] -eq 'build') {
        $global:maesterBuildCalls++
        $fileIndex = [array]::IndexOf($args, '--file')
        if ($fileIndex -ge 0 -and $fileIndex + 1 -lt $args.Count) {
          $global:maesterBuildDockerfile = $args[$fileIndex + 1]
        }
        return
      }
      if ($args[0] -eq 'acr' -and $args[1] -eq 'manifest' -and $args[2] -eq 'show-metadata') {
        return $global:maesterDigest
      }
      throw "Unexpected az command: $($args -join ' ')"
    }
  }

  AfterEach {
    Remove-Variable -Name maesterBuildCalls, maesterBuildDockerfile, maesterContextCalls, maesterDisableContextAt, maesterTokenTenant -Scope Global -ErrorAction SilentlyContinue
    Remove-Variable -Name maesterDigest -Scope Global -ErrorAction SilentlyContinue
    Remove-Variable -Name maesterAcrListResponse -Scope Global -ErrorAction SilentlyContinue
  }

  It 'updates the exact deployed Job when the provider omits the registry array' {
    Mock Invoke-RestMethod {
      if ($Method -eq 'GET') {
        return [pscustomobject]@{
          id = $deployedJobId; location = 'eastus2'
          tags = @{}
          identity = $jobIdentity
          properties = [pscustomobject]@{
            configuration = [pscustomobject]@{ triggerType = 'Manual' }
            template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old-image'; command = @('/bin/sh','/opt/maester/Start-MaesterContainerJob.sh','acr') }) }
          }
        }
      }
    }

    & $buildScript $subscriptionId $resourceGroupName 'verylongenvironment' $deployedJobName 'crmaestertest' -TenantId $tenantId

    Should -Invoke Invoke-RestMethod -Times 2 -Exactly -ParameterFilter {
      $Method -eq 'GET' -and $Uri -like "*/jobs/${deployedJobName}?api-version=*"
    }
    Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
      $Method -eq 'PATCH' -and $Uri -like "*/jobs/${deployedJobName}?api-version=*" -and
      $ContentType -eq 'application/json' -and $Body -notmatch 'triggerType|scheduleTriggerConfig|cronExpression' -and
      $Body -match 'crmaestertest.azurecr.io/maester@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    }
    $global:maesterBuildCalls | Should -Be 1
    [System.IO.File]::Exists($global:maesterBuildDockerfile) | Should -BeTrue
    $global:maesterBuildDockerfile | Should -BeExactly (Join-Path (Split-Path -Parent $PSScriptRoot) 'Dockerfile')
  }

  It 'fails closed when the selected subscription becomes disabled <Stage>' -ForEach @(
    @{ Stage = 'before the remote build'; ContextCheck = 3; Builds = 0 }
    @{ Stage = 'before the job update'; ContextCheck = 4; Builds = 1 }
  ) {
    $global:maesterDisableContextAt = $ContextCheck
    Mock Invoke-RestMethod {
      [pscustomobject]@{
        id = $deployedJobId; location = 'eastus2'
        tags = @{}
        identity = $jobIdentity
        properties = [pscustomobject]@{
          configuration = [pscustomobject]@{ registries = @() }
          template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old-image'; command = @('/bin/sh','/opt/maester/Start-MaesterContainerJob.sh','acr') }) }
        }
      }
    }

    { & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName -AcrName 'crmaestertest' } |
      Should -Throw '*must currently be Enabled*'
    $global:maesterBuildCalls | Should -Be $Builds
    Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'rejects an ARM token issued for a different tenant before job discovery' {
    $global:maesterTokenTenant = '33333333-3333-3333-3333-333333333333'
    Mock Invoke-RestMethod { throw 'Job discovery must not be attempted' }
    { & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName -AcrName 'crmaestertest' } |
      Should -Throw '*Failed to acquire an Azure management token*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0
  }

  It 'rejects a legacy or Blob bootstrap job before remote build' -ForEach @(
    @{ JobCommand = @('pwsh','-File','/mnt/scripts/Invoke-MaesterContainerJob.ps1') },
    @{ JobCommand = @('/bin/sh','-c','bootstrap') }
  ) {
    Mock Invoke-RestMethod {
      [pscustomobject]@{ id = $deployedJobId; identity = $jobIdentity; properties = [pscustomobject]@{
        template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old'; command = $JobCommand }) }
      } }
    }
    { & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName -AcrName 'crmaestertest' } |
      Should -Throw '*unmounted ACR runtime command*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'rejects a cron change observed after the image build with zero job writes' {
    Mock Invoke-RestMethod {
      $cron = if ($global:maesterBuildCalls) { '*/5 * * * *' } else { '0 0 * * 0' }
      [pscustomobject]@{
        id = $deployedJobId; identity = $jobIdentity
        properties = [pscustomobject]@{
          configuration = [pscustomobject]@{ triggerType = 'Schedule'; scheduleTriggerConfig = @{ cronExpression = $cron }; registries = @() }
          template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old-image'; command = @('/bin/sh','/opt/maester/Start-MaesterContainerJob.sh','acr') }) }
        }
      }
    }
    { & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName -AcrName 'crmaestertest' } |
      Should -Throw '*changed during the ACR build*'
    $global:maesterBuildCalls | Should -Be 1
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -in 'PUT','PATCH' }
  }

  It 'does not update the job if ACR cannot resolve a digest' {
    $global:maesterDigest = 'latest'
    Mock Invoke-RestMethod {
      if ($Method -eq 'PATCH') { throw 'PUT must not be attempted' }
      [pscustomobject]@{
        id = $deployedJobId; location = 'eastus2'; tags = @{}; identity = $jobIdentity
        properties = [pscustomobject]@{
          configuration = [pscustomobject]@{ registries = @() }
          template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old-image'; command = @('/bin/sh','/opt/maester/Start-MaesterContainerJob.sh','acr') }) }
        }
      }
    }
    { & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName -AcrName 'crmaestertest' } |
      Should -Throw '*did not return a valid digest*'
    Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'discovers the tagged job for direct invocation' {
    Mock Invoke-RestMethod {
      if ($Method -eq 'GET' -and $Uri -like '*/jobs?api-version=*') {
        return [pscustomobject]@{ value = @(
          [pscustomobject]@{ name = 'unrelated-job'; tags = [pscustomobject]@{ environment = 'other'; managedBy = 'azd'; workload = 'maester' } },
          [pscustomobject]@{ name = $deployedJobName; tags = [pscustomobject]@{ environment = 'verylongenvironment'; managedBy = 'azd'; workload = 'maester' } }
        ) }
      }
      return [pscustomobject]@{
        id = $deployedJobId; location = 'eastus2'
        tags = @{}
        identity = $jobIdentity
        properties = [pscustomobject]@{
          configuration = [pscustomobject]@{ registries = @() }
          template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'old-image'; command = @('/bin/sh','/opt/maester/Start-MaesterContainerJob.sh','acr') }) }
        }
      }
    }

    & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
      -EnvironmentName 'verylongenvironment'

    Should -Invoke Invoke-RestMethod -Times 2 -Exactly -ParameterFilter {
      $Method -eq 'GET' -and $Uri -like "*/jobs/${deployedJobName}?api-version=*"
    }
    $global:maesterBuildCalls | Should -Be 1
  }

  It 'fails before image build when the named job does not exist' {
    Mock Invoke-RestMethod { throw 'not found' }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName
    } | Should -Throw "*Failed to read Container App Job '$deployedJobName'*"
    $global:maesterBuildCalls | Should -Be 0
  }

  It 'does not select a sole unrelated job' {
    Mock Invoke-RestMethod {
      return [pscustomobject]@{ value = @(
        [pscustomobject]@{ name = 'unrelated-job' }
      ) }
    }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment'
    } | Should -Throw '*Could not identify one Maester Container App Job*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'rejects ambiguous matching jobs before building' {
    Mock Invoke-RestMethod {
      return [pscustomobject]@{ value = @(
        [pscustomobject]@{ name = 'job-one'; tags = [pscustomobject]@{ environment = 'verylongenvironment'; managedBy = 'azd'; workload = 'maester' } },
        [pscustomobject]@{ name = 'job-two'; tags = [pscustomobject]@{ environment = 'verylongenvironment'; managedBy = 'azd'; workload = 'maester' } }
      ) }
    }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment'
    } | Should -Throw '*Could not identify one Maester Container App Job*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'rejects a partial job list before building' {
    Mock Invoke-RestMethod {
      return [pscustomobject]@{
        value = @([pscustomobject]@{ name = $deployedJobName; tags = [pscustomobject]@{ environment = 'verylongenvironment'; managedBy = 'azd'; workload = 'maester' } })
        nextLink = 'https://management.azure.com/next-page'
      }
    }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment'
    } | Should -Throw '*Container App Job list is incomplete*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
  }

  It 'rejects an unrelated singleton registry before building' {
    $global:maesterAcrListResponse = '[{"name":"otherregistry","loginServer":"otherregistry.azurecr.io","tags":{"environment":"other","managedBy":"azd","workload":"maester","solution":"container-app-job"}}]'
    Mock Invoke-RestMethod { throw 'Unexpected ARM request' }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName
    } | Should -Throw '*Could not identify one Maester Azure Container Registry*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly
  }

  It 'rejects ambiguous matching registries before building' {
    $global:maesterAcrListResponse = '[{"name":"registryone","loginServer":"registryone.azurecr.io","tags":{"environment":"verylongenvironment","managedBy":"azd","workload":"maester","solution":"container-app-job"}},{"name":"registrytwo","loginServer":"registrytwo.azurecr.io","tags":{"environment":"verylongenvironment","managedBy":"azd","workload":"maester","solution":"container-app-job"}}]'
    Mock Invoke-RestMethod { throw 'Unexpected ARM request' }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName
    } | Should -Throw '*Could not identify one Maester Azure Container Registry*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly
  }

  It 'rejects an explicit registry name absent from the selected resource group' {
    Mock Invoke-RestMethod { throw 'Unexpected ARM request' }

    {
      & $buildScript -SubscriptionId $subscriptionId -TenantId $tenantId -ResourceGroupName $resourceGroupName `
        -EnvironmentName 'verylongenvironment' -ContainerAppJobName $deployedJobName `
        -AcrName 'missingregistry'
    } | Should -Throw '*Could not identify one Maester Azure Container Registry*'
    $global:maesterBuildCalls | Should -Be 0
    Should -Invoke Invoke-RestMethod -Times 0 -Exactly
  }
}
