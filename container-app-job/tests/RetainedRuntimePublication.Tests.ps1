Describe 'Retained runtime publication entrypoint' {
  BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $fixture = Join-Path $TestDrive 'candidate'
    $scripts = Join-Path $fixture 'scripts'
    $vendor = Join-Path $scripts 'vendor/Azd.MaesterHooks'
    $null = New-Item -ItemType Directory -Path $vendor -Force
    foreach ($file in 'Publish-RetainedMaesterRuntime.ps1','Resolve-DeploymentTargets.ps1','Get-MaesterRuntimeBundle.ps1','Start-MaesterRuntimeBootstrap.sh') {
      Copy-Item -LiteralPath (Join-Path $root "scripts/$file") -Destination $scripts
    }
    Copy-Item -LiteralPath (Join-Path $root 'runtime-packages.lock.json') -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $root 'scripts/vendor/Azd.MaesterHooks/Maester-ConsentPlan.psm1') -Destination $vendor
    Set-Content (Join-Path $vendor 'Maester-SetupHelpers.psm1') @'
function Get-AzCliAccessToken { param($SubscriptionId, $TenantId, $Resource) 'offline-only' }
'@
    Set-Content (Join-Path $scripts 'Maester-KeylessMigration.psm1') @'
function Assert-MaesterKeylessProvisioning {
  param($SubscriptionId,$TenantId,$ResourceGroupName,$EnvironmentName,[switch]$RequireExistingGroup)
  if (-not $RequireExistingGroup) { throw 'Expected positive existing inventory requirement.' }
  if ($global:PublicationFixture.Blocked) { throw 'Legacy inventory blocker.' }
}
'@
    Set-Content (Join-Path $scripts 'Maester-RuntimeFiles.psm1') @'
function Assert-MaesterRuntimeManualConfiguration {
  param($Configuration)
  if ($Configuration.triggerType -cne 'Manual') { throw 'Runtime publication requires a verified Manual Job.' }
}
function Get-MaesterRuntimeTemplateHash {
  param($Template)
  $json = $Template | ConvertTo-Json -Depth 50 -Compress
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json))).ToLowerInvariant()
}
function New-MaesterRuntimeStaging {
  param($ProjectRoot,$PackageDirectory,$PowerShellArchive)
  @{ Path = (New-Item -ItemType Directory (Join-Path $ProjectRoot ([guid]::NewGuid().ToString()))).FullName }
}
function New-MaesterRuntimeBundle {
  param($Staging)
  @{ Sha256 = $global:PublicationFixture.Digest; BlobName = ('bundles/' + $global:PublicationFixture.Digest + '.zip'); Size = 128 }
}
function Publish-MaesterRuntimeFiles {
  param($SubscriptionId,$TenantId,$ResourceGroupName,$OperatorObjectId,$StorageAccountName,$Bundle)
  $global:PublicationFixture.Writes.Add('Blob')
  if ($global:PublicationFixture.DriftAfterUpload) { $global:PublicationFixture.Job.properties.configuration.replicaTimeout = 900 }
  return $Bundle
}
function Set-MaesterRuntimeBundlePin {
  param($SubscriptionId,$TenantId,$ResourceGroupName,$JobName,$RuntimePrincipalId,$OperatorObjectId,$Bundle,$ExpectedTemplateHash,$ExpectedConfigurationHash)
  $global:PublicationFixture.Writes.Add('Job')
}
'@
    function global:azd {
      $global:LASTEXITCODE = 0
      if ($args[0] -ne 'env' -or $args[1] -ne 'get-values') { throw 'Unexpected azd operation' }
      $global:PublicationFixture.Outputs | ConvertTo-Json
    }
    $publisher = Join-Path $scripts 'Publish-RetainedMaesterRuntime.ps1'
    $arguments = @{
      SubscriptionId = '11111111-1111-4111-8111-111111111111'; TenantId = '22222222-2222-4222-8222-222222222222'
      OperatorObjectId = '33333333-3333-4333-8333-333333333333'; ResourceGroupName = 'rg-test'; EnvironmentName = 'test'
    }
    $storageId = "/subscriptions/$($arguments.SubscriptionId)/resourceGroups/rg-test/providers/Microsoft.Storage/storageAccounts/teststorage"
    $jobId = "/subscriptions/$($arguments.SubscriptionId)/resourceGroups/rg-test/providers/Microsoft.App/jobs/caj-test"
    $runtimeScope = "$storageId/blobServices/default/containers/runtime"
    $principal = '44444444-4444-4444-8444-444444444444'
  }
  BeforeEach {
    $tags = @{ workload='maester'; solution='container-app-job'; environment='test'; managedBy='azd' }
    $settings = @{
      STORAGE_ACCOUNT_NAME = 'teststorage'; MAESTER_RUNTIME_STORAGE_ACCOUNT = 'teststorage'
      MAESTER_RUNTIME_BOOTSTRAP = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $scripts 'Get-MaesterRuntimeBundle.ps1')))
      MAESTER_RUNTIME_PACKAGE_LOCK = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $fixture 'runtime-packages.lock.json')))
    }
    $global:PublicationFixture = @{
      Blocked = $false; DriftAfterUpload = $false; Digest = 'a'*64; Writes = [Collections.Generic.List[string]]::new()
      Outputs = @{ AZURE_ENV_NAME='test'; AZURE_TENANT_ID=$arguments.TenantId; AZURE_SUBSCRIPTION_ID=$arguments.SubscriptionId; AZURE_RESOURCE_GROUP='rg-test'; WEB_APP_ENABLED='false'; STORAGE_ACCOUNT_NAME='teststorage'; containerAppJobName='caj-test'; containerAppJobPrincipalId=$principal }
      Storage = [pscustomobject]@{ id=$storageId; name='teststorage'; type='Microsoft.Storage/storageAccounts'; tags=[pscustomobject]$tags; properties=[pscustomobject]@{allowSharedKeyAccess=$false;allowBlobPublicAccess=$false} }
      Runtime = [pscustomobject]@{id=$runtimeScope;properties=[pscustomobject]@{publicAccess='None'}}
      Job = [pscustomobject]@{
        id=$jobId; name='caj-test'; type='Microsoft.App/jobs'; tags=[pscustomobject]$tags; identity=[pscustomobject]@{type='SystemAssigned';principalId=$principal}
        properties=[pscustomobject]@{ configuration=[pscustomobject]@{ triggerType='Manual'; replicaTimeout=600 }; template=[pscustomobject]@{ containers=@([pscustomobject]@{
          name='maester'; image='mcr.microsoft.com/azure-powershell@sha256:3459545c448b8ae639370b3cf46e1816a3d68a045e45b96ba25e46e8de815581'
          command=@('/bin/sh','-c',[IO.File]::ReadAllText((Join-Path $scripts 'Start-MaesterRuntimeBootstrap.sh')))
          args=$null; volumeMounts=$null; env=@($settings.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{name=$_;value=$settings[$_]} }); resources=[pscustomobject]@{ cpu=1 }
        }) ; volumes=$null } }
      }
      Roles = [pscustomobject]@{value=@(
        [pscustomobject]@{id="$runtimeScope/reader";properties=[pscustomobject]@{principalId=$principal;scope=$runtimeScope;roleDefinitionId='/roles/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'}},
        [pscustomobject]@{id="$runtimeScope/publisher";properties=[pscustomobject]@{principalId=$arguments.OperatorObjectId;scope=$runtimeScope;roleDefinitionId='/roles/ba92f5b4-2d11-453d-a403-e96b0029c9fe'}}
      )}
    }
    Mock Invoke-RestMethod {
      if ($Method -ne 'GET') { throw 'Unexpected ARM write' }
      switch -Wildcard ($Uri.ToString()) {
        '*/roleAssignments?*' { return $global:PublicationFixture.Roles }
        '*/containers/runtime?*' { return $global:PublicationFixture.Runtime }
        '*/storageAccounts/teststorage?*' { return $global:PublicationFixture.Storage }
        '*/jobs/caj-test?*' { return $global:PublicationFixture.Job }
        default { throw 'Unexpected inventory target' }
      }
    }
  }
  AfterAll {
    Get-Module -All | Where-Object { $_.Path -and $_.Path.StartsWith("$fixture/", [StringComparison]::Ordinal) } | Remove-Module
    Remove-Item Function:\azd -ErrorAction SilentlyContinue
    Remove-Variable PublicationFixture -Scope Global -ErrorAction SilentlyContinue
  }

  It 'plans read-only and applies the exact artifact through upload then pin' {
    $plan = & $publisher @arguments
    $plan.details.target.jobId | Should -BeExactly $jobId
    $plan.details.target.runtimePublisherAssignmentId | Should -BeExactly "$runtimeScope/publisher"
    $global:PublicationFixture.Writes.Count | Should -Be 0
    $receipt = & $publisher @arguments -Apply -ApprovedPlanHash $plan.planHash
    $receipt.PlanHash | Should -BeExactly $plan.planHash
    $global:PublicationFixture.Writes.ToArray() | Should -Be @('Blob','Job')
  }

  It 'rejects a changed bundle after an exact plan was approved' {
    $plan = & $publisher @arguments
    $global:PublicationFixture.Digest = 'b'*64
    { & $publisher @arguments -Apply -ApprovedPlanHash $plan.planHash } | Should -Throw '*does not match*'
    $global:PublicationFixture.Writes.Count | Should -Be 0
  }

  It 'rejects a schedule enabled after preview with zero writes' {
    $plan = & $publisher @arguments
    $plan.details.target.triggerType | Should -BeExactly 'Manual'
    $global:PublicationFixture.Job.properties.configuration.triggerType = 'Schedule'
    { & $publisher @arguments -Apply -ApprovedPlanHash $plan.planHash } | Should -Throw '*verified Manual Job*'
    $global:PublicationFixture.Writes.Count | Should -Be 0
  }
  It 'reconciles target changes after an upload without attempting activation' {
    $plan = & $publisher @arguments
    $global:PublicationFixture.DriftAfterUpload = $true
    { & $publisher @arguments -Apply -ApprovedPlanHash $plan.planHash } | Should -Throw '*did not activate*'
    $global:PublicationFixture.Writes.ToArray() | Should -Be @('Blob')
  }

  It 'refuses unsafe live policy before publication: <Case>' -ForEach @(
    @{ Case='legacy inventory'; Expected='*Legacy inventory blocker*' },
    @{ Case='key policy'; Expected='*explicitly disable*' },
    @{ Case='public container'; Expected='*not private*' },
    @{ Case='job writer'; Expected='*exact runtime-container Reader*' },
    @{ Case='unscoped publisher'; Expected='*distinct approved runtime-container publisher*' },
    @{ Case='old release'; Expected='*unexpected runtime setting*' }
  ) {
    switch ($Case) {
      'legacy inventory' { $global:PublicationFixture.Blocked = $true }
      'key policy' { $global:PublicationFixture.Storage.properties.allowSharedKeyAccess = 'false' }
      'public container' { $global:PublicationFixture.Runtime.properties.publicAccess = 'Blob' }
      'job writer' { $global:PublicationFixture.Roles.value[0].properties.roleDefinitionId = '/roles/ba92f5b4-2d11-453d-a403-e96b0029c9fe' }
      'unscoped publisher' { $global:PublicationFixture.Roles.value[1].properties.scope = $storageId }
      'old release' { ($global:PublicationFixture.Job.properties.template.containers[0].env | Where-Object name -eq 'MAESTER_RUNTIME_PACKAGE_LOCK').value = 'old' }
    }
    { & $publisher @arguments } | Should -Throw $Expected
    $global:PublicationFixture.Writes.Count | Should -Be 0
  }
}
