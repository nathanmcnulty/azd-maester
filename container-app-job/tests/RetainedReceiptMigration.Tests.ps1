Describe 'Retained Container infrastructure receipt migration' {
  BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../scripts/Maester-ReceiptMigration.psm1') -Force
    $oldRoot = Join-Path $TestDrive 'old'
    $newRoot = Join-Path $TestDrive 'new'
    foreach ($root in $oldRoot,$newRoot) { $null = New-Item -ItemType Directory (Join-Path $root 'infra') -Force }
    'legacy-files-template' | Set-Content (Join-Path $oldRoot 'infra/main.bicep')
    'keyless-runtime-template' | Set-Content (Join-Path $newRoot 'infra/main.bicep')
    $oldHash = & (Get-Module Maester-ReceiptMigration) { param($root) Get-MaesterInfrastructureSourceHash $root } $oldRoot
    $newHash = & (Get-Module Maester-ReceiptMigration) { param($root) Get-MaesterInfrastructureSourceHash $root } $newRoot
    $groupId = '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-maester'
    $storage = "$groupId/providers/Microsoft.Storage/storageAccounts/teststorage"
    $fileShare = "$storage/fileServices/default/shares/scripts"
    $lockId = "$storage/providers/Microsoft.Authorization/locks/lock-cannot-delete"
  }
  BeforeEach {
    $predecessor = Join-Path $TestDrive (([guid]::NewGuid().ToString())+'.json')
    $successor = Join-Path $TestDrive (([guid]::NewGuid().ToString())+'.candidate.json')
    $binding = @{environmentName='test';solutionName='container-app-job';tenantId='22222222-2222-4222-8222-222222222222';subscriptionId='11111111-1111-4111-8111-111111111111';resourceGroupId=$groupId}
    $receipt = [ordered]@{
      schemaVersion=1; binding=$binding.Clone(); state='Ready'; ownershipId='33333333-3333-4333-8333-333333333333'
      sourceHash=$oldHash; preexistenceStatus=404; createStatus=201; createdAt='2026-01-01T00:00:00.0000000+00:00'
      resourceIds=@($storage,$fileShare,$lockId); lockIds=@($lockId); lockStates=@{$lockId='Present'}; externalSetupStarted=$true
    }
    $receipt | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $predecessor
    $argument = @{
      ReceiptPath=$predecessor; Binding=$binding; PreviousProjectRoot=$oldRoot;CandidateProjectRoot=$newRoot
      LiveGroup=@{id=$groupId;tags=@{'maester-ownership-id'=$receipt.ownershipId};properties=@{provisioningState='Succeeded'}}
      LiveResources=@(@{id=$storage}); LiveLocks=@(@{id=$lockId;properties=@{level='CanNotDelete'}})
    }
  }
  It 'writes a reviewed successor with only the source hash changed and preserves the exact original file' {
    $original = (Get-FileHash $predecessor).Hash
    $migration = New-MaesterRetainedReceiptMigration @argument
    Test-Path $successor | Should -BeFalse
    $null = Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash $migration.Plan.planHash -OutputPath $successor
    (Get-FileHash $predecessor).Hash | Should -BeExactly $original
    $new = Get-Content -LiteralPath $successor -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    $new.sourceHash | Should -BeExactly $newHash
    $new.resourceIds | Should -Be $receipt.resourceIds
    $new.lockStates[$lockId] | Should -BeExactly 'Present'
    $new.ownershipId | Should -BeExactly $receipt.ownershipId
    $new.externalSetupStarted | Should -BeTrue
    { Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash $migration.Plan.planHash -OutputPath $successor } | Should -Throw
  }

  It 'rejects changed predecessor bytes, mismatched approval, and tampered successor data' {
    $migration = New-MaesterRetainedReceiptMigration @argument
    { Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash ('a'*64) -OutputPath $successor } | Should -Throw '*approved plan*'
    $migration.Successor.resourceIds = @($storage,$lockId)
    { Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash $migration.Plan.planHash -OutputPath $successor } | Should -Throw '*only the reviewed source hash*'
    Add-Content -LiteralPath $predecessor -Value ''
    { Write-MaesterRetainedReceiptSuccessor -Migration $migration -ApprovedPlanHash $migration.Plan.planHash -OutputPath $successor } | Should -Throw '*approved plan*'
    Test-Path $successor | Should -BeFalse
  }

  It 'refuses an extant resource unseen by predecessor ownership, including a new runtime container' {
    $argument.LiveResources += @{id="$storage/blobServices/default/containers/runtime"}
    { New-MaesterRetainedReceiptMigration @argument } | Should -Throw '*unowned or duplicate*'
  }

  It 'rejects recreated groups, omitted owned locks and a mismatched source' {
    $argument.LiveGroup.tags.'maester-ownership-id' = '99999999-9999-4999-8999-999999999999'
    { New-MaesterRetainedReceiptMigration @argument } | Should -Throw '*ownership marker*'
    $argument.LiveGroup.tags.'maester-ownership-id' = $receipt.ownershipId
    $argument.LiveLocks = @()
    { New-MaesterRetainedReceiptMigration @argument } | Should -Throw '*Unreconciled lock history*'
    $argument.PreviousProjectRoot = $newRoot
    { New-MaesterRetainedReceiptMigration @argument } | Should -Throw '*exact predecessor*'
  }

  It 'rejects duplicate JSON keys instead of choosing whichever value appeared last' {
    $raw = Get-Content -LiteralPath $predecessor -Raw
    $raw.Replace('"schemaVersion": 1','"schemaVersion": 1,"SchemaVersion": 1') | Set-Content -LiteralPath $predecessor
    { New-MaesterRetainedReceiptMigration @argument } | Should -Throw '*duplicate JSON keys*'
  }
}
