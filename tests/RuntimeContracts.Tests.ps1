BeforeAll {
  $repoRoot = Split-Path $PSScriptRoot -Parent
  $contracts = Get-Content -LiteralPath (Join-Path $repoRoot 'runtime-contracts.lock.json') -Raw | ConvertFrom-Json
}

Describe 'Independent legacy runtime contracts' {
  It 'records a reviewed source revision and every deployable variant' {
    $contracts.schemaVersion | Should -Be 1
    @($contracts.files.path | ForEach-Object { ($_ -split '/')[0] } | Sort-Object -Unique) |
      Should -Be @('automation-account', 'azure-devops', 'container-app-job', 'function-app')
    foreach ($file in $contracts.files) {
      $file.sourceCommit | Should -Match '^[a-f0-9]{40}$'
      $file.sourceSha256 | Should -Match '^[A-F0-9]{64}$'
      if (-not $file.sourceMatch) { $file.legacyReason | Should -Not -BeNullOrEmpty }
    }
    @($contracts.localFiles.path | ForEach-Object { ($_ -split '/')[0] } | Sort-Object -Unique) |
      Should -Be @('automation-account', 'azure-devops', 'container-app-job', 'function-app')
    foreach ($file in $contracts.localFiles) {
      $file.sha256 | Should -Match '^[A-F0-9]{64}$'
      $file.reason | Should -Not -BeNullOrEmpty
    }
  }

  It 'detects a source contract drift in any nested solution' {
    foreach ($file in $contracts.files) {
      $path = Join-Path $repoRoot $file.path
      Test-Path -LiteralPath $path -PathType Leaf | Should -BeTrue
      $content = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
      $normalized = $content.Replace("`r`n", "`n").Replace("`r", "`n")
      $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($normalized)))
      $hash | Should -Be $file.sha256 -Because $file.path
      if ($file.sourceMatch) { $file.sha256 | Should -Be $file.sourceSha256 -Because $file.path }
    }
    foreach ($file in $contracts.localFiles) {
      $path = Join-Path $repoRoot $file.path
      Test-Path -LiteralPath $path -PathType Leaf | Should -BeTrue
      $content = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
      $normalized = $content.Replace("`r`n", "`n").Replace("`r", "`n")
      $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($normalized)))
      $hash | Should -Be $file.sha256 -Because $file.path
    }
  }
}

Describe 'Retained shared setup components' {
  It 'matches the four host pins and verifies every copied file' {
    $sharedRoot = Join-Path $repoRoot 'shared'
    $shared = Get-Content -LiteralPath (Join-Path $sharedRoot 'azd-components.lock.json') -Raw | ConvertFrom-Json
    $shared.manifestVersion | Should -BeExactly '1.0'
    $shared.components.id | Sort-Object | Should -Be @('graph-delegated-authentication', 'maester-azd-hooks')
    $mapped = foreach ($component in $shared.components) {
      $copy = $component | ConvertTo-Json -Depth 10 | ConvertFrom-Json
      $hostPrefix = if ($copy.id -eq 'maester-azd-hooks') { 'scripts/vendor/Azd.MaesterHooks/' } else { 'scripts/vendor/Azd.GraphAuthentication/' }
      $sharedPrefix = if ($copy.id -eq 'maester-azd-hooks') { 'scripts/' } else { 'Azd.GraphAuthentication/' }
      foreach ($file in $copy.files) {
        $file.target | Should -BeLike "$sharedPrefix*"
        $file.target.Substring($sharedPrefix.Length) | Should -Match '^[A-Za-z0-9.-]+$'
        $path = Join-Path $sharedRoot $file.target
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() |
          Should -BeExactly $file.sha256 -Because $file.target
        $file.target = $hostPrefix + [IO.Path]::GetFileName($file.target)
      }
      $copy | ConvertTo-Json -Depth 10 -Compress
    }
    foreach ($variant in @('automation-account', 'azure-devops', 'container-app-job', 'function-app')) {
      $hostLock = Get-Content -LiteralPath (Join-Path $repoRoot "$variant/azd-components.lock.json") -Raw | ConvertFrom-Json
      $hostPins = @($hostLock.components | Where-Object id -in $shared.components.id | ForEach-Object { $_ | ConvertTo-Json -Depth 10 -Compress })
      $hostPins | Should -Be $mapped -Because $variant
    }
  }
}

Describe 'Retained locked read helper parity' {
  It 'keeps the four deployment copies of the discovery and assessment read checks identical' {
    $paths = @(
      'automation-account/scripts/Invoke-MaesterAutomationRunbook.ps1'
      'azure-devops/scripts/Maester.AssessmentEvidence.psm1'
      'container-app-job/scripts/Maester.AssessmentEvidence.psm1'
      'function-app/src/Maester.AssessmentEvidence.psm1'
    )
    foreach ($name in 'Select-MaesterAssessmentInvocationOutput','Assert-Maester230EntitlementReads','Repair-Maester230MdiDiscovery','New-Maester230AssessmentSuite') {
      $reference = $null
      foreach ($path in $paths) {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot $path), [ref]$null, [ref]$null)
        $helper = $ast.Find({ param($node)
          $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
        }, $true)
        $helper | Should -Not -BeNullOrEmpty -Because $path
        if ($null -eq $reference) { $reference = $helper.Extent.Text }
        else { $helper.Extent.Text | Should -BeExactly $reference -Because $path }
      }
    }
  }
}
