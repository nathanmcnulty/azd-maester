#Requires -Version 7.6
Describe 'Permission manifest evidence' {
  It 'matches the SHA-256 of each referenced source file' {
    $repositoryRoot = Split-Path $PSScriptRoot -Parent
    $manifestPath = Join-Path $repositoryRoot 'azd-permissions.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $evidence = @($manifest.requirements | ForEach-Object { $_.evidence })
    $evidence.Count | Should -BeGreaterThan 0

    foreach ($source in $evidence) {
      $sourcePath = Join-Path $repositoryRoot $source.path
      $digest = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
      $digest | Should -BeExactly $source.sha256 -Because $source.path
    }
  }
}
