#Requires -Version 7.6
BeforeAll {
    $path = Join-Path $PSScriptRoot '../scripts/Deploy-FunctionCode.ps1'
    $source = Get-Content -LiteralPath $path -Raw
    $begin = $source.IndexOf('[System.IO.Compression.ZipFile]::CreateFromDirectory($stagingPath, $zipPath)')
    $end = $source.IndexOf('$zipSizeKB =', $begin)
    $package = [scriptblock]::Create($source.Substring($begin, $end - $begin))
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
    $normalizer = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Set-FunctionFlexArchivePermissions'
    }, $false)
    if ($normalizer) { . ([scriptblock]::Create($normalizer.Extent.Text)) }
}

Describe 'Flex Function ZIP permissions' {
    It 'makes archive contents readable without widening the staged files' -Skip:$IsWindows {
        $stagingPath = Join-Path $TestDrive 'staging'
        $zipPath = Join-Path $TestDrive 'fixture.zip'
        $null = New-Item -ItemType Directory -Path $stagingPath, (Join-Path $stagingPath 'empty')
        $sourceMode = [IO.UnixFileMode]'UserRead,UserWrite'
        $ownerExecutable = $sourceMode -bor [IO.UnixFileMode]::UserExecute
        $hostPath = Join-Path $stagingPath 'host.json'
        $binary = Join-Path $stagingPath 'worker'
        [IO.File]::WriteAllText($hostPath, '{"version":"2.0"}')
        [IO.File]::WriteAllText($binary, 'fixture executable')
        [IO.File]::SetUnixFileMode($hostPath, $sourceMode)
        [IO.File]::SetUnixFileMode($binary, $ownerExecutable)
        [IO.File]::SetUnixFileMode((Join-Path $stagingPath 'empty'), $ownerExecutable)
        $Plan = 'FC1'
        . $package
        $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
        try {
            $hostEntry = $archive.GetEntry('host.json')
            (($hostEntry.ExternalAttributes -shr 16) -band 0x1ff) | Should -Be 0x1a4
            (($archive.GetEntry('worker').ExternalAttributes -shr 16) -band 0x1ff) | Should -Be 0x1ed
            (($archive.GetEntry('empty/').ExternalAttributes -shr 16) -band 0x1ff) | Should -Be 0x1ed
            $reader = [IO.StreamReader]::new($hostEntry.Open())
            try { $reader.ReadToEnd() | Should -BeExactly '{"version":"2.0"}' }
            finally { $reader.Dispose() }
        }
        finally { $archive.Dispose() }
        [IO.File]::GetUnixFileMode($hostPath) | Should -Be $sourceMode
        [IO.File]::GetUnixFileMode($binary) | Should -Be $ownerExecutable
    }
}
