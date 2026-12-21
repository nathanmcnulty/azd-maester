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
    It 'sets the expected <Plan> ZIP modes and preserves staged files' -Skip:$IsWindows -ForEach @(
        @{ Plan='FC1'; FileMode=0x1a4; ExecutableMode=0x1ed }
        @{ Plan='B1'; FileMode=0x180; ExecutableMode=0x1c0 }
    ) {
        $stagingPath = Join-Path $TestDrive $Plan
        $zipPath = Join-Path $TestDrive "$Plan.zip"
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
        [IO.File]::SetUnixFileMode($stagingPath, $ownerExecutable)
        . $package
        $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
        try {
            $hostEntry = $archive.GetEntry('host.json')
            (($hostEntry.ExternalAttributes -shr 16) -band 0x1ff) | Should -Be $FileMode
            (($archive.GetEntry('worker').ExternalAttributes -shr 16) -band 0x1ff) | Should -Be $ExecutableMode
            (($archive.GetEntry('empty/').ExternalAttributes -shr 16) -band 0x1ff) | Should -Be 0x1ed
            $reader = [IO.StreamReader]::new($hostEntry.Open())
            try { $reader.ReadToEnd() | Should -BeExactly '{"version":"2.0"}' }
            finally { $reader.Dispose() }
            $reader = [IO.StreamReader]::new($archive.GetEntry('worker').Open())
            try { $reader.ReadToEnd() | Should -BeExactly 'fixture executable' }
            finally { $reader.Dispose() }
        }
        finally { $archive.Dispose() }
        [IO.File]::GetUnixFileMode($hostPath) | Should -Be $sourceMode
        [IO.File]::GetUnixFileMode($binary) | Should -Be $ownerExecutable
        [IO.File]::GetUnixFileMode($stagingPath) | Should -Be $ownerExecutable
        [IO.File]::GetUnixFileMode((Join-Path $stagingPath 'empty')) | Should -Be $ownerExecutable
    }
}
