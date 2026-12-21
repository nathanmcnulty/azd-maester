#Requires -Version 7.6
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $lock = Get-Content (Join-Path $root 'runtime-packages.lock.json') -Raw | ConvertFrom-Json
    $runner = Get-Content (Join-Path $root 'src/MaesterTimerTrigger/Invoke-MaesterRun.ps1') -Raw
}
Describe 'Retained Function 2.3 runtime integration' {
    It 'pins exactly the reviewed Maester package and hash' {
        $entries = @($lock.packages | Where-Object name -eq 'Maester')
        $entries.Count | Should -Be 1
        $entries[0].version | Should -BeExactly '2.3.0'
        $entries[0].sha256 | Should -BeExactly '95F720822D04271F5E15F4665BC017111DC72E17B97E5D0525CB4EC2FF5BD0B0'
        $runner | Should -Match "Import-LockedModule -Name 'Maester' -Version '2\.3\.0'"
        $runner | Should -Not -Match "'2\.2\.0'"
    }
    It 'ships the evidence gate in the existing recursively staged Function source tree' {
        Test-Path (Join-Path $root 'src/Maester.AssessmentEvidence.psm1') -PathType Leaf | Should -BeTrue
        $deploy = Get-Content (Join-Path $root 'scripts/Deploy-FunctionCode.ps1') -Raw
        $deploy | Should -Match 'Copy-Item -Path \$srcPath -Destination \$stagingPath -Recurse -Force'
        $runner | Should -Match "Import-Module .*'Maester.AssessmentEvidence.psm1'"
    }
    It 'exposes only worker-bound parameters for <trigger>' -TestCases @(
        @{ trigger = 'MaesterTimerTrigger' }
        @{ trigger = 'MaesterValidationTrigger' }
    ) {
        param($trigger)
        $directory = Join-Path $root "src/$trigger"
        $binding = Get-Content (Join-Path $directory 'function.json') -Raw | ConvertFrom-Json
        $tokens = $null
        $parseErrors = $null
        $entrypoint = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $directory 'run.ps1'), [ref]$tokens, [ref]$parseErrors
        )
        $parseErrors.Count | Should -Be 0
        $expected = @($binding.bindings | Where-Object direction -eq 'in' | ForEach-Object name) + 'TriggerMetadata'
        $entrypoint.ParamBlock.Parameters.Name.VariablePath.UserPath | Should -BeExactly $expected
    }

    It 'passes a validation ID only through the dedicated validation trigger' {
        $fixture = Join-Path $TestDrive 'src'
        $timer = New-Item -ItemType Directory -Path (Join-Path $fixture 'MaesterTimerTrigger') -Force
        $validation = New-Item -ItemType Directory -Path (Join-Path $fixture 'MaesterValidationTrigger')
        Copy-Item (Join-Path $root 'src/MaesterTimerTrigger/run.ps1') $timer.FullName
        Copy-Item (Join-Path $root 'src/MaesterValidationTrigger/run.ps1') $validation.FullName
        @'
param($Timer, $TriggerMetadata, [string]$ValidationId)
[pscustomobject]@{ IsPastDue = $Timer.IsPastDue; Metadata = $TriggerMetadata; Id = $ValidationId }
'@ | Set-Content (Join-Path $timer.FullName 'Invoke-MaesterRun.ps1')
        $timerResult = & (Join-Path $timer.FullName 'run.ps1') @{ IsPastDue = $true } 'timer-metadata'
        $timerResult.IsPastDue | Should -BeTrue
        $timerResult.Id | Should -BeNullOrEmpty
        $timerResult.Metadata | Should -BeExactly 'timer-metadata'
        $validationScript = Join-Path $validation.FullName 'run.ps1'
        $id = [guid]::NewGuid()
        $result = & $validationScript $id.ToString('B') 'validation-metadata'
        $result.Id | Should -BeExactly $id.ToString('D')
        $result.IsPastDue | Should -BeFalse
        $result.Metadata | Should -BeExactly 'validation-metadata'
        { & $validationScript 'invalid' $null } | Should -Throw '*requires a nonempty GUID*'
    }

    It 'distinguishes decoded queue input, invalid input, and runner failure without logging payload or metadata' {
        $timer = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'diagnostics/MaesterTimerTrigger') -Force
        $validation = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'diagnostics/MaesterValidationTrigger')
        Copy-Item (Join-Path $root 'src/MaesterValidationTrigger/run.ps1') $validation.FullName
        @'
param($Timer, $TriggerMetadata, [string]$ValidationId)
if ($TriggerMetadata.Fail) { throw 'Fixture runner rejected metadata.' }
[pscustomobject]@{ Id = $ValidationId; Metadata = $TriggerMetadata }
'@ | Set-Content (Join-Path $timer.FullName 'Invoke-MaesterRun.ps1')

        $entrypoint = Join-Path $validation.FullName 'run.ps1'
        $id = [guid]::NewGuid().ToString('D')
        $metadata = @{ Sentinel = 'metadata stays private' }
        $wireMessage = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($id))
        $workerInput = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($wireMessage))
        $output = @(& $entrypoint $workerInput $metadata 6>&1)
        $events = @($output | Where-Object { $_ -is [Management.Automation.InformationRecord] })
        ($events.MessageData -join ',') | Should -BeExactly 'MaesterValidation stage=Bound,MaesterValidation stage=RunnerDispatch,MaesterValidation stage=RunnerReturned'
        $result = @($output | Where-Object { $_ -isnot [Management.Automation.InformationRecord] })
        $result.Count | Should -Be 1
        $result[0].Id | Should -BeExactly $id
        $result[0].Metadata.Sentinel | Should -BeExactly $metadata.Sentinel

        $events = [Collections.Generic.List[string]]::new()
        {
            & $entrypoint $wireMessage $metadata 6>&1 | ForEach-Object { $events.Add([string]$_.MessageData) }
        } | Should -Throw '*requires a nonempty GUID*'
        ($events -join ',') | Should -BeExactly 'MaesterValidation stage=Bound,MaesterValidation stage=InvalidRequest'

        $events.Clear()
        {
            & $entrypoint $id @{ Fail = $true; Sentinel = $metadata.Sentinel } 6>&1 |
                ForEach-Object { $events.Add([string]$_.MessageData) }
        } | Should -Throw '*Fixture runner rejected metadata*'
        ($events -join ',') | Should -BeExactly 'MaesterValidation stage=Bound,MaesterValidation stage=RunnerDispatch,MaesterValidation stage=RunnerFailed'
    }

    It 'keeps validation request binding while requiring assessment evidence before publication' {
        $validation = Get-Content (Join-Path $root 'src/MaesterValidationTrigger/run.ps1') -Raw
        $validation | Should -Match 'ValidationId'
        $runner | Should -Match 'ValidationId'
        $runner.IndexOf('$assessmentEvidence = Get-MaesterAssessmentEvidence') | Should -BeGreaterThan 0
        $runner.IndexOf('$assessmentEvidence = Get-MaesterAssessmentEvidence') | Should -BeLessThan $runner.IndexOf('# Publish to web app')
    }
    It 'keeps report PUT timestamps independently of the Maester result gate' {
        $runner | Should -Match "'x-ms-date'\s*=\s*\[datetime\]::UtcNow.ToString\('R'"
    }
}
