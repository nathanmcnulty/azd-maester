#Requires -Version 7.6
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $lock = Get-Content (Join-Path $root 'runtime-packages.lock.json') -Raw | ConvertFrom-Json
    $runner = Get-Content (Join-Path $root 'src/MaesterTimerTrigger/Invoke-MaesterRun.ps1') -Raw
}

Describe 'Validation receipt with worker-supplied invocation identity' {
    BeforeAll {
        $fixture = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'worker-identity')).FullName
        foreach ($trigger in 'MaesterTimerTrigger', 'MaesterValidationTrigger') {
            Copy-Item -LiteralPath (Join-Path $root "src/$trigger") -Destination (Join-Path $fixture $trigger) -Recurse
        }
        $entrypoint = Join-Path $fixture 'MaesterValidationTrigger/run.ps1'
    }

    It 'uses the actual worker invocation ID in a Failed receipt for <Transport>' -ForEach @(
        @{ Transport = 'manual invocation without sys metadata'; IncludeSys = $false }
        @{ Transport = 'queue invocation with a distinct sys random GUID'; IncludeSys = $true }
    ) {
        $requestId = [guid]::NewGuid().ToString('D')
        $invocationId = [guid]::NewGuid().ToString('D')
        $metadata = @{ FunctionName = 'MaesterValidationTrigger'; InvocationId = $invocationId }
        if ($IncludeSys) {
            $metadata.sys = @{ MethodName = 'MaesterValidationTrigger'; RandGuid = [guid]::NewGuid().ToString('D') }
        }
        $capturedReceiptPath = Join-Path $TestDrive "$requestId.json"
        function Get-AzAccessToken {
            param([string]$ResourceUrl, [switch]$AsSecureString)
            if ($ResourceUrl -cne 'https://storage.azure.com/' -or -not $AsSecureString) { throw 'Unexpected fixture token request.' }
            @{ Token = ConvertTo-SecureString 'offline' -AsPlainText -Force }
        }
        function Invoke-RestMethod {
            [CmdletBinding()]
            param([string]$Method, [uri]$Uri, $Headers, [string]$InFile, [string]$ContentType)
            if ($Method -cne 'Put' -or $Uri.AbsoluteUri -cne "https://offlinefixture.blob.core.windows.net/validation/$requestId.json" -or
                $Headers.Authorization -cne 'Bearer offline' -or $ContentType -cne 'application/json') {
                throw 'Unexpected fixture network request.'
            }
            Copy-Item -LiteralPath $InFile -Destination $capturedReceiptPath
        }
        $originalStorage = $env:STORAGE_ACCOUNT_NAME
        $importEvents = [Collections.Generic.List[string]]::new()
        try {
            $env:STORAGE_ACCOUNT_NAME = 'offlinefixture'
            {
                & $entrypoint $requestId $metadata 6>&1 | ForEach-Object {
                    if ($_ -is [Management.Automation.InformationRecord] -and $_.MessageData -clike 'MaesterImport *') {
                        $importEvents.Add([string]$_.MessageData)
                    }
                }
            } | Should -Throw '*Required locked module*'
        }
        finally { $env:STORAGE_ACCOUNT_NAME = $originalStorage }
        $importEvents.Count | Should -Be 2
        $importEvents[0] | Should -BeExactly 'MaesterImport module=Az.Accounts version=5.5.3 stage=Started'
        $importEvents[1] | Should -Match '^MaesterImport module=Az\.Accounts version=5\.5\.3 stage=Failed elapsedMs=\d+$'
        $receipt = Get-Content -LiteralPath $capturedReceiptPath -Raw | ConvertFrom-Json
        $receipt.validationId | Should -BeExactly $requestId
        $receipt.invocationId | Should -BeExactly $invocationId
        $receipt.status | Should -BeExactly 'Failed'
    }

    It 'rejects <Case> before the assessment runner imports dependencies' -ForEach @(
        @{ Case = 'missing worker metadata'; Metadata = $null }
        @{ Case = 'sys-only metadata'; Metadata = @{ sys = @{ MethodName = 'MaesterValidationTrigger'; RandGuid = '11111111-1111-4111-8111-111111111111' } } }
        @{ Case = 'the scheduled function name'; Metadata = @{ FunctionName = 'MaesterTimerTrigger'; InvocationId = '11111111-1111-4111-8111-111111111111' } }
        @{ Case = 'an array invocation ID'; Metadata = @{ FunctionName = 'MaesterValidationTrigger'; InvocationId = @('11111111-1111-4111-8111-111111111111') } }
        @{ Case = 'an empty invocation ID'; Metadata = @{ FunctionName = 'MaesterValidationTrigger'; InvocationId = '00000000-0000-0000-0000-000000000000' } }
    ) {
        { & $entrypoint ([guid]::NewGuid().ToString('D')) $Metadata } | Should -Throw '*Validation invocation metadata is missing or invalid*'
    }
}
Describe 'Retained Function 2.3 runtime integration' {
    It 'loads the locked Graph and Pester dependencies before Maester can resolve them' {
        $graph = $runner.IndexOf("Import-LockedModule -Name 'Microsoft.Graph.Authentication' -Version '2.41.0'")
        $pester = $runner.IndexOf("Import-LockedModule -Name 'Pester' -Version '6.2.0'")
        $maester = $runner.IndexOf("Import-LockedModule -Name 'Maester' -Version '2.3.0'")
        $graph | Should -BeGreaterThan 0
        $pester | Should -BeGreaterThan 0
        $graph | Should -BeLessThan $maester
        $pester | Should -BeLessThan $maester
    }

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
