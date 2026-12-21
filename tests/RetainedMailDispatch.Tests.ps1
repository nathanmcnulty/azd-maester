#Requires -Version 7.6
Describe 'Retained mail dispatch on <Lane>/<Trigger>' -ForEach @(
    @{Lane='automation-account'; Trigger='job'; Runner='automation-account/scripts/Invoke-MaesterAutomationRunbook.ps1'}
    @{Lane='container-app-job'; Trigger='replica'; Runner='container-app-job/scripts/Invoke-MaesterContainerJob.ps1'}
    @{Lane='function-app'; Trigger='timer'; Runner='function-app/src/MaesterTimerTrigger/Invoke-MaesterRun.ps1'}
    @{Lane='function-app'; Trigger='validation'; Runner='function-app/src/MaesterTimerTrigger/Invoke-MaesterRun.ps1'}
    @{Lane='azure-devops'; Trigger='build'; Runner='azure-devops/scripts/Invoke-MaesterAzureDevOpsRun.ps1'}
) {
    BeforeAll {
        $runnerPath = Join-Path (Split-Path $PSScriptRoot -Parent) $Runner
        $worker = Join-Path $PSScriptRoot 'fixtures/RetainedMailWorker.ps1'
        function Invoke-Worker {
            param([string]$Backend,[string]$Mode,[int]$Execution=1)
            $output = & pwsh -NoLogo -NoProfile -File $worker -Path $runnerPath -Lane $Lane -Trigger $Trigger `
              -Backend $Backend -Mode $Mode -Execution $Execution 2>&1
            $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
            @($output | Where-Object { $_ -like 'MAIL_STATE=*' }).Count | Should -Be 1
            $output | Where-Object { $_ -like 'MAIL_STATE=*' }
        }
    }

    It 'claims and dispatches only after the production assessment gate' {
        $source = Get-Content $runnerPath -Raw
        $source | Should -Not -Match '\$maesterInvokeParameters\s*\[\s*.(MailRecipient|MailUserId|MailTestResultsUri)'
        $gate = $source.IndexOf('$assessmentEvidence = Get-MaesterAssessmentEvidence')
        $dispatch = $source.LastIndexOf('= Invoke-MaesterMailOnce')
        $gate | Should -BeGreaterThan 0
        $dispatch | Should -BeGreaterThan $gate
    }

    It 'suppresses a fresh worker after lost send response and admits the next execution' {
        $backend = (New-Item -ItemType Directory (Join-Path $TestDrive 'replay')).FullName
        Invoke-Worker $backend LostSendReply | Should -BeExactly 'MAIL_STATE=DispatchUncertain'
        Invoke-Worker $backend Healthy | Should -BeExactly 'MAIL_STATE=AlreadyClaimed'
        Invoke-Worker $backend Healthy 2 | Should -BeExactly 'MAIL_STATE=UpstreamUnverified'
        @(Get-Content (Join-Path $backend 'dispatches.log')) | Should -Be @('1','2')
        @(Get-ChildItem $backend -Filter '*.json').Count | Should -Be 2
    }

    It 'fails closed after an ambiguous claim or denied request and never dispatches' {
        $backend = (New-Item -ItemType Directory (Join-Path $TestDrive 'denied')).FullName
        Invoke-Worker $backend LostClaimReply | Should -BeExactly 'MAIL_STATE=ClaimUnverified'
        Invoke-Worker $backend Healthy | Should -BeExactly 'MAIL_STATE=AlreadyClaimed'
        Invoke-Worker $backend Denied 2 | Should -BeExactly 'MAIL_STATE=ClaimUnverified'
        Test-Path (Join-Path $backend 'dispatches.log') | Should -BeFalse
        @(Get-Content (Join-Path $backend 'claims.log')).Count | Should -Be 3
    }

    It 'captures an emitted send error without retrying and preserves no-mail behavior' {
        $backend = (New-Item -ItemType Directory (Join-Path $TestDrive 'no-mail')).FullName
        Invoke-Worker $backend Disabled | Should -BeExactly 'MAIL_STATE=Disabled'
        Invoke-Worker $backend NoExecutionIdentity | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        @(Get-ChildItem $backend).Count | Should -Be 0
        Invoke-Worker $backend EmittedSendError | Should -BeExactly 'MAIL_STATE=DispatchUncertain'
        @(Get-Content (Join-Path $backend 'dispatches.log')).Count | Should -Be 1
        @(Get-Content (Join-Path $backend 'claims.log')).Count | Should -Be 1
    }
}
