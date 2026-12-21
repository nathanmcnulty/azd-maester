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
        Invoke-Worker $backend BlobExists | Should -BeExactly 'MAIL_STATE=AlreadyClaimed'
        Invoke-Worker $backend OtherConflict | Should -BeExactly 'MAIL_STATE=ClaimUnverified'
        Invoke-Worker $backend WrongStatus | Should -BeExactly 'MAIL_STATE=ClaimUnverified'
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

    It 'withholds mail on unsafe inputs and never retries a rejected send' {
        $backend = (New-Item -ItemType Directory (Join-Path $TestDrive 'no-mail')).FullName
        Invoke-Worker $backend Disabled | Should -BeExactly 'MAIL_STATE=Disabled'
        Invoke-Worker $backend NoExecutionIdentity | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        Invoke-Worker $backend ArchiveClaimContainer | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        Invoke-Worker $backend PublicClaimContainer | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        Invoke-Worker $backend NonGlobalGraph | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        Invoke-Worker $backend EmittedRenderError | Should -BeExactly 'MAIL_STATE=DispatchBlocked'
        @(Get-ChildItem $backend).Count | Should -Be 0
        Invoke-Worker $backend RejectedSend | Should -BeExactly 'MAIL_STATE=DispatchUncertain'
        @(Get-Content (Join-Path $backend 'dispatches.log')).Count | Should -Be 1
        @(Get-Content (Join-Path $backend 'claims.log')).Count | Should -Be 1
    }
}

Describe 'Isolated catalog Graph mail worker' {
    BeforeAll {
        $sources = @(
            'automation-account/scripts/Invoke-MaesterAutomationRunbook.ps1'
            'container-app-job/scripts/Invoke-MaesterContainerJob.ps1'
            'function-app/src/MaesterTimerTrigger/Invoke-MaesterRun.ps1'
            'azure-devops/scripts/Invoke-MaesterAzureDevOpsRun.ps1'
        )
        $repo = Split-Path $PSScriptRoot -Parent
        $reference = $null
        foreach ($source in $sources) {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $source), [ref]$null, [ref]$null)
            $functions = $ast.FindAll({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                    $node.Name -cin @('Get-MaesterMailChildScript','Invoke-MaesterMailChild','Invoke-MaesterMailOnce')
            }, $false).Extent.Text -join "`n"
            if ($null -eq $reference) { $reference = $functions }
            else { $functions | Should -BeExactly $reference }
        }
        . ([scriptblock]::Create($reference))
        $childScript = (Get-MaesterMailChildScript).ToString()
        function Get-MaesterMailChildScript {
            $transport = @'
function Invoke-WebRequest {
    [CmdletBinding()]
    param($Uri,$Method,$Authentication,$Token,$Body,$ContentType,[switch]$SkipHttpErrorCheck,$MaximumRedirection,
        $MaximumRetryCount,$HttpVersion,[switch]$DisableKeepAlive,$ConnectionTimeoutSeconds,$OperationTimeoutSeconds)
    $message = $Body | ConvertFrom-Json
    if ($Method -cne 'Post' -or $Uri -cne 'https://graph.microsoft.com/v1.0/users/sender%2Btest%40example.invalid/sendMail' -or
        $Authentication -cne 'Bearer' -or $Token -isnot [securestring] -or $ContentType -cne 'application/json; charset=utf-8' -or
        $MaximumRedirection -ne 0 -or $MaximumRetryCount -ne 0 -or $HttpVersion -ne 1.1 -or -not $DisableKeepAlive -or
        $message.message.subject -cne 'Maester Test Results' -or $message.saveToSentItems -isnot [bool] -or $message.saveToSentItems) {
        throw 'Unexpected child transport.'
    }
    [IO.File]::AppendAllText($env:MAESTER_MAIL_CHILD_TEST_LOG, "post`n")
    switch ($env:MAESTER_MAIL_CHILD_TEST_MODE) {
        'lost' { throw [TimeoutException]::new('Mock Graph accepted the request but dropped the reply.') }
        'error-record' { Write-Error 'Mock emitted send diagnostic.' -ErrorAction Continue }
        'redirect' { return @{ StatusCode = 307 } }
    }
    @{ StatusCode = 202 }
}
'@
            [scriptblock]::Create($transport + "`n" + $childScript)
        }
        $executable = (Get-Process -Id $PID).Path
        $payload = '{"message":{"subject":"Maester Test Results"},"saveToSentItems":false}'
    }

    It 'uses one fresh child invocation with no configured retries for <Mode>' -ForEach @(
        @{ Mode = 'accepted'; Success = $true }
        @{ Mode = 'lost'; Success = $false }
        @{ Mode = 'error-record'; Success = $false }
        @{ Mode = 'redirect'; Success = $false }
    ) {
        $prefix = Join-Path $TestDrive $Mode
        $env:MAESTER_MAIL_CHILD_TEST_LOG = $prefix
        $env:MAESTER_MAIL_CHILD_TEST_MODE = $Mode
        try {
            $dispatch = { Invoke-MaesterMailChild -Executable $executable -UserId 'sender+test@example.invalid' -Token 'fixture-token' -Body $payload }
            if ($Success) { $dispatch | Should -Not -Throw }
            else { $dispatch | Should -Throw '*mail.workerResponseUnverified*' }
            (Get-Content -LiteralPath $prefix -Raw).Trim() | Should -BeExactly 'post'
        }
        finally {
            Remove-Item Env:MAESTER_MAIL_CHILD_TEST_LOG,Env:MAESTER_MAIL_CHILD_TEST_MODE -ErrorAction SilentlyContinue
        }
    }
}
