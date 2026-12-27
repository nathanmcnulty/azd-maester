Describe 'Maester catalog entry point' {
    It 'blocks root deployment and directs new users to every standalone host' {
        $guard = Join-Path $PSScriptRoot '../scripts/Run-AzdRootGuard.ps1'
        $output = try {
            & $guard 6>&1
        } catch {
            $_.Exception.Message
        }

        $guidance = $output -join "`n"
        $guidance | Should -Match 'catalog root cannot provision resources'
        foreach ($hostName in 'azureautomation', 'containerappjob', 'functionapp', 'azuredevops') {
            $guidance | Should -Match "azd init -t nathanmcnulty/azd-maester-$hostName"
        }
        $guidance | Should -Not -Match '\bcd (automation-account|container-app-job|function-app|azure-devops)\b'
    }
}
