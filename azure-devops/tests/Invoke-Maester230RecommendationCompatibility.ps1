#Requires -Version 7.6
# Run one case per fresh, network-isolated pwsh process. See docs/runtime-package-pins.md.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][ValidateSet('Resolved','Denied','Unconfigured','LateDenied','OtherFinding')][string]$Case,
    [switch]$EnableApprovedDrift
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$scripts = Join-Path $root 'scripts'
$lockPath = Join-Path $root 'runtime-packages.lock.json'
$packages = (Get-Content $lockPath -Raw | ConvertFrom-Json).packages
$temp = [IO.Directory]::CreateTempSubdirectory('ado-recommendations-').FullName
$approvedDriftRun = $null
try {
    $env:PSModulePath = (Join-Path $temp 'modules') + [IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')
    $evidenceModules = [ordered]@{}
    foreach ($name in 'Pester','Microsoft.Graph.Authentication','Maester') {
        $pin = $packages | Where-Object name -CEQ $name
        $archive = Join-Path $PackageDirectory "$name.$($pin.version).nupkg"
        if ((Get-FileHash $archive).Hash -cne $pin.sha256) { throw "Package digest mismatch for $name" }
        $destination = Join-Path $temp "modules/$name/$($pin.version)"
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $destination)
        Import-Module (Join-Path $destination "$name.psd1") -Force
        $evidenceModules[$name] = (Get-Module $name).Version.ToString()
        if ($evidenceModules[$name] -cne $pin.version) { throw "Unexpected version for $name" }
    }
    $module = Get-Module Maester
    $moduleRoot = $module.ModuleBase
    . (Join-Path $PSScriptRoot 'Assert-Maester230Package.ps1')
    Assert-Maester230Package -PackagePath $archive -Module $module
    Import-Module (Join-Path $scripts 'Maester.AssessmentEvidence.psm1') -Force
    Import-Module (Join-Path $scripts 'Maester.DriftInputs.psm1') -Force
    Import-Module (Join-Path $scripts 'Maester.DriftRun.psm1') -Force
    $evidenceSource = Get-MaesterEvidenceSource -ScriptsRoot $scripts -LockPath $lockPath
    $assessmentStartedAt = [datetimeoffset]::UtcNow

    # Execute the retained caller from Pester setup through publication and receipt.
    $source = Get-Content (Join-Path $scripts 'Invoke-MaesterAzureDevOpsRun.ps1') -Raw
    $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$null)
    $compress = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Compress-FileToGzip' }, $true)
    . ([scriptblock]::Create($compress.Extent.Text))
    $start = $source.IndexOf('  $resultsXmlPath = if ($EnableApprovedDrift)')
    $end = $source.IndexOf('  $failureCount = $assessmentEvidence.Counts.FailedCount', $start)
    if ($start -lt 0 -or $end -le $start) { throw 'Retained invocation block missing' }
    $invoke = [scriptblock]::Create($source.Substring($start, $end - $start))

    $global:Replay = @{
        Case=$Case; Pages=@(); Lookups=0; Unexpected=@(); Uploads=@()
        EmergencyId='00000000-0000-4000-8000-000000000002'
        Private=Join-Path $temp 'last-good'
    }
    foreach ($cmd in 'Invoke-WebRequest','Invoke-RestMethod','Connect-MgGraph','Connect-AzAccount','Send-MtMail','Invoke-MaesterMailOnce','Publish-AzWebApp') {
        Set-Item "function:global:$cmd" { $global:Replay.Unexpected += $MyInvocation.MyCommand.Name; throw 'Unexpected transport' }
    }
    function global:Get-MgContext {
        [pscustomobject]@{Environment='Global'; AuthType='AppOnly'; TenantId='00000000-0000-0000-0000-000000000001'; Account='offline@example.invalid'}
    }
    function global:Get-MgEnvironment { param($Name) @{ GraphEndpoint='https://graph.microsoft.com' } }
    function global:Invoke-MgGraphRequest {
        [CmdletBinding()]
        param([uri]$Uri,$Method,$Headers,$OutputType,$Body,$StatusCodeVariable,[switch]$SkipHttpErrorCheck)
        $audit = $global:Replay
        $logo = '/v1.0/organization/00000000-0000-0000-0000-000000000001/branding/localizations/default/bannerLogo'
        if ($Uri.OriginalString -cin $logo, "https://graph.microsoft.com$logo") {
            return [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::NotFound)
        }
        if ($Uri.Authority -ceq 'graph.microsoft.com' -and $Method -ieq 'GET') {
            switch -CaseSensitive ($Uri.AbsolutePath) {
                '/v1.0/organization' { return [pscustomobject]@{value=@(@{displayName='Offline fixture'})} }
                '/beta/policies/authorizationPolicy' {
                    return [pscustomobject]@{defaultUserRolePermissions=@{allowedToCreateTenants=$false;allowedToCreateSecurityGroups=$false}}
                }
                '/beta/security/identities/healthIssues' {
                    $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
                    $response.Content = [Net.Http.StringContent]::new('{"value":[]}')
                    return $response
                }
                '/beta/directory/recommendations' {
                    if ($Uri.Query -ceq '?$skiptoken=two') {
                        $audit.Pages += 2
                        if ($audit.Case -ceq 'LateDenied') {
                            throw [Net.Http.HttpRequestException]::new('Synthetic page denial', $null, [Net.HttpStatusCode]::Forbidden)
                        }
                        return @{value=@()}
                    }
                    if ($Uri.Query -cne '?$expand=impactedResources') { break }
                    $audit.Pages += 1
                    $id = if ($audit.Case -ceq 'OtherFinding') { '00000000-0000-4000-8000-000000000003' } else { $audit.EmergencyId }
                    $item = @{
                        id='fixture_signinRiskPolicy'; displayName='Synthetic risk policy'; recommendationType='signinRiskPolicy'
                        status='active'; priority='low'; insights='Synthetic detail'; benefits='Synthetic policy'; actionSteps=@()
                        impactedResources=@(@{subjectId=$id; status='active'; displayName='Offline user'})
                    }
                    return @{value=@($item); '@odata.nextLink'='https://graph.microsoft.com/beta/directory/recommendations?$skiptoken=two'}
                }
                "/v1.0/users/$($audit.EmergencyId)" {
                    $audit.Lookups++
                    if ($audit.Case -ceq 'Denied') {
                        throw [Net.Http.HttpRequestException]::new('Synthetic lookup denial', $null, [Net.HttpStatusCode]::Forbidden)
                    }
                    return [pscustomobject]@{id=$audit.EmergencyId;displayName='Offline user'}
                }
                '/v1.0/subscribedSkus' {
                    return [pscustomobject]@{value=@([pscustomobject]@{capabilityStatus='Enabled'; servicePlans=@([pscustomobject]@{servicePlanId='eec0eb4f-6444-4f95-aba0-50c24d67f998'})})}
                }
            }
        }
        $audit.Unexpected += "$Method $Uri"
        throw 'Unexpected Graph request'
    }
    function global:New-AzStorageContext { param($StorageAccountName,[switch]$UseConnectedAccount) 'offline' }
    function global:Set-AzStorageBlobContent {
        [CmdletBinding()]param($File,$Container,$Blob,$Context,[switch]$Force)
        $global:Replay.Uploads += $Container
        Copy-Item $File (Join-Path $global:Replay.Private $Container) -Force
    }

    $testsRoot = Join-Path $temp 'tests'
    $bundle = Join-Path $moduleRoot 'maester-tests'
    $relative = 'Maester/Entra/Test-EntraRecommendations.Tests.ps1'
    foreach ($member in $relative,'Maester/Entra/Test-MtTenantCreationRestricted.Tests.ps1',
        'Maester/Entra/Test-MtSecurityGroupCreationRestricted.Tests.ps1','Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1',
        'Maester/Drift/MT1060Drift.tests.ps1','maester-config.json') {
        $file = Join-Path $testsRoot $member
        $null = New-Item (Split-Path $file) -ItemType Directory -Force
        Copy-Item (Join-Path $bundle $member) $file
    }
    $config = Join-Path $testsRoot 'maester-config.json'
    if ($Case -cne 'Unconfigured') {
        $settings = Get-Content $config -Raw | ConvertFrom-Json -AsHashtable
        $settings.GlobalSettings.EmergencyAccessAccounts = @(@{Id=$global:Replay.EmergencyId; Type='user'})
        $settings | ConvertTo-Json -Depth 30 | Set-Content $config
    }
    function Get-FixtureHashes($Path) {
        (Get-ChildItem $Path -Recurse -File | Sort-Object FullName | Get-FileHash).Hash -join ','
    }
    $loadedSource = Join-Path $testsRoot $relative
    if ((Get-FileHash $loadedSource).Hash -cne '5DA6A450D79A8015CDB58946233096E7E09019210C5C434C646696A92C91BEE9') {
        throw 'Unexpected MT.1024 input'
    }
    $beforeSuite = Get-FixtureHashes $testsRoot
    $outputFolder = (New-Item (Join-Path $temp 'output') -ItemType Directory).FullName
    if ($EnableApprovedDrift) {
        $inputs = (New-Item (Join-Path $temp 'inputs') -ItemType Directory).FullName
        function Write-FixtureJson($Path, $Value) {
            [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 20 -Compress), [Text.UTF8Encoding]::new($false))
        }
        $tenant = '00000000-0000-0000-0000-000000000001'; $runId = '00000000-0000-0000-0000-000000000002'
        $baseline = @{schemaVersion='1.0';tenantId=$tenant;environment='fixture';host='azuredevops';revision=('b'*40);approvalReference='offline-fixture-only';normalizationRevision='identity.v1';cases=@()}
        $current = @{schemaVersion='1.0';tenantId=$tenant;environment='fixture';host='azuredevops';runId=$runId;baselineManifestSha256=('0'*64);producerId='offline-fixture';producerRevision=('a'*40);normalizationRevision='identity.v1';capturedAt=[datetimeoffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ');cases=@()}
        $schema = @{type='object';properties=@{enabled=@{type='boolean'}};required=@('enabled');additionalProperties=$false}
        foreach ($id in @('equal','changed')) {
            $baselinePath = Join-Path $inputs "$id.baseline.json"
            $currentPath = Join-Path $inputs "$id.current.json"
            Write-FixtureJson $baselinePath @{enabled=$true}
            Write-FixtureJson $currentPath @{enabled=($id -eq 'equal')}
            $baseline.cases += @{id=$id;sha256=(Get-FileHash $baselinePath).Hash.ToLowerInvariant();length=(Get-Item $baselinePath).Length;schemaRevision='fixture.v1';schema=$schema;excludeProperties=@()}
            $current.cases += @{id=$id;sha256=(Get-FileHash $currentPath).Hash.ToLowerInvariant();length=(Get-Item $currentPath).Length}
        }
        Write-FixtureJson (Join-Path $inputs 'baseline-manifest.json') $baseline
        $baselineHash = (Get-FileHash (Join-Path $inputs 'baseline-manifest.json')).Hash.ToLowerInvariant()
        $current.baselineManifestSha256 = $baselineHash
        Write-FixtureJson (Join-Path $inputs 'current-manifest.json') $current
        $originalHashes = Get-FixtureHashes $inputs
        $approvedDriftRun = New-MaesterDriftRunRoot
        $approvedDriftReceipt = Initialize-MaesterDriftInput -InputRoot $inputs -StagingParent $approvedDriftRun.StagingParent -ExpectedBaselineManifestSha256 $baselineHash -TenantId $tenant -Environment fixture -RunId $runId -ProducerId offline-fixture -ProducerRevision ('a'*40)
        $outputFolder = $approvedDriftRun.OutputParent
    }
    $StorageAccountName = 'offline'
    $includeReportSettingsWriteBool = $includeWebAppBool = $includeMailSendBool = $false
    $env:TF_BUILD = 'True'
    $env:BUILD_BUILDID = 'offline'
    $env:MAESTER_FOLDER_DRIFT = 'unapproved-ambient'
    $null = New-Item $global:Replay.Private -ItemType Directory
    foreach ($name in 'latest','archive','assessment-evidence.json') {
        Set-Content (Join-Path $global:Replay.Private $name) "previous $name"
    }
    $before = Get-FixtureHashes $global:Replay.Private
    $gate = 'accepted'
    $messages = @(try { . $invoke 3>&1 6>&1 } catch {
        $failure = $_.Exception
        while ($failure.Data['InvocationException']) { $failure = $failure.Data['InvocationException'] }
        $gate = $failure.Message
    })
    $ready = [bool]($messages -match 'variable=AssessmentReady;.*true$')
    $receiptWritten = Test-Path (Join-Path $outputFolder 'assessment-evidence.json')
    $after = Get-FixtureHashes $global:Replay.Private
    $result = if ($EnableApprovedDrift) { $approvedDriftRunResult.Result } else { $maesterOutput | Where-Object { $null -ne $_ -and $_.PSObject.Properties['Tests'] } }
    $rows = @($result.Tests | Where-Object Id -like 'MT.1024*')
    $driftRows = @($result.Tests | Where-Object Id -like 'MT1060.*')
    $xml = if ($EnableApprovedDrift) { Join-Path $outputFolder 'pester-junit.xml' } else { $resultsXmlPath }
    $errors = ([xml](Get-Content $xml -Raw)).DocumentElement.GetAttribute('errors')
    $expectedGate = switch ($Case) {
        Denied { 'assessment.maesterErrors' }
        LateDenied { if ($EnableApprovedDrift) { 'drift.junitErrors' } else { 'assessment.junitErrors' } }
        default { 'accepted' }
    }
    $expectedRow = switch ($Case) {
        Resolved { 'Passed' }
        Denied { 'Error' }
        LateDenied { '' }
        default { 'Failed' }
    }
    $accepted = $expectedGate -ceq 'accepted'
    $audit = $global:Replay
    if ($audit.Unexpected.Count) { throw "Unexpected transport $($audit.Unexpected)" }
    if ($gate -cne $expectedGate -or $errors -cne [string][int]($Case -ceq 'LateDenied') -or
        ($rows.Id -join '') -cne $(if ($expectedRow) {'MT.1024.signinRiskPolicy'} else {''}) -or
        ($rows.Result -join '') -cne $expectedRow -or ($audit.Pages -join ',') -cne '1,2' -or
        $audit.Lookups -ne [int]($Case -notin 'Unconfigured','LateDenied')) {
        throw "Unexpected outcome $gate, JUnit $errors, pages $($audit.Pages), reads $($audit.Lookups), rows $($rows.Result)"
    }
    if ($Case -ceq 'Denied' -and ($result.ErrorCount -ne 1 -or -not $rows[0].ErrorRecord)) {
        throw 'Expected a structured MT.1024 error'
    }
    if ($receiptWritten -ne $accepted -or $ready -ne ($accepted -and -not $EnableApprovedDrift) -or
        ($accepted -and (($audit.Uploads -join ',') -cne 'latest,archive' -or $before -ceq $after)) -or
        (-not $accepted -and ($audit.Uploads.Count -or $before -cne $after))) { throw 'Publication boundary mismatch' }
    if ($env:MAESTER_FOLDER_DRIFT -cne 'unapproved-ambient' -or (Test-Path $assessmentSuite.Root) -or
        (Get-FixtureHashes (Join-Path $temp 'tests')) -cne $beforeSuite) { throw 'Suite isolation failed' }
    if ($EnableApprovedDrift -and ((Test-Path $approvedDriftReceipt.StageRoot) -or
        (Get-FixtureHashes $inputs) -cne $originalHashes -or
        ($Case -cne 'LateDenied' -and $driftRows.Count -ne 8))) { throw 'Drift isolation or accounting failed' }
    Assert-Maester230Package -PackagePath $archive -Module $module
    [ordered]@{
        Case=$Case; Drift=[bool]$EnableApprovedDrift; Pages=$audit.Pages; Lookups=$audit.Lookups
        MT1024=$rows.Result; MaesterErrors=$result.ErrorCount; JUnitErrors=[int]$errors; DriftRows=$driftRows.Count; Gate=$gate
        MockUploads=$audit.Uploads; Receipt=$receiptWritten; Ready=$ready; Unexpected=$audit.Unexpected.Count
        PriorHashes=$before; FinalHashes=$after; Versions=$evidenceModules; Source=$evidenceSource
    } | ConvertTo-Json -Compress
} finally {
    if ($approvedDriftRun) {
        Remove-DriftOwnedDirectory -Path $approvedDriftRun.Root -Parent $approvedDriftRun.Parent -LeafPattern ('^'+[regex]::Escape($approvedDriftRun.Leaf)+'\z')
    }
    Remove-Item $temp -Recurse -Force
}
