#Requires -Version 7.6
Set-StrictMode -Version Latest

# Deliberately separate framework health from policy compliance. These are two
# unconditional core tests in the locked Maester 2.3.0 suite, not a coverage claim.
$script:CoreCases = [ordered]@{
  'MT.1068' = 'Maester/Entra/Test-MtTenantCreationRestricted.Tests.ps1'
  'MT.1069' = 'Maester/Entra/Test-MtSecurityGroupCreationRestricted.Tests.ps1'
}

function Get-EvidenceCount {
  param($Value)
  if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string] -or
      $Value -isnot [ValueType] -or $Value -lt 0 -or $Value -gt [int]::MaxValue -or
      [decimal]$Value -ne [math]::Truncate([decimal]$Value)) { throw 'assessment.invalidCount' }
  [int]$Value
}

function Get-MaesterEvidenceSource {
  param([Parameter(Mandatory)][string]$ScriptsRoot, [Parameter(Mandatory)][string]$LockPath)
  [ordered]@{
    RunnerSha256 = (Get-FileHash -LiteralPath (Join-Path $ScriptsRoot 'Invoke-MaesterAzureDevOpsRun.ps1') -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    GateSha256 = (Get-FileHash -LiteralPath (Join-Path $ScriptsRoot 'Maester.AssessmentEvidence.psm1') -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    PackageLockSha256 = (Get-FileHash -LiteralPath $LockPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
  }
}

function Select-MaesterAssessmentInvocationOutput {
  param([AllowEmptyCollection()][object[]]$Output)

  # Locked Maester 2.3.0 MT.1024 catches this lookup failure and emits only a
  # verbose record before evaluating without the configured exclusions.
  $lookupFailure = 'MT.1024: could not resolve emergency access accounts, evaluating recommendation without break-glass exclusion. '
  foreach ($record in $Output) {
    if ($record -is [Management.Automation.VerboseRecord] -and
        $record.Message.StartsWith($lookupFailure, [StringComparison]::Ordinal)) {
      throw 'assessment.emergencyAccountLookupUnverified'
    }
  }
  $Output | Where-Object { $_ -isnot [Management.Automation.VerboseRecord] }
}

function Get-MaesterAssessmentEvidence {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][object[]]$Output,
    [Parameter(Mandatory)][string]$JunitPath,
    [Parameter(Mandatory)][string]$TestsPath,
    [Parameter(Mandatory)][string]$ReportPath
  )
  $ErrorActionPreference = 'Stop'
  # Ignore incidental success-stream strings, but never select one of multiple
  # result objects. No HTML/JavaScript is evaluated to recover missing evidence.
  $results = @($Output | Where-Object { $null -ne $_ -and $_.PSObject.Properties['Tests'] })
  if ($results.Count -ne 1) { throw 'assessment.resultMissingOrAmbiguous' }
  $result = $results[0]
  if ($result.EndOfJson -isnot [string] -or $result.EndOfJson -cne 'EndOfJson' -or
      ($result.CurrentVersion -isnot [string] -and $result.CurrentVersion -isnot [version]) -or
      [string]$result.CurrentVersion -cne '2.3.0') { throw 'assessment.resultInvalid' }
  $tests = @($result.Tests)
  foreach ($test in $tests) {
    if ($null -eq $test -or $test.Result -isnot [string]) { throw 'assessment.resultInvalid' }
  }
  $counts = [ordered]@{}
  foreach ($state in 'Passed','Failed','Error','Investigate','Skipped','NotRun') {
    $name = $state + 'Count'
    $counts[$name] = Get-EvidenceCount $result.$name
    if ($counts[$name] -ne @($tests | Where-Object Result -CEQ $state).Count) { throw 'assessment.countMismatch' }
  }
  $counts.TotalCount = Get-EvidenceCount $result.TotalCount
  $sum = 0L
  foreach ($state in 'Passed','Failed','Error','Investigate','Skipped','NotRun') { $sum += $counts[$state + 'Count'] }
  if ($sum -ne $counts.TotalCount -or $tests.Count -ne $counts.TotalCount -or $sum -eq 0) { throw 'assessment.countMismatch' }
  if ($counts.ErrorCount -ne 0) { throw 'assessment.maesterErrors' }
  # Maester reclassifies only selected exception types. An IOException or a
  # mixed assertion/runtime error can still be labelled Failed (or Investigate).
  # Check every record, never only the first, using Pester's stable marker IDs.
  foreach ($test in $tests) {
    if (-not $test.PSObject.Properties['ErrorRecord']) { throw 'assessment.errorRecordsMissing' }
    $records = @($test.ErrorRecord | Where-Object { $null -ne $_ })
    $allowed = switch ($test.Result) {
      'Failed' { @('PesterAssertionFailed') }
      'Skipped' { @('PesterTestSkipped') }
      'Investigate' { @('PesterAssertionFailed','PesterTestSkipped','PesterTestInconclusive') }
      default { @() }
    }
    if ($test.Result -ceq 'Failed' -and $records.Count -eq 0) { throw 'assessment.unclassifiedFailure' }
    foreach ($record in $records) {
      if ($record.FullyQualifiedErrorId -isnot [string] -or $record.FullyQualifiedErrorId -cnotin $allowed) { throw 'assessment.unclassifiedFailure' }
    }
  }
  $core = [ordered]@{}
  foreach ($id in $script:CoreCases.Keys) {
    $matches = @($tests | Where-Object Id -CEQ $id)
    $expectedPath = [IO.Path]::GetFullPath((Join-Path $TestsPath $script:CoreCases[$id]))
    if ($matches.Count -ne 1 -or $matches[0].Result -cnotin @('Passed','Failed') -or
        [string]::IsNullOrWhiteSpace($matches[0].ScriptBlockFile) -or
        [IO.Path]::GetFullPath($matches[0].ScriptBlockFile) -cne $expectedPath) { throw 'assessment.coreNotExecuted' }
    $core[$id] = $matches[0].Result
  }
  $reader = $null
  try {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 16777216
    $reader = [Xml.XmlReader]::Create($JunitPath, $settings)
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $document.Load($reader)
    $root = $document.DocumentElement
    if ($null -eq $root -or $root.get_Name() -cne 'testsuites') { throw 'assessment.junitInvalid' }
    $junit = [ordered]@{}
    foreach ($name in 'tests','errors','failures','disabled') {
      $n = 0
      if (-not $root.HasAttribute($name) -or $root.GetAttribute($name) -cnotmatch '^(0|[1-9][0-9]*)\z' -or
          -not [int]::TryParse($root.GetAttribute($name), [ref]$n)) { throw 'assessment.junitInvalid' }
      $junit[$name] = $n
    }
  }
  catch { throw 'assessment.junitInvalid' }
  finally { if ($null -ne $reader) { $reader.Dispose() } }
  # Pester 6.2.0 root errors = FailedContainersCount + FailedBlocksCount.
  # Maester can reclassify Pester failures/skips as Investigate, so do not equate
  # every Pester failure with a policy finding or reject expected exclusions.
  if ($junit.errors -ne 0) { throw 'assessment.junitErrors' }
  if ($junit.tests -ne $counts.TotalCount -or
      $junit.failures -lt $counts.FailedCount -or $junit.failures -gt ($counts.FailedCount + $counts.InvestigateCount) -or
      $junit.disabled -lt ($counts.SkippedCount + $counts.NotRunCount) -or
      $junit.disabled -gt ($counts.SkippedCount + $counts.NotRunCount + $counts.InvestigateCount) -or
      (($junit.failures - $counts.FailedCount) + ($junit.disabled - $counts.SkippedCount - $counts.NotRunCount)) -gt $counts.InvestigateCount -or
      ($junit.failures + $junit.disabled) -gt $junit.tests) { throw 'assessment.junitCountMismatch' }
  if ([string]::IsNullOrWhiteSpace($result.OutputFiles.OutputHtmlFile) -or [IO.Path]::GetFullPath($result.OutputFiles.OutputHtmlFile) -cne [IO.Path]::GetFullPath($ReportPath)) { throw 'assessment.reportMismatch' }
  if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf) -or (Get-Item -LiteralPath $ReportPath).Length -le 0) { throw 'assessment.reportMissing' }
  [ordered]@{
    Outcome = 'Completed'; Counts = $counts; CoreCases = $core
    JunitErrors = $junit.errors; JunitTests = $junit.tests
    ReportSha256 = (Get-FileHash -LiteralPath $ReportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    JunitSha256 = (Get-FileHash -LiteralPath $JunitPath -Algorithm SHA256).Hash.ToLowerInvariant()
  }
}

# This is the connected Graph SDK context used by the upstream mutation guard.
# Do not infer authorization from hand-decoded/unvalidated JWT claims. An absent
# context is a blocker rather than evidence that a capability is not granted.
function Get-MaesterRuntimeCapabilities {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowNull()]$Context,
    [Parameter(Mandatory)][ValidateSet('Full','Minimal','Extended')][string]$PermissionProfile,
    [bool]$IncludeMailSend = $false,
    [bool]$IncludeReportSettingsWrite = $false
  )
  if ($null -eq $Context -or -not $Context.PSObject.Properties['Scopes'] -or
      @($Context.Scopes).Count -eq 0) { throw 'assessment.capabilityEvidenceUnavailable' }
  foreach ($scope in @($Context.Scopes)) {
    if ($scope -isnot [string] -or [string]::IsNullOrWhiteSpace($scope)) { throw 'assessment.capabilityEvidenceUnavailable' }
  }
  $hasMailSend = 'Mail.Send' -in $Context.Scopes
  $hasReportSettingsWrite = 'ReportSettings.ReadWrite.All' -in $Context.Scopes
  if ($hasReportSettingsWrite -and -not $IncludeReportSettingsWrite) {
    throw 'assessment.reportSettingsWriteRequiresExplicitOptIn'
  }
  if ($IncludeMailSend -and -not $hasMailSend) { throw 'assessment.mailSendCapabilityMissing' }
  if ($IncludeReportSettingsWrite -and -not $hasReportSettingsWrite) { throw 'assessment.reportSettingsWriteCapabilityMissing' }
  [ordered]@{
    DeclaredProfile = $PermissionProfile
    DeclaredReadRoleCount = $(switch ($PermissionProfile) { Full {27}; Minimal {8}; Extended {19} })
    ScopeEvidence = 'ConnectedGraphSdkContext'
    ObservedScopeCount = @($Context.Scopes | Sort-Object -Unique).Count
    MailSendEnabled = $IncludeMailSend
    MailSendObserved = $hasMailSend
    ReportSettingsWriteEnabled = $IncludeReportSettingsWrite
    ReportSettingsWriteObserved = $hasReportSettingsWrite
    Coverage = 'Partial; declared profile and healthy execution are not complete workload coverage'
  }
}

function Get-MaesterReportPrivacyState {
  [CmdletBinding()]
  param()
  $settings = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/admin/reportSettings' -ErrorAction Stop
  if ($null -eq $settings -or $settings.displayConcealedNames -isnot [bool]) { throw 'assessment.reportSettingsStateUnverifiable' }
  $settings.displayConcealedNames
}

function Assert-MaesterReportPrivacyRestored {
  [CmdletBinding()]
  param([Parameter(Mandatory)][bool]$Expected)
  try { $actual = Get-MaesterReportPrivacyState -ErrorAction Stop }
  catch { throw 'assessment.reportSettingsRestoreUnverified' }
  if ($actual -ne $Expected) { throw 'assessment.reportSettingsRestoreUnverified' }
}

function Assert-Maester230EntitlementReads {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$TestsPath,
    [Parameter(Mandatory)][string]$MaesterModuleBase,
    [AllowNull()][AllowEmptyCollection()][object[]]$InvocationErrors
  )

  if (-not $InvocationErrors) { return }
  $suitePath = [IO.Path]::GetFullPath((Join-Path $TestsPath 'Maester/Entra'))
  $modulePath = [regex]::Escape((Join-Path $MaesterModuleBase 'Maester.psm1'))
  $suitePrefix = [regex]::Escape($suitePath + [IO.Path]::DirectorySeparatorChar)
  $pathOptions = if ($IsWindows) { '(?im)' } else { '(?m)' }
  $testName = 'Test-MtEntitlementManagement(?:ValidResourceRoles|DeletedGroups|InactivePolicies|OrphanedResources|ValidApprovers)'
  $wrapperFrame = "$pathOptions^at <ScriptBlock>, $suitePrefix(?<test>$testName)\.Tests\.ps1: line 3\r?$"
  $requestFrame = "$pathOptions^at (?:Invoke-MtGraphRequestCache|Invoke-MtGraphRequest), ${modulePath}: line \d+\r?$"
  $pagingFrame = "$pathOptions^at Complete-Result, ${modulePath}: line \d+\r?$"
  # These exact Maester 2.3.0 lines read a single object the test can report
  # as missing. A missing collection or continuation is incomplete evidence.
  $missingObjectLines = @{
    'Test-MtEntitlementManagementValidResourceRoles' = @(67036, 67115)
    'Test-MtEntitlementManagementDeletedGroups' = @(65830, 65883, 65890, 65951, 65957)
    'Test-MtEntitlementManagementValidApprovers' = @(66713, 66767)
  }

  foreach ($record in $InvocationErrors) {
    if ($record -isnot [Management.Automation.ErrorRecord] -or $record.ScriptStackTrace -cnotmatch $requestFrame) { continue }
    $wrapper = [regex]::Match($record.ScriptStackTrace, $wrapperFrame)
    if (-not $wrapper.Success) { continue }
    $test = $wrapper.Groups['test'].Value
    $exception = $record.Exception
    $status = if ($exception -is [Net.Http.HttpRequestException]) { $exception.StatusCode }
    if ($null -eq $status -and $exception.GetType().FullName -ceq 'Microsoft.Graph.PowerShell.Authentication.Helpers.HttpResponseException') {
      $status = $exception.Response?.StatusCode
    }
    if ($status -eq [Net.HttpStatusCode]::NotFound -and $missingObjectLines.ContainsKey($test) -and
        $record.ScriptStackTrace -cnotmatch $pagingFrame -and
        $record.ScriptStackTrace -cmatch "$pathOptions^at ${test}, ${modulePath}: line (?<line>\d+)\r?$" -and
        [int]$Matches.line -in $missingObjectLines[$test]) { continue }
    throw 'assessment.entitlementReadIncomplete'
  }
}

function Repair-Maester230MdiDiscovery {
  param([Parameter(Mandatory)][string]$TestsPath)
  $ErrorActionPreference = 'Stop'
  # Patch only the reviewed Maester 2.3.0 test in the invocation-owned copy.
  $mdi = 'Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1'
  $original = '06af99bfdced6f7f04528d40100e30da2a098ad249b51a22543ab6abde4fc21d'
  $effective = '0dd3fc690146be7418f22d49a109234b1252c37f912e1af36e586cf0251ad47a'
  $mdiPath = Join-Path $TestsPath $mdi
  $file = Get-Item -LiteralPath $mdiPath
  if ($file -isnot [IO.FileInfo] -or $file.LinkType -or $file.Length -gt 1MB) { throw 'assessment.mdiSourceInvalid' }
  $bytes = [IO.File]::ReadAllBytes($mdiPath)
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $original) {
    throw 'assessment.mdiSourceUnrecognized'
  }
  $encoding = [Text.UTF8Encoding]::new($false)
  $mdiSource = $encoding.GetString($bytes)

  # Invoke-MtGraphRequest enumerates value, so its output cannot distinguish a
  # successful empty collection from an absent response. Read the same Graph
  # resource as HTTP, keeping paging and the populated test body.
  $mdiDiscovery = @'
BeforeDiscovery {
    function Stop-MdiDiscovery([string]$Reason) {
        Write-Host "custom.mdiDiagnostic reason=$Reason"
        throw "custom.mdi.$Reason"
    }

    function Assert-MdiJsonKeys([System.Text.Json.JsonElement]$Element) {
        if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
            $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($property in $Element.EnumerateObject()) {
                if (-not $keys.Add($property.Name)) { throw 'ambiguousObject' }
                Assert-MdiJsonKeys $property.Value
            }
        } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
            foreach ($member in $Element.EnumerateArray()) { Assert-MdiJsonKeys $member }
        }
    }

    try {
        $environment = (Get-MgContext -ErrorAction Stop).Environment
        if ($environment -isnot [string] -or [string]::IsNullOrWhiteSpace($environment)) { throw 'invalidGraphEnvironment' }
        $graphEndpoint = (Get-MgEnvironment -Name $environment -ErrorAction Stop).GraphEndpoint
        $endpoint = $null
        if ($graphEndpoint -isnot [string] -or -not [uri]::TryCreate($graphEndpoint, [UriKind]::Absolute, [ref]$endpoint) -or
            $endpoint.Scheme -cne 'https' -or $endpoint.UserInfo -or $endpoint.Query -or
            $endpoint.Fragment -or $endpoint.AbsolutePath -cne '/') { throw 'invalidGraphEndpoint' }
        $path = '/beta/security/identities/healthIssues'
        $uri = [uri]::new($endpoint, $path)
    } catch {
        Stop-MdiDiscovery 'graphContext'
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $MdiAllHealthIssues = [System.Collections.Generic.List[object]]::new()
    do {
        if ($seen.Count -ge 256) { Stop-MdiDiscovery 'pageLimit' }
        if (-not $seen.Add($uri.AbsoluteUri)) { Stop-MdiDiscovery 'invalidNextLink' }
        $httpStatus = $null
        try {
            $response = Invoke-MgGraphRequest -Method GET -Uri $uri -Headers @{ ConsistencyLevel = 'eventual' } `
                -OutputType HttpResponseMessage -StatusCodeVariable httpStatus -SkipHttpErrorCheck -Verbose:$false -Debug:$false -ErrorAction Stop
        } catch [System.Net.Http.HttpRequestException], [System.OperationCanceledException], [System.TimeoutException] {
            Stop-MdiDiscovery 'transport'
        } catch {
            if ($_.CategoryInfo.Category -eq 'AuthenticationError') { Stop-MdiDiscovery 'sdkAuthentication' }
            Stop-MdiDiscovery 'request'
        }
        try {
            # The SDK can return a string for text/plain even in raw response mode.
            if ($response -is [System.Net.Http.HttpResponseMessage]) { $httpStatus = [int]$response.StatusCode }
            $reason = switch ($httpStatus) {
                200 { $null }
                401 { 'http401' }
                403 { 'http403' }
                404 { 'http404' }
                429 { 'http429' }
                { $_ -ge 500 -and $_ -le 599 } { 'http5xx' }
                $null { 'missingResponse' }
                default { 'httpUnexpected' }
            }
            if ($reason) { Stop-MdiDiscovery $reason }
            if ($response -isnot [System.Net.Http.HttpResponseMessage]) { Stop-MdiDiscovery 'invalidResponseType' }
            try { $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            catch { Stop-MdiDiscovery 'responseRead' }
            $document = $null
            try {
                $document = [System.Text.Json.JsonDocument]::Parse($body)
                Assert-MdiJsonKeys $document.RootElement
                $page = ConvertFrom-Json -InputObject $body -AsHashtable -NoEnumerate -ErrorAction Stop
            } catch { Stop-MdiDiscovery 'invalidJson' }
            finally { if ($document) { $document.Dispose() } }
        } finally {
            if ($response -is [System.Net.Http.HttpResponseMessage]) { $response.Dispose() }
        }
        if ($page -isnot [System.Collections.IDictionary] -or $page['value'] -isnot [array]) {
            Stop-MdiDiscovery 'invalidCollection'
        }
        # Enumerate entries because a JSON Keys property shadows .Keys in PowerShell.
        foreach ($property in $page.GetEnumerator()) {
            $key = $property.Key
            if ([string]::Equals($key, 'error', [StringComparison]::OrdinalIgnoreCase) -or
                ([string]::Equals($key, '@odata.nextLink', [StringComparison]::OrdinalIgnoreCase) -and
                 -not [string]::Equals($key, '@odata.nextLink', [StringComparison]::Ordinal))) {
                Stop-MdiDiscovery 'invalidCollection'
            }
        }
        foreach ($issue in $page['value']) {
            if ($issue -isnot [System.Collections.IDictionary] -or
                $issue['displayName'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['displayName']) -or
                $issue['status'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['status']) -or
                $issue['severity'] -isnot [string] -or [string]::IsNullOrWhiteSpace($issue['severity'])) {
                Stop-MdiDiscovery 'invalidIssue'
            }
            $MdiAllHealthIssues.Add($issue)
        }
        $next = $null
        if ($page.Contains('@odata.nextLink') -and
            ($page['@odata.nextLink'] -isnot [string] -or
             -not [uri]::TryCreate($page['@odata.nextLink'], [UriKind]::Absolute, [ref]$next) -or
             $next.Scheme -cne 'https' -or $next.Authority -ine $endpoint.Authority -or
             $next.AbsolutePath -cne $path -or $next.UserInfo -or $next.Fragment)) {
            Stop-MdiDiscovery 'invalidNextLink'
        }
        $uri = $next
    } while ($uri)

'@
  $mdiEmpty = @'
if ($MdiAllHealthIssues.Count -eq 0) {
    Write-Host 'custom.mdiDiagnostic reason=confirmedEmpty'
    Describe "Defender for Identity health issues" -Tag "Maester", "Defender", "MDI", "MT.1059" {
        It "MT.1059: MDI Health Issues - empty collection" -Tag "MT.1059" {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned an empty Defender for Identity health issues collection.'
        }
    }
}
'@
  $bodyStart = $mdiSource.IndexOf('    $MdiHealthIssues =', [StringComparison]::Ordinal)
  $crlf = "`r`n"
  $mdiBody = $mdiSource.Substring($bodyStart).Replace('-ForEach $MdiHealthIssuesGrouped {',
    '-ForEach $MdiHealthIssuesGrouped -AllowNullOrEmptyForEach:($MdiAllHealthIssues.Count -eq 0) {')
  $resultStart = '        #region Add detailed test description'
  $unknownStatus = @'
        # Graph can return a future status. Preserve a genuine open finding, but
        # do not report an issue resolved when its only unresolved state is unknown.
        if ('Open' -notin $_.Group.status -and
            @($_.Group.status | Where-Object { $_ -notin @('Open', 'Closed', 'Dismissed', 'Suppressed') }).Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned an unrecognized Defender for Identity health issue status.'
            return
        }

'@
  $mdiBody = $mdiBody.Replace($resultStart, $unknownStatus.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf + $resultStart)
  $mdiSource = $mdiDiscovery.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf + $mdiBody +
    $crlf + $mdiEmpty.Replace("`r`n", "`n").Replace("`n", $crlf) + $crlf

  $patched = $encoding.GetBytes($mdiSource)
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($patched)) -ine $effective) {
    throw 'assessment.mdiPatchInvalid'
  }
  if ($file.IsReadOnly) { $file.IsReadOnly = $false }
  [IO.File]::WriteAllBytes($mdiPath, $patched)
}

function New-Maester230AssessmentSuite {
  param([Parameter(Mandatory)][string]$TestsPath)
  $relative = 'Maester/Defender/Test-MtMdiHealthIssues.Tests.ps1'
  if (-not (Test-Path -LiteralPath (Join-Path $TestsPath $relative))) { return }
  $directory = [IO.Directory]::CreateTempSubdirectory('maester-mdi-').FullName
  try {
    $stage = Join-Path $directory 'tests'
    Copy-Item -LiteralPath $TestsPath -Destination $stage -Recurse -ErrorAction Stop
    Repair-Maester230MdiDiscovery -TestsPath $stage
    [pscustomobject]@{ Root = $directory; TestsPath = $stage }
  }
  catch {
    Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop
    throw
  }
}

# Host-local port of nathanmcnulty/azd-maester-containerappjob #86 and #87
# (4bb124fe555932f73dfec064f034c728f65ce882). Bind the raw Gallery member
# before normalizing line endings and require Container's exact effective bytes.
function Repair-Maester230RecommendationDiscovery {
  param([Parameter(Mandatory)][string]$Path)
  $ErrorActionPreference = 'Stop'
  $file = Get-Item -LiteralPath $Path
  if ($file -isnot [IO.FileInfo] -or $file.LinkType -or $file.Length -gt 1MB) {
    throw 'assessment.recommendationSourceInvalid'
  }
  $originalHash = '5DA6A450D79A8015CDB58946233096E7E09019210C5C434C646696A92C91BEE9'
  $patchedHash = '5740B15546122A8640836C85F4DC36A9CB5E6BBF885B284309DAD4A883178470'
  $bytes = [IO.File]::ReadAllBytes($Path)
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -cne $originalHash) {
    throw 'assessment.recommendationSourceUnrecognized'
  }
  $encoding = [Text.UTF8Encoding]::new($false)
  $source = $encoding.GetString($bytes).TrimStart([char]0xFEFF).Replace("`r`n", "`n")
  $beforeDiscovery = @'
BeforeDiscovery {
    try {
        $EntraRecommendationsResponse = Invoke-MtGraphRequest -DisableCache -ApiVersion beta -RelativeUri 'directory/recommendations?$expand=impactedResources' -OutputType Hashtable
        $EntraRecommendations = @($EntraRecommendationsResponse.value)
        Write-Verbose "Found $($EntraRecommendations.Count) Entra recommendations"
    } catch {
        Write-Verbose 'Authentication needed. Please call Connect-MgGraph.'
    }
}
'@
  $afterDiscovery = @'
BeforeDiscovery {
    $graph = [uri](Get-MgEnvironment -Name (Get-MgContext).Environment -ErrorAction Stop).GraphEndpoint
    if (-not $graph.IsAbsoluteUri -or $graph.Scheme -cne 'https') {
        throw 'assessment.recommendationEndpointInvalid'
    }
    $path = '/beta/directory/recommendations'
    $uri = [uri]::new($graph, $path + '?$expand=impactedResources')
    $seenPages = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $seenIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $EntraRecommendations = @(
        do {
            if (-not $seenPages.Add($uri.AbsoluteUri)) { throw 'assessment.recommendationPageRepeated' }
            $page = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable -ErrorAction Stop
            if ($page -isnot [Collections.IDictionary] -or $page['value'] -isnot [array]) {
                throw 'assessment.recommendationResponseInvalid'
            }
            foreach ($recommendation in $page['value']) {
                if ($recommendation -isnot [Collections.IDictionary] -or
                    $recommendation['id'] -isnot [string] -or
                    [string]::IsNullOrWhiteSpace($recommendation['id']) -or
                    -not $seenIds.Add($recommendation['id']) -or
                    $recommendation['displayName'] -isnot [string] -or
                    [string]::IsNullOrWhiteSpace($recommendation['displayName']) -or
                    $recommendation['status'] -isnot [string] -or
                    [string]::IsNullOrWhiteSpace($recommendation['status'])) {
                    throw 'assessment.recommendationRecordInvalid'
                }
                $recommendation
            }
            $next = $page['@odata.nextLink']
            $uri = $null
            if ($page.Contains('@odata.nextLink') -and
                ($next -isnot [string] -or -not [uri]::TryCreate($next, [UriKind]::Absolute, [ref]$uri) -or
                 $uri.Scheme -cne 'https' -or $uri.Authority -ine $graph.Authority -or
                 $uri.UserInfo -or $uri.Fragment -or $uri.AbsolutePath -cne $path)) {
                throw 'assessment.recommendationContinuationInvalid'
            }
        } while ($uri)
    )
}
'@
  # Preserve a configured-account lookup failure instead of classifying the
  # recommendation using an empty exclusion list.
  $unresolvedAccountFallback = @'
            try {
                # Pipe instead of using member access so that no configured accounts yields an empty list, not @($null).
                $breakGlassObjectId = @(Get-MtEmergencyAccessAccount | ForEach-Object { $_.ObjectId } | Where-Object { $_ })
            } catch {
                # A break-glass account that cannot be resolved must not become a false pass. Leave the
                # list empty so the exclusion does not apply and the recommendation is evaluated as-is.
                $breakGlassObjectId = @()
                Write-Verbose "MT.1024: could not resolve emergency access accounts, evaluating recommendation without break-glass exclusion. $($_.Exception.Message)"
            }
'@
  $resolveAccounts = '            $breakGlassObjectId = @(Get-MtEmergencyAccessAccount | ForEach-Object { $_.ObjectId } | Where-Object { $_ })'
  # Here-strings follow checkout line endings.
  $beforeDiscovery = $beforeDiscovery.Replace("`r`n", "`n")
  $afterDiscovery = $afterDiscovery.Replace("`r`n", "`n")
  $unresolvedAccountFallback = $unresolvedAccountFallback.Replace("`r`n", "`n")
  $source = $source.Replace($beforeDiscovery, $afterDiscovery).Replace($unresolvedAccountFallback, $resolveAccounts).Replace(
    '-ForEach $EntraRecommendations {', '-ForEach $EntraRecommendations -AllowNullOrEmptyForEach {')
  if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($encoding.GetBytes($source))) -cne $patchedHash) {
    throw 'assessment.recommendationPatchInvalid'
  }
  if ($file.IsReadOnly) { $file.IsReadOnly = $false }
  [IO.File]::WriteAllText($Path, $source, $encoding)
}

function New-Maester230AdoAssessmentSuite {
  param([Parameter(Mandatory)][string]$TestsPath)
  $relative = 'Maester/Entra/Test-EntraRecommendations.Tests.ps1'
  # As in Container, reject links before copying or writing staged wrappers.
  if (Test-Path -LiteralPath $TestsPath -ErrorAction Stop) {
    $source = Get-Item -LiteralPath $TestsPath -Force -ErrorAction Stop
    if (-not $source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-ChildItem -LiteralPath $TestsPath -Recurse -Force -ErrorAction Stop |
          Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1)) {
      throw 'assessment.recommendationSourceInvalid'
    }
  }
  $suite = New-Maester230AssessmentSuite -TestsPath $TestsPath
  if (-not $suite) {
    # Partial suites without either wrapper need no staging. Never run MT.1024
    # in place if the shared MDI staging prerequisite disappears.
    if (Test-Path -LiteralPath (Join-Path $TestsPath $relative) -ErrorAction Stop) {
      throw 'assessment.recommendationStageMissing'
    }
    return
  }
  try {
    Repair-Maester230RecommendationDiscovery -Path (Join-Path $suite.TestsPath $relative)
    $suite
  }
  catch {
    Remove-Item -LiteralPath $suite.Root -Recurse -Force -ErrorAction Stop
    throw
  }
}

Export-ModuleMember -Function Select-MaesterAssessmentInvocationOutput, Get-MaesterEvidenceSource, Get-MaesterAssessmentEvidence, Get-MaesterRuntimeCapabilities, Get-MaesterReportPrivacyState, Assert-MaesterReportPrivacyRestored, Assert-Maester230EntitlementReads, New-Maester230AssessmentSuite, New-Maester230AdoAssessmentSuite
