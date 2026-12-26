# Pipeline runtime package lock

`runtime-packages.lock.json` records exact PowerShell Gallery `.nupkg` versions
and SHA-256 hashes for every module the pipeline can import, including the
optional Exchange, Teams, and Web App modules. The AzureCLI task exposes the
existing workload-identity service connection token; the runner creates its
own Az PowerShell context from that token after verifying and importing the
locked modules. The task runs on the `windows-2022` hosted image. Azure DevOps
controls updates to that hosted image and built-in task implementation; those
platform components cannot be byte-pinned by this template.

The installer downloads each exact version, checks the package bytes before
extracting them, and prepends the isolated module directory to `PSModulePath`.
The setup hook copies both the installer and lock into the generated pipeline
repository alongside the runner. Updating a module requires a reviewed exact
version, a new package hash, and an import test before promotion.

For failed pipeline runs, validation accepts Maester findings only when the
runner is the sole failed task, both report publishers succeed, and the
`TestResults` artifact exists. The NUnit publisher does not fail its task on
test findings; the runner emits the specific finding marker after writing the
report and NUnit result. Missing or failed artifacts remain validation errors.

## Retained MT.1024 adapter

The ADO runner stages the locked 2.3.0 tests in the same private copy used for
MDI. The host-local adapter comes from Container [#86](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/86)
and [#87](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/4bb124fe555932f73dfec064f034c728f65ce882).
It checks the raw Gallery member SHA-256 before normalization and the exact
Container output SHA-256 before writing. The catalog runtime contract pins the
runner and evidence module. Setup includes both in the generated pipeline.
No sibling checkout or extra runtime download is needed.

Both ordinary and approved drift assessments use this copy. A configured
lookup failure reaches the structured Maester error gate. The verbose guard
remains active. An unconfigured account list still permits genuine findings.
A denied continuation page fails discovery. The stock configuration remains
empty. This adapter does not change the published Maester package or grant
permissions. Requalify the exact source and both invocation paths before any
package change.

### Offline qualification

Run from the azure-devops directory with network access denied at the OS
level. Supply the three locked Gallery archives in PackageDirectory using
Name.Version.nupkg filenames for Pester, Microsoft.Graph.Authentication and
Maester. Each process checks the hashes before importing. The fixture uses
selected genuine wrappers, mocked Graph and local file-backed publication,
including a prior report, archive and success receipt. It executes the runner
from Pester setup through the readiness signal. It omits provider setup,
authentication and live publication.

```powershell
foreach ($case in 'Resolved','Denied','Unconfigured','LateDenied','OtherFinding') {
    foreach ($drift in $false,$true) {
        $options = @('-PackageDirectory', $PackageDirectory, '-Case', $case)
        if ($drift) { $options += '-EnableApprovedDrift' }
        pwsh -NoProfile -NonInteractive -File ./tests/Invoke-Maester230RecommendationCompatibility.ps1 @options
        if ($LASTEXITCODE) { throw "Replay failed for $case with drift=$drift" }
    }
}
```
