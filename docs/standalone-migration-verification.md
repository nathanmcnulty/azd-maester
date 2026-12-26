# Standalone Maester migration verification

The catalog tracks [drift #2](https://github.com/nathanmcnulty/azd-maester/issues/2),
[SWA #4](https://github.com/nathanmcnulty/azd-maester/issues/4),
[Caddy #5](https://github.com/nathanmcnulty/azd-maester/issues/5) and
[custom tests #8](https://github.com/nathanmcnulty/azd-maester/issues/8).
All four remain open. The source and native qualification gates belong to the
canonical standalone hosts.

| Host | SWA source and native gate | Caddy source and native gate |
| --- | --- | --- |
| Container Apps Job | [Merged #80](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/80) closes [source #43](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/43) for preparation and lifecycle. [Native #46](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/46) remains open for provider deployment, audience, served bytes and teardown. [Merged filesystem rehearsal #84](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/84) covers offline restart and cleanup. | [Merged #85](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/85) stages the locked 0.2.2 source for [#42](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/42). [Merged #91](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/91) checks publisher identity before initializing projection storage. [Native #45](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/45) remains open. |
| Function App | [Merged #70](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/70) closes [source #37](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/37) for preparation and lifecycle. [Native #40](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/40) remains open for authorized browser access, revocation and exact deployment generation and served bytes. | [Draft #64](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/64) tracks [source #36](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/36). Its default-off projection stays outside the protected-main verifier until the draft lands. [Native #39](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/39) remains open. |
| Azure Automation | [Merged #77](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/77) closes [source #37](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/37) for offline preparation and lifecycle review. [Native #40](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/40) remains open for the approved role source, authorization, rollback and cleanup. | [Merged #67](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/67) stages the locked 0.2.2 source, private projection and separate auth stage for [source #36](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/36), which remains open. [Merged #83](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/83) binds the approved publisher before projection container creation. The normal preprovision path still holds Caddy activation. [Native #39](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/39) includes scheduled publisher integration, effective access, ingress, rollback and cleanup. |

The Caddy 0.2.2 Reference source is available through
[Reference #213](https://github.com/nathanmcnulty/azd-reference/pull/213).
The [closed Reference #129 source review](https://github.com/nathanmcnulty/azd-reference/issues/129#issuecomment-7909134942)
records a hold on promotion pending signed image provenance, native audience and
ingress, rollback and cleanup. Azure DevOps is outside the viewer issues' scope.

| Host | Drift source | Custom-test source and native gate |
| --- | --- | --- |
| Container Apps Job | Default-off adapter on main with the execution guard from [merged #82](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/82). [Merged #89](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/89) verifies both manifest digests and owned cleanup in a standalone offline staging command. The stock launcher still refuses drift arguments. [Native #44](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/44) remains open. | Approved package and image-context checks on main. [Source #41](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/41) is closed. [Native #47](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/47) is open with a genuine locked 2.3 offline execution receipt. |
| Function App | The default runner isolates drift. [#56](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/56) reached main through [merged #63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63). The opt-in validation path requires the exact approved Maester 2.2 package and uses a create-only archive. [Native #42](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/42) remains open. | The approved package source is on main via [merged #55](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/55). The combined follow-up preserves the separate modes. [Merged #82](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/82) rejects linked package inputs and ambiguous validation receipts. The offline FC1 and B1 ZIP and manifest builder is on main via [#83](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/83). [#84](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/84) preserves upload intent when the provider response is ambiguous. [Source #35](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/41) is open. |
| Azure Automation | The default runner isolates drift. [Merged #61](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/61) adds a separate unscheduled approved-drift runbook. [Merged #84](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/84) fixes What-If discovery and target bindings in the ordinary-runner path, independently of #61. | [Merged #60](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/60) adds offline rendering and a separate manual runbook for approved custom packages. [Source #35](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/41) is open. |
| Azure DevOps | Default-off runner adapter on main. [Draft #26](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/26) tracks the manual pipeline inputs. | [Merged #51](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/51) adds approved package selection to the runner and pipeline. [Source #31](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/31) is closed. [Native #35](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/35) is open. |

The [drift design](drift-analysis-design.md#standalone-host-acceptance) lists all
four native drift issues. A closed source issue records its source disposition.
Default-off isolation tests cover the default path. Report access, rollback and
exact-resource cleanup require separate evidence for the active provider path.

Container [#92](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/92)
adds contradictory-evidence rejection to the opt-in Maester 3.0 lane. The
[Container promotion draft #70](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/70)
is still held. Azure DevOps [#76](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/76)
adds a locked offline pilot for mixed discovery. Raw NUnit3 exposes the failed
discovery container that converted JUnit omits. These receipts leave the
default package pins and native criteria in place.

## Reproduce the source checks offline

Use clean local checkouts at the exact revisions recorded by
[`verify_maester_migration.py`](../scripts/verify_maester_migration.py).
The Reference checkout must contain the historical SWA pin as a local Git
object. Run the verifier on Linux for the package and ACL fixtures.

Use the latest **Node.js 26.x LTS** patch on `PATH` (tested with 26.15.1).
CI reads [`.nvmrc`](../.nvmrc). With nvm, run `nvm install` from the catalog
root before going offline, then `nvm use`. The verifier checks Node before
reading the checkouts. This version applies to local SWA preparation and
lifecycle tests. The managed SWA API and App Service stacks keep their
existing platform pins.

The fixtures also require PowerShell 7.6, Pester 6.2.0 and Bicep 0.46.1.
Set `BICEP_CLI_PATH` to the reviewed Bicep binary
for the Container Caddy infrastructure tests and the compiled Automation
Caddy publisher-binding gate.

```sh
python3 scripts/verify_maester_migration.py \
  --reference /path/to/reference --function /path/to/function \
  --container /path/to/container --automation /path/to/automation \
  --ado /path/to/ado
```

The verifier compares all six SWA workload files in Function, Container and
Automation to the exact Reference bytes. The Container vendor directory also
contains a local README, and Automation stores its source ledger alongside the
workload files. Extra files, missing files and symlinks fail the comparison.
The verifier checks the lock file sets, hashes and the Container lock's upstream
tree. It runs the maintained offline SWA publisher and lifecycle fixtures,
Container Caddy stage, authentication, receipt and runner tests, Automation Caddy publisher
and preprovision guards, and the reviewed custom-package tests in Container,
Function and Azure DevOps. Drift fixtures include the Container offline staging
command and the Function validation entrypoint. Each named Pester file must
execute a passing case. The Function package link, ZIP portability, submission failure and
validation receipt suites also run. On Linux, only the two named Windows batch
launcher cases may be skipped. The Container drift isolation fixture
extracts the runner block below its module import. The verifier preloads the
same assessment-evidence module from the pinned checkout before running it.

Pass `--package-directory /path/to/archives` in a network-isolated process to
also independently build and verify the Function FC1 and B1 ZIPs and manifests,
exercise the Automation locked 2.2.0 What-If and target read fixtures, the
Container opt-in 3.0.0 evidence gate, and the Azure DevOps 3.0.0 raw NUnit3
pilot and 2.2.0 rollback import. Stage the archives required by the upstream
harnesses, including the Container's pinned PowerShell 7.6.6 Linux x64 tarball
and its locked dependencies. The upstream harnesses verify hashes before use.
The Function fixture rejects modified ZIPs and manifests offline. The prepared-package fixture runs the actual Function deployment entrypoint
against an inert CLI. It checks the approved FC1 and B1 bytes, ZIP submission
intent, worker identity setting intent, and refusal for stale, modified, or
mismatched inputs. Target guard cases cover confirmed, ambiguous, and changed
setting readbacks. [Function #87](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/87)
and [#89](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/89) provide
these fixtures. The retained migration scope excludes the standalone legacy
predown change in Function #88.

The Azure DevOps drift-output fixture also exercises the physical workspace
boundary for aliased paths from
[Azure DevOps #78](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/78).
Native activation, image builds and provider qualification remain separate.

Run the inventory regressions from the catalog checkout.

```sh
python3 -B -m unittest discover -s tests -p test_verify_maester_migration.py
```
