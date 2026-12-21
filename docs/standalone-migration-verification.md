# Standalone Maester migration verification

The catalog tracks [drift #2](https://github.com/nathanmcnulty/azd-maester/issues/2),
[SWA #4](https://github.com/nathanmcnulty/azd-maester/issues/4),
[Caddy #5](https://github.com/nathanmcnulty/azd-maester/issues/5) and
[custom tests #8](https://github.com/nathanmcnulty/azd-maester/issues/8).
All four remain open. The source and native qualification gates belong to the
canonical standalone hosts.

| Host | SWA source and native gate | Caddy source and native gate |
| --- | --- | --- |
| Container Apps Job | [Merged #80](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/80) closes [source #43](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/43) for preparation and lifecycle. [Native #46](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/46) remains open for provider deployment, audience, served bytes and teardown. [Merged filesystem rehearsal #84](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/84) covers offline restart and cleanup. | [Merged #85](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/85) stages the locked 0.2.2 source for [#42](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/42). [Native #45](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/45) remains open. |
| Function App | [Merged #70](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/70) closes [source #37](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/37) for preparation and lifecycle. [Native #40](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/40) remains open for authorized browser access, revocation and exact deployment generation and served bytes. | [Draft #64](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/64) tracks [source #36](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/36). [Native #39](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/39) remains open. |
| Azure Automation | [Merged #77](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/77) closes [source #37](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/37) for offline preparation and lifecycle review. [Native #40](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/40) remains open for the approved role source, authorization, rollback and cleanup. | [Merged #67](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/67) stages the locked 0.2.2 source, private projection and separate auth stage for [source #36](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/36), which remains open. The normal preprovision path still holds Caddy activation. [Native #39](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/39) includes scheduled publisher integration, effective access, ingress, rollback and cleanup. |

The Caddy 0.2.2 Reference source is available through
[Reference #213](https://github.com/nathanmcnulty/azd-reference/pull/213).
The [closed Reference #129 source review](https://github.com/nathanmcnulty/azd-reference/issues/129#issuecomment-7909134942)
records a hold on promotion pending signed image provenance, native audience and
ingress, rollback and cleanup. Azure DevOps is outside the viewer issues' scope.

| Host | Drift source | Custom-test source and native gate |
| --- | --- | --- |
| Container Apps Job | Default-off adapter on main with the execution guard from [merged #82](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/82). [Merged #89](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/89) verifies both manifest digests and owned cleanup in a standalone offline staging command. The stock launcher still refuses drift arguments. [Native #44](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/44) remains open. | Approved package and image-context checks on main. [Source #41](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/41) is closed. [Native #47](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/47) is open with a genuine locked 2.3 offline execution receipt. |
| Function App | The default runner isolates drift. [#56](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/56) reached main through [merged #63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63). The opt-in validation path requires the exact approved Maester 2.2 package and uses a create-only archive. [Native #42](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/42) remains open. | The approved package source is on main via [merged #55](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/55). The combined follow-up preserves the separate custom-test and approved-drift modes. [Source #35](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/41) is open. |
| Azure Automation | The default runner isolates drift. The opt-in adapter is in [draft #61](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/61). | The approved package candidate is in [draft #60](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/60). [Source #35](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/41) is open. |
| Azure DevOps | Default-off runner adapter on main. [Draft #26](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/26) tracks the manual pipeline inputs. | [Merged #51](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/51) adds approved package selection to the runner and pipeline. [Source #31](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/31) is closed. [Native #35](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/35) is open. |

The [drift design](drift-analysis-design.md#standalone-host-acceptance) lists all
four native drift issues. A closed source issue records its source disposition.
Default-off isolation tests cover the default path. Report access, rollback and
exact-resource cleanup require separate evidence for the active provider path.

## Reproduce the source checks offline

Use clean local checkouts at the exact revisions recorded by
[`verify_maester_migration.py`](../scripts/verify_maester_migration.py).
The Reference checkout must contain the historical SWA pin as a local Git
object. The maintained fixtures require PowerShell 7.6, Pester 6.2.0, Node.js
22 or later and Bicep 0.46.1. Set `BICEP_CLI_PATH` to the reviewed Bicep binary
for the Container Caddy infrastructure tests.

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
command and the Function validation entrypoint. Native activation, image builds and provider qualification
remain outside these checks.

Run the inventory regressions from the catalog checkout.

```sh
python3 -B -m unittest discover -s tests -p test_verify_maester_migration.py
```
