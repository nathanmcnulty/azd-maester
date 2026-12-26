# Standalone Maester migration verification

The catalog tracks [drift #2](https://github.com/nathanmcnulty/azd-maester/issues/2),
[SWA #4](https://github.com/nathanmcnulty/azd-maester/issues/4),
[Caddy #5](https://github.com/nathanmcnulty/azd-maester/issues/5) and
[custom tests #8](https://github.com/nathanmcnulty/azd-maester/issues/8).
All four remain open. The source and native qualification gates belong to the
canonical standalone hosts.

Checked 2026-12-26. Host links identify the protected main revisions.
Nathan McNulty coordinates the catalog. All 14 native issues remain open
without a GitHub assignee. The three Caddy source issues also remain open
and unassigned. The hosts still need named operators and approved targets.
Repository ownership and PR authorship confer no native approval.

The [viewer design](report-viewer-design.md#scope-and-compatibility) keeps
both options off by default. Select at most one of SWA, Caddy and App Service.
MCAT-010 tracks SWA Standard and MCAT-009 tracks Caddy.

| Host | SWA source and native gate | Caddy source and native gate |
| --- | --- | --- |
| [Container Apps Job][containerappjob] | MCAJ-008 · [Merged #80](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/80) ([`c665c6fa`](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/c665c6fa3208f346b809935be6fa9651b20f4156)) closes [source #43](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/43) for preparation and lifecycle. [Native #46](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/46) remains open for provider deployment, audience, served bytes and teardown. [Merged filesystem rehearsal #84](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/84) covers offline restart and cleanup. Production deployment and runner publication remain unwired. | MCAJ-007 · [Merged #85](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/85) ([`44ff31e2`](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/44ff31e236bd4ee2fa8293f04e1bad4b799d9e5f)) stages the locked 0.2.2 source for open [source #42](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/42). [Merged #91](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/91) ([`6f75cc82`](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/6f75cc8208b7b8b756a930719d90a57da5ea79de)) checks publisher identity before initializing projection storage. [Native #45](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/45) still requires signed images, publisher and reader isolation, authenticated ingress and revision rollback. |
| [Function App][functionapp] | MFUNC-008 · [Merged #70](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/70) ([`b35b8526`](https://github.com/nathanmcnulty/azd-maester-functionapp/commit/b35b8526e8d2fa527ee5ce91bfd86c571420c31e)) closes [source #37](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/37) for preparation and lifecycle. [Native #40](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/40) remains open for authorized browser access, revocation and exact deployment generation and served bytes. | MFUNC-007 · [Draft #64](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/64) at [`d739c25f`](https://github.com/nathanmcnulty/azd-maester-functionapp/commit/d739c25fadd1d3227cdea15c22815872e78ce1fe) tracks [source #36](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/36). Its default-off projection for ordinary scheduled runs remains outside main and the pinned verifier. [Native #39](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/39) still needs approved images, private projection readback and browser and bypass checks. |
| [Azure Automation][azureautomation] | MAUTO-007 · [Merged #77](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/77) ([`cea8d4ee`](https://github.com/nathanmcnulty/azd-maester-azureautomation/commit/cea8d4eefadedbc8ba34177672e4a0833afdb9aa)) closes [source #37](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/37) for offline preparation and lifecycle review. [Native #40](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/40) still needs an approved role source, tenant-bound browser and report checks, credential rotation, rollback and site cleanup. | MAUTO-006 · [Merged #67](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/67) ([`3a6825e3`](https://github.com/nathanmcnulty/azd-maester-azureautomation/commit/3a6825e30b6cd910f1f961245276a5737c8c1e81)) stages the locked 0.2.2 source, private projection and separate auth stage for [source #36](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/36), which remains open. [Merged #83](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/83) ([`163e7652`](https://github.com/nathanmcnulty/azd-maester-azureautomation/commit/163e7652f549b73dbebb3437620d56d7f457032d)) binds the approved publisher before projection container creation. Preprovision still blocks activation. The script guard leaves the account-wide Blob Data Contributor role unchanged. [Native #39](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/39) includes scheduled publisher integration, effective access, ingress, rollback and cleanup. |

The Caddy 0.2.2 Reference source is available through
[Reference #213](https://github.com/nathanmcnulty/azd-reference/pull/213).
The [closed Reference #129 source review](https://github.com/nathanmcnulty/azd-reference/issues/129#issuecomment-7909134942)
records a hold on promotion pending signed image provenance, native audience and
ingress, rollback and cleanup. Azure DevOps is outside the viewer issues' scope.

[MCAT-011](drift-analysis-design.md#standalone-host-acceptance) tracks drift.
For [custom tests](custom-tests-design.md), MCAT-003 covered discovery.
All four custom-test source issues are closed. Native trials still need
an approved immutable synthetic package, observed execution
and an intentional finding, private report and audience checks, rollback
and verified cleanup of owned resources.

| Host | Drift source and native gate | Custom-test source and native gate |
| --- | --- | --- |
| [Container Apps Job][containerappjob] | The default-off adapter includes the execution guard from [merged #82](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/82). [Merged #89](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/89) verifies both manifest digests and owned cleanup in a standalone offline staging command. The stock launcher still refuses drift arguments. [Native #44](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/44) remains open. | [Merged #66](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/66) ([`947aa005`](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/947aa005134e38eb20b6f9ea3d95da59f9462e6b)) adds package and image-context checks. A custom job requires both a derived ACR image digest and the matching job command. Non-ACR has no custom transport. [Source #41](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/41) is closed. [Native #47](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/47) is open with a genuine locked 2.3 offline execution receipt. |
| [Function App][functionapp] | The default runner isolates drift. [#56](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/56) reached main through [merged #63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63). The opt-in validation path requires the exact approved Maester 2.2 package and uses a create-only archive. [Native #42](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/42) remains open. | The approved package source is on main via [merged #55](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/55) ([`e788efd1`](https://github.com/nathanmcnulty/azd-maester-functionapp/commit/e788efd1ee016e84c1c7ad11c9289ad526fc9371)). [#63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63) keeps custom and drift modes separate. [Merged #82](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/82) rejects linked package inputs and ambiguous validation receipts. The offline FC1 and B1 ZIP and manifest builder is on main via [#83](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/83). [#84](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/84) preserves upload intent when the provider response is ambiguous. [Source #35](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/41) is open. Standard FC1 and B1 package checks do not qualify custom execution. |
| [Azure Automation][azureautomation] | The default runner isolates drift. [Merged #61](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/61) adds a separate unscheduled approved-drift runbook. [Merged #84](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/84) fixes What-If discovery and target bindings in the ordinary-runner path, independently of #61. [Native #42](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/42) remains open for the separate worker and private reports. | [Merged #60](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/60) ([`8f492425`](https://github.com/nathanmcnulty/azd-maester-azureautomation/commit/8f492425a83d16e69e0d35fcfc6e6b2974a2c9f1)) adds offline rendering and a separate manual runbook for approved custom packages. [Source #35](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/41) still needs the private archive from that job. The ordinary schedule and latest report stay separate. |
| [Azure DevOps][azuredevops] | [Merged #55](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/55) includes the default-off runner opt-in from [open draft #26](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/26). The [pipeline template](https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/6fd397199db3473f54d29a03f9e27a0e0fd77155/pipelines/template-maester.yml) exposes no drift parameters. [Native #32](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/32) still needs an approved hosted invocation and private output checks. | [Merged #51](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/51) ([`81116b99`](https://github.com/nathanmcnulty/azd-maester-azuredevops/commit/81116b99be43fb5cca4d0902efab0854bf790347)) adds manual package selection from a private Azure Repos checkout. [Source #31](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/31) is closed. [Native #35](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/35) still needs the service connection, private archive readback and retention checks. The custom lane omits shared latest and pipeline artifacts. |

Default-off isolation tests cover the default path. Report access, rollback and
exact-resource cleanup require separate evidence for the active provider path.

Container [#92](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/92)
adds contradictory-evidence rejection to the opt-in Maester 3.0 lane. The
[Container promotion draft #70](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/70)
is still held. Azure DevOps [#76](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/76)
adds a locked offline pilot for mixed discovery. Raw NUnit3 exposes the failed
discovery container that converted JUnit omits. These receipts leave the
default package pins and native criteria in place.

[containerappjob]: https://github.com/nathanmcnulty/azd-maester-containerappjob/tree/d054e5642471b9a1f66ec7053b0dbf9276a2882d
[functionapp]: https://github.com/nathanmcnulty/azd-maester-functionapp/tree/8eca205ed1d5e7505abe101970b395ca0f81d1d1
[azureautomation]: https://github.com/nathanmcnulty/azd-maester-azureautomation/tree/b0e2c791e567dde86cff5effb903b040fc663b06
[azuredevops]: https://github.com/nathanmcnulty/azd-maester-azuredevops/tree/6fd397199db3473f54d29a03f9e27a0e0fd77155

## Reproduce the source checks offline

The inventory pins can predate the host links above. Use clean local
checkouts at the exact revisions recorded by
[`verify_maester_migration.py`](../scripts/verify_maester_migration.py).
The Reference checkout must contain the historical SWA pin as a local Git
object. Run the verifier on Linux for the package and ACL fixtures. The maintained fixtures require PowerShell 7.6, Pester 6.2.0, Node.js
22 or later and Bicep 0.46.1. Set `BICEP_CLI_PATH` to the reviewed Bicep binary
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
and preprovision guards, and the reviewed custom-package tests in all four hosts.
Drift fixtures include the Container offline staging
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
