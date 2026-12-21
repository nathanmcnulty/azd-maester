# Standalone Maester migration verification

The catalog tracks [drift #2](https://github.com/nathanmcnulty/azd-maester/issues/2),
[SWA #4](https://github.com/nathanmcnulty/azd-maester/issues/4),
[Caddy #5](https://github.com/nathanmcnulty/azd-maester/issues/5) and
[custom tests #8](https://github.com/nathanmcnulty/azd-maester/issues/8).
All four remain open. The source and native qualification gates belong to the
canonical standalone hosts.

| Host | SWA source and native gate | Caddy source and native gate |
| --- | --- | --- |
| Container Apps Job | [Merged #80](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/80) closes [source #43](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/43) for preparation and lifecycle. [Native #46](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/46) remains open for provider deployment, audience, served bytes and teardown. [Filesystem rehearsal #84](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/84) is a draft. | [Draft #85](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/85) stages the locked 0.2.2 source for [#42](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/42). [Native #45](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/45) remains open. |
| Function App | [Merged #70](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/70) closes [source #37](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/37) for preparation and lifecycle. [Native #40](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/40) remains open for authorized browser access, revocation and exact deployment generation and served bytes. | [Draft #64](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/64) tracks [source #36](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/36). [Native #39](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/39) remains open. |
| Azure Automation | [Draft #77](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/77) stages SWA separately from Caddy. [Source #37](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/37) and [native #40](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/40) remain open. | [Draft #67](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/67) tracks [source #36](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/36). [Native #39](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/39) remains open, including the publisher boundary. |

The Caddy 0.2.2 Reference source is available through
[Reference #213](https://github.com/nathanmcnulty/azd-reference/pull/213).
[Reference #129](https://github.com/nathanmcnulty/azd-reference/issues/129)
records the release hold for signed image provenance, native audience and
ingress, rollback and cleanup. Azure DevOps is outside the viewer issues' scope.

| Host | Drift source | Custom-test source and native gate |
| --- | --- | --- |
| Container Apps Job | Default-off adapter on main with the execution guard from [merged #82](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/82). | Approved package and image-context checks on main. [Source #41](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/41) is closed. [Native #47](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/47) is open with a genuine locked 2.3 offline execution receipt. |
| Function App | The default runner isolates drift. The opt-in adapter is in [draft #56](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/56) and [combined draft #63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63). | The approved package candidate is in [draft #55](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/55) and the combined draft. [Source #35](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/41) is open. |
| Azure Automation | The default runner isolates drift. The opt-in adapter is in [draft #61](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/61). | The approved package candidate is in [draft #60](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/60). [Source #35](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/35) is closed. [Native #41](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/41) is open. |
| Azure DevOps | Default-off runner adapter on main. [Draft #26](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/26) tracks the manual pipeline inputs. | Draft [#51](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/51) tracks approved package selection. [Source #31](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/31) is closed. [Native #35](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/35) is open. |

The [drift design](drift-analysis-design.md#standalone-host-acceptance) lists all
four native drift issues. A closed source issue records its source disposition.
Default-off isolation tests cover the default path. Report access, rollback and
exact-resource cleanup require separate evidence for the active provider path.

## Reproduce the source checks offline

Use clean local checkouts at the exact revisions recorded by
[`verify_maester_migration.py`](../scripts/verify_maester_migration.py).
The Reference checkout must contain the historical SWA pin as a local Git
object. The maintained fixtures require PowerShell 7.6, Pester 6.2.0 and Node.js
22 or later. The verifier uses the checkouts and installed runtimes directly.

```sh
python3 scripts/verify_maester_migration.py \
  --reference /path/to/reference --function /path/to/function \
  --container /path/to/container --automation /path/to/automation \
  --ado /path/to/ado
```

The verifier compares all six SWA workload files in both shipped consumers to
the exact Reference bytes and checks the actual vendor directory against that
inventory. Only the Container consumer adds a local README. Extra files,
missing files and symlinks fail the comparison. The verifier also checks the
lock file set, hashes and the Container lock's upstream tree. It runs the
maintained mock/local SWA publisher and lifecycle fixtures, Container
custom-package and drift fixtures, Azure DevOps drift fixtures and the two
default-off drift isolation suites. Draft
implementations and native activation are outside this verifier's evidence.

Run the inventory regressions from the catalog checkout.

```sh
python3 -B -m unittest discover -s tests -p test_verify_maester_migration.py
```
