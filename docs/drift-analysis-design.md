# Optional configuration drift analysis

MCAT-006 records the drift design and discovery that started at catalog revision
`870cbe89dc00928935e145eb33e9799361221de0`. It covers explicit JSON configuration
baselines. Comparing historical Maester pass/fail reports is a separate feature.
MCAT-011 coordinates the four standalone hosts. [Issue #2](https://github.com/nathanmcnulty/azd-maester/issues/2)
remains open for host feature behavior, report access, rollback and cleanup.

## Existing behavior and compatibility

The locked Maester 2.2.0 module exports `Compare-MtJsonObject` and accepts
`Invoke-Maester -DriftRoot`. Its bundled
`maester-tests/Maester/Drift/MT1060Drift.tests.ps1` discovers immediate child
folders, each with `baseline.json`, `current.json` and optional `settings.json`.
Four checks cover input validity, missing baseline properties and changed values.
Reuse this upstream comparison and rendering rather than adding another engine.

The [command reference](https://maester.dev/docs/commands/Invoke-Maester/)
confirms the parameter, but documentation can describe newer releases. This
assessment used the actual 2.2.0 package: `Maester.psm1` SHA-256
`53E80F21006FCEFFFA79F4D2F84D470BBADA9207114AAAB5EA85EDC8CC8BDA1E`.
Seven synthetic calls confirmed equal values, changed values, missing properties,
ignored extra current properties, array ordering, excluded names and ignored
scalar roots. They did not execute the upstream Pester suite, `Invoke-Maester`,
a collector or a report publisher. Separately, an empty current object produced
a comparison error during the attempted missing-property case.

Important limits:

- Only baseline properties are traversed; extra current properties are ignored.
  This is selected-property monitoring, not complete tenant configuration parity.
- Arrays are positional. Producers must define stable ordering for unordered
  collections; arbitrary sorting can change ordered policy semantics.
- Scalar roots can produce no differences. Require nonempty JSON object roots,
  explicit data schemas and a missing-property negative before enabling a case.
  Empty/malformed inputs or any comparison error must fail the run's drift gate.
- Exclusions match property names, including nested occurrences. Review the exact
  list with the baseline; exclusions must not grow automatically.
- Details contain paths and expected/actual values. Existing identity redaction
  does not establish redaction for arbitrary configuration values.
- `DriftRoot` sets process-level `MAESTER_FOLDER_DRIFT`. Omitted or invalid roots
  do not reliably clear a previous value. Clear it for disabled runs, and set and
  restore it with `try/finally` for enabled runs, including exceptions.

The October discovery found no explicit `DriftRoot`
parameter or `MAESTER_FOLDER_DRIFT` handling at these revisions:

| Host | Revision | Integration point |
| --- | --- | --- |
| [Automation](https://github.com/nathanmcnulty/azd-maester-azureautomation/tree/47a1a62eedfb1d147216d7fcf1e0cd1365b66383) | `47a1a62eedfb1d147216d7fcf1e0cd1365b66383` | `scripts/Invoke-MaesterAutomationRunbook.ps1`, line 449 |
| [Container Apps Job](https://github.com/nathanmcnulty/azd-maester-containerappjob/tree/1f34605d23e4f0536c9215d21f6368d98f5c30f4) | `1f34605d23e4f0536c9215d21f6368d98f5c30f4` | `scripts/Invoke-MaesterContainerJob.ps1`, line 364 |
| [Function](https://github.com/nathanmcnulty/azd-maester-functionapp/tree/76976139f2026917484a91223ba278e9aa1fc058) | `76976139f2026917484a91223ba278e9aa1fc058` | `src/MaesterTimerTrigger/run.ps1`, line 430 |
| [Azure DevOps](https://github.com/nathanmcnulty/azd-maester-azuredevops/tree/80dd3bcab64cdbf5adafd7131f5ea47b378065f6) | `80dd3bcab64cdbf5adafd7131f5ea47b378065f6` | `scripts/Invoke-MaesterAzureDevOpsRun.ps1`, line 495 |

Standalone repositories own host implementation. Their current source and
qualification paths are listed below.

### October suite qualification and default-off isolation

Actual offline `Invoke-Maester` qualification on PowerShell 7.6.6/Pester 6.2.0
subsequently executed the locked 2.2.0 drift suite and generated reports. Eleven
synthetic cases discovered 44 tests, with 33 passes and 11 intentional negative
failures. Scalar roots and malformed settings passed all four checks, confirming
the need for input validation. Omitting `DriftRoot` in a reused process ran the
same 44 checks again through the inherited variable. An empty root produced a
failed discovery container/report while TotalCount and ErrorCount were both zero;
count fields alone cannot establish a healthy run. Synthetic changed values
appeared in the generated JSON/Markdown details.

[Container Apps Job PR #30](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/30)
described the original default-off isolation. That PR is closed unmerged. Its
[source-bound qualification](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/f8510a3d27cdb328999531c7f2d6bc783413a5fa/docs/drift-isolation.md)
records actual suite hashes, cases and limits. Using that production configuration
and invocation block with the unchanged upstream suite and an ordinary synthetic
test ran exactly one ordinary test, excluded drift and restored the inherited
root. That offline isolation check establishes neither native job execution
nor report publication or access. MCAJ-009 records the isolation work, and
MCAJ-010 tracks the approved-input adapter and native qualification.

The four standalone hosts also had independently reviewed isolation candidates
during that October work. This table attributes those historical checks to the
exact source that ran.

| Host | Candidate PR | Immutable source | Isolation / future adapter |
| --- | --- | --- | --- |
| Container Apps Job | [#30](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/30) | `f8510a3d27cdb328999531c7f2d6bc783413a5fa` | MCAJ-009 / MCAJ-010 |
| Automation | [#29](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/29) | `f9b7c4df2eb2281fffccf26c80e69c4fc694ed39` | MAUTO-009 / MAUTO-010 |
| Function | [#29](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/29) | `b77eec4673880ba9e0df2395a2f159861fa6f279` | MFUNC-009 / MFUNC-010 |
| Azure DevOps | [#25](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/25) | `385f613a15e640cff0b6e084440665b842b24ca6` | MADO-011 / MADO-012 |

Each host's production configuration/invocation blocks were exercised with the
real locked Maester pipeline, an unchanged upstream suite copy and an ordinary
synthetic test. Only the ordinary test ran and inherited state was restored.
HTTP/authentication tripwires recorded no attempts; offline connection flags and
local report outputs bounded the checks. Native runtime, workload identity,
publisher/access and rollback/cleanup evidence stay host-owned. Qualifying this
disabled boundary does not qualify an enabled drift adapter or justify extraction.

## Standalone host acceptance

Source refs and issue states were checked on 2026-12-26. Nathan McNulty owns
repository and catalog coordination for these four host streams. Each native
issue still needs its designated operator and an approved target and data packet.

| Host | Current implementation source | Remaining acceptance |
| --- | --- | --- |
| Container Apps Job | MCAJ-010 · [Main at `d054e564`](https://github.com/nathanmcnulty/azd-maester-containerappjob/tree/d054e5642471b9a1f66ec7053b0dbf9276a2882d) includes the default-off adapter via [#62](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/62) ([`ea3ed5c5`](https://github.com/nathanmcnulty/azd-maester-containerappjob/commit/ea3ed5c5743eb804e8bf7797df872fe7557cfe11)) and [#82 execution guard](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/82). [Merged #89](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/89) adds an offline staging command that binds both manifest digests and removes the owned stage. [Host stack #39](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/39) is closed. The stock launcher still refuses drift arguments. | [Container #44](https://github.com/nathanmcnulty/azd-maester-containerappjob/issues/44) tracks the approved synthetic packet, exact job, locked suite execution, report privacy and audience, rollback and owned cleanup. |
| Azure Automation | MAUTO-010 · [Main at `b0e2c791`](https://github.com/nathanmcnulty/azd-maester-azureautomation/tree/b0e2c791e567dde86cff5effb903b040fc663b06) keeps drift disabled in the default runbook. [Merged #61](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/61) ([`d6f1064d`](https://github.com/nathanmcnulty/azd-maester-azureautomation/commit/d6f1064dc93fb1aca857b3f8b34178bdbc634246)) adds the separate unscheduled approved path. [Merged #84](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/84) fixes What-If discovery and target bindings in the ordinary-runner path, independently of #61. [Source issue #38](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/38) is closed. | [Automation #42](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/42) tracks the integrated worker, managed identity, private inputs and reports, retention, rollback and cleanup. [Host stack #33](https://github.com/nathanmcnulty/azd-maester-azureautomation/issues/33) is closed. |
| Function App | MFUNC-010 · [Main at `8eca205e`](https://github.com/nathanmcnulty/azd-maester-functionapp/tree/8eca205ed1d5e7505abe101970b395ca0f81d1d1) keeps drift disabled in the default runner. [#56](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/56) reached main through [#63](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/63) ([`0c8f859a`](https://github.com/nathanmcnulty/azd-maester-functionapp/commit/0c8f859a7dae18487c18ef1a715dfa724f45eafb)), which adds the opt-in validation path for the locked Maester 2.2 package and create-only drift archive. [Source issue #38](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/38) is closed. | [Function #42](https://github.com/nathanmcnulty/azd-maester-functionapp/issues/42) tracks an approved Linux worker on PowerShell 7.6 or later, exact package, locked suite, private report access and retention, rollback and cleanup. |
| Azure DevOps | MADO-012 · [Main at `6fd39719`](https://github.com/nathanmcnulty/azd-maester-azuredevops/tree/6fd397199db3473f54d29a03f9e27a0e0fd77155) includes the opt-in data-only adapter in the runner. The heads of open drafts [#25](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/25) and [#26](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/26) ([`4ea91e97`](https://github.com/nathanmcnulty/azd-maester-azuredevops/commit/4ea91e976742f178b74a6eccb54b81d428b56151)) reached main via [#55](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/55) ([`ab6229c0`](https://github.com/nathanmcnulty/azd-maester-azuredevops/commit/ab6229c0b157d63bc54f6fab581f093544cc3689)). [#63](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/63) hardened execution and [#78](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/78) guarded private output paths. The pipeline YAML exposes no drift parameters at either #26 or main. [Host stack #29](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/29) is closed. | [Azure DevOps #32](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/32) still needs an authorized organization member, hosted invocation, exact data-only inputs, locked suite outcomes, private report access and retention, rollback and cleanup. |

The [standalone verifier](standalone-migration-verification.md#reproduce-the-source-checks-offline) runs drift fixtures at its pinned revisions.
The Container and Automation pins predate the main revisions above.

A closed source issue records source disposition. The four native issues remain
open. Their acceptance requires the actual approved workload and report, access,
rollback and cleanup evidence. A tenant operation requires separate approval.

## First implementation contract

Start with explicitly enabled, data-only local artifacts selected by an
administrator. Automatic baseline capture, tenant-wide collection, remediation,
background upload and baseline approval are outside this first implementation.
With drift disabled, preserve the existing assessment/report contract and prevent
discovery through ambient folders or an inherited drift environment variable.

Bind a manifest to schema version, nonzero tenant ID, environment/host, run ID,
immutable baseline revision and approval reference, current export producer and
revision, acquisition time, case IDs, schema/normalization revision, exclusions,
file lengths and SHA-256 hashes. Current input must match the selected run/target
and its declared freshness policy. Stale, foreign or unbound input cannot be
reported as current configuration. Digests prove bytes, not origin, collection
completeness or approval.

Initial limits: 32 cases, 1 MiB per JSON file, 16 MiB total, JSON depth 32. Require
unique bounded case IDs, fixed filenames, nonempty object roots and complete
manifest/file parity. Reject path traversal, links/reparse points, collisions,
unknown files, malformed/duplicate keys and changed bytes. Copy verified inputs
to an owned private run directory and execute only those bytes. Do not discover
scripts from the data artifact. Wire only the locked built-in drift suite and
selected data into the existing invocation/test-selection path.

Export producers own the allowlisted schema and normalization: omit secrets,
tokens, personal data and sensitive descriptions before creating inputs. The
first pilot uses synthetic non-sensitive configuration. Do not promise a general
redactor for arbitrary Graph responses. Review actual HTML/JSON/Markdown, logs
and job streams for output privacy, access and retention.

Keep baseline versions immutable. A separately reviewed administrator change
approves a new digest; drift, failed collection and missing files never update
the baseline. Rollback selects a previously approved digest or disables drift.
Cleanup removes only receipt-bound run artifacts and preserves approved baselines,
ordinary reports and another deployment's data.

## Permissions, components and acceptance

Local comparison requires no new Graph scope, Azure role, consent, credential or
service. Existing assessment permissions remain host-owned. A future collector
must name its exact API/resource and minimal permission delta. Neither this design
nor an artifact manifest authorizes collection or grants. Future storage transport
needs separate ownership, permission and lifecycle review.

Reuse the locked comparison and host report/failure contracts. A shared adapter
belongs in `azd-reference` after two real host integrations prove the boundary.
Release through the reference workflow, vendor reviewed immutable revisions and
hashes, and keep each host self-contained. This design adds no runtime fetch or
unused component lock.

MCAT-011 coordinates the canonical host tasks above. Apply this acceptance
contract to each selected host:

1. On PowerShell 7.6+/Pester 6.2, prove disabled behavior and actual locked suite
   discovery with equal, changed, missing and malformed inputs. An absent suite,
   zero discovered cases or comparison error cannot pass. Extra fields and order
   follow the documented selected-property model.
2. Cover manifest, tenant/run/source/freshness, changed bytes, JSON shape,
   duplicate keys, limits, paths/links, exclusions and inherited environment.
   No collector or unrelated test runs on invalid input. Verify restoration in a
   reused process, including failure paths.
3. Preserve report generation/publication failures and receipts. Add nonsecret
   hashes, target/run, expected/discovered case counts and separate comparison,
   report and publication outcomes. Inspect generated output for planted synthetic
   sensitive markers before any real-data pilot.
4. Independently review one adapter, then qualify the same contract in a second
   host before extracting a component. Native execution, report access, rollback
   and exact cleanup need separate evidence. Comparator calls prove none of those.
