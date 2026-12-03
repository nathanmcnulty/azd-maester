# Maester 3.0.0 application password-addition coverage

Maester 3.0.0 closes the default-policy portion of the gap identified against
2.3.0 in WIP #110. Native `CIS.M365.5.1.5.3` checks `passwordAddition` for
applications and service principals. A narrower gap remains when an enabled,
assigned custom app management policy weakens the default. The proposal below
covers that delta and records the stricter CISA date criterion.
[Reviewed WIP crosswalk][wip] · [Exact Maester package][gallery]

## Evidence from the pinned sources

The inspected Gallery archive identified itself as `Maester` version `3.0.0`
and matched the independently supplied SHA-256
`56803c2bfe4091dd25f9a3e2be5b946805ddc8794d08c24c9835b096ef663c10`.
The release source is `c176c6631ed37fcd3bfbc8ae2182d45a05888a3c`.
The package's compiled module and catalogs are the evidence for shipped
behavior. [Release][release] · [Pinned source][maester-source] · [Package][gallery]

| Check | Predicate and limits |
| --- | --- |
| `MT.1002` | `Test-MtAppManagementPolicyEnabled` compares `defaultAppManagementPolicy.isEnabled` to true. An enabled policy with empty restrictions passes. |
| `CIS.M365.5.1.5.3` | `Test-MtCisAppPasswordAdditionBlocked` reads the default policy and creation-date inventories. For each scope it requires default enablement, the first `passwordAddition` entry to have state `enabled`, a cutoff that is absent or at/before current UTC, and zero in-scope objects older than a present cutoff. An object exactly at the cutoff qualifies. With a cutoff, undated apps count against coverage and undated service principals are dated 2019-01-01 UTC. The service-principal inventory excludes two Microsoft owner organizations and managed identities. It reads no custom policies or assignments. |
| ScubaGear `MS.AAD.5.5v1` | The pinned Rego requires a `passwordAddition` entry in both default scopes and checks each matching entry for state `enabled` and an all-objects date (ISO year-one UTC or its legacy .NET equivalent). It flags enabled custom policies with a non-enabled matching restriction and at least one `AppliesTo` entry. The result is based on an empty issue set, with no separate check of default `IsEnabled`. It does not resolve every possible custom cutoff or missing-evidence case. [Baseline][baseline] · [Rego][rego] |
| Optional `ZTA.21775` | The only optional pack shipped in the archive is `maester.zero-trust-assessment` 0.1.0. Its catalog cross-references `MT.1002`; its runner imports a report or invokes a separate ZeroTrustAssessment module. At the manifest's minimum version, 3.1.0, the source uses default-policy enablement and searches for an enabled credential restriction of any type in either scope. It reads no custom policies or assignments. Inventory rows such as `ZTA.21772`, `ZTA.21774` and `ZTA.21896` describe existing credentials. [Pack archive][gallery] · [ZeroTrustAssessment 3.1.0 source][zta] |

The archive search covered `Maester.psm1`, the native test catalog and metadata,
`builtin-pester/`, and the bundled pack catalog, manifest and scripts. The
neighboring CIS checks 5.1.5.4–6 cover password lifetime, custom password
addition and certificate lifetime. A restriction on client-generated passwords
is a distinct control from blocking password addition generally. [Graph v1.0 policy semantics][graph]

### Prior proposals and catalog ownership

- The closed CIS v7 request and its original omnibus PR already led to the
  native default-policy check in the split implementation. Reuse that coverage
  and its test ID. [Upstream issue #2237][cis-issue] · [PR #2399][cis-original] · [PR #2411][cis-pr]
- Searches of Maester issues and PRs for `passwordAddition`, `password addition`,
  `custom app management`, `app management`, `MS.AAD.5.5` and `5.1.5.3` surfaced
  the CIS work. No dedicated assigned-exception proposal surfaced in those
  searches on 2026-12-03. This is bounded by GitHub search indexing.
- Catalog tracker #51 tracks upstream releases, verifies exact packages and
  deduplicates version qualification proposals. This proposal uses the same
  3.0.0 artifact identity for a control-level assessment. [Catalog PR #51][tracker]

## Draft upstream issue

**Report assigned app management policy exceptions to password-addition blocking**

Keep `MT.1002` as the default-policy enablement signal and preserve the
default-policy result from `CIS.M365.5.1.5.3`. Add effective-policy evidence for
both application and service-principal assignments, either as a separate
exception check or as a clearly identified part of a future CISA mapping. Use
the restriction defined by an enabled assigned custom policy when present and
fall back to the corresponding default scope when the custom policy omits
`passwordAddition`. Report actual exemptions by object type and reason, with
safe aggregate counts. An enabled custom policy with an explicit disabled
restriction and affected assignments is a finding. An enabled custom cutoff
that leaves assigned objects outside the block is also a finding when the
effective dates establish that result. Missing assignment pages, unreadable
policies and ambiguous state or dates should produce an evidence gap when a
pass cannot be established. [Graph v1.0 policy semantics][graph] · [Pinned ScubaGear rule][rego]

Acceptance cases for offline regression tests:

| Synthetic input | Expected evidence |
| --- | --- |
| Enabled default, app restriction only or SP restriction disabled | Enablement passes, default block fails for the SP scope. Mirror the missing-scope case for apps. |
| Both default scopes block all objects and there are no overrides | Default and effective coverage pass with complete evidence. |
| Both scopes block by default, enabled custom policy explicitly disables `passwordAddition` and is assigned | Default coverage passes. Effective coverage reports the exemption. Exercise an app and an SP independently. |
| Custom policy is unassigned, disabled, or omits `passwordAddition` | No exception from that policy. With complete evidence, the applicable default supplies the result. |
| An applicable cutoff leaves pre-cutoff objects uncovered | Show the affected scope and cutoff. Exercise objects before, at and after the cutoff. If advertising CISA parity, show that a finite default date misses the all-objects criterion even when today's inventory passes. |
| Policy or assignment reads are incomplete | Report the evidence gap explicitly. A known exemption remains a finding even when other assignments could not be evaluated. |

For a minimal reproducer, supply an enabled default with enabled
`passwordAddition` at the all-objects date in both scopes, one synthetic
application and one synthetic service principal. Link the application to an
enabled custom policy with `passwordAddition` disabled, then repeat with the
link on the service principal. The packaged default check has the same result
with or without the assignment because its inputs contain only defaults and
object dates. The proposed effective check should distinguish these cases.
Report the test ID, package version, scope, policy/restriction state, cutoff,
assignment evidence completeness and reason counts. Use synthetic IDs for a
public reproduction and omit tenant payloads and credential values.

## Verification observed vs inferred

**Observed.** Eight offline assertions ran the two unchanged function bodies
extracted from the hash-verified module with PowerShell's parser. A local
Graph stub returned only the synthetic default and the two inventories and
rejected unexpected routes. The result writer was stubbed. MT/CIS results
were pass/fail for enabled-only, app-only, SP disabled and SP before cutoff.
They were pass/pass for finite cutoffs exactly at the supplied dates,
both scopes blocking, and the same input with synthetic custom assignment
data. Both failed when the default was disabled. The assignment data was
purposefully extra input and the packaged check did not consult it.

**Inferred.** The expected effective-policy findings follow from documented
Graph precedence and the pinned ScubaGear source. The ScubaGear rule and
optional ZTA engine were inspected statically. These checks do not establish
live enforcement, permission sufficiency, host compatibility, report
publication behavior or coverage from separately installed packs, newer ZTA
versions or imported reports of unknown provenance.

[wip]: https://github.com/nathanmcnulty/azd-work-in-progress/blob/0f0b868c479ad06f4757f5bf854791f1f7847dfe/azd-scubagear/README.md
[release]: https://github.com/maester365/maester/releases/tag/3.0.0
[maester-source]: https://github.com/maester365/maester/tree/c176c6631ed37fcd3bfbc8ae2182d45a05888a3c
[gallery]: https://www.powershellgallery.com/packages/Maester/3.0.0
[baseline]: https://github.com/cisagov/ScubaGear/blob/6e5a1a421b36c5a1fb3fd983b8c4bcd5b7a6c61d/PowerShell/ScubaGear/baselines/aad.md#L637
[rego]: https://github.com/cisagov/ScubaGear/blob/6e5a1a421b36c5a1fb3fd983b8c4bcd5b7a6c61d/PowerShell/ScubaGear/Rego/AADConfig.rego#L1093-L1213
[zta]: https://www.powershellgallery.com/packages/ZeroTrustAssessment/3.1.0/Content/tests%5CTest-Assessment.21775.ps1
[graph]: https://learn.microsoft.com/en-us/graph/api/resources/applicationauthenticationmethodpolicy?view=graph-rest-1.0
[cis-issue]: https://github.com/maester365/maester/issues/2237
[cis-original]: https://github.com/maester365/maester/pull/2399
[cis-pr]: https://github.com/maester365/maester/pull/2411
[tracker]: https://github.com/nathanmcnulty/azd-maester/pull/51
