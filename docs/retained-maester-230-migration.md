# Retained Maester 2.3 migration: assessment runtime slices

These are bounded source slices of issue #41, not completion of the
four-host or reviewed-consent migration. New deployments still belong in the
standalone templates. No native deployment or authentication is qualified here.

## Dependency and source record

The integration preserves both existing catalog drafts:

- Runtime #39: `ac43ace6c30f7a77d0a02bd7b1e207564eee3054`.
- Drift/catalog #40: `a5003aecf892186efcb47cd7489495b2d0783fc0`.

The only integration conflict is the validation dependency step; the stricter
#40 PowerShell 7.6 guard and pinned Pester 6.2.0 import are retained. Neither
upstream draft is modified or considered merged by this local integration.

The Function package lock, assessment evidence module and focused tests are
exact copies from standalone Function draft #44 at
`a3f9bc84c9b7551d34734d2a632aa5ea14d19fe2`. The package is Maester 2.3.0, SHA-256
`95F720822D04271F5E15F4665BC017111DC72E17B97E5D0525CB4EC2FF5BD0B0`.
The retained timer was originally copied from that same revision, including the
reviewed Blob `x-ms-date` header fix. It is now a maintained variant that rejects
errors emitted by `Invoke-Maester` before uploading reports. The runtime contract
records the original standalone commit and hash alongside the maintained timer
hash. Earlier provenance remains under `previousSource`.

## Changed behavior

The timer imports the locked 2.3.0 module and requests structured assessment
results plus JUnit output. It requires a nonempty, correctly bound HTML report,
consistent counts, executed core checks, and no unexplained runtime/setup errors.
Policy findings remain findings, not transport or assessment-execution failures.
Drift remains disabled before discovery and inherited drift state is restored.
Telemetry and automatic version checks are disabled for this invocation.

The Function packager already stages the entire `src` tree, including the new
assessment evidence module. Existing catalog target binding, private report
publication, validation trigger, request/receipt semantics, FC1/B1 topology,
identity behavior and deployment hooks are preserved. The runtime change grants
no permission and creates no new resource or schedule.

## Remaining acceptance

- Complete the retained Container host/delivery migration and migrate Azure DevOps
  with their own dependency reconciliation; do not copy unrelated enabled-drift code.
- Adopt reviewed hook/coordinator consent in all four hosts and `shared/scripts`.
  The existing retained hooks and their Extended/default permission behavior are
  unchanged by this runtime-only slice. Do not infer consent readiness from a
  passing offline Function test.
- Complete registered all-host checks, pinned Bicep compilation and real-package
  compatibility qualification for each changed runtime; report results separately
  from hosted checks and platform skips.
- Independently review each final tree, publish only after approval, and verify
  exact-head hosted checks. Issue #41 remains open.
- Separately qualify native Function deployment, bundled-package loading,
  managed-identity effective access, private report retrieval, request-bound validation receipts,
  rollback and cleanup with exact approved targets. No source test proves these.

The standalone-style real-package compatibility script is an explicit local
qualification command, not automatically discovered by the existing hosted
`*.Tests.ps1` suite. Do not report hosted real-package execution unless its
separate command was actually run.

## Automation follow-through

The Automation runbook embeds the exact pure assessment gate and invocation
configuration/boundary from standalone draft #49 at
`0385b7973435a75922f9ad93b7ac8e053092d2a2`. The file remains a maintained catalog
copy, not an exact whole-file copy: existing imports, managed-identity setup,
schedule ownership, private publication and validation interfaces remain intact.
The runtime-contract lock preserves the original source record and records this
scoped adoption separately. The Blob date header follows reviewed #50.

Both the Bicep package pin and runbook byte verifier use the same Maester 2.3.0
package/hash above. The immutable seed is upstream commit
`7413c42d3fcc724dfea94d2726e690ddd364d914`, SHA-256
`87CEB74D50309360C592816BFC963A6D370B66C51AE71D45A01117651BF7F5A8`.
It remains unscheduled; postprovision must publish the local maintained runbook
before creating the schedule association. No role, schedule or topology is added.

Emitted invocation errors fail closed while internally handled assertion/probe
errors do not falsely reject legitimate policy findings. The gate still checks
structured test errors, core execution, JUnit accounting and the exact report.
The explicit local real-package harness covers six synthetic modes: policy,
runtime error, setup error, after-all error, discovery error and core skipped.
Diagnostic-only projection tests from standalone #50 are excluded because this
slice does not adopt its private diagnostic artifact feature.

The existing catalog Automation validator remains job-status/stream-based.
It does not gain the standalone job-content-bound assessment receipt protocol;
passing offline tests is not end-to-end job-bound assessment verification.
Reviewed setup-consent, runtime-only validation modes, new failure diagnostics,
and native host acceptance remain separate work.

## Optional mail dispatch

Mail remains held before mail-specific token acquisition, rendering, claim
requests or dispatch. Recipient configuration remains available. Azure DevOps
still requires an explicit mail capability and reports `mail.CutoverHeld` when
it is requested. Ordinary report publication keeps its assessment gates.

Offline protocol tests use inert transports. The candidate claims in the
private `latest` container using the existing Storage OAuth scope. Only a
numeric 201 without an error code grants a fresh claim. An exact typed conflict
suppresses replay. Claim and dispatch requests disable client retries and
redirects. A lost response remains uncertain, and the claim is retained. A
crash after claiming may suppress an unsent notification. An HTTP 202 leaves
delivery unverified.

### First use or migration

The superseded draft used the same execution digest under
`archive/maester-mail-dispatch/<lane>/<digest>.json`. Archive lifecycle deletes
objects after 365 days. An absent archive marker can therefore mean an earlier
dispatch occurred. Changing the account, claim path or deployment generation
does not establish that an incoming execution is new.

A fresh deployment can establish a boundary if its reviewed evidence binds
the exact tenant, host incarnation, deployed source revision, accepted trigger
and private claim account/container. It must establish that no older worker,
queue message, schedule occurrence or pipeline retry can run under the new
boundary. A reused deployment needs an independently established fence or a
complete durable tombstone inventory. An archive listing cannot reconstruct
expired claims. If older claim locations could have been used, a surviving
claim in any of them suppresses dispatch. A denied, missing or ambiguous
historical lookup leaves the execution held unless independent evidence has
already excluded that execution from historical dispatch. A cutover must
prevent older producers from writing while history is reconciled.

| Lane | Evidence a future admission check needs |
| --- | --- |
| Azure Automation | The provider job record binds the runbook and Automation account incarnation to a job created after the fence. An opaque job GUID alone cannot establish order. |
| Container Apps Job | The provider execution record binds the exact job incarnation and execution to a creation after the fence. Replicas use that same execution; a name prefix or replica start time cannot establish eligibility. |
| Function timer | The actual monitored due occurrence is after the fence and comes from the bound app incarnation. A late replay can start after the fence with an older due time. |
| Function validation | A durable request receipt binds the validation request ID to the app incarnation and issuance after the fence. A newly started worker processing a queued GUID is insufficient. |
| Azure DevOps | The immutable build record and reviewed organization, project and definition identify a build queued after the fence. A job attempt or a copied build ID cannot establish eligibility. |

The maintained mail callers do not verify these provider records or a protected
cutover receipt through their existing scopes. None uses a caller-supplied date,
environment toggle, resource name or successful storage probe as an admission
decision. The production hold is enforced for both older and newer-looking
execution keys. The offline tests exercise that hold and separately exercise
persistent replay after modeled archive expiry. Live mail remains unqualified.

## Container assessment follow-through

The retained Container runner now pins the reviewed Maester 2.3.0 package and
uses the same exact pure assessment gate as the reviewed retained Function copy
(original standalone Function a3f9bc84c9b7551d34734d2a632aa5ea14d19fe2).
The invocation follows standalone Container #52 at
939b52eb0299ddb7171b1aaf4fb26d8c0a306af7: structured output, JUnit, exact
assessment.html binding, core-test execution and classified failures. A genuine
policy finding is accepted; invalid/incomplete execution is rejected before
report storage publication. Drift is excluded before discovery and inherited
MAESTER_FOLDER_DRIFT is cleared only during invocation and restored in finally.
The assessment slice originally paired the gate module with both Azure Files
paths. Current consent setup leaves runtime publication disabled while the
deployment hold is active. Only Maester changed in the assessment package lock.

The provisioning hold was documented in `0a9b71b`, enforced in
`Run-AzdPreProvision.ps1` in `2dfb379`, then moved ahead of nested
`azd up` resource preparation in `0b68464`. The root guard also reports it.
The retained deployment hooks stop before preparing resources or running the
wizard.

The ACR recipe now uses the verified archive and digest-pinned .NET 10
dependency image from [standalone #75](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/75).
The build script adopts the [native Dockerfile path from #78](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/78),
revalidates subscription state before the remote build and job update, and
verifies the management token against the selected tenant and subscription.
The follow-on [retained keyless candidate](../container-app-job/docs/keyless-runtime-delivery.md)
replaces the template's Shared Key environment registration and job mount. The
candidate retains Maester 2.3.0. The assessment runner already captures emitted
errors before publication, which covers the failure fixed independently in
[standalone #77](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/77).

The retained provisioning hold remains in place. Existing catalog resources and
ownership receipts require their own reviewed migration and recovery plan. The
new Blob and ACR delivery paths require native startup, exact identity and
publisher access, private assessment/report readback, rollback, and owned
cleanup before the hold can be reconsidered.
