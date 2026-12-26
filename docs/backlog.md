# Backlog: nathanmcnulty/azd-maester

> Generated from `docs/backlog.json`. Edit the JSON source and regenerate this file.
> Standard: [azd agent backlog standard](https://github.com/nathanmcnulty/azd-reference/blob/main/standards/agent-backlogs.md). This link is review guidance, not a runtime dependency.

- **Schema version:** 1.0.0
- **Repository:** nathanmcnulty/azd-maester
- **Source revision:** `9c86e879f43de090f6fbee0fbb5f35ecbc83c374`
- **Captured:** 2026-10-07
- **Items:** 12

## MCAT-001: Reconcile this backlog with current source and active work

- **Kind:** discovery
- **Priority:** P1
- **Status:** done
- **Wave:** 0
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Plans and implementation evidence are spread across files; the captured source can change while other tasks work.

**Scope:**

- docs/backlog.json
- docs/backlog.md
- Existing roadmap, execution status, open issues and pull requests &lpar;read-only&rpar;

**Acceptance:**

- Classify each candidate as implemented, still open, superseded or awaiting evidence; retain source links and reasons.
- Inspect dirty state, remotes, worktrees and local environment presence without reading secrets; avoid duplicate work with active owners.
- Resolve the actual offline validation commands and record exact current default-branch/working-tree provenance; do not copy historical live passes to newer code.

**Validation:**

- git status --short
- git remote -v
- git worktree list --porcelain
- Read the applicable instructions and validation workflow; read gh issue list and gh pr list for the named repository using nathanmcnulty. Do not create or modify issues/PRs.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- README.md
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/26
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/28
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/30

**Evidence:**

- Reconciled against current main 4b6328701541126e677abc9400a35092d4cd6f66 in a clean worktree. Issues &num;24, &num;25 and &num;27 are resolved by merged PR &num;28 after the partial PR &num;26 runner fix; issue &num;29 is resolved by merged PR &num;30. Issues &num;2, &num;4, &num;5, &num;8 and &num;12 through &num;15 remain open and map to the proposed feature/migration items. Existing GUI, runtime-pin and README worktrees were inventoried and preserved; no .azure or .env path was present.
- Issue &num;27 source resolution is PR &num;28&colon; Resolve-DeploymentTarget.psm1 in all four variants, setup/pre/post scripts and DeploymentTargetBinding.Tests.ps1 bind mutations and receipts to authoritative azd environment/deployment outputs. Issue &num;29 source resolution is PR &num;30 at current main&colon; automation-account/README.md now names Invoke-RunbookValidation.ps1 with required target parameters; documentation validation did not run an Azure job.
- Current-base combined offline Pester validation passed 124/124 across root, Automation, Container App Job, Function App and Azure DevOps suites. Provider-looking test messages were produced by mocks; no Azure, Graph, schedule, report delivery or endpoint operation ran.

**Review and authorization note:**

Review MCAT-001 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-007: Pin legacy runtime dependencies and define ownership of diverged nested sources

- **Kind:** discovery
- **Priority:** P1
- **Status:** done
- **Wave:** 0
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open report captured 2026-10-03 during execution reconciliation. Another code-quality task may own an active fix; inspect its PR and current source before dispatch.

**Scope:**

- Linked issue and current source &lpar;read-only&rpar;
- Repository-local backlog evidence

**Acceptance:**

- Read the linked issue and current default branch; classify the exact defect, current owner and evidence gap.
- Record a current PR or verified resolution before selecting any implementation; preserve broader feature and live acceptance gates.

**Validation:**

- Read current issue and PR state using nathanmcnulty; do not modify or close issues during reconciliation.
- Inspect dirty state and worktrees; resolve the exact current revision and relevant offline commands before implementation.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/25
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/28

**Evidence:**

- Issue &num;25 is fixed by merged PR &num;28 at d7e65b34b8e37ab7d73b156919f1ae77984602c6&colon; each legacy variant carries immutable runtime package locks, installers and explicit runtime-contract provenance while remaining independently deployable. The PR reports independent byte review, the full offline Pester suite, four Bicep builds, parser and provenance checks; no grants, deliveries, schedules or endpoint changes occurred.

**Review and authorization note:**

Review MCAT-007 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-008: Legacy nested runners and validators can report success after execution failures

- **Kind:** discovery
- **Priority:** P1
- **Status:** done
- **Wave:** 0
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open report captured 2026-10-03 during execution reconciliation. Another code-quality task may own an active fix; inspect its PR and current source before dispatch.

**Scope:**

- Linked issue and current source &lpar;read-only&rpar;
- Repository-local backlog evidence

**Acceptance:**

- Read the linked issue and current default branch; classify the exact defect, current owner and evidence gap.
- Record a current PR or verified resolution before selecting any implementation; preserve broader feature and live acceptance gates.

**Validation:**

- Read current issue and PR state using nathanmcnulty; do not modify or close issues during reconciliation.
- Inspect dirty state and worktrees; resolve the exact current revision and relevant offline commands before implementation.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/24
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/26
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/28

**Evidence:**

- Issue &num;24 is fixed in current main by PR &num;26 and completed by merged PR &num;28&colon; Automation, Container, Function and Azure DevOps runners now fail on invocation, missing reports and publication errors; validation triggers and receipts are correlated and packaging fails closed. PR &num;28 reports the full offline Pester suite and four Bicep builds. No hosted run or report delivery is claimed.

**Review and authorization note:**

Review MCAT-008 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-002: Make standalone migration and remaining catalog support explicit

- **Kind:** maintenance
- **Priority:** P1
- **Status:** done
- **Wave:** 1
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

The root is a guard/catalog and the four standalone hosts are the long-term source; backlog work must not duplicate host fixes.

**Scope:**

- README.md
- docs/
- azure.yaml

**Acceptance:**

- Map each legacy folder to its canonical standalone host and move future work to that host backlog.
- Root remains non-deployable and folder commands remain accurate during migration.
- Archive or remove folders only after separate authorization and verified history/evidence; no implicit cleanup.

**Validation:**

- Use the offline commands in the registered validation workflow; record the exact commands, revision and results before implementation is complete.
- Run focused tests for changed behavior from tests/; fixtures do not prove live-service or endpoint behavior.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- README.md
- azure.yaml
- scripts/Run-AzdRootGuard.ps1
- https&colon;//github.com/nathanmcnulty/azd-maester-azureautomation/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-containerappjob/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-azuredevops/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-azuredevops/pull/18
- https&colon;//github.com/nathanmcnulty/azd-maester/issues/12
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/81
- https&colon;//github.com/nathanmcnulty/azd-maester-azuredevops/issues/34&num;issuecomment-7910190767
- https&colon;//github.com/nathanmcnulty/azd-maester/issues/13
- https&colon;//github.com/nathanmcnulty/azd-maester/issues/14
- https&colon;//github.com/nathanmcnulty/azd-maester/issues/15

**Evidence:**

- At exact base 9c86e879f43de090f6fbee0fbb5f35ecbc83c374, README.md maps each retained legacy folder to its canonical standalone repository, host backlog, standalone azd init source and accurate legacy folder command. Read-only GitHub metadata confirmed all four hosts are unarchived with main as the default branch, each README names the documented azd init source, and each docs/backlog.json exists.
- The repository root remains non-deployable&colon; azure.yaml routes preup and preprovision through scripts/Run-AzdRootGuard.ps1, and a focused offline invocation rejected the root while printing all four retained folder commands. No folder was removed or archived.
- At the original inventory, issues &num;12 through &num;15 were open. Standalone Azure DevOps PR &num;18 merged as 6d1930742b93b16dfaf61bc0ceb8f215f6eff5f4 and only repairs repository staging when TEMP is absent with focused cleanup tests; this documentation does not close those issues or claim a future Reference wizard correction or standalone consumer update.
- Catalog &num;81 merged retained publication and receipt-bound teardown in 3733fe6028213ec1ef04387c34c87980725f7b3a. Standalone &num;34 closed with native publication, checkout, replay and cleanup evidence at 17e728163430dfc99f24ef6580f813ba09baeff9. Catalog &num;12 remains open for native qualification of the retained hooks.
- Registered offline validation passed 124/124 Pester tests, four Bicep builds and repository-wide PowerShell parsing. Focused mapping checks verified the four standalone links, default branches, README sources and host backlogs. Only README.md and canonical/generated backlog documentation changed; no runtime, deployment, authentication, cloud, publication or cleanup action occurred.

**Review and authorization note:**

Review MCAT-002 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-003: Feature&colon; Add support for custom Maester tests

- **Kind:** discovery
- **Priority:** P2
- **Status:** done
- **Wave:** 3
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open GitHub report captured 2026-10-03. Reproduce against the current source and reconcile active PRs before changing code; the issue remains the detailed trigger/evidence reference.

**Scope:**

- Paths and trigger cited in the linked issue
- Focused offline regression tests
- docs/

**Acceptance:**

- Classify the report as still reproducible, already fixed, superseded or requiring live evidence; record the exact current revision.
- For a reproducible defect, demonstrate the linked trigger with an offline regression and apply the smallest fix preserving tenant/target/ownership and failure semantics.
- For a feature, produce a bounded design with compatibility, optional permissions, acceptance and rollout gates before implementation; no live mutation or automatic issue closure.

**Validation:**

- Read the issue body and current source/PRs; capture the exact reproduction and existing registered offline validation command.
- Use deterministic fixtures for the described trigger and negative boundary; retain current-source results. Do not rerun production or tenant operations to reproduce it.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/8
- README.md
- docs/custom-tests-design.md

**Evidence:**

- 2026-10-11 source-only feature-design assessment at catalog d232b49e5d727cb8427004bd798dcd6385ddedfe classified issue &num;8 as still-unimplemented&colon; exact current selectors in all four canonical standalone hosts choose only embedded Maester 2.2.0 test roots. Fresh heads, source/permalink matrix, package identity/hash/path boundaries, optional permission and rollout gates are recorded in docs/custom-tests-design.md.
- Completed only the original feature-design acceptance; no custom-test package verifier, transport or runtime execution is implemented. Issue &num;8 remains OPEN as the functional request, with future implementation routed to canonical host backlogs. Default-off design preserves existing target/ownership, failure, receipt and report semantics; no grants or automatic blob deletion follow from metadata.
- PowerShell 7.6.6 registered full root/four-host Pester -CI suite passed124/124, zero failures/skips/not-run; four Bicep0.46.1 builds and106-file parser check passed. Twelve isolated actual-selector AST fixtures passed without invoking Maester or executing custom code. Fixtures prove current selection only, not the proposed package verifier, tenant behavior or delivery.
- Only assessment/canonical/generated backlog docs changed. All runtime publishers, IaC, permissions, component locks and defaults remain unchanged. Existing older runtime metadata is a future 7.6+ rollout gap; no lower-version validation, provider availability, live execution, production adoption or issue closure is claimed.

**Review and authorization note:**

Review MCAT-003 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-004: Feature&colon; Add -IncludeContainerWebApp option &lpar;Caddy&rpar; to all solutions

- **Kind:** discovery
- **Priority:** P2
- **Status:** done
- **Wave:** 3
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open GitHub report captured 2026-10-03. Reproduce against the current source and reconcile active PRs before changing code; the issue remains the detailed trigger/evidence reference.

**Scope:**

- Paths and trigger cited in the linked issue
- Focused offline regression tests
- docs/

**Acceptance:**

- Classify the report as still reproducible, already fixed, superseded or requiring live evidence; record the exact current revision.
- For a reproducible defect, demonstrate the linked trigger with an offline regression and apply the smallest fix preserving tenant/target/ownership and failure semantics.
- For a feature, produce a bounded design with compatibility, optional permissions, acceptance and rollout gates before implementation; no live mutation or automatic issue closure.

**Validation:**

- Read the issue body and current source/PRs; capture the exact reproduction and existing registered offline validation command.
- Use deterministic fixtures for the described trigger and negative boundary; retain current-source results. Do not rerun production or tenant operations to reproduce it.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/5
- README.md

**Evidence:**

- Inspected current catalog revision ba417deae1664e89f996233ddd0e3ced33bab2c4 and the linked open issue; the optional provider is not implemented. Historical malformed prices/configuration are not authoritative.
- docs/report-viewer-design.md records the bounded three-host design, current authentication/authorization and publisher trust boundaries, permissions, cost models, compatibility, offline validation and native rollout/cleanup gates.
- Discovery is complete only. MCAT-009/010 coordinate separate proposed implementation tasks in the canonical standalone backlogs; the feature request remains open. No resources, grants, uploads, DNS, app registrations, authentication or live acceptance were performed.

**Review and authorization note:**

Review MCAT-004 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-005: Feature&colon; Add -IncludeStaticWebApp option to all solutions

- **Kind:** discovery
- **Priority:** P2
- **Status:** done
- **Wave:** 3
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open GitHub report captured 2026-10-03. Reproduce against the current source and reconcile active PRs before changing code; the issue remains the detailed trigger/evidence reference.

**Scope:**

- Paths and trigger cited in the linked issue
- Focused offline regression tests
- docs/

**Acceptance:**

- Classify the report as still reproducible, already fixed, superseded or requiring live evidence; record the exact current revision.
- For a reproducible defect, demonstrate the linked trigger with an offline regression and apply the smallest fix preserving tenant/target/ownership and failure semantics.
- For a feature, produce a bounded design with compatibility, optional permissions, acceptance and rollout gates before implementation; no live mutation or automatic issue closure.

**Validation:**

- Read the issue body and current source/PRs; capture the exact reproduction and existing registered offline validation command.
- Use deterministic fixtures for the described trigger and negative boundary; retain current-source results. Do not rerun production or tenant operations to reproduce it.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/4
- README.md

**Evidence:**

- Inspected current catalog revision ba417deae1664e89f996233ddd0e3ced33bab2c4 and the linked open issue; the optional provider is not implemented. Historical malformed prices/configuration are not authoritative.
- docs/report-viewer-design.md records the bounded three-host design, current authentication/authorization and publisher trust boundaries, permissions, cost models, compatibility, offline validation and native rollout/cleanup gates.
- Discovery is complete only. MCAT-009/010 coordinate separate proposed implementation tasks in the canonical standalone backlogs; the feature request remains open. No resources, grants, uploads, DNS, app registrations, authentication or live acceptance were performed.

**Review and authorization note:**

Review MCAT-005 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-006: Add support for drift analysis

- **Kind:** discovery
- **Priority:** P2
- **Status:** done
- **Wave:** 3
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Open GitHub report captured 2026-10-03. Reproduce against the current source and reconcile active PRs before changing code; the issue remains the detailed trigger/evidence reference.

**Scope:**

- Paths and trigger cited in the linked issue
- Focused offline regression tests
- docs/

**Acceptance:**

- Classify the report as still reproducible, already fixed, superseded or requiring live evidence; record the exact current revision.
- For a reproducible defect, demonstrate the linked trigger with an offline regression and apply the smallest fix preserving tenant/target/ownership and failure semantics.
- For a feature, produce a bounded design with compatibility, optional permissions, acceptance and rollout gates before implementation; no live mutation or automatic issue closure.

**Validation:**

- Read the issue body and current source/PRs; capture the exact reproduction and existing registered offline validation command.
- Use deterministic fixtures for the described trigger and negative boundary; retain current-source results. Do not rerun production or tenant operations to reproduce it.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/2
- README.md
- docs/drift-analysis-design.md

**Evidence:**

- Reviewed Maester PR &num;40 at a5003aecf892186efcb47cd7489495b2d0783fc0 retains the historical Maester 2.2.0 comparison and actual drift suite results. The design records default-off isolation, approved immutable inputs, selected-property comparisons, privacy limits and host-owned qualification.
- Design and current host evidence are documented against catalog f27f55c99262ae73dfc81b98b844e4f4463f70f3. This item covers discovery. Host implementation and native acceptance remain tracked in MCAT-011 and GitHub issue &num;2.

**Review and authorization note:**

Review MCAT-006 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-012: Adopt Maester 2.3 and reviewed consent in retained migration copies

- **Kind:** maintenance
- **Priority:** P1
- **Status:** in-progress
- **Wave:** 4
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim owner:** codex-retained-function-runtime
- **Claim worktree:** maester-catalog-41
- **Claim base revision:** `90022774c64a2bd015ba271bd4976dd89aa3c805`
- **Claim started:** 2026-10-21T05&colon;04&colon;01Z

**Problem:**

Standalone reviewed drafts do not update the four retained host copies or shared hook copy. Existing catalog runtime and drift drafts must be preserved.

**Scope:**

- automation-account
- container-app-job
- function-app
- azure-devops
- shared/scripts
- runtime-contracts.lock.json
- docs/retained-maester-230-migration.md

**Acceptance:**

- Reconcile catalog drafts &num;39 and &num;40 without discarding runtime, drift or provenance evidence.
- Adopt reviewed Maester 2.3 package hashes and strict assessment/report evidence in each retained runner without copying unrelated standalone infrastructure or enabled features.
- Synchronize reviewed hooks/coordinator and shared/scripts; adopt Full/Minimal and separate default-off mail/privacy capabilities with exact Process-scoped reviewed setup consent.
- Preserve target, schedule, receipt, managed identity and federated-runtime boundaries; complete independent exact-tree and registered offline checks.
- Keep native deployment, authentication, effective-access, report access, rollback and cleanup acceptance separate; do not close issue &num;41 for this Function-only slice.

**Validation:**

- Registered root and all-host Pester 6.2.0 suites on PowerShell 7.6; pinned Bicep 0.46.1 compilation and parser checks.
- Real locked Maester 2.3 compatibility harness per changed runner with synthetic inputs and network tripwires.
- Current runtime-contract hash checks and explicit historical source preservation.

**Dependencies:**

- _none_

**Components:**

- _none_

**Sources:**

- https&colon;//github.com/nathanmcnulty/azd-maester/issues/41
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/39
- https&colon;//github.com/nathanmcnulty/azd-maester/pull/40
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/pull/44
- docs/retained-maester-230-migration.md

**Evidence:**

- 2026-10-21 source slice reconciles &num;39 ac43ace6c30f7a77d0a02bd7b1e207564eee3054 and &num;40 a5003aecf892186efcb47cd7489495b2d0783fc0. Function runtime, package lock and assessment gate reuse exact &num;44 a3f9bc84c9b7551d34734d2a632aa5ea14d19fe2 bytes; other host runtimes, setup-consent hooks and shared/scripts remain unchanged. This is not native readiness or complete issue acceptance.
- 2026-10-21 second source slice adopts reviewed Automation 2.3 package/seed pins and embedded strict assessment/invocation gate while preserving catalog topology, schedule ownership and validation interface. Real-package qualification retains six synthetic modes and zero-transport tripwires. Container Job, Azure DevOps and all setup-consent migration remain open; the existing Automation validator is status/stream-based, not job-content-bound assessment proof.

**Review and authorization note:**

Review MCAT-012 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-009: Coordinate Caddy viewer delivery in canonical Maester hosts

- **Kind:** maintenance
- **Priority:** P2
- **Status:** proposed
- **Wave:** 4
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

Container Apps Job and Automation have merged Caddy staging and publisher checks. Function remains in draft. Signed image provenance and native authorization, publication and lifecycle acceptance remain open.

**Scope:**

- docs/backlog.json
- docs/backlog.md
- docs/report-viewer-design.md

**Acceptance:**

- Coordinate the canonical host tasks azd-maester-azureautomation&colon;MAUTO-006, azd-maester-containerappjob&colon;MCAJ-007, azd-maester-functionapp&colon;MFUNC-007; do not implement the feature in retained legacy folders.
- Keep this coordination item open until all three host implementations preserve default-off exclusive flags, existing IncludeWebApp behavior, reviewed immutable component distribution and the design permission/publication boundaries.
- Close only with each host task linked to reviewed code, registered offline checks and separately recorded native authorization, report access, rollback and exact-resource cleanup evidence; discovery or upload alone is insufficient.

**Validation:**

- Validate catalog and host backlog schemas and JSON/Markdown parity; inspect each linked implementation and native evidence before claiming delivery.

**Dependencies:**

- MCAT-004

**Components:**

- _none_

**Sources:**

- docs/report-viewer-design.md
- https&colon;//github.com/nathanmcnulty/azd-maester-azureautomation/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-containerappjob/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/blob/main/docs/backlog.json
- docs/standalone-migration-verification.md

**Evidence:**

- Reference &num;213 supplies locked Caddy 0.2.2 source. Container &num;85, Function &num;64 and Automation &num;67 are draft consumers. Reference &num;129 records the promotion hold.
- 2026-12-26 update. Container &num;85 and &num;91 and Automation &num;67 and &num;83 landed. Function &num;64 remains a draft. All three Caddy integration and native issues remain open.

**Review and authorization note:**

Review MCAT-009 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-010: Coordinate SWA Standard viewer delivery in canonical Maester hosts

- **Kind:** maintenance
- **Priority:** P2
- **Status:** proposed
- **Wave:** 4
- **Authorization:** local-only
- **Blocker:** _none_
- **Claim:** _none_

**Problem:**

All three hosts have merged SWA preparation and offline lifecycle checks. Each provider qualification remains open.

**Scope:**

- docs/backlog.json
- docs/backlog.md
- docs/report-viewer-design.md

**Acceptance:**

- Coordinate the canonical host tasks azd-maester-azureautomation&colon;MAUTO-007, azd-maester-containerappjob&colon;MCAJ-008, azd-maester-functionapp&colon;MFUNC-008; do not implement the feature in retained legacy folders.
- Keep this coordination item open until all three host implementations preserve default-off exclusive flags, existing IncludeWebApp behavior, reviewed immutable component distribution and the design permission/publication boundaries.
- Close only with each host task linked to reviewed code, registered offline checks and separately recorded native authorization, report access, rollback and exact-resource cleanup evidence; discovery or upload alone is insufficient.

**Validation:**

- Validate catalog and host backlog schemas and JSON/Markdown parity; inspect each linked implementation and native evidence before claiming delivery.

**Dependencies:**

- MCAT-005

**Components:**

- _none_

**Sources:**

- docs/report-viewer-design.md
- https&colon;//github.com/nathanmcnulty/azd-maester-azureautomation/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-containerappjob/blob/main/docs/backlog.json
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/blob/main/docs/backlog.json
- docs/standalone-migration-verification.md

**Evidence:**

- Container &num;80 and Function &num;70 merged source independently of native acceptance. Automation &num;77 is a draft. The standalone verifier checks both merged consumers against the exact shared Reference SWA source and runs their maintained offline fixtures.
- 2026-12-26 update. Automation &num;77 joined Container &num;80 and Function &num;70. The verifier now covers all three consumers. Native audience, publication, rollback and cleanup remain open.

**Review and authorization note:**

Review MCAT-010 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.

## MCAT-011: Coordinate optional configuration drift in canonical Maester hosts

- **Kind:** feature
- **Priority:** P2
- **Status:** blocked
- **Wave:** 4
- **Authorization:** local-only
- **Blocker:** The selected native targets, approved synthetic input and privacy packets, and host execution, report access, rollback and cleanup evidence remain outstanding.
- **Claim:** _none_

**Problem:**

All four standalone hosts have opt-in drift adapters on main. Each still needs separately authorized native execution and report acceptance.

**Scope:**

- Catalog coordination and the current standalone host acceptance matrix in docs/drift-analysis-design.md
- Existing standalone host implementations and native qualification issues

**Acceptance:**

- Record exact source and linkage for each selected host. Qualify an immutable approved synthetic data-only packet with target, run, source, hash, and freshness binding.
- Prove actual locked upstream suite discovery and execution, default-off isolation, and rejection of missing, malformed, empty, or errored evidence.
- Verify report output privacy and access, successful rollback, and exact owned cleanup on each selected host. Complete at least two real host integrations before extracting a shared adapter. Keep GitHub issue &num;2 open until its acceptance is verified.

**Validation:**

- Canonical backlog schema and JSON/Markdown parity checks.
- PowerShell 7.6+ and Pester 6.2 synthetic fixtures plus actual upstream suite and host adapter tests as listed in docs/drift-analysis-design.md. No live collection, grant, publication or cleanup from this metadata alone.

**Dependencies:**

- MCAT-006

**Components:**

- _none_

**Sources:**

- docs/drift-analysis-design.md
- https&colon;//github.com/nathanmcnulty/azd-maester/issues/2
- https&colon;//github.com/nathanmcnulty/azd-maester-containerappjob/issues/44
- https&colon;//github.com/nathanmcnulty/azd-maester-azureautomation/issues/38
- https&colon;//github.com/nathanmcnulty/azd-maester-azureautomation/issues/42
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/issues/38
- https&colon;//github.com/nathanmcnulty/azd-maester-functionapp/issues/42
- https&colon;//github.com/nathanmcnulty/azd-maester-azuredevops/issues/32
- docs/standalone-migration-verification.md

**Evidence:**

- 2026-12-15 GitHub and repository readback verified Container Apps Job adapter on main, and exact Automation &num;61, Function &num;56 and Azure DevOps &num;26 draft source. Automation &num;38 and Function &num;38 are closed source issues. The four native qualification issues remain open.
- The standalone verification matrix records Container main with the merged &num;82 execution guard and Azure DevOps main with the opt-in runner. Function and Automation keep their enabled adapters in drafts. Native acceptance remains open on all four hosts.
- 2026-12-26 update. Function &num;63 and Automation &num;61 landed. Azure DevOps &num;55 includes the runner from &num;26. The stock pipeline has no drift parameters. See docs/drift-analysis-design.md for the four native gates.

**Review and authorization note:**

Review MCAT-011 against the current repository state. Its status or authorization class is not eligible for an actionable generated handoff. Do not claim or execute it without explicit selection, satisfied dependencies, and every required authorization. Never interpret this generated view as approval.
