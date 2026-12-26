# Azure DevOps azd solution

Deploys a production-style Maester monitoring solution using Azure DevOps Pipelines with:

- Azure DevOps Azure Repos Git repository + YAML pipeline
- Azure DevOps Azure Resource Manager service connection using workload identity federation (no secrets/certificates)
- Entra workload identity app + federated credential automation
- Managed identity style permissions (Graph app roles + optional Exchange/Teams/Azure)
- Storage-backed report history (`archive`) and latest pointer (`latest/latest.html`)
- Optional App Service + Easy Auth portal in WebApp mode

## Quickstart (existing Azure DevOps project)

After `azd init -t <your-template-id>` and `cd azure-devops`, run:

`azd up`

During interactive `azd up`, the preprovision wizard prompts for:

- Include Web App / Exchange / Teams / Azure
- Security group object ID (required when Web App is enabled)
- Azure RBAC scopes (when Azure is enabled)
- Azure DevOps organization/project (required)
- Optional mail recipient

For non-interactive runs (`azd up --no-prompt`), if `AZURE_RESOURCE_GROUP` is set, `preup` creates it automatically when missing.

## Review setup and deployment stages

Use PowerShell 7.6 or newer. Select the azd environment and configure
`MAESTER_SETUP_CLIENT_ID` and `MAESTER_SETUP_ACCOUNT` for the
administrator-bootstrapped, tenant-owned setup client. The setup script uses the
bound Process-scoped delegated session for that exact client, account, tenant
and required scopes. It can prompt for normal sign-in when explicitly enabled.
The deployed pipeline uses its separately verified federated application.

Run each stage using `./scripts/Setup-PostDeploy.ps1 -EnvironmentName <env>`
and the arguments below. Review the returned plan before you apply its hash.
If the inventory changes, generate and review a fresh plan.

| Stage | Generate plan | Apply the same stage |
| --- | --- | --- |
| Repository, service connection and application federation | `-Bootstrap` | `-ApplyBootstrap -ApprovedBootstrapPlanHash <hash>` |
| Deployment access for the verified workload | No stage flag | `-Apply -ApprovedPlanHash <hash>` |
| Exact pipeline source, definition and scoped pipeline access | `-PublishPipeline` | `-ApplyPublication -ApprovedPublicationPlanHash <hash>` |
| Pipeline execution at the selected definition revision and commit | `-ValidatePipeline` | `-ApplyValidation -ApprovedValidationPlanHash <hash>` |

New bootstrap identifiers can require more than one bootstrap plan. Each plan
stops after its reviewed operations. Postprovision defaults to the access plan
once federation is ready. Full is the default profile, Minimal is available,
and existing Extended selections are preserved. Mail.Send and report-settings
write are separate default-off capabilities.

Publication checks the selected branch, the rendered payload hashes and the
definition binding. Publication addresses the project and repository by their verified IDs. If Azure DevOps rejects a change, inspect the
repository and regenerate the plan before retrying. Execution requires
separate approval of the exact project, repository, branch, pipeline revision,
YAML path and source commit. The publishing stage also includes the schedule
defined in the reviewed YAML. Deployment access never grants Azure DevOps pipeline
access. Publication grants access only to its verified owned definition, with
readback of the existing project-wide setting and other individual grants. An
adopted definition must already have access to the selected repository and
service connection.

### Empty repository qualification

The original clone failure did not recur in the direct helper trial. The
[postprovision follow-up](https://github.com/nathanmcnulty/azd-maester/issues/12#issuecomment-7908374873)
identified a separate risk. An empty project repository could take precedence
over the explicit selection. The retained hooks now use REST. [Catalog #81](https://github.com/nathanmcnulty/azd-maester/pull/81)
binds publication and access to the selected repository and definition.
[Catalog #82](https://github.com/nathanmcnulty/azd-maester/pull/82) verifies
the initial ref, YAML and definition and stops on a foreign acknowledgement.

The [offline caller tests](tests/AdoPublicationCaller.Tests.ps1) put an
unrelated empty repository first. Bootstrap must reuse the requested repository
or create it only when enabled and approved. The push, definition and repository
grant must use the selected ID. The endpoint grant must name the same owned
definition. The initial push creates the approved branch from an empty ref.
Seeded publication uses the approved branch’s current commit as its parent.

The standalone deployment hooks passed native empty and seeded repository
publication, pipeline checkout, repeat, and owned cleanup at
`17e728163430dfc99f24ef6580f813ba09baeff9`. Runs 62 and 63 reached assessment
and then reported execution errors. This qualifies standalone repository
behavior. The historical direct-helper test against the catalog used an older
clone-based implementation. [Standalone #34 native receipt](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/34#issuecomment-7910190767)

[Catalog #12](https://github.com/nathanmcnulty/azd-maester/issues/12) remains open
for the retained hooks on an approved target. Qualification needs the
designated tenant-owned setup client with previously approved delegated
`Application.ReadWrite.All`, explicit selection of the intended empty repository
beside another empty repository, provider readback of the exact repository,
branch, YAML and pipeline checkout, seeded replay, and verified owned rollback
and cleanup. Reuse the standalone receipt without repeating its trial or
adding another clone implementation. Track standalone assessment and report
delivery separately in [standalone #30](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/30).

## Permission lifecycle

- Toggling an option from `Yes` to `No` in a later `azd up` run is additive only and does **not** revoke prior assignments.
- Revocation/best-effort cleanup runs on `azd down` (predown hook).

## Authority boundaries

Some environments already have the required Microsoft Graph permissions consented and assigned. If Graph consent has not been completed previously, the deployment may require a **Global Administrator or Privileged Role Administrator**. See the selected profile and permission sections for solution-specific details. Optional Exchange, Teams, Azure, and Easy Auth setup has its own prerequisites, so a successful repository or service-connection setup is not proof that the monitoring workload is ready.

## Operations

- Provision/update:
  - `azd up -e <env>`
- Remove environment + Azure resources + Azure DevOps artifacts (includes predown cleanup):
  - `azd down -e <env> --force --purge`
- Optionally remove local azd env files:
  - `azd env remove <env> --force`

### Teardown behavior

The Azure DevOps predown hook uses the pinned Reference 1.0.3 compatibility
implementation for definition cleanup. It requires the environment's exact
creation receipt, project, repository, YAML path, branch, and revision. A
pipeline from an older setup without that receipt and an adopted definition
remain in place. After an interrupted delete without a durable provider
acknowledgement, reconcile the exact definition before retrying.

Predown finishes its existing cleanup attempts and returns an error if a
tracked role deletion, including a base Azure role, warns of failure. Use the warning to verify the exact
assignment in Azure or Entra before continuing teardown. Follow the [tracked assignment recovery procedure](../docs/retained-predown-recovery.md) before retrying. Other best-effort
warnings still allow a normal return. A normal return does not verify absence.

`azd down` runs `scripts/Run-AzdPreDown.ps1`, which performs best-effort cleanup of:

- Azure DevOps pipeline
- Azure DevOps service connection
- Azure DevOps repository
- Entra workload identity app registration
- Easy Auth Entra app (if created)
- Tracked Teams/Exchange/Azure role assignments created during setup

## Notes

- This solution intentionally avoids secrets and certificates.
- Bootstrap, access, publication and execution return their own plan or result. Exact IDs and owned assignment receipts are persisted to the selected azd environment after an approved operation.

## Script map

- azd hooks: `scripts/Run-AzdPreUp.ps1`, `scripts/Run-AzdPreProvision.ps1`, `scripts/Run-AzdPostProvision.ps1`, `scripts/Run-AzdPreDown.ps1`
- Direct preprovision, setup, and postprovision runs require selecting the target with `azd env select <env>` and passing `-EnvironmentName <env>`; the hook verifies that selection and its Azure scope before changes.
- Core provisioning: `scripts/Setup-PostDeploy.ps1`
- Pipeline runtime script (committed to Azure Repos): `scripts/Invoke-MaesterAzureDevOpsRun.ps1`
- Runtime modules are exact SHA-256 verified packages from `runtime-packages.lock.json`; [pin details](docs/runtime-package-pins.md). Validation inspects the task timeline and published test artifact before classifying a failed Maester test run as genuine findings.
- Pipeline validation: `scripts/Invoke-PipelineValidation.ps1`

## Reference docs

- Maester Azure DevOps guide: https://maester.dev/docs/monitoring/azure-devops
- Azure DevOps pipeline schedule syntax: https://learn.microsoft.com/azure/devops/pipelines/process/scheduled-triggers
- Azure Developer CLI hooks: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
