# Azure DevOps azd solution

Deploys a production-style Maester monitoring solution using Azure DevOps Pipelines with:

- Azure DevOps Azure Repos Git repository + YAML pipeline
- Azure DevOps Azure Resource Manager service connection using workload identity federation (no secrets/certificates)
- Entra workload identity app + federated credential automation
- Managed identity style permissions (Graph app roles + optional Exchange/Teams/Azure)
- Storage-backed report history (`archive`) and latest pointer (`latest/latest.html`)
- Optional App Service + Easy Auth portal in WebApp mode

## Existing environment

Use the [standalone host guide](https://github.com/nathanmcnulty/azd-maester-azuredevops) for deployments and setup changes. The catalog copy preserves the existing runtime, its ownership records, and teardown guidance. If a retained setup hook asks for a delegated administrator app, stop and use the standalone guide.

### Retained deployment behavior

The deployed pipeline uses its separately verified federated workload application. The retained setup split changes into repository and federation bootstrap, deployment access, pipeline publication, and execution. Each stage had its own approval hash. Bootstrap could take multiple plans. Postprovision produced an access plan once federation was ready.

Full was the default access profile. Minimal was available, and existing Extended selections were preserved. Mail.Send and report-settings write were separate default-off capabilities.

Publication bound the exact project, repository, branch, rendered payload hashes and pipeline definition. Its reviewed YAML included the schedule. Publication granted access only to the owned pipeline, and an adopted definition had to have access to the selected repository and service connection already. Execution required separate approval of the project, repository, branch, pipeline revision, YAML path and source commit.

### Empty repository qualification

The retained publication path checks the verified repository's refs before
creating the approved initial branch through Azure DevOps REST. For a seeded
repository it requires the approved branch and uses its current commit as the
parent. The merged source and offline caller tests cover empty and seeded
publication, scoped access, no-op replay, and acknowledgement-aware teardown.
[Catalog PR #81](https://github.com/nathanmcnulty/azd-maester/pull/81)

The standalone deployment hooks passed native empty and seeded repository
publication, pipeline checkout, repeat, and owned cleanup at
`17e728163430dfc99f24ef6580f813ba09baeff9`. Runs 62 and 63 reached assessment
and then reported execution errors. This qualifies standalone repository
behavior. The historical direct-helper test against the catalog used an older
clone-based implementation. [Standalone #34 native receipt](https://github.com/nathanmcnulty/azd-maester-azuredevops/issues/34#issuecomment-7910190767)

[Catalog #12](https://github.com/nathanmcnulty/azd-maester/issues/12) records the pending native qualification of the retained hooks. The offline evidence covers exact repository targeting, initial and seeded branch publication, and owned cleanup. [Catalog source and native gate](https://github.com/nathanmcnulty/azd-maester/pull/81)

## Permission lifecycle

- Toggling an option from `Yes` to `No` in a later `azd up` run is additive only and does **not** revoke prior assignments.
- Revocation/best-effort cleanup runs on `azd down` (predown hook).

## Authority boundaries

Some environments already have the required Microsoft Graph permissions consented and assigned. If Graph consent has not been completed previously, the deployment may require a **Global Administrator or Privileged Role Administrator**. See the selected profile and permission sections for solution-specific details. Optional Exchange, Teams, Azure, and Easy Auth setup has its own prerequisites, so a successful repository or service-connection setup is not proof that the monitoring workload is ready.

## Operations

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
- Core provisioning: `scripts/Setup-PostDeploy.ps1`
- Pipeline runtime script (committed to Azure Repos): `scripts/Invoke-MaesterAzureDevOpsRun.ps1`
- Runtime modules are exact SHA-256 verified packages from `runtime-packages.lock.json`; [pin details](docs/runtime-package-pins.md). Validation inspects the task timeline and published test artifact before classifying a failed Maester test run as genuine findings.
- Pipeline validation: `scripts/Invoke-PipelineValidation.ps1`

## Reference docs

- Maester Azure DevOps guide: https://maester.dev/docs/monitoring/azure-devops
- Azure DevOps pipeline schedule syntax: https://learn.microsoft.com/azure/devops/pipelines/process/scheduled-triggers
- Azure Developer CLI hooks: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
