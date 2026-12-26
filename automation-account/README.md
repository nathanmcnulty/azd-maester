# Automation Account azd solution

Deploys a production-style Maester automation solution on Azure with:

- Azure Automation (PowerShell 7.6 runtime)
- Managed identity + Graph permissions
- Storage-backed report history (`archive`) and latest pointer (`latest/latest.html`)
- Optional App Service + Easy Auth portal in WebApp mode

> For new deployments, initialize the [standalone host](https://github.com/nathanmcnulty/azd-maester-azureautomation) with `azd init -t nathanmcnulty/azd-maester-azureautomation`. This guide supports existing deployments from the aggregate catalog.

## Quickstart (recommended)

Requires PowerShell 7.6 or later. Offline repository tests use Pester 6.2 or later.

In the existing catalog checkout, change to `automation-account` and use its saved environment.
Login to the azd module: `azd auth login`    
Login to the az cli: `az login`    
Then, run one command:    
`azd up`

During interactive `azd up`, the preprovision wizard prompts for:

- Include Web App / Exchange / Teams / Azure
- Security group object ID (required when Web App is enabled)
- Azure RBAC scopes (when Azure is enabled)
- Optional mail recipient

For non-interactive runs (`azd up --no-prompt`), if `AZURE_RESOURCE_GROUP` is set, `preup` creates it automatically when missing.

## Advanced options (optional)

You can optionally enable additional data collection/connectivity for Maester by enabling one or more include options in the `azd up` wizard.

- `IncludeExchange`
  - Installs `ExchangeOnlineManagement` into the Automation runtime.
  - Grants the Automation Account managed identity the Exchange app permission required for app-only Exchange Online access.
  - Creates/links an Exchange service principal for the managed identity and assigns the Exchange RBAC role `View-Only Configuration` (best-effort).
- `IncludeTeams`
  - Installs `MicrosoftTeams` into the Automation runtime.
  - Assigns the Entra directory role `Teams Reader` to the Automation Account managed identity.
- `IncludeAzure`
  - Grants Azure RBAC `Reader` to the Automation Account managed identity at one or more scopes.
  - Scopes can be management groups and/or subscriptions.

### Permission behavior

- Azure RBAC, Entra directory roles, Exchange assignments, and Microsoft Graph app-role assignments are separate authorities.
- Some environments already have the required Microsoft Graph permissions consented and assigned. If Graph consent has not been completed previously, the deployment may require a **Global Administrator or Privileged Role Administrator**. See the selected profile and permission sections for solution-specific details.
- If a step fails due to missing privileges, the scripts will:
  - Prompt you to **Stop** or **Skip** in interactive runs.
  - Default to **Skip + continue** in non-interactive runs (CI).
- Toggling an option from `Yes` to `No` in a later `azd up` run is additive only and does **not** revoke prior assignments.
- Revocation/best-effort cleanup runs on `azd down` (predown hook).

What this does:

- runs preprovision checks/auth + interactive wizard
- provisions infrastructure and runs the postprovision access planner

## Modes

- **Quick**: Automation + Storage
- **WebApp**: Quick + Web App (Entra auth restricted by security group)

Defaults:

- `PERMISSION_PROFILE=Extended`
- `WEB_APP_SKU=F1`
- resource group pattern: `rg-<environment>-<location>` (override with `AZURE_RESOURCE_GROUP`)

## Operations

- Runbook job validation after provision (starts an Automation job; review the Maester report for test outcomes):
  `./scripts/Invoke-RunbookValidation.ps1 -SubscriptionId <subId> -ResourceGroupName <resourceGroup> -AutomationAccountName <automationAccount> -TenantId <tenantId>`
- Remove environment + Azure resources (includes predown cleanup):
  `azd down -e <env> --force --purge`
- Optionally remove local azd env:
  `azd env remove <env> --force`

### Cleanup details

`azd down` runs `scripts/Run-AzdPreDown.ps1`, which performs best-effort cleanup for tenant/scope-level assignments created by advanced options, including:

- Teams directory role assignments (`Teams Reader`) created by this environment
- Azure RBAC role assignments created by this environment (at selected scopes)
- Exchange Online permissions/assignments created by this environment (best-effort)

The generated setup summary in `outputs/<env>-setup-summary.md` includes tracked assignment IDs used for cleanup.

Predown finishes its existing cleanup attempts and returns an error if a
tracked role deletion warns of failure. Use the warning to verify the exact
assignment in Azure or Entra before continuing teardown. Follow the [tracked assignment recovery procedure](../docs/retained-predown-recovery.md) before retrying. Other best-effort
warnings still allow a normal return. A normal return does not verify absence.

## Script map

- azd hooks: `scripts/Run-AzdPreUp.ps1`, `scripts/Run-AzdPreProvision.ps1`, `scripts/Run-AzdPostProvision.ps1`, `scripts/Run-AzdPreDown.ps1`
- Direct preprovision, setup, and postprovision runs require selecting the target with `azd env select <env>` and passing `-EnvironmentName <env>`; the hook verifies that selection and its Azure scope before changes.
- Internal setup/validation: `scripts/Setup-PostDeploy.ps1`, `scripts/Invoke-RunbookValidation.ps1`, `scripts/Maester-DeploymentEvidence.psm1`
  - Review the setup access plan, then apply its exact hash with `-Apply -ApprovedPlanHash`.
  - Request the independent runbook publication plan with `-Publication`, then use `-ApplyPublication -ApprovedPublicationPlanHash` for the reviewed payload and weekly association. Resolve any existing draft first and coordinate exclusive use of the runbook during publication.
  - Run workload validation separately with `-ValidatePublishedRunbook` on the postprovision wrapper after confirming the published contents. This starts an Automation job and should run only in an approved environment.
- Validation prints actionable `Output`, `Warning`, and `Error` records, summarizes omitted progress/debug noise, and labels completed jobs with error records as lifecycle success that still requires Maester report review.
- The deployment validation report records runbook completion and report generation as a lifecycle check. Maester test outcomes remain in the generated report and are not converted into an all-tests-passed deployment claim.
- Automation runbook payload script (published into Automation): `scripts/Invoke-MaesterAutomationRunbook.ps1`
- Runtime module versions and package hashes: [runtime package pins](docs/runtime-package-pins.md). The published runbook verifies package bytes itself because Automation does not enforce ARM `contentHash`. The weekly schedule is attached only after local runbook publication is confirmed.

Preprovision preserves existing Automation runbooks, weekly schedules, job schedules, and resource locks. It
reuses a schedule ID only when `AUTOMATION_OWNED_ACCOUNT_ID`,
`AUTOMATION_OWNED_PRINCIPAL_ID`, and `AUTOMATION_OWNED_JOB_SCHEDULE_ID` in the
selected azd environment match the live account and association. An existing
account without that receipt requires explicit, verified
`AUTOMATION_ADOPT_ACCOUNT_ID`, `AUTOMATION_ADOPT_PRINCIPAL_ID`, and, when a
template association exists, `AUTOMATION_ADOPT_JOB_SCHEDULE_ID`. Partial or
ambiguous bindings stop redeployment. Postprovision records ownership only
after verifying the published local runbook and exact live association.

## Runtime behavior

- Weekly schedule (Sunday midnight UTC). For a different time or frequency, set the desired schedule in `infra/main.bicep` before first provisioning. Existing schedules require a separate, reviewed edit to the exact live schedule.
- Outputs:
  - `archive/maester-report-<timestamp>.html.gz`
  - `latest/latest.html`
  - local `reports/deployment-validation.json` and `reports/deployment-receipt.json` management evidence
- Deployments started by Azure Deployment Studio bind the receipt to its exact project, source contract, Azure target, and `up`/`provision`/`deploy` operation. Direct `azd` runs emit the compatible unbound receipt. The postprovision validation report remains unbound because it is part of that deployment operation rather than a separate GUI `validate` operation.
- In WebApp mode, latest report is published to Web App `index.html`
- Entra auth via app registration is configured automatically. Existing Microsoft Graph consent and app-role assignments are reused; if they are not already present, the first run may require a **Global Administrator or Privileged Role Administrator**.
- Signed-in deployment user is granted `Storage Blob Data Reader` on the solution storage account
- Blob soft delete is enabled for 1 day, with blob versioning disabled
- Archive uploads are gzip compressed and written directly to Cool tier
- Lifecycle policy moves `archive` blobs to Cold tier after 180 days and deletes after 365 days
- Key resources are tagged and protected with `CanNotDelete` locks by default
- Automation identity uses `Website Contributor` (least privilege for web content publish) on the optional Web App

## Security recommendations

This solution is reasonably secure, but there are additional controls you may choose to implement based on your organization requirements:

- **Storage private networking:** Use Private Endpoint + storage firewall rules to restrict data plane access to approved networks only.
- **Web App private networking:** Use App Service Private Endpoint and access restrictions if your organization requires private-only ingress.
- **Centralized logging:** Send resource logs/metrics to a central Log Analytics workspace (or SIEM) for audit and incident response.
- **Conditional Access:** Apply tenant-wide baseline Conditional Access policies for user sign-in controls (MFA, device/risk posture).

## Reference docs

- Azure Developer CLI overview: https://learn.microsoft.com/azure/developer/azure-developer-cli/
- azd templates: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-templates
- azd hooks/extensibility: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
- Manage azd environment variables: https://learn.microsoft.com/azure/developer/azure-developer-cli/manage-environment-variables
- App Service custom domain: https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-custom-domain

## Retained runtime migration

This retained Automation copy uses Maester 2.3.0 with an embedded strict
assessment/report gate. See the [catalog migration record](../docs/retained-maester-230-migration.md)
for exact source provenance and remaining consent/native acceptance. Its existing
validator remains status/stream-based, not the standalone job-content receipt
protocol. This source migration neither runs nor grants anything in Azure.
