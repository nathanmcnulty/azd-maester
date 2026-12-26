# Function App azd solution

Deploys a production-style Maester automation solution on Azure with:

- Azure Function App (PowerShell 7.6, Flex Consumption FC1 by default, timer-triggered)
- Managed identity + Graph permissions
- Storage-backed report history (`archive`) and latest pointer (`latest/latest.html`)
- Optional App Service + Easy Auth portal in WebApp mode

> For new deployments, initialize the [standalone host](https://github.com/nathanmcnulty/azd-maester-functionapp) with `azd init -t nathanmcnulty/azd-maester-functionapp`. This guide supports existing deployments from the aggregate catalog.

## Quickstart (recommended)

Requires PowerShell 7.6 or later. Offline repository tests use Pester 6.2 or later.

In the existing catalog checkout, change to `function-app` and use its saved environment.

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
  - Bundles the SHA-256 verified `ExchangeOnlineManagement` module in the deployment package.
  - Grants the Function App managed identity the Exchange app permission required for app-only Exchange Online access.
  - Creates/links an Exchange service principal for the managed identity and assigns the Exchange RBAC role `View-Only Configuration` (best-effort).
- `IncludeTeams`
  - Bundles the SHA-256 verified `MicrosoftTeams` module in the deployment package.
  - Assigns the Entra directory role `Teams Reader` to the Function App managed identity.
- `IncludeAzure`
  - Grants Azure RBAC `Reader` to the Function App managed identity at one or more scopes.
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

- **Quick**: Function App + Storage
- **WebApp**: Quick + Web App (Entra auth restricted by security group)

Defaults:

- `PERMISSION_PROFILE=Extended`
- `WEB_APP_SKU=F1`
- resource group pattern: `rg-<environment>-<location>` (override with `AZURE_RESOURCE_GROUP`)

## Operations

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

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│ Azure Functions (Flex Consumption FC1 by default)                │
│   ┌────────────────────────────────────────────────────────┐     │
│   │ Function App (PowerShell 7.6, Linux)                   │     │
│   │ Timer trigger: Sunday midnight UTC                     │     │
│   │ MI: System-Assigned                                    │     │
│   └──────┬─────────────────────────────────────────────────┘     │
│          │                                                       │
└──────────┼───────────────────────────────────────────────────────┘
           │
    ┌──────┼──────────────────────────────────────────────┐
    │      ▼                                              │
    │  ┌──────────┐  ┌──────────┐  ┌──────────┐           │
    │  │ Graph    │  │ Storage  │  │ Web App  │ optional  │
    │  │ + EXO    │  │ archive/ │  │ Easy Auth│           │
    │  │ + Teams  │  │ latest/  │  │ portal   │           │
    │  └──────────┘  └──────────┘  └──────────┘           │
    └─────────────────────────────────────────────────────┘
```

## Script map

- azd hooks: `scripts/Run-AzdPreUp.ps1`, `scripts/Run-AzdPreProvision.ps1`, `scripts/Run-AzdPostProvision.ps1`, `scripts/Run-AzdPreDown.ps1`
- Direct preprovision, setup, and postprovision runs require selecting the target with `azd env select <env>` and passing `-EnvironmentName <env>`; the hook verifies that selection and its Azure scope before changes.
- Internal setup/validation: `scripts/Setup-PostDeploy.ps1`, `scripts/Invoke-FunctionValidation.ps1`
- Function deployment: `scripts/Deploy-FunctionCode.ps1`
  - Use the selected setup client and administrator account to review and explicitly apply the access plan.
  - Run the deployment script with the exact subscription, tenant, resource group and Function app to prepare a ZIP and obtain a separate source publication plan.
  - After reviewing the source publication plan, rerun with the same target, `-PreparedPackagePath`, `-Apply` and `-ApprovedPlanHash`. If submission is uncertain, inspect the active deployment before trying again.
  - Source publication and workload validation each require a separate operator action.

## Runtime behavior

- Weekly schedule (Sunday midnight UTC). To run at a different time or frequency, edit the `schedule` value in `src/MaesterTimerTrigger/function.json` (e.g. `"0 30 6 * * 1"` for Monday 6:30 UTC), then re-deploy the function code.
- Default plan: FC1 (Flex Consumption) — serverless, pay-per-execution, 30-minute timeout. Alternatively set `FUNCTION_APP_PLAN` to `B1` (App Service Basic). Both supported plans use a 30-minute function timeout.
- Every hosting plan bundles exact SHA-256 verified modules from `runtime-packages.lock.json`; managed dependencies are disabled. The Functions host uses the constrained 4.32.0 extension bundle from Microsoft's CDN.
- On-demand validation triggers `MaesterValidationTrigger` with a new request ID and requires a matching private `validation/<request ID>.json` completion receipt. Missing, failed, or timed-out executions fail validation.
- Runner script: `src/MaesterTimerTrigger/Invoke-MaesterRun.ps1`
- Outputs:
  - `archive/maester-report-<timestamp>.html.gz`
  - `latest/latest.html`
- In WebApp mode, latest report is published to Web App `index.html`
- Entra auth via app registration is configured automatically. Existing Microsoft Graph consent and app-role assignments are reused; if they are not already present, the first run may require a **Global Administrator or Privileged Role Administrator**.
- Signed-in deployment user is granted `Storage Blob Data Reader` on the solution storage account
- Blob soft delete is enabled for 1 day, with blob versioning disabled
- Archive uploads are gzip compressed and written directly to Cool tier
- Lifecycle policy moves `archive` blobs to Cold tier after 180 days and deletes after 365 days
- Key resources are tagged and protected with `CanNotDelete` locks by default
- Function App identity uses `Website Contributor` (least privilege for web content publish) on the optional Web App

### Validation timeouts

An HTTP 202 from the Functions admin endpoint only acknowledges the request. Check the private completion receipt and the host logs for the same invocation window. The receipt records the worker's invocation ID. The validation trigger emits these stages without logging the supplied payload or trigger metadata.

| Last stage | Where to investigate |
| --- | --- |
| No stage | Check host indexing, trigger enablement, and queue decoding before the PowerShell entrypoint. |
| `InvalidRequest` | The entrypoint received a string that could not be parsed as a nonempty GUID. The queue binding decodes the Base64 storage message before passing the GUID string to PowerShell. |
| `RunnerDispatch` or `RunnerFailed` | Check the runner's exception and the last `MaesterImport` event. The locked module name, version, stage and elapsed milliseconds identify imports that started, completed or failed. |
| `RunnerReturned` | Check the private receipt. The stage only records that the runner returned. |

For a disposable diagnostic run, capture the `Function.MaesterValidationTrigger` information logs and the Functions host logs through teardown. If the app has no diagnostic sink, temporarily enable file logging with the setting `AzureFunctionsJobHost__logging__fileLoggingMode=always` and restore the prior setting before cleanup. Inspect the matching message in the poison queue if no receipt arrives.

## Security recommendations

This solution is reasonably secure, but there are additional controls you may choose to implement based on your organization requirements:

- **Storage private networking:** Use Private Endpoint + storage firewall rules to restrict data plane access to approved networks only.
- **Function App networking:** Use VNet integration and private endpoints for network isolation.
- **Web App private networking:** Use App Service Private Endpoint and access restrictions if your organization requires private-only ingress.
- **Centralized logging:** Send resource logs/metrics to a central Log Analytics workspace (or SIEM) for audit and incident response.
- **Conditional Access:** Apply tenant-wide baseline Conditional Access policies for user sign-in controls (MFA, device/risk posture).

## Reference docs

- Azure Developer CLI overview: https://learn.microsoft.com/azure/developer/azure-developer-cli/
- azd templates: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-templates
- azd hooks/extensibility: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
- Manage azd environment variables: https://learn.microsoft.com/azure/developer/azure-developer-cli/manage-environment-variables
- Azure Functions hosting options: https://learn.microsoft.com/azure/azure-functions/functions-scale
- Azure Functions PowerShell guide: https://learn.microsoft.com/azure/azure-functions/functions-reference-powershell
- Azure Functions managed dependencies: https://learn.microsoft.com/azure/azure-functions/functions-reference-powershell#dependency-management
- App Service custom domain: https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-custom-domain

## Retained runtime migration

This retained Function copy pins Maester 2.3.0 with strict assessment/report
evidence checks. It does not yet adopt the reviewed setup-consent flow; see the
[catalog migration record](../docs/retained-maester-230-migration.md) for scope,
source provenance and native acceptance still required.
