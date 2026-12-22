# Container App Job azd solution

> [!IMPORTANT]
> **Retained deployment on hold.** Do not use this folder for new deployments
> or existing environment upgrades. The Maester 2.3.0 runner requires PowerShell 7.6.
> This candidate uses a private Blob bundle or a digest-pinned ACR image.
> Both delivery paths still require native qualification. See the [keyless migration record](docs/keyless-runtime-delivery.md).

For a new deployment, initialize the standalone template with
`azd init -t nathanmcnulty/azd-maester-containerappjob`, then follow the
[standalone deployment guide](https://github.com/nathanmcnulty/azd-maester-containerappjob)
from the initialized template root.

The retained catalog design includes:

- Azure Container App Job with an exact PowerShell 7.6.6 / .NET 10 runtime
- Managed identity + Graph permissions
- Execution from a verified private Blob bundle or a digest-pinned ACR image
- Storage-backed report history (`archive`) and latest pointer (`latest/latest.html`)
- Optional Azure Container Registry with pre-built image for faster startup
- Optional App Service + Easy Auth portal in WebApp mode

## Retained provisioning behavior

The retained interactive preprovision wizard prompts for:

- Include Web App / Exchange / Teams / Azure / ACR
- Security group object ID (required when Web App is enabled)
- Azure RBAC scopes (when Azure is enabled)
- Optional mail recipient

The retained pre-up hook stops before resource-group preparation. Preprovision also stops before the wizard.

## Advanced options (optional)

The retained wizard uses the following include options for additional data collection and connectivity.

- `IncludeACR`
  - Deploys an Azure Container Registry (Basic SKU).
  - Builds a custom container image with all PowerShell modules pre-installed for significantly faster job startup.
  - Grants the Container App Job managed identity the `AcrPull` role.
- `IncludeExchange`
  - Ensures the `ExchangeOnlineManagement` module is available at runtime.
  - Grants the Container App Job managed identity the Exchange app permission required for app-only Exchange Online access.
  - Creates/links an Exchange service principal for the managed identity and assigns the Exchange RBAC role `View-Only Configuration` (best-effort).
- `IncludeTeams`
  - Ensures the `MicrosoftTeams` module is available at runtime.
  - Assigns the Entra directory role `Teams Reader` to the Container App Job managed identity.
- `IncludeAzure`
  - Grants Azure RBAC `Reader` to the Container App Job managed identity at one or more scopes.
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
- provisions infra and runs postprovision setup + validation hooks

## Modes

- **Quick**: Container App Job + Storage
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

Run `azd down` in this solution directory for the intended azd environment.
Predown checks the environment returned to the hook and uses that same
snapshot for legacy cleanup. The hook leaves the default selection in place. The hook refuses legacy cleanup
before making provider calls when the selected environment has a canonical
managed ownership receipt, its sidecars, a setup journal, or managed ownership
outputs. Preserve those records for the reviewed ownership workflow. Keep
the canonical predecessor with its selected environment when exporting a
separate receipt-migration candidate.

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

The default job starts from a digest-pinned Azure PowerShell bootstrap image.
Its system-assigned identity reads only the pinned bundle from the private
runtime container. The verified bundle supplies its own PowerShell engine,
locked modules, and runner. The optional ACR path packages those assets in
the image. The runtime identity writes reports to the separate archive and
latest containers.

## Script map

- azd hooks: `scripts/Run-AzdPreUp.ps1`, `scripts/Run-AzdPreProvision.ps1`, `scripts/Run-AzdPostProvision.ps1`, `scripts/Run-AzdPreDown.ps1`
- Direct preprovision, setup, and postprovision runs require selecting the target with `azd env select <env>` and passing `-EnvironmentName <env>`; the hook verifies that selection and its Azure scope before changes.
- Internal setup/validation: `scripts/Setup-PostDeploy.ps1`, `scripts/Invoke-JobValidation.ps1`
- Assessment runner: `scripts/Invoke-MaesterContainerJob.ps1`
- Separate Blob runtime publication plan: `scripts/Publish-RetainedMaesterRuntime.ps1`
- For an existing, separately selected host, use `scripts/Setup-PostDeploy.ps1` to review an access plan and apply it only with `-Apply -ApprovedPlanHash`. Access setup leaves the image, runner files, and job execution untouched.
- Root and nested azd provisioning honor the hold. The retained ACR build script requires an explicit subscription and tenant, and its job update is reserved for a separately approved qualification.

## Runtime behavior

- Weekly schedule (Sunday midnight UTC). To run at a different time or frequency, edit the `cronExpression` in `infra/main.bicep` (e.g. `'30 6 * * 1'` for Monday 6:30 UTC), then re-run `azd provision`.
- The default Job starts with empty bundle pins and stops until a separately reviewed publication sets them.
- The optional ACR recipe pins a .NET 10 base, verifies the PowerShell 7.6.6 archive and installs the SHA-256-locked modules. ACR image updates require an immutable image digest.
- Shared Key is disabled on the candidate storage account. Both runtime modes run without mounted shares.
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
- Container App Job identity uses `Website Contributor` (least privilege for web content publish) on the optional Web App
- Container resources: 1 vCPU, 2 GiB memory, 1-hour timeout, 1 retry

## Security recommendations

This solution is reasonably secure, but there are additional controls you may choose to implement based on your organization requirements:

- **Storage private networking:** Use Private Endpoint + storage firewall rules to restrict data plane access to approved networks only.
- **Container App Environment networking:** Deploy the environment into a custom VNet for network isolation.
- **Web App private networking:** Use App Service Private Endpoint and access restrictions if your organization requires private-only ingress.
- **Centralized logging:** Send resource logs/metrics to a central Log Analytics workspace (or SIEM) for audit and incident response.
- **Conditional Access:** Apply tenant-wide baseline Conditional Access policies for user sign-in controls (MFA, device/risk posture).

## Reference docs

- Azure Developer CLI overview: https://learn.microsoft.com/azure/developer/azure-developer-cli/
- azd templates: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-templates
- azd hooks/extensibility: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
- Manage azd environment variables: https://learn.microsoft.com/azure/developer/azure-developer-cli/manage-environment-variables
- Azure Container Apps Jobs: https://learn.microsoft.com/azure/container-apps/jobs
- Azure Container Apps storage: https://learn.microsoft.com/azure/container-apps/storage-mounts
- App Service custom domain: https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-custom-domain
