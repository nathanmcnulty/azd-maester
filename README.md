# azd-maester

Production-style `azd` templates for running Maester on Azure with Managed Identities and minimal operator steps.

> [!IMPORTANT]
> This repository root is a catalog and guard entry point. A root-level `azd up` exits before provisioning. Use the standalone templates for new deployments and follow the retained checkout guidance below for existing environments.

## Migration status

The supported long-term sources are four standalone public templates. Use the
standalone template name shown below for a new deployment. The folders in this
repository remain available only for existing catalog checkouts during the
migration.

| Legacy folder in this repository | Canonical standalone host | Host backlog | New deployment source | Existing catalog checkout guidance |
| --- | --- | --- | --- | --- |
| `automation-account` | [`nathanmcnulty/azd-maester-azureautomation`](https://github.com/nathanmcnulty/azd-maester-azureautomation) | [`docs/backlog.json`](https://github.com/nathanmcnulty/azd-maester-azureautomation/blob/main/docs/backlog.json) | `azd init -t nathanmcnulty/azd-maester-azureautomation` | `cd automation-account` then `azd up` |
| `container-app-job` | [`nathanmcnulty/azd-maester-containerappjob`](https://github.com/nathanmcnulty/azd-maester-containerappjob) | [`docs/backlog.json`](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/main/docs/backlog.json) | `azd init -t nathanmcnulty/azd-maester-containerappjob` | **Deployment on hold** pending PowerShell 7.6 image, bootstrap, and delivery qualification |
| `function-app` | [`nathanmcnulty/azd-maester-functionapp`](https://github.com/nathanmcnulty/azd-maester-functionapp) | [`docs/backlog.json`](https://github.com/nathanmcnulty/azd-maester-functionapp/blob/main/docs/backlog.json) | `azd init -t nathanmcnulty/azd-maester-functionapp` | `cd function-app` then `azd up` |
| `azure-devops` | [`nathanmcnulty/azd-maester-azuredevops`](https://github.com/nathanmcnulty/azd-maester-azuredevops) | [`docs/backlog.json`](https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/main/docs/backlog.json) | `azd init -t nathanmcnulty/azd-maester-azuredevops` | `cd azure-devops` then `azd up` |

Each standalone README names its corresponding `azd init -t` source.
The retained Automation, Container Job, and Function runtimes pin Maester
`2.3.0`. The retained Azure DevOps runtime pins `2.2.0`. The Container Job
package pin covers the assessment runner. Deployment stays on hold until its
PowerShell 7.6 image, bootstrap, and delivery paths are qualified.

The standalone templates own their package pins. At the standalone revisions
checked for this catalog update, Container Job pins `2.3.0`, while Automation,
Function, and Azure DevOps pin `2.2.0`.
[Container Job lock](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/8a21f795074e05ee005dee06a76e9bc4cef6cfe2/runtime-packages.lock.json) ·
[Automation pin](https://github.com/nathanmcnulty/azd-maester-azureautomation/blob/5b0a8ad9c5a6ac2153b95ee1e596de5daa17ab71/infra/main.bicep) ·
[Function lock](https://github.com/nathanmcnulty/azd-maester-functionapp/blob/76976139f2026917484a91223ba278e9aa1fc058/runtime-packages.lock.json) ·
[Azure DevOps lock](https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/80dd3bcab64cdbf5adafd7131f5ea47b378065f6/runtime-packages.lock.json)

The catalog's adoption of reviewed draft bytes and the remaining consent work
are recorded in the [bounded migration record](docs/retained-maester-230-migration.md).
The templates vendor shared hook/permission behavior and the optional report web app from
[`azd-reference`](https://github.com/nathanmcnulty/azd-reference), with exact
component revisions and hashes in `azd-components.lock.json`.

Route future host defects and implementation work to the corresponding
standalone repository and its `docs/backlog.json`. This catalog backlog tracks
only remaining catalog/migration work and defects in the retained legacy copy.

This catalog is intentionally not archived. Removing or archiving the legacy
folders requires separate authorization plus verified source history and
migration evidence.

### Azure DevOps legacy issue handoff

The four catalog reports remain open. The canonical Azure DevOps backlog owns
further implementation and provider qualification. The dispositions below use
the retained catalog source and the [pinned standalone main snapshot][ado-main].

| Catalog report | Source and offline evidence | Standalone disposition and remaining evidence |
| --- | --- | --- |
| [#12][core-12] Empty repository push | Both [retained setup][core-push] and [standalone setup][ado-push] clone, check out the branch, commit and push. A local bare Git probe using the retained function created `refs/heads/main` and the pipeline YAML. The standalone backlog records the same offline bootstrap, along with seeded, unchanged and failed-clone controls. | [MADO-008][ado-008] requires provider evidence. Capture the redacted clone and first-push results for a newly created Azure Repos repository, then the REST branch/YAML lookup. The merged [TEMP fix][ado-18] exercised mocked Git and covers staging only. |
| [#13][core-13] Null path warning and manual fallback | The [retained staging path][core-push] uses `$env:TEMP`. With `TEMP` unset, an offline probe reproduced the reported null-path warning before Git and the [retained catch block][core-fallback] still wrote the manual YAML. [Standalone fallback][ado-fallback] also assigns the output path before writing. | [MADO-007][ado-007] records a shipped fix for the unset-`TEMP` trigger using the [platform temp path][ado-temp]. The original provider run has no trace establishing its cause. For any recurrence, capture the failing statement and confirm manual output and the upload/rerun path through pipeline creation. |
| [#14][core-14] Viewer-group wizard | [Retained postdeploy][core-group] requires an object ID or resolves a unique display name. The [retained wizard][core-wizard] and [standalone wizard][ado-wizard] normalize a non-empty GUID, retry invalid interactive input, and explain how to find or create a group or disable the Web App. [Standalone setup][ado-group] still enforces a viewer group for Easy Auth. | [MADO-006][ado-006] records the format and persistence work as done, with offline coverage for invalid, cached and Web App-disabled inputs. Directory existence and Easy Auth member/nonmember access still require provider evidence. |
| [#15][core-15] MFA/token expiry | The [retained wrapper][core-target] checks the selected azd environment and expected scope. Standalone [preflight][ado-auth] obtains an Azure DevOps token through `az`, and [postdeploy][ado-refresh] can refresh Az PowerShell from the Azure CLI. Draft [#24][ado-24] checks the resulting [Az tenant and subscription][ado-24-guard] before target discovery. | [MADO-005][ado-005] remains proposed. A redacted MFA trace must identify whether expiry occurs in azd provisioning, Azure CLI Azure DevOps token acquisition, or postprovision Az PowerShell refresh. The source establishes separate authentication steps and gives no evidence of az/azd cache synchronization. |

Draft [#36][ado-36] stages [Maester 2.3 federated setup and consent][ado-consent]
for review. Acceptance still requires live evidence from the repository and
branch lookup, service connection and federation, pipeline run and report
publication, and any enabled Easy Auth access checks.

[core-12]: https://github.com/nathanmcnulty/azd-maester/issues/12
[core-13]: https://github.com/nathanmcnulty/azd-maester/issues/13
[core-14]: https://github.com/nathanmcnulty/azd-maester/issues/14
[core-15]: https://github.com/nathanmcnulty/azd-maester/issues/15
[core-push]: https://github.com/nathanmcnulty/azd-maester/blob/9fc88e0cc46662950369c78193905f5edd47f4b5/azure-devops/scripts/Setup-PostDeploy.ps1#L325-L407
[core-fallback]: https://github.com/nathanmcnulty/azd-maester/blob/9fc88e0cc46662950369c78193905f5edd47f4b5/azure-devops/scripts/Setup-PostDeploy.ps1#L1511-L1574
[core-group]: https://github.com/nathanmcnulty/azd-maester/blob/9fc88e0cc46662950369c78193905f5edd47f4b5/azure-devops/scripts/Setup-PostDeploy.ps1#L1256-L1284
[core-wizard]: https://github.com/nathanmcnulty/azd-maester/blob/9fc88e0cc46662950369c78193905f5edd47f4b5/azure-devops/scripts/vendor/Azd.MaesterHooks/Maester-UpWizard.psm1#L246-L312
[core-target]: https://github.com/nathanmcnulty/azd-maester/blob/9fc88e0cc46662950369c78193905f5edd47f4b5/azure-devops/scripts/Run-AzdPreProvision.ps1#L16-L26
[ado-main]: https://github.com/nathanmcnulty/azd-maester-azuredevops/tree/7175efe26178f80a2662be55ec3af36d34f1fe92
[ado-push]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/Setup-PostDeploy.ps1#L403-L482
[ado-fallback]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/Setup-PostDeploy.ps1#L1603-L1666
[ado-wizard]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/vendor/Azd.MaesterHooks/Maester-UpWizard.psm1#L246-L312
[ado-group]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/Setup-PostDeploy.ps1#L1348-L1376
[ado-auth]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/Run-AzdPreProvision.ps1#L23-L48
[ado-refresh]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/scripts/Setup-PostDeploy.ps1#L705-L743
[ado-005]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/docs/backlog.json#L167-L197
[ado-006]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/docs/backlog.json#L199-L237
[ado-007]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/docs/backlog.json#L240-L273
[ado-008]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/7175efe26178f80a2662be55ec3af36d34f1fe92/docs/backlog.json#L276-L310
[ado-18]: https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/18
[ado-temp]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/6d1930742b93b16dfaf61bc0ceb8f215f6eff5f4/scripts/Setup-PostDeploy.ps1#L416-L430
[ado-24]: https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/24
[ado-24-guard]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/87cacb1f926971b1ad4ead8e4ed497c50021f9d4/scripts/Setup-PostDeploy.ps1#L740-L748
[ado-36]: https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/36
[ado-consent]: https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/ad904219e256e34fc5a809e6f337923f15670da2/docs/setup-consent.md#L67-L161

https://github.com/user-attachments/assets/c2781a8e-46f6-4be0-8bf2-27f3b6425748

## Solutions

- [automation-account](automation-account/README.md): End-to-end scheduled Maester solution (recommended)
- [container-app-job](container-app-job/README.md): Scheduled Maester execution using Azure Container Apps Jobs
- [function-app](function-app/README.md): Maester execution using a PowerShell Azure Function App
- [azure-devops](azure-devops/README.md): End-to-end Azure DevOps pipeline automation with workload identity federation

## Recommended starting point

For a new deployment, start with
[`nathanmcnulty/azd-maester-azureautomation`](https://github.com/nathanmcnulty/azd-maester-azureautomation).
It has the simplest setup and serves as the reference pattern for the other
standalone solutions.

## Quickstart by solution

For a new deployment, run the standalone `azd init -t` command from the mapping
table, then run `azd up` from the initialized template root.

For an existing checkout of this catalog repository, choose a retained solution
folder from the commands below. The retained Container Job is on deployment
hold for both new and existing environments.

- ### [automation-account](automation-account/README.md)
  - `cd automation-account`
  - `azd up`
- ### [function-app](function-app/README.md)
  - `cd function-app`
  - `azd up`
- ### [azure-devops](azure-devops/README.md)
  - `cd azure-devops`
  - `azd up`

The repository root has no deployable infrastructure. If you run `azd up` from
the root, the guard exits before provisioning. It lists the available retained
commands and the Container Job deployment hold.

`azd up` runs a full interactive preprovision wizard for include flags and required values (for example security group and Azure DevOps org/project).

Non-interactive note (`--no-prompt`): if `AZURE_RESOURCE_GROUP` is set, `preup` creates it automatically when missing.

## Teardown

- Remove resources and run cleanup hooks:
  - `azd down --force --purge`
- Optionally remove local environment state:
  - `azd env remove <env> --force`

## Permission lifecycle

- Switching an include flag from `Yes` to `No` on a later `azd up` does not revoke previously granted permissions.
- Revocation/best-effort cleanup happens during `azd down` (predown hook), then resources are deleted.

## Shared conventions

- `azd`-first provisioning and hooks
- `preprovision` wizard on every interactive `azd up`
- `predown` cleanup before resource deletion
- Managed Identities by default, no secrets or certificates
- PowerShell setup scripts use:
  - Azure CLI access tokens + `Invoke-RestMethod` for Microsoft Graph API

## Reference docs

- Azure Developer CLI: https://learn.microsoft.com/azure/developer/azure-developer-cli/
- azd templates: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-templates
- azd hooks/extensibility: https://learn.microsoft.com/azure/developer/azure-developer-cli/azd-extensibility
