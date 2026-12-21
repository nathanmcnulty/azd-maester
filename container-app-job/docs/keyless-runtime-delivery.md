# Retained Container keyless delivery

The catalog provisioning hold remains in the root and nested hooks. This
candidate changes the held template and adds an explicit publication command.
It does not migrate existing Azure resources or edit their ownership receipts.

## Runtime modes

The default job uses the same digest-pinned Azure PowerShell bootstrap image as
the [standalone keyless implementation](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/9e8dbeb7ddc2910d6995f393a5ccee7d4a0b21e6/docs/keyless-runtime-migration.md).
The embedded bootstrap uses the Container Apps system identity to fetch a private
content-addressed ZIP. It verifies size, SHA-256, entry types and names, and the
exact package lock embedded in the Job template before extraction. The isolated
launcher verifies the PowerShell archive, then verifies every module before the
retained Maester 2.3.0 runner starts. Empty or incoherent pins stop before token
acquisition. The existing weekly schedule is preserved in the template.

In ACR mode, the image contains the locked engine, modules, and runner.
The ACR build helper accepts only the staged ACR job command with no mounts.
It re-reads the exact Job after building and rejects a change in identity,
configuration or template. Its merge patch carries only the reviewed container
array and, when necessary, registry array. Serialize edits to those arrays.
The initial bootstrap image has no ACR runner and fails until the reviewed
digest-pinned image is set. The ACR path does not use runtime Blob storage.

The template explicitly disables Shared Key and excludes Azure Files shares,
environment storage registrations, and Job volumes and mounts. The job has
Blob Data Reader on the private `runtime` container in Blob mode and Blob Data
Contributor on `archive` and `latest` in both modes. The template grants no
publisher role. The separate publisher needs an explicitly reviewed Blob Data
Contributor assignment on `runtime` and separately approved Job-template
update access. Runtime, publisher, and setup access remain separate.

## Review a publication

Use the retained publication script only against a separately authorized and
already verified keyless target with a Manual Job and no schedule or event trigger. Supply the selected azd environment, subscription,
tenant, resource group and publishing operator object ID. With no `-Apply`,
`Publish-RetainedMaesterRuntime.ps1` inventories the target, verifies the scoped
roles, and prepares a deterministic bundle locally. The returned plan hash
binds the selected operator, target, role assignment IDs, observed Job template and configuration,
and exact archive digest and byte count. Repeat the command with `-Apply
-ApprovedPlanHash` only for that reviewed plan. Optional `-PowerShellArchive` and
`-PackageDirectory` permit using reviewed local archives.

Apply rechecks the plan, uses create-only OAuth upload and verifies Blob readback
before a coherent Job pin update. The Job template is rechecked again before
the write, including verification that it remains Manual. Serialize publishers and other Job writers for the target. The update
has a read/verify window rather than a provider compare-and-swap guarantee.
After an uncertain write, inspect the Job and Blob instead of replaying the
operation. The command never grants access, changes credentials, or starts a job.

## Existing environments and native acceptance

Removing declarations from an incremental deployment does not delete an existing
mount, environment storage registration, share, or account-scoped writer grant.
The separate read-only migration gate rejects legacy mounts, keyed accounts and
known built-in broad Job writers. Inventory inherited and custom roles and group
memberships separately. Preserve the scripts share, report data, and existing
ownership receipts. Review the exact removals, old deployment state, receipt
migration, schedule and rollback before changing an already deployed host.
Recovery must not silently re-enable Shared Key or broad grants.

The receipt tool supports a proven canonical Ready ownership receipt on the
Blob path. Run `Migrate-RetainedMaesterOwnershipReceipt.ps1` from the intended
retained candidate with the selected environment and exact previous template
root and original receipt paths. It reads live keyless state and checks the exact
bootstrap, ownership marker, group inventory and lock history. An adopted group
or unowned live resource blocks migration. Review the plan hash, then run with
`-Apply -ApprovedPlanHash -OutputPath` to create a separate `.candidate.json`
file. The candidate keeps the predecessor identity, resource IDs (including
retired IDs), lock history and setup flag, and changes only the source hash.
The original receipt and all Azure resources remain untouched. Installation of
a reviewed successor requires separate approval after native acceptance.

Native acceptance still needs the actual pinned images, both startup paths,
effective publisher and managed identity access including denied runtime writes,
private assessment/report publication, schedule readback, rollback, and owned
cleanup. The standalone evidence qualifies its topology. The retained runtime,
optional Web App and existing environment migration need their own evidence.
