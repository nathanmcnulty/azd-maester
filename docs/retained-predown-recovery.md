# Resume retained Maester teardown after a tracked role deletion fails

Predown keeps its existing cleanup attempts. A failed tracked deletion stops
`azd down` after those attempts. Other assignments may already have been
removed. The pinned hook can warn if it later tries to delete an ID that is
already absent.

1. Use the affected solution directory and the exact environment selected for
   teardown. Confirm the environment, tenant, subscription, and recorded
   identity against the private setup and ownership records.
2. Use an authorized read-only Azure or Entra session to verify each affected
   assignment by its exact identity. For Azure RBAC, bind the full assignment
   resource ID and subscription. For Teams, bind the directory role assignment
   ID and tenant. For Exchange, bind the assignment ID to the exact managed
   identity or ADO workload service principal in the correct tenant. Retain
   the provider readback in the private teardown record. A DELETE 404, denial,
   ambiguous response, or failed read does not establish absence.
3. Remove only IDs whose absence the authorized read established from the
   matching tracked list in the selected azd environment. Preserve other IDs
   and the prior list in the private record. The corresponding keys are
   `AZURE_ROLE_ASSIGNMENT_IDS`, `TEAMS_READER_ROLE_ASSIGNMENT_IDS`,
   `EXO_APPROLE_ASSIGNMENT_IDS`, and ADO's separate
   `AZDO_BASE_ROLE_ASSIGNMENT_IDS`. Resolve a still-present assignment through
   the approved teardown path before removing its ID.
4. Use `azd env get-value <key> -e <environment>` to read the existing list,
   then use `azd env set <key> '<updated-json-array>' -e <environment>` after
   review. Use `[]` only when all original IDs in that list have been
   reconciled. Read the key back and verify that only the approved IDs were
   removed. Retry teardown for that same environment after resolving any
   remaining uncertainty. [Azure Developer CLI reference](https://learn.microsoft.com/en-us/azure/developer/azure-developer-cli/reference)
