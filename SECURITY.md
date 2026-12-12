# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's [Report a
vulnerability](https://github.com/nathanmcnulty/azd-maester/security/advisories/new)
flow on this repository's Security tab. If private vulnerability reporting is
unavailable, contact the maintainer privately through their GitHub profile and
share only enough information to establish contact. Keep vulnerability reports
out of public issues, pull requests, and discussions.

## Supported versions

| Source | Security support |
| --- | --- |
| Current `main` in this repository | Reports are triaged for the core catalog and the legacy solution copies retained for existing checkouts during migration. |
| Older catalog revisions | Use current `main` to check whether the issue still applies. There is no separate security maintenance branch for older revisions. |
| Standalone Maester templates | These are the supported long-term sources for new deployments. Use the [migration table](README.md#migration-status) to find the corresponding repository and report vulnerabilities in that template privately there. |

## Response targets

The sole maintainer aims to acknowledge a private report within 7 calendar
days and provide initial triage or next steps within 14 calendar days of
receipt. These are best-effort targets. Timing depends on maintainer
availability, and there is no emergency coverage or fixed remediation deadline.

## Safe disclosure

- Include the affected component, commit or version, observed impact, and the
  minimum sanitized steps needed to reproduce the issue. Test only in an
  environment you are authorized to use.
- Remove credentials, tokens, signing keys, connection strings, tenant-specific
  details, and deployment output from reports and attachments.
- Keep vulnerability details private while the maintainer assesses impact.
  Coordinate public disclosure after a fix or mitigation is available, or
  agree on a disclosure plan with the maintainer.
