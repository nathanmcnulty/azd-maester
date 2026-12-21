# Upstream Maester release tracking

Run from the catalog root with Python 3 and access to the public GitHub and
PowerShell Gallery endpoints.

```sh
python3 scripts/maester_release_report.py
python3 scripts/maester_release_report.py --wanted-prerelease 3.1.0-preview04
```

The default uses GitHub's latest published stable release for
`maester365/maester`. The explicit preview option inspects one exact prerelease
tag and produces evidence only. For either channel the report requires a
matching exact Gallery package and compares the downloaded bytes against the
Gallery's SHA-512 and length. It records the release ID, resolved tag commit,
versioned package URL and observed SHA-256. It downloads the package as data
without extracting, installing or executing it.

The checked-in stable comparison floor is **2.3.0**, the prior
[upstream stable release](https://github.com/maester365/maester/releases/tag/2.3.0)
and the Container Apps Job deployment baseline for the 3.0 pilot. It is a catalog
triage threshold. Change it through catalog review as release intake advances.
Host and existing deployment pins are independently owned.

A newer stable release produces at most one catalog issue draft in JSON.
The report checks open and closed catalog issues by the version marker and the
canonical title, across pages. An exact match returns the existing issue link.
A malformed or unavailable source, mismatched package, or incomplete issue
scan exits nonzero before printing a proposal. The public requests use no
credentials. CI runs offline fixtures only.

## Verified snapshot on 2026-12-02

| Channel | Release and source | Gallery package and downloaded SHA-256 |
| --- | --- | --- |
| Stable candidate | [3.0.0](https://github.com/maester365/maester/releases/tag/3.0.0), release ID `462945478`, [source commit](https://github.com/maester365/maester/commit/c176c6631ed37fcd3bfbc8ae2182d45a05888a3c) | [Maester 3.0.0](https://www.powershellgallery.com/packages/Maester/3.0.0), `56803c2bfe4091dd25f9a3e2be5b946805ddc8794d08c24c9835b096ef663c10` |
| Explicitly inspected prerelease | [3.1.0-preview04](https://github.com/maester365/maester/releases/tag/3.1.0-preview04), release ID `465906046`, [source commit](https://github.com/maester365/maester/commit/1dc36415283bbe7b37cb3c6c4afe388940fe14e8) | [Maester 3.1.0-preview04](https://www.powershellgallery.com/packages/Maester/3.1.0-preview04), `4a12f8429997c664594b26f85113360425db952751be7e4e663392fe2fc81883` |

[Maester's 3.0 announcement](https://maester.dev/blog/maester-3) and
[2.x migration guide](https://maester.dev/docs/upgrading-from-2x) describe the
upstream transition. Upstream package availability and host qualification are
separate decisions.

| Standalone host | Pin documented on verified main | Existing work to reconcile |
| --- | --- | --- |
| [Azure Automation backlog](https://github.com/nathanmcnulty/azd-maester-azureautomation/blob/main/docs/backlog.json) | [2.2.0](https://github.com/nathanmcnulty/azd-maester-azureautomation/blob/dacb7dd48f75c570faa1e8d793683f5bd0d6e31e/README.md#L18) | [2.3 work #49](https://github.com/nathanmcnulty/azd-maester-azureautomation/pull/49) |
| [Container Apps Job backlog](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/main/docs/backlog.json) | [2.3.0](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/947aa005134e38eb20b6f9ea3d95da59f9462e6b/README.md#L20) | [3.0 offline pilot #68](https://github.com/nathanmcnulty/azd-maester-containerappjob/pull/68) and its [pinned guide](https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/7fadb4dca5f9b8857947032d098a74a2ee8eba38/docs/maester-300-pilot.md) |
| [Azure DevOps backlog](https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/main/docs/backlog.json) | [2.2.0](https://github.com/nathanmcnulty/azd-maester-azuredevops/blob/74cb37751469e9bbc19d60a0cff6fb0ea79dfa5b/README.md#L20) | [2.3 consent work #36](https://github.com/nathanmcnulty/azd-maester-azuredevops/pull/36) |
| [Function App backlog](https://github.com/nathanmcnulty/azd-maester-functionapp/blob/main/docs/backlog.json) | [2.2.0](https://github.com/nathanmcnulty/azd-maester-functionapp/blob/5d64da0d09bd78e320a71d436d56453273f34273/README.md#L18) | [2.3 work #43](https://github.com/nathanmcnulty/azd-maester-functionapp/pull/43) |

The four legacy folders in catalog main
[`0470605`](https://github.com/nathanmcnulty/azd-maester/tree/04706057ed0cefa8663e47a9d91d26a33ab5a4b9)
still pin 2.2.0. Existing checkouts retain their migration paths under
[catalog #41](https://github.com/nathanmcnulty/azd-maester/issues/41) and the
[catalog runtime contracts](runtime-contracts.md). New deployments use the
standalone sources. Catalog [#42](https://github.com/nathanmcnulty/azd-maester/pull/42),
[#43](https://github.com/nathanmcnulty/azd-maester/pull/43) and
[#49](https://github.com/nathanmcnulty/azd-maester/pull/49) are overlapping
legacy qualification work to reconcile before proposing any retained runtime change.

## Issue handoff and admin notice

The catalog owns candidate intake and links existing host work. Before copying
a draft into an issue, recheck the version marker, title, alternate titles and
host backlogs for work filed since the report ran. Preserve the marker whenever
an issue is renamed. Compare the commit and hash with any stored evidence for
the same version and investigate a change before using the candidate.
Record a linked disposition for each host. The Container pilot supplies offline
evidence for 3.0.0 and records the remaining version-aware runner, hosted
runtime, private publication, consent and rollback gates.

An admin update notice is a separate communication. Include the installed pin,
last qualified version, upstream candidate and channel, affected hosts, known
blockers and a link to reviewed upgrade instructions when available. For any
future delivery, use one notice per environment, channel, candidate and
material status transition. A separate approved upgrade must identify the
exact package and runtime artifacts, verify the host's acceptance evidence and
record the rollback tuple. The report itself is a manual, read-only operation.
