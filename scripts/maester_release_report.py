#!/usr/bin/env python3
"""Read-only Maester release evidence and catalog issue handoff."""

import argparse
import base64
import hashlib
import json
import re
import sys
from urllib.request import Request, urlopen
from xml.etree import ElementTree

UPSTREAM = "https://api.github.com/repos/maester365/maester"
RELEASES = "https://github.com/maester365/maester/releases/tag"
GALLERY = "https://www.powershellgallery.com"
CATALOG = "https://api.github.com/repos/nathanmcnulty/azd-maester"
BASELINE = "2.3.0"  # Catalog tracking floor, independent of deployment pins.
HOSTS = {
    "Azure Automation": "azureautomation",
    "Container Apps Job": "containerappjob",
    "Azure DevOps": "azuredevops",
    "Function App": "functionapp",
}
GUIDE = ("https://github.com/nathanmcnulty/azd-maester-containerappjob/blob/"
         "7fadb4dca5f9b8857947032d098a74a2ee8eba38/docs/maester-300-pilot.md")
VERSION = r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
PREVIEW = VERSION + r"-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
METADATA = {
    "atom": "http://www.w3.org/2005/Atom",
    "m": "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata",
    "d": "http://schemas.microsoft.com/ado/2007/08/dataservices",
}


def get(url, limit=2_000_000):
    request = Request(url, headers={"User-Agent": "azd-maester-release-report"})
    with urlopen(request, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Source response exceeds size limit")
    return data


def release_evidence(read, wanted):
    selector = f"tags/{wanted}" if wanted else "latest"
    release = json.loads(read(f"{UPSTREAM}/releases/{selector}"))
    if not isinstance(release, dict):
        raise ValueError("Malformed GitHub release")
    tag = release.get("tag_name")
    pattern = PREVIEW if wanted else VERSION
    if (not isinstance(tag, str) or not re.fullmatch(pattern, tag)
            or (wanted and tag != wanted) or release.get("draft") is not False
            or release.get("prerelease") is not bool(wanted)):
        raise ValueError("GitHub returned no eligible release for the requested channel")
    release_id = release.get("id")
    published = release.get("published_at")
    if (type(release_id) is not int or release_id < 1
            or not isinstance(published, str)
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", published)):
        raise ValueError("Missing GitHub release identity or publication time")
    commit = json.loads(read(f"{UPSTREAM}/commits/{tag}"))
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Missing GitHub tag commit")
    return tag, {"id": release_id, "tag": tag, "commit": sha,
                 "published_at": published, "url": f"{RELEASES}/{tag}"}


def package_evidence(read, version, preview):
    metadata_url = f"{GALLERY}/api/v2/Packages(Id='Maester',Version='{version}')"
    entry = ElementTree.fromstring(read(metadata_url))
    fields = entry.find("m:properties", METADATA)
    if entry.tag != f"{{{METADATA['atom']}}}entry" or fields is None:
        raise ValueError("Malformed Gallery metadata")

    def field(name):
        return fields.findtext(f"d:{name}", namespaces=METADATA)

    if (field("Id") != "Maester" or field("NormalizedVersion") != version.lower()
            or field("IsPrerelease") != str(preview).lower()
            or field("PackageHashAlgorithm") != "SHA512"):
        raise ValueError("Gallery package identity, channel or hash algorithm disagrees")
    package_url = f"{GALLERY}/api/v2/package/Maester/{version}"
    package = read(package_url, 32_000_000)
    digest = base64.b64encode(hashlib.sha512(package).digest()).decode("ascii")
    if digest != field("PackageHash") or str(len(package)) != field("PackageSize"):
        raise ValueError("Gallery package bytes disagree with published hash or size")
    return {"url": f"{GALLERY}/packages/Maester/{version}", "metadata_url": metadata_url,
            "download_url": package_url, "sha256": hashlib.sha256(package).hexdigest(),
            "gallery_sha512_base64": digest, "size": len(package)}


def existing_issue(read, marker, title):
    for page in range(1, 11):
        issues = json.loads(read(f"{CATALOG}/issues?state=all&per_page=100&page={page}", 16_000_000))
        if not isinstance(issues, list) or len(issues) > 100:
            raise ValueError("Malformed catalog issue list")
        for issue in issues:
            if not isinstance(issue, dict):
                raise ValueError("Malformed catalog issue")
            if "pull_request" in issue:
                continue
            number, name, body = issue.get("number"), issue.get("title"), issue.get("body")
            if (type(number) is not int or number < 1 or not isinstance(name, str)
                    or "body" not in issue or (body is not None and not isinstance(body, str))):
                raise ValueError("Malformed catalog issue")
            if name.strip().casefold() == title.casefold() or marker in (body or "").splitlines():
                return f"https://github.com/nathanmcnulty/azd-maester/issues/{number}"
        if len(issues) < 100:
            return None
    raise ValueError("Catalog issue scan reached its page limit")


def report(read=get, wanted=None):
    if wanted is not None and (len(wanted) > 100 or not re.fullmatch(PREVIEW, wanted)):
        raise ValueError("Specify an exact prerelease tag such as 3.1.0-preview04")
    version, release = release_evidence(read, wanted)
    package = package_evidence(read, version, bool(wanted))
    result = {"channel": "wanted-prerelease" if wanted else "stable", "baseline": BASELINE,
              "release": release, "package": package, "proposed_issue": None}
    if wanted:
        result["status"] = "prerelease-evidence-only"
        return result
    if tuple(map(int, version.split("."))) <= tuple(map(int, BASELINE.split("."))):
        result["status"] = "at-or-below-baseline"
        return result

    key = f"maester365/maester:stable:{version}"
    marker = f"<!-- maester-release: {key} -->"
    title = f"Track upstream Maester {version} qualification"
    duplicate = existing_issue(read, marker, title)
    if duplicate:
        result.update(status="already-tracked", existing_issue=duplicate)
        return result

    host_links = "\n".join(
        f"- [{name} backlog](https://github.com/nathanmcnulty/azd-maester-{repo}/blob/main/docs/backlog.json)"
        for name, repo in HOSTS.items()
    )
    result.update(status="new-stable", proposed_issue={
        "repository": "nathanmcnulty/azd-maester", "key": key, "title": title,
        "body": f"""{marker}
## Candidate

- [Maester {version} release]({release['url']}) (release ID `{release['id']}`, published `{release['published_at']}`)
- [Upstream source commit](https://github.com/maester365/maester/commit/{release['commit']})
- [Exact Gallery package]({package['url']}) (downloaded SHA-256 `{package['sha256']}`, {package['size']} bytes)

## Agent handoff

- Catalog owns this evidence record and the [legacy migration](https://github.com/nathanmcnulty/azd-maester/issues/41). Reconcile existing issues and drafts before proposing host work. Record each host's current pin, owner, qualification state and linked work.
- Use the [Container Apps Job 3.0 offline qualification guide]({GUIDE}) as prior evidence. Compare applicability to this exact candidate before reusing results.
- Check runtime and dependency compatibility, test layout and selectors, consent and permission changes, result and report contracts, private publication and rollback. Capture offline evidence first. Record native host and tenant acceptance as separate gates.
- Route implementation to the host backlogs below. Track retained catalog checkouts separately under the migration.
- Prepare an admin update notice with the installed and qualified versions, candidate channel, affected hosts and remaining gates. Any upgrade requires a separately reviewed exact artifact tuple and rollback plan.

{host_links}
"""})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wanted-prerelease", metavar="TAG")
    options = parser.parse_args()
    try:
        result = report(wanted=options.wanted_prerelease)
    except (OSError, ValueError, ElementTree.ParseError) as error:
        print(f"Maester release report unavailable ({type(error).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
