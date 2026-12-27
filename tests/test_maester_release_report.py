import base64
import hashlib
import json
import unittest

from scripts import maester_release_report as tracker


def fixture(version="3.0.0", *, preview=False, issues=(), release_fields=None):
    package = b"offline package bytes"
    digest = base64.b64encode(hashlib.sha512(package).digest()).decode()
    release = dict(id=123, tag_name=version, published_at="2026-11-30T05:18:43Z",
                   draft=False, prerelease=preview)
    release.update(release_fields or {})
    selector = f"tags/{version}" if preview else "latest"
    return {
        f"{tracker.UPSTREAM}/releases/{selector}": json.dumps(release),
        f"{tracker.UPSTREAM}/commits/{version}": json.dumps({"sha": "a" * 40}),
        f"{tracker.GALLERY}/api/v2/Packages(Id='Maester',Version='{version}')": f"""
        <entry xmlns="{tracker.METADATA['atom']}" xmlns:m="{tracker.METADATA['m']}"
               xmlns:d="{tracker.METADATA['d']}">
          <m:properties>
            <d:Id>Maester</d:Id><d:NormalizedVersion>{version}</d:NormalizedVersion>
            <d:IsPrerelease>{str(preview).lower()}</d:IsPrerelease>
            <d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm>
            <d:PackageHash>{digest}</d:PackageHash><d:PackageSize>{len(package)}</d:PackageSize>
          </m:properties>
        </entry>""",
        f"{tracker.GALLERY}/api/v2/package/Maester/{version}": package,
        f"{tracker.CATALOG}/issues?state=all&per_page=100&page=1": json.dumps(issues),
    }


def run(responses, wanted=None):
    def read(url, limit=None):
        if url not in responses:
            raise AssertionError(f"Unexpected request: {url}")
        return responses[url]
    return tracker.report(read, wanted)


class ReleaseReportTests(unittest.TestCase):
    def test_upstream_failure_propagates(self):
        def unavailable(*args):
            raise TimeoutError
        with self.assertRaises(TimeoutError):
            tracker.report(unavailable)

    def test_malformed_or_ineligible_release(self):
        for response in ("{", "[]", "{}", json.dumps(dict(tag_name="3.0.0-rc1",
                                                          draft=False, prerelease=True)),
                         json.dumps(dict(tag_name="3.0.0", draft=True, prerelease=False))):
            with self.subTest(response=response), self.assertRaises(ValueError):
                run({f"{tracker.UPSTREAM}/releases/latest": response})

    def test_same_and_older_versions_skip_issue_discovery(self):
        for version in (tracker.BASELINE, "2.2.0"):
            responses = fixture(version)
            del responses[f"{tracker.CATALOG}/issues?state=all&per_page=100&page=1"]
            result = run(responses)
            self.assertEqual(result["status"], "at-or-below-baseline")
            self.assertIsNone(result["proposed_issue"])

    def test_new_stable_has_one_catalog_handoff_with_four_host_links(self):
        result = run(fixture())
        self.assertEqual(result["status"], "new-stable")
        self.assertEqual(result["release"]["commit"], "a" * 40)
        proposal = result["proposed_issue"]
        self.assertEqual(proposal["repository"], "nathanmcnulty/azd-maester")
        self.assertEqual(proposal["key"], "maester365/maester:stable:3.0.0")
        for repo in ("azureautomation", "containerappjob", "functionapp", "azuredevops"):
            self.assertIn(f"https://github.com/nathanmcnulty/azd-maester-{repo}/issues)", proposal["body"])
        self.assertIn(tracker.GUIDE, proposal["body"])
        self.assertIn(result["package"]["sha256"], proposal["body"])

    def test_closed_marker_and_title_duplicates_on_later_page(self):
        for title, body in (("Renamed", "intro\n<!-- maester-release: maester365/maester:stable:3.0.0 -->"),
                            (" track upstream Maester 3.0.0 qualification ", None)):
            with self.subTest(title=title):
                responses = fixture(issues=[{"pull_request": {}}] * 100)
                responses[f"{tracker.CATALOG}/issues?state=all&per_page=100&page=2"] = json.dumps([
                    {"number": 2, "title": title, "body": body, "pull_request": {}},
                    {"number": 51, "title": title, "body": body, "state": "closed"},
                ])
                result = run(responses)
                self.assertEqual(result["status"], "already-tracked")
                self.assertTrue(result["existing_issue"].endswith("/51"))
                self.assertIsNone(result["proposed_issue"])

    def test_changed_package_and_malformed_issue_list_fail_closed(self):
        responses = fixture()
        responses[f"{tracker.GALLERY}/api/v2/package/Maester/3.0.0"] = b"changed bytes"
        with self.assertRaisesRegex(ValueError, "bytes disagree"):
            run(responses)
        responses = fixture()
        responses[f"{tracker.CATALOG}/issues?state=all&per_page=100&page=1"] = "{}"
        with self.assertRaisesRegex(ValueError, "Malformed catalog issue list"):
            run(responses)

    def test_omitted_issue_body_fails_closed_on_later_page(self):
        responses = fixture(issues=[{"pull_request": {}}] * 100)
        responses[f"{tracker.CATALOG}/issues?state=all&per_page=100&page=2"] = json.dumps([
            {"number": 51, "title": "Renamed tracking issue", "state": "closed"},
        ])
        with self.assertRaisesRegex(ValueError, "Malformed catalog issue"):
            run(responses)

    def test_explicit_null_issue_body_is_accepted(self):
        result = run(fixture(issues=[{"number": 51, "title": "Unrelated issue", "body": None}]))
        self.assertEqual(result["status"], "new-stable")
        self.assertIsNotNone(result["proposed_issue"])

    def test_wanted_prerelease_is_evidence_only(self):
        wanted = "3.1.0-preview04"
        responses = fixture(wanted, preview=True)
        del responses[f"{tracker.CATALOG}/issues?state=all&per_page=100&page=1"]
        result = run(responses, wanted)
        self.assertEqual(result["channel"], "wanted-prerelease")
        self.assertEqual(result["status"], "prerelease-evidence-only")
        self.assertIsNone(result["proposed_issue"])
        with self.assertRaisesRegex(ValueError, "exact prerelease"):
            run({}, "3.0.0")


if __name__ == "__main__":
    unittest.main()
