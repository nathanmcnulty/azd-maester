"""Regression coverage for the offline prerequisites and reviewed SWA vendor inventory."""

import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "scripts" / "verify_maester_migration.py"
SPEC = importlib.util.spec_from_file_location("verify_maester_migration", SOURCE)
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


class NodePrerequisiteTests(unittest.TestCase):
    def test_selected_runtime_is_node_26_lts(self):
        self.assertEqual((SOURCE.parents[1] / ".nvmrc").read_text().strip(), "26")
        VERIFIER.require_node_26()

    def test_rejects_other_majors_non_lts_and_prereleases(self):
        for output in ("24.15.1", "27.0.0", "undefined", "26.0.0-rc.1", ""):
            with self.subTest(output=output), patch.object(subprocess, "check_output", return_value=output):
                with self.assertRaisesRegex(ValueError, "Node.js 26 LTS"):
                    VERIFIER.require_node_26()

    def test_missing_or_failed_node_stops_before_checkout_validation(self):
        args = ["verify"] + [f"--{name}=." for name in VERIFIER.REVISIONS]
        for error in (FileNotFoundError(), subprocess.CalledProcessError(1, "node")):
            with self.subTest(error=error), patch("sys.argv", args), \
                    patch.object(subprocess, "check_output", side_effect=error), \
                    patch.object(VERIFIER, "verify_checkout") as checkout:
                with self.assertRaisesRegex(ValueError, "Node.js 26 LTS"):
                    VERIFIER.main()
                checkout.assert_not_called()


class VendorInventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.vendor = self.root / "vendor"
        (self.vendor / "api").mkdir(parents=True)
        self.expected = self.vendor / "api" / "index.cjs"
        self.expected.write_bytes(b"locked source\n")
        self.manifest = self.root / "lock.json"
        self.manifest.write_text(json.dumps({
            "repository": VERIFIER.SWA_REPOSITORY,
            "revision": VERIFIER.SWA_REVISION,
            "files": {"api/index.cjs": hashlib.sha256(self.expected.read_bytes()).hexdigest()},
        }))
        self.git_blobs = patch.object(VERIFIER, "git", side_effect=[
            b"reviewed-tree\n", b"README.md\napi/index.cjs\n", b"locked source\n",
        ])
        self.git_blobs.start()
        self.addCleanup(self.git_blobs.stop)

    def verify(self, **kwargs):
        VERIFIER.verify_swa(self.root, self.root, "lock.json", "revision", "vendor", **kwargs)

    def test_exact_vendor_paths_are_accepted(self):
        self.verify()

    def test_extra_file_is_rejected_even_when_its_bytes_match(self):
        (self.vendor / "api" / "undeclared.cjs").write_bytes(self.expected.read_bytes())
        with self.assertRaisesRegex(ValueError, r"extra: api/undeclared.cjs"):
            self.verify()

    def test_missing_file_is_rejected(self):
        self.expected.unlink()
        with self.assertRaisesRegex(ValueError, r"missing: api/index.cjs"):
            self.verify()

    def test_documented_consumer_readme_is_accepted(self):
        (self.vendor / "README.md").write_text("Local packaging notes\n")
        self.verify(consumer_files={"README.md"})

    def test_undocumented_readme_is_rejected(self):
        (self.vendor / "README.md").write_text("Unlisted file\n")
        with self.assertRaisesRegex(ValueError, r"extra: README.md"):
            self.verify()

    def test_same_bytes_through_symlink_are_rejected(self):
        target = self.root / "foreign.cjs"
        target.write_bytes(self.expected.read_bytes())
        self.expected.unlink()
        self.expected.symlink_to(target)
        with self.assertRaisesRegex(ValueError, r"symlink: api/index.cjs"):
            self.verify()

    def test_automation_source_ledger_is_counted_in_vendor_inventory(self):
        lock = json.loads(self.manifest.read_text())
        lock["sourceRepository"] = lock.pop("repository")
        lock["sourceRevision"] = lock.pop("revision")
        manifest = self.vendor / "source.json"
        manifest.write_text(json.dumps(lock))
        VERIFIER.verify_swa(
            self.root, self.root, "vendor/source.json", "sourceRevision", "vendor",
            consumer_files={"source.json"}, repository_field="sourceRepository",
        )


class RequiredSuiteTests(unittest.TestCase):
    def test_missing_required_fixture_fails_before_launch(self):
        with tempfile.TemporaryDirectory() as scratch:
            checkout = Path(scratch)
            (checkout / "tests").mkdir()
            (checkout / "tests/Present.Tests.ps1").touch()
            with patch.object(VERIFIER.subprocess, "run") as launch:
                with self.assertRaisesRegex(ValueError, r"Missing\.Tests\.ps1"):
                    VERIFIER.run_pester(checkout, ("Present", "Missing"))
                launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
