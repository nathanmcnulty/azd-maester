#!/usr/bin/env python3
"""Verify reviewed standalone migration source using local, exact checkouts."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


REVISIONS = {
    "reference": "dbb0e9fa97ef2c7937a5c6bd170cf41ee520e11d",
    "function": "0c8f859a7dae18487c18ef1a715dfa724f45eafb",
    "container": "750edc576f55912d94a897bf3e18a7e7a98e4b9d",
    "automation": "3a6825e30b6cd910f1f961245276a5737c8c1e81",
    "ado": "b3de6606c37ea0b2566e92c1304cb4cdd3459112",
}
SWA_REVISION = "d64d4d66143e1b71866fd312bdd916f6786e4958"
SWA_SOURCE = "examples/swa-report-viewer"
SWA_REPOSITORY = "https://github.com/nathanmcnulty/azd-reference"
PESTER_TESTS = {
    "function": ("SwaPublisher", "SwaLifecycle", "DriftIsolation", "DriftInputs",
                 "FunctionValidation", "CustomTests"),
    "container": ("CustomTests", "DriftRun", "DriftInputs", "DriftIsolation", "ApprovedDriftStaging"),
    "automation": ("DriftIsolation", "SwaViewer", "AutomationCaddyPublisher", "TargetGuardEntrypoints"),
    "ado": ("DriftRun", "DriftInputs", "DriftIsolation", "DriftOutputScope", "CustomTests", "CustomPipeline"),
}


def git(checkout, *args):
    return subprocess.check_output(["git", "-C", str(checkout), *args])


def verify_checkout(name, checkout):
    revision = git(checkout, "rev-parse", "HEAD").decode().strip()
    if revision != REVISIONS[name]:
        raise ValueError(f"{name}: expected revision {REVISIONS[name]}, got {revision}")
    if git(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError(f"{name}: use a clean checkout")
    if Path(git(checkout, "rev-parse", "--show-toplevel").decode().strip()).resolve() != checkout:
        raise ValueError(f"{name}: path must be the checkout root")


def verify_swa(reference, checkout, manifest, revision_field, vendor, *,
               consumer_files=(), repository_field="repository"):
    lock = json.loads((checkout / manifest).read_text(encoding="utf-8"))
    if lock[repository_field] != SWA_REPOSITORY or lock[revision_field] != SWA_REVISION:
        raise ValueError(f"{manifest}: unexpected Reference repository or pin")
    tree = git(reference, "rev-parse", f"{SWA_REVISION}:{SWA_SOURCE}").decode().strip()
    if revision_field == "commit" and lock["tree"] != tree:
        raise ValueError(f"{manifest}: Reference tree differs")
    files = git(reference, "ls-tree", "-r", "--name-only", tree).decode().splitlines()
    workload_files = set(files) - {"README.md"}
    if set(lock["files"]) != workload_files:
        raise ValueError(f"{manifest}: workload file set differs from Reference")
    vendor_root = checkout / vendor
    if not vendor_root.is_dir() or vendor_root.is_symlink():
        raise ValueError(f"{manifest}: vendor root must be a real directory")

    actual_files = set()
    for entry in vendor_root.rglob("*"):
        relative = entry.relative_to(vendor_root).as_posix()
        if entry.is_symlink():
            raise ValueError(f"{manifest}: unexpected vendor symlink: {relative}")
        if entry.is_file():
            actual_files.add(relative)
        elif not entry.is_dir():
            raise ValueError(f"{manifest}: unexpected vendor entry: {relative}")

    expected_files = workload_files | set(consumer_files)
    if actual_files != expected_files:
        missing = ", ".join(sorted(expected_files - actual_files))
        extra = ", ".join(sorted(actual_files - expected_files))
        raise ValueError(f"{manifest}: vendor file set differs (missing: {missing}; extra: {extra})")

    for path in sorted(workload_files):
        expected = git(reference, "show", f"{SWA_REVISION}:{SWA_SOURCE}/{path}")
        if lock["files"][path] != hashlib.sha256(expected).hexdigest():
            raise ValueError(f"{manifest}: hash differs for {path}")
        if (vendor_root / path).read_bytes() != expected:
            raise ValueError(f"{manifest}: vendored bytes differ for {path}")
    print(f"{manifest}: {len(workload_files)} workload files match Reference {SWA_REVISION}", flush=True)


def run_pester(checkout, suites, *, test_directory="tests"):
    paths = [str(checkout / test_directory / f"{suite}.Tests.ps1") for suite in suites]
    literals = ", ".join("'" + path.replace("'", "''") + "'" for path in paths)
    command = (
        "$ErrorActionPreference='Stop'; Import-Module Pester -RequiredVersion 6.2.0; "
        f"$c=New-PesterConfiguration; $c.Run.Path=@({literals}); "
        "$c.Run.PassThru=$true; $result=Invoke-Pester -Configuration $c; "
        "if ($result.Result -ne 'Passed' -or $result.PassedCount -eq 0 -or "
        "$result.FailedCount -or $result.FailedBlocksCount -or $result.FailedContainersCount -or "
        "$result.SkippedCount -or $result.NotRunCount -or $result.InconclusiveCount) { exit 1 }"
    )
    with tempfile.TemporaryDirectory(prefix="maester-migration-pester-") as scratch:
        subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-Command", command], cwd=scratch, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in REVISIONS:
        parser.add_argument(f"--{name}", type=Path, required=True)
    checkouts = {name: path.resolve() for name, path in vars(parser.parse_args()).items()}
    for name, checkout in checkouts.items():
        verify_checkout(name, checkout)
    verify_swa(checkouts["reference"], checkouts["function"], "viewer/swa-source.json",
               "revision", "viewer/vendor/Azd.SwaReportViewer")
    verify_swa(checkouts["reference"], checkouts["container"], "publisher/reference-lock.json",
               "commit", "publisher/vendor", consumer_files={"README.md"})
    automation_vendor = "viewer/vendor/Azd.MaesterSwaPrototype"
    verify_swa(checkouts["reference"], checkouts["automation"], f"{automation_vendor}/source.json",
               "sourceRevision", automation_vendor, consumer_files={"source.json"},
               repository_field="sourceRepository")
    for name, suites in PESTER_TESTS.items():
        print(f"{name}: verifying reviewed fixtures at {REVISIONS[name]}", flush=True)
        run_pester(checkouts[name], suites)
    run_pester(checkouts["container"], ("ViewerAuth", "ViewerHostStage", "ViewerPrivateFoundation",
                                       "ViewerRunner", "ViewerStageReceipt"), test_directory="viewer/tests")
    subprocess.run(["node", "--test", "tests/SwaPublisher.test.cjs", "tests/SwaPublisherLifecycle.test.cjs"],
                   cwd=checkouts["container"], check=True)
    subprocess.run(["node", "--test", "tests/SwaViewer.test.cjs"],
                   cwd=checkouts["automation"], check=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
