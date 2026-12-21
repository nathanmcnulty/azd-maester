#!/usr/bin/env python3
"""Verify reviewed standalone migration source using local, exact checkouts."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


REVISIONS = {
    "reference": "2379aad1aaa62213756279a271f48a3c197df475",
    "function": "b35b8526e8d2fa527ee5ce91bfd86c571420c31e",
    "container": "33439e7686e00f68fecd8bd6dc0e69ecb30c0e1a",
    "automation": "3e1cd88d3f65e6412505249ad030c9a839f4d868",
    "ado": "9dd1ffa0a9348ce4c4dd15b964ef6188b144c087",
}
SWA_REVISION = "d64d4d66143e1b71866fd312bdd916f6786e4958"
SWA_SOURCE = "examples/swa-report-viewer"
SWA_REPOSITORY = "https://github.com/nathanmcnulty/azd-reference"
PESTER_TESTS = {
    "function": ("SwaPublisher", "SwaLifecycle", "DriftIsolation"),
    "container": ("CustomTests", "DriftRun", "DriftInputs", "DriftIsolation"),
    "automation": ("DriftIsolation",),
    "ado": ("DriftRun", "DriftInputs", "DriftIsolation", "DriftOutputScope"),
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


def verify_swa(reference, checkout, manifest, revision_field, vendor):
    lock = json.loads((checkout / manifest).read_text(encoding="utf-8"))
    if lock["repository"] != SWA_REPOSITORY or lock[revision_field] != SWA_REVISION:
        raise ValueError(f"{manifest}: unexpected Reference repository or pin")
    tree = git(reference, "rev-parse", f"{SWA_REVISION}:{SWA_SOURCE}").decode().strip()
    if revision_field == "commit" and lock["tree"] != tree:
        raise ValueError(f"{manifest}: Reference tree differs")
    files = git(reference, "ls-tree", "-r", "--name-only", tree).decode().splitlines()
    workload_files = set(files) - {"README.md"}
    if set(lock["files"]) != workload_files:
        raise ValueError(f"{manifest}: workload file set differs from Reference")
    for path in sorted(workload_files):
        expected = git(reference, "show", f"{SWA_REVISION}:{SWA_SOURCE}/{path}")
        if lock["files"][path] != hashlib.sha256(expected).hexdigest():
            raise ValueError(f"{manifest}: hash differs for {path}")
        if (checkout / vendor / path).read_bytes() != expected:
            raise ValueError(f"{manifest}: vendored bytes differ for {path}")
    print(f"{manifest}: {len(workload_files)} workload files match Reference {SWA_REVISION}", flush=True)


def run_pester(checkout, suites):
    paths = [str(checkout / "tests" / f"{suite}.Tests.ps1") for suite in suites]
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
               "commit", "publisher/vendor")
    for name, suites in PESTER_TESTS.items():
        print(f"{name}: verifying reviewed fixtures at {REVISIONS[name]}", flush=True)
        run_pester(checkouts[name], suites)
    subprocess.run(["node", "--test", "tests/SwaPublisher.test.cjs"],
                   cwd=checkouts["container"], check=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
