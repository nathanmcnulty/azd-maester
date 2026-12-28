#!/usr/bin/env python3
"""Verify reviewed standalone migration source using local, exact checkouts."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


REVISIONS = {
    "reference": "f75d7fb57b64eefb0ede96f9ae849279739d50e7",
    "function": "8eca205ed1d5e7505abe101970b395ca0f81d1d1",
    "container": "c84efd88e7d112e6816f43377d01a11b58ee21dc",
    "automation": "147eb53c941d3207289f15dde99de6db83704e6e",
    "ado": "6fd397199db3473f54d29a03f9e27a0e0fd77155",
}
SWA_REVISION = "d64d4d66143e1b71866fd312bdd916f6786e4958"
SWA_SOURCE = "examples/swa-report-viewer"
SWA_REPOSITORY = "https://github.com/nathanmcnulty/azd-reference"
PESTER_TESTS = {
    "function": ("SwaPublisher", "SwaLifecycle", "DriftIsolation", "DriftInputs",
                 "FunctionValidation", "CustomTests", "FunctionPackageLinks",
                 "PackagePortability", "PackageFailure", "ValidationReceipt", "TargetGuardEntrypoints"),
    "container": ("CustomTests", "DriftRun", "DriftInputs", "DriftIsolation", "ApprovedDriftStaging",
                  "AssessmentEvidence"),
    "automation": ("DriftIsolation", "SwaViewer", "AutomationCaddyPublisher", "TargetGuardEntrypoints",
                   "JobBoundAssessment", "RecommendationDiscovery", "CustomTests",
                   "ApprovedCustomHealth", "ApprovedCustomRunbook", "DriftInputs",
                   "ApprovedDriftHealth", "AutomationDriftConcurrency"),
    "ado": ("DriftRun", "DriftInputs", "DriftIsolation", "DriftOutputScope", "CustomTests", "CustomPipeline"),
}


def require_node_26():
    message = "Install Node.js 26 LTS and put it on PATH before running the offline verifier."
    try:
        version = subprocess.check_output(
            ["node", "-p", "process.release.lts && process.versions.node"], text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError(message) from error
    if not re.fullmatch(r"26\.[0-9]+\.[0-9]+", version):
        raise ValueError(message)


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


def run_pester(checkout, suites, *, test_directory="tests", load_module=None, windows_only=()):
    paths = [str(checkout / test_directory / f"{suite}.Tests.ps1") for suite in suites]
    for path in paths:
        if not Path(path).is_file():
            raise ValueError(f"Missing required Pester fixture: {path}")
    literals = ", ".join("'" + path.replace("'", "''") + "'" for path in paths)
    platform_cases = ", ".join(
        "'" + f"{checkout / test_directory / (suite + '.Tests.ps1')}|{name}".replace("'", "''") + "'"
        for suite, name in windows_only
    )
    prelude = ""
    if load_module:
        module_path = str(checkout / load_module).replace("'", "''")
        prelude = f"Import-Module -Name '{module_path}' -ErrorAction Stop; "
    command = (
        "$ErrorActionPreference='Stop'; Import-Module Pester -RequiredVersion 6.2.0; "
        f"{prelude}$paths=@({literals}); $c=New-PesterConfiguration; $c.Run.Path=$paths; "
        "$c.Run.PassThru=$true; $result=Invoke-Pester -Configuration $c; "
        "if ($result.Result -ne 'Passed' -or $result.PassedCount -eq 0 -or "
        "$result.FailedCount -or $result.FailedBlocksCount -or $result.FailedContainersCount -or "
        "$result.NotRunCount -or $result.InconclusiveCount) { exit 1 }; "
        f"$expectedSkips=@(if (-not $IsWindows) {{ @({platform_cases}) }}); "
        "$actualSkips=@($result.Tests | Where-Object Result -eq 'Skipped' | ForEach-Object "
        "{ $_.ScriptBlock.File + '|' + $_.ExpandedName }); "
        "if ($result.SkippedCount -ne $expectedSkips.Count -or "
        "($expectedSkips.Count -and (Compare-Object @($expectedSkips | Sort-Object) @($actualSkips | Sort-Object) -CaseSensitive))) "
        "{ throw 'Unexpected skipped tests in migration fixtures.' }; "

        "foreach ($path in $paths) { "
        "if (-not ($result.Containers | Where-Object { $_.Item.FullName -ceq $path -and $_.PassedCount -gt 0 })) "
        "{ throw \"No passing tests in required fixture: $path\" } }"
    )
    with tempfile.TemporaryDirectory(prefix="maester-migration-pester-") as scratch:
        subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-Command", command], cwd=scratch, check=True)


def verify_automation_caddy_foundation(checkout):
    source = checkout / "infra/viewer/caddy-foundation.bicep"
    arm = json.loads(subprocess.check_output(
        [os.environ["BICEP_CLI_PATH"], "build", str(source), "--no-restore", "--stdout"],
        cwd=checkout,
    ))
    containers = [resource for resource in arm["resources"]
                  if resource["type"] == "Microsoft.Storage/storageAccounts/blobServices/containers"]
    if len(containers) != 1:
        raise ValueError("Expected one Automation Caddy projection container")
    public_access = containers[0]["properties"]["publicAccess"]
    for binding in ("expectedPublisherPrincipalId", "tenantId", "StorageAccountName",
                    "isEncrypted", "allowBlobPublicAccess", "allowSharedKeyAccess"):
        if not isinstance(public_access, str) or binding not in public_access:
            raise ValueError(f"Automation Caddy projection creation is missing {binding}")
    print("Automation Caddy foundation binds the reviewed publisher before container creation", flush=True)


def run_locked_qualification(checkouts, packages):
    cases = (
        ("function", "tests/Invoke-FunctionInspectablePackageCompatibility.ps1", "-ModulePackageDirectory", ()),
        ("function", "tests/Invoke-PreparedFunctionDeploymentCompatibility.ps1", "-ModulePackageDirectory", ()),
        ("automation", "tests/Invoke-AutomationLockedReadCompatibility.ps1", "-PackageDirectory", ()),
        ("container", "tests/Invoke-Maester300EvidenceQualification.ps1", "-PackageDirectory", ()),
        ("ado", "tests/qualification/Invoke-Maester300Pilot.ps1", "-PackageDirectory", ("-VerifyRollback",)),
        ("ado", "tests/qualification/Invoke-Maester300Pilot.ps1", "-PackageDirectory", None),
    )
    for name, script, package_parameter, args in cases:
        print(f"{name}: replaying {script} using locked archives", flush=True)
        with tempfile.TemporaryDirectory(prefix="maester-migration-locked-") as scratch:
            options = args if args is not None else ("-OutputDirectory", str(Path(scratch) / "pilot"))
            subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                 str(checkouts[name] / script), package_parameter, str(packages), *options],
                cwd=scratch, check=True,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in REVISIONS:
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--package-directory", type=Path,
                        help="also replay locked-package fixtures using local archives")
    args = parser.parse_args()
    require_node_26()
    checkouts = {name: getattr(args, name).resolve() for name in REVISIONS}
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
        # The Container drift fixture extracts a runner block below this import.
        module = "scripts/Maester.AssessmentEvidence.psm1" if name == "container" else None
        windows_only = (
            ("PackageFailure", "rejects shell expansion before a Windows batch launcher runs"),
            ("PackageFailure", "rejects parentheses before a Windows batch launcher runs"),
        ) if name == "function" else ()
        run_pester(checkouts[name], suites, load_module=module, windows_only=windows_only)
    run_pester(checkouts["container"], ("ViewerAuth", "ViewerHostStage", "ViewerPrivateFoundation",
                                       "ViewerRunner", "ViewerStageReceipt"), test_directory="viewer/tests")
    subprocess.run(["node", "--test", "tests/SwaPublisher.test.cjs", "tests/SwaPublisherLifecycle.test.cjs"],
                   cwd=checkouts["container"], check=True)
    subprocess.run(["node", "--test", "tests/SwaViewer.test.cjs"],
                   cwd=checkouts["automation"], check=True)
    verify_automation_caddy_foundation(checkouts["automation"])
    if args.package_directory:
        run_locked_qualification(checkouts, args.package_directory.resolve(strict=True))
    else:
        print("Locked-package fixtures require --package-directory.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
