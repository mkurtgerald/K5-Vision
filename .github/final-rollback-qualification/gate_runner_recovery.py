"""Run unchanged native acceptance against privately admitted installer bytes.

This is disposable Windows qualification infrastructure. It does not publish
releases, GitHub artifacts or caches. The package remains unqualified unless a
separate owner admits the complete set of actual native results.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import private_beta as pb

ROOT = Path(__file__).resolve().parent
HEAD = pb.PRODUCT_HEAD
LANES = (
    "focused-setup",
    "focused-onvif",
    "focused-cameras",
    "camera",
    "motion",
    "service",
    "time",
    "clock1",
    "clock2",
    "upgrade",
    "boot",
    "integration-admission",
    "rollback",
    "rollback-boot",
)


def admit_candidate(workspace, work, *, producer_run_id, producer_attempt):
    """Bind independently transported Setup/manifest/metadata before execution."""
    metadata_zip = work / "candidate-metadata.zip"
    workspace.download("candidate-metadata.zip", metadata_zip)
    metadata_root = work / "candidate-metadata"
    pb.extract(metadata_zip, metadata_root)
    names = {x.name for x in metadata_root.iterdir()}
    pb.require(
        names
        == {
            "desktop-package.json",
            "payload-manifest.json",
            "dependency-inventory.json",
        },
        "Candidate metadata inventory differs",
    )
    package_path = metadata_root / "desktop-package.json"
    package = json.loads(package_path.read_bytes())
    manifest_path = metadata_root / "payload-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    inventory = json.loads((metadata_root / "dependency-inventory.json").read_bytes())
    pb.require(
        package["schema_version"] == 1
        and package["qualification_status"] == "unqualified"
        and type(package["run_id"]) is int
        and package["run_id"] == producer_run_id
        and type(package["run_attempt"]) is int
        and package["run_attempt"] == producer_attempt
        and package["head_sha"] == manifest["head_sha"] == inventory["head_sha"] == HEAD
        and re.fullmatch(r"[a-f0-9]{64}", package["setup_sha256"]) is not None
        and re.fullmatch(r"[a-f0-9]{64}", package["launcher_sha256"]) is not None
        and package["payload_manifest_sha256"] == pb.digest(manifest_path)
        and type(package["setup_bytes"]) is int
        and 0 < package["setup_bytes"] <= 350 * 1024**2
        and inventory["build_network_required"] is False
        and inventory["offline_dependency_store"] is True,
        "Candidate producer, source or content identity differs",
    )
    files = {x["path"]: x for x in manifest["files"]}
    pb.require(
        {"K5VisionRecorder.exe", "K5VisionRecorder.xml"} <= set(files)
        and "K5Vision.exe" not in files,
        # The launcher embeds this manifest's identity, so its separate digest
        # is carried by desktop-package.json rather than circularly inside it.
        "Candidate native service manifest differs",
    )
    setup = work / "K5VisionSetup.exe"
    workspace.download(
        "candidate-setup.exe",
        setup,
        expected_bytes=package["setup_bytes"],
        expected_sha=package["setup_sha256"],
    )
    with setup.open("rb") as stream:
        pb.require(stream.read(2) == b"MZ", "Candidate is not a native executable")
    stage_candidate_metadata(metadata_root, setup.parent)
    return setup, package, metadata_root


def stage_candidate_metadata(metadata_root, setup_directory):
    """Retain the admitted metadata beside Setup for the original time gate."""
    for name in (
        "desktop-package.json",
        "payload-manifest.json",
        "dependency-inventory.json",
    ):
        source, target = metadata_root / name, setup_directory / name
        pb.require(
            source.is_file()
            and not source.is_symlink()
            and not target.exists()
            and not target.is_symlink(),
            "Fresh candidate metadata staging differs",
        )
        raw = source.read_bytes()
        with target.open("xb") as stream:
            stream.write(raw)
        pb.require(
            target.read_bytes() == raw and pb.digest(target) == pb.digest(source),
            "Candidate metadata staging readback differs",
        )


def native_powershell_environment(environment):
    """Bind the actual Windows PowerShell 5 system modules for child checks.

    Hosted jobs launch from PowerShell 7, whose inherited module search path
    can hide the inbox Windows PowerShell Utility/ScheduledTasks modules.
    All actual Actions identity and security inputs remain unchanged.
    """
    shell = (
        Path(environment["SYSTEMROOT"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    modules = shell.parent / "Modules"
    pb.require(
        shell.is_file()
        and not shell.is_symlink()
        and modules.is_dir()
        and not modules.is_symlink(),
        "Inbox Windows PowerShell and system modules are required",
    )
    child = {
        key: value
        for key, value in environment.items()
        if key.upper() != "PSMODULEPATH"
    }
    child["PSModulePath"] = str(modules)
    return shell, child


def command(argv, product, work, label, steps, *, environment, timeout=900):
    """Retain complete finite test output locally, including failure/timeout."""
    started = time.monotonic()
    log = work / (label + ".log")
    status, outcome = 1, "failed"
    with log.open("xb") as output:
        try:
            completed = subprocess.run(
                argv,
                cwd=product,
                env=environment,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
            status = completed.returncode
            outcome = "passed" if status == 0 else "failed"
        except subprocess.TimeoutExpired:
            outcome = "timed_out"
    pb.require(log.stat().st_size <= 32 * 1024**2, "Qualification output exceeds bound")
    steps.append(
        {
            "name": label,
            "exit_code": status,
            "outcome": outcome,
            "seconds": round(time.monotonic() - started, 3),
            "log_sha256": pb.digest(log),
        }
    )
    print(f"{label}: {outcome}", flush=True)
    if status:
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 6000))
            print(stream.read().decode("utf-8", errors="replace"), flush=True)
        raise RuntimeError("Native qualification failed: " + label)


def prepare_environment(work, product, store, steps):
    """Assemble a separate development runtime from retained, pinned inputs."""
    tools = work / "gate-tools"
    pb.checked(
        [
            sys.executable,
            "-I",
            "-B",
            str(product / "scripts/bootstrap_offline_builder.py"),
            "--dependency-root",
            str(store),
            "--output",
            str(tools),
        ],
        work,
        "local_gate_tool_bootstrap",
        steps,
        timeout=300,
    )
    python = tools / "python/python.exe"
    donors = json.loads((product / "windows/desktop/donors.json").read_bytes())
    wheels = work / "gate-runtime-wheels"
    wheels.mkdir()
    admitted = []
    for row in donors["wheels"]:
        source = store / "sha256" / row["sha256"]
        pb.require(
            source.is_file()
            and not source.is_symlink()
            and source.stat().st_size == row["bytes"]
            and pb.digest(source) == row["sha256"],
            "Retained runtime wheel differs",
        )
        destination = wheels / row["filename"]
        shutil.copyfile(source, destination)
        admitted.append(str(destination))
    pb.checked(
        [
            str(python),
            "-I",
            "-B",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            *admitted,
        ],
        product,
        "local_gate_runtime_wheels",
        steps,
        env=pb.clean_pip_environment(),
        timeout=300,
    )
    pb.checked(
        [
            str(python),
            "-I",
            "-B",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-build-isolation",
            str(product),
        ],
        product,
        "local_gate_product_install",
        steps,
        env=pb.clean_pip_environment(),
        timeout=300,
    )
    empty = work / "validation-runtime"
    (empty / "runtime/Lib/site-packages").mkdir(parents=True)
    python, environment = pb.prepare_validation(
        work / "validation", product, tools, empty, work, steps
    )
    shell, environment = native_powershell_environment(environment)
    # Only disposable hosted-runner user policy, matching the existing action.
    policy = (
        "$ErrorActionPreference='Stop'; "
        "if($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5){throw 'Actual inbox Windows PowerShell 5 required'}; "
        "Get-Command Get-FileHash -ErrorAction Stop | Out-Null; "
        "$p='HKCU:\\Software\\Policies\\Microsoft\\Edge'; "
        "New-Item -Path $p -Force | Out-Null; "
        "New-ItemProperty -Path $p -Name HideFirstRunExperience -PropertyType DWord -Value 1 -Force | Out-Null; "
        "if((Get-ItemPropertyValue -Path $p -Name HideFirstRunExperience)-ne 1){throw 'Browser prerequisite failed'}"
    )
    command(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", policy],
        product,
        work,
        "prepare_disposable_edge",
        steps,
        environment=environment,
        timeout=30,
    )
    return python, environment, tools


def junit_counts(path):
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    pb.require(bool(suites), "JUnit suite absent")
    counts = {
        name: sum(int(s.get(name, "0")) for s in suites)
        for name in ("tests", "failures", "errors", "skipped")
    }
    pb.require(
        counts["tests"] > 0 and counts["failures"] == counts["errors"] == 0,
        "JUnit reports no execution or failure",
    )
    return counts


def pytest_command(python, files, report):
    return [
        str(python),
        "-I",
        "-B",
        "-m",
        "pytest",
        *files,
        "-o",
        "addopts=",
        "--no-cov",
        "-s",
        "--tb=short",
        "-o",
        "faulthandler_timeout=400",
        "--junitxml=" + str(report),
    ]


def focused_lane(lane, python, environment, product, work, steps):
    plan = json.loads((ROOT / "gate-plan.json").read_bytes())
    pb.require(
        plan["source_head"] == HEAD
        and plan["workflow_sha256"]
        == pb.digest(product / ".github/workflows/operator-desktop-windows.yml"),
        "Focused acceptance source plan differs",
    )
    name = lane.removeprefix("focused-")
    reports = []
    for index, group in enumerate(plan["focused"][name]):
        report = work / f"focused-{index}.xml"
        env = dict(environment, **group["extra_env"])
        command(
            pytest_command(python, group["files"], report),
            product,
            work,
            f"focused-{index}",
            steps,
            environment=env,
        )
        reports.append(junit_counts(report))
    return {"reports": reports, "native_gate_executed": True}


SPECS = {
    "rollback": {
        "env": {"K5_NATIVE_UPDATE_ROLLBACK_ACCEPTANCE": "1"},
        "preflight": [
            "tests/unit/test_windows_update_rollback_receipt.py",
            "tests/unit/test_windows_rollback_fault_fixture.py",
        ],
        "test": "tests/integration/test_windows_update_rollback.py",
        "verifier": "verify_windows_update_rollback_receipt.py",
        "timeout": 700,
    },
    "integration-admission": {
        "env": {"K5_NATIVE_INTEGRATION_ADMISSION_ACCEPTANCE": "1"},
        "preflight": ["tests/unit/test_windows_integration_admission_receipt.py"],
        "test": "tests/integration/test_windows_integration_admission.py",
        "verifier": "verify_windows_integration_admission_receipt.py",
        "timeout": 350,
    },
    "camera": {
        "env": {"K5_NATIVE_CAMERA_VIDEO_ACCEPTANCE": "1"},
        "preflight": ["tests/unit/test_windows_camera_video_settings_receipt.py"],
        "test": "tests/integration/test_windows_camera_video_settings.py",
        "verifier": "verify_windows_camera_video_settings_receipt.py",
        "timeout": 500,
    },
    "motion": {
        "env": {"K5_NATIVE_MOTION_ACCEPTANCE": "1", "K5_VM_CLOCK_ACCEPTANCE": "1"},
        "preflight": [
            "tests/unit/test_windows_motion_recording_receipt.py",
            "tests/unit/test_motion_camera_fixture.py",
        ],
        "test": "tests/integration/test_windows_motion_recording.py",
        "verifier": "verify_windows_motion_recording_receipt.py",
        "timeout": 520,
    },
    "service": {
        "env": {"K5_NATIVE_SERVICE_ACCEPTANCE": "1"},
        "preflight": [
            "tests/unit/test_windows_service_receipt.py",
            "tests/unit/test_windows_service_workflow.py",
            "tests/unit/test_windows_service_failure_diagnostic.py",
            "tests/unit/test_installed_service_oidc_fixture.py",
        ],
        "test": "tests/integration/test_windows_service_recording.py",
        "verifier": "verify_windows_service_receipt.py",
        "timeout": 500,
    },
    "time": {
        "env": {"K5_NATIVE_TIME_ACCEPTANCE": "1", "K5_VM_CLOCK_ACCEPTANCE": "1"},
        "preflight": [
            "tests/unit/test_windows_time_administration_receipt.py",
            "tests/unit/test_windows_time_staging.py",
            "tests/unit/test_windows_time_failure_retention.py",
        ],
        "test": "tests/integration/test_windows_time_administration.py",
        "verifier": "verify_windows_time_administration_receipt.py",
        "timeout": 400,
    },
}


def native_lane(lane, python, environment, product, work, steps, package):
    spec = SPECS[lane]
    env = dict(environment, **spec["env"])
    preflight = work / "preflight.xml"
    # Restore/proof unit controls must not execute clock-changing integration.
    preflight_env = dict(env, K5_VM_CLOCK_ACCEPTANCE="0")
    command(
        pytest_command(python, spec["preflight"], preflight),
        product,
        work,
        "receipt_preflight",
        steps,
        environment=preflight_env,
    )
    junit_counts(preflight)
    report, receipt = work / (lane + ".xml"), work / (lane + "-receipt.json")
    command(
        pytest_command(python, [spec["test"]], report),
        product,
        work,
        "native_" + lane,
        steps,
        environment=env,
        timeout=spec["timeout"],
    )
    counts = junit_counts(report)
    pb.require(counts["skipped"] == 0, "Native gate was skipped")
    argv = [
        str(python),
        "-I",
        "-B",
        str(product / "scripts" / spec["verifier"]),
        str(report),
        str(receipt),
        "--expected-head",
        HEAD,
        "--installer-sha256",
        package["setup_sha256"],
    ]
    if lane == "time":
        argv += [
            "--supervisor-sha256",
            package["launcher_sha256"],
            "--payload-manifest-sha256",
            package["payload_manifest_sha256"],
        ]
    elif lane == "integration-admission":
        argv += ["--payload-manifest-sha256", package["payload_manifest_sha256"]]
    elif lane == "rollback":
        argv += [
            "--payload-manifest-sha256",
            package["payload_manifest_sha256"],
            "--fault-metadata",
            env["K5_DESKTOP_ROLLBACK_FAULT_METADATA"],
        ]
    command(
        argv,
        product,
        work,
        "strict_" + lane + "_admission",
        steps,
        environment=env,
        timeout=60,
    )
    pb.require(receipt.is_file(), "Strict native receipt absent")
    return {
        "native_gate_executed": True,
        "native_receipt_sha256": pb.digest(receipt),
        "tests": counts,
    }


def load_extension(name):
    path = ROOT / name
    pb.require(path.is_file() and not path.is_symlink(), "Native gate extension absent")
    spec = importlib.util.spec_from_file_location("_k5_gate_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--lane", choices=LANES, required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--audience", required=True)
    parser.add_argument("--producer-run-id", type=int, required=True)
    parser.add_argument("--producer-attempt", type=int, required=True)
    options = parser.parse_args()
    pb.require(
        sys.platform == "win32" and sys.maxsize > 2**32,
        "Native Windows x64 is required",
    )
    pb.require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Disposable hosted Windows compute required",
    )
    pb.require(
        options.producer_run_id > 0 and options.producer_attempt > 0,
        "Producer identity is required",
    )
    work = options.work
    result_dir = work / ("gate-" + options.lane)
    pb.require(not result_dir.exists(), "Gate output directory exists")
    result_dir.mkdir()
    workspace = pb.Workspace(options.base_url, options.audience)
    steps = []
    receipt = {
        "schema_version": 1,
        "lane": options.lane,
        "source_head": HEAD,
        "consumer_run_id": int(os.environ["GITHUB_RUN_ID"]),
        "consumer_run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "producer_run_id": options.producer_run_id,
        "producer_run_attempt": options.producer_attempt,
        "controller_sha": os.environ["GITHUB_SHA"],
        "passed": False,
        "beta_qualified": False,
        "public_build_uploaded": False,
        "steps": steps,
    }
    status = 1
    try:
        product, store = pb.verify_inputs(work / "inputs")
        receipt["qa_overlay"] = load_extension("recovery_qa_overlay.py").apply(product, work / "inputs")
        setup, package, metadata_root = admit_candidate(
            workspace,
            result_dir,
            producer_run_id=options.producer_run_id,
            producer_attempt=options.producer_attempt,
        )
        receipt.update(
            setup_sha256=package["setup_sha256"],
            setup_bytes=package["setup_bytes"],
            payload_manifest_sha256=package["payload_manifest_sha256"],
            launcher_sha256=package["launcher_sha256"],
        )
        python, environment, tools = prepare_environment(work, product, store, steps)
        environment.update(
            K5_DESKTOP_SETUP=str(setup),
            K5_DESKTOP_SETUP_SHA256=package["setup_sha256"],
            K5_DESKTOP_LAUNCHER_SHA256=package["launcher_sha256"],
            K5_DESKTOP_MANIFEST_SHA256=package["payload_manifest_sha256"],
            # The installed-admission helper needs only this admitted manifest;
            # no producer payload directory is shared across Windows jobs.
            K5_DESKTOP_PAYLOAD=str(metadata_root),
        )
        if options.lane == "rollback":
            load_extension("rollback/fault_fixture.py").download(
                workspace, result_dir, package, product, pb, environment
            )
        if options.lane.startswith("focused-"):
            result = focused_lane(
                options.lane, python, environment, product, result_dir, steps
            )
        elif options.lane in SPECS:
            result = native_lane(
                options.lane, python, environment, product, result_dir, steps, package
            )
        elif options.lane.startswith("clock"):

            def clock_checked(argv, cwd, label, observed, *, timeout, env):
                return command(
                    argv,
                    cwd,
                    result_dir,
                    label,
                    observed,
                    environment=env,
                    timeout=timeout,
                )

            result = load_extension("clock/private_dedicated_clock.py").run(
                checked=clock_checked,
                steps=steps,
                python=python,
                product=product,
                work=result_dir,
                environment=environment,
                setup=setup,
                expected_head=HEAD,
                setup_sha256=package["setup_sha256"],
                lane="dedicated-clock-" + options.lane[-1],
                workspace=workspace,
                package=package,
                producer_run_id=options.producer_run_id,
                producer_attempt=options.producer_attempt,
            )
        elif options.lane == "upgrade":
            result = load_extension("boot_upgrade/upgrade_gate.py").run(
                options,
                python,
                environment,
                product,
                result_dir,
                steps,
                package,
                command,
                tools,
                metadata_root,
            )
        elif options.lane == "rollback-boot":
            result = load_extension("rollback/pending_boot.py").run(
                options,
                python,
                environment,
                product,
                result_dir,
                steps,
                package,
                command,
                tools,
                metadata_root,
            )
        else:
            result = load_extension("boot_upgrade/boot_gate.py").run(
                options,
                python,
                environment,
                product,
                result_dir,
                steps,
                package,
                command,
                tools,
                metadata_root,
            )
        receipt.update(passed=True, result=result)
        status = 0
    except Exception as error:  # noqa: BLE001 -- preserve finite failure proof
        receipt["failure_type"] = type(error).__name__
        print("Private native gate did not pass: " + options.lane, flush=True)
    finally:
        path = result_dir / "gate-receipt.json"
        path.write_text(json.dumps(receipt, indent=2) + "\n")
        files = {
            str(p.relative_to(result_dir)).replace("\\", "/"): p
            for p in result_dir.rglob("*")
            if p.is_file()
            and not p.is_symlink()
            and p.suffix.lower() in {".xml", ".json", ".log", ".png"}
        }
        pb.require(
            sum(p.stat().st_size for p in files.values()) <= 128 * 1024**2,
            "Finite native proof exceeds bound",
        )
        proof = work / (options.lane + "-proof.zip")
        pb.write_zip(proof, files)
        workspace.upload(options.lane + "-receipt.json", path)
        workspace.upload(options.lane + "-proof.zip", proof)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
