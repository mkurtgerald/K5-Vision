"""Run the original source quality gate on a real hosted Ubuntu machine.

Every command's raw output stays in the approved private draft ZIP. The public
job log contains only finite phase results. Product and test subprocesses receive
the real Actions context without the repository's short-lived credentials.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from draft_transport import DraftWorkspace, require

REPOSITORY = "mkurtgerald/K5-Vision"
BRANCH = "refs/heads/codex/private-beta-qualification-20261211-r4"
TAG = "k5-private-beta-transfer-20261129-f0f75069"
RELEASE_ID = 462633257
SECRET_NAMES = {
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_RESULTS_URL",
}
MAX_RAW_BYTES = 64 * 1024**2


def child_environment(original=None):
    source = os.environ if original is None else original
    return {
        key: value for key, value in source.items() if key.upper() not in SECRET_NAMES
    }


def runner_guard():
    require(
        sys.platform == "linux"
        and os.name == "posix"
        and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes"
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_REF") == BRANCH
        and os.environ.get("GITHUB_EVENT_NAME") == "push"
        and os.environ.get("RUNNER_OS") == "Linux"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Actual approved hosted Ubuntu source-quality runner required",
    )


def command(arguments, *, product, work, name, steps, timeout=900):
    require(re.fullmatch(r"[a-z][a-z0-9_]{0,79}", name), "Finite phase name required")
    log = work / (name + ".log")
    require(not log.exists() and not log.is_symlink(), "Raw quality log already exists")
    started = time.monotonic()
    code, failure = 1, None
    try:
        with log.open("xb") as output:
            result = subprocess.run(
                list(map(str, arguments)),
                cwd=product,
                env=child_environment(),
                stdout=output,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=timeout,
            )
            code = result.returncode
    except (OSError, subprocess.SubprocessError) as error:
        failure = type(error).__name__
    require(
        log.stat().st_size <= MAX_RAW_BYTES, "Raw quality log exceeds private bound"
    )
    step = {
        "name": name,
        "exit_code": code,
        "seconds": round(time.monotonic() - started, 3),
    }
    if failure is not None:
        step["failure_kind"] = failure
    steps.append(step)
    print(json.dumps(step, sort_keys=True), flush=True)
    return code == 0


def wheel_smoke(product, work, steps):
    py = sys.executable
    if not command(
        [py, "-m", "pip", "check"],
        product=product,
        work=work,
        name="package_dependency_check",
        steps=steps,
    ):
        return False
    dist, smoke = work / "dist", work / ".package-smoke"
    require(
        not dist.exists() and not smoke.exists(), "Fresh wheel smoke paths required"
    )
    if not command(
        [py, "-m", "pip", "wheel", ".", "--no-deps", "--wheel-dir", dist],
        product=product,
        work=work,
        name="package_wheel",
        steps=steps,
    ):
        return False
    wheels = list(dist.glob("k5_vision-*.whl"))
    require(
        len(wheels) == 1 and wheels[0].is_file() and not wheels[0].is_symlink(),
        "Expected exactly one original project wheel",
    )
    if not command(
        [py, "-m", "venv", smoke],
        product=product,
        work=work,
        name="package_venv",
        steps=steps,
    ):
        return False
    target = smoke / "bin/python"
    if not command(
        [target, "-m", "pip", "install", wheels[0]],
        product=product,
        work=work,
        name="package_install",
        steps=steps,
    ):
        return False
    cli = smoke / "bin/k5-vision"
    version = command(
        [cli, "--version"],
        product=product,
        work=work,
        name="package_cli_version",
        steps=steps,
    )
    help_result = command(
        [cli, "--help"],
        product=product,
        work=work,
        name="package_cli_help",
        steps=steps,
    )
    import_result = command(
        [
            target,
            "-c",
            (
                "import importlib.util; import k5vision; "
                "assert k5vision.__version__ == '0.1.0'; "
                "assert importlib.util.find_spec('k5vision.main') is not None"
            ),
        ],
        product=product,
        work=work,
        name="package_import",
        steps=steps,
    )
    return version and help_result and import_result


def execute(product, work, steps):
    py = sys.executable
    installed = command(
        [py, "-m", "pip", "install", "--upgrade", "pip"],
        product=product,
        work=work,
        name="development_pip",
        steps=steps,
    )
    installed = (
        command(
            [
                py,
                "-m",
                "pip",
                "install",
                "-e",
                ".[dev]",
                "numpy==2.2.6",
                "opencv-python-headless==5.0.0.93",
                "ruff==0.17.3",
            ],
            product=product,
            work=work,
            name="development_install",
            steps=steps,
        )
        and installed
    )
    media = command(
        ["sudo", "apt-get", "update"],
        product=product,
        work=work,
        name="media_update",
        steps=steps,
        timeout=600,
    )
    media = (
        command(
            [
                "sudo",
                "apt-get",
                "install",
                "--yes",
                "--no-install-recommends",
                "ffmpeg",
            ],
            product=product,
            work=work,
            name="media_install",
            steps=steps,
            timeout=600,
        )
        and media
    )
    media = media and all(
        os.access(path, os.X_OK) for path in ("/usr/bin/ffmpeg", "/usr/bin/ffprobe")
    )
    if not installed or not media:
        return {
            "prerequisites": False,
            "lint": False,
            "format": False,
            "tests": False,
            "package": False,
        }
    lint = command(
        [py, "-m", "ruff", "check", "src", "tests"],
        product=product,
        work=work,
        name="lint",
        steps=steps,
        timeout=300,
    )
    command(
        [py, "-m", "ruff", "format", "--diff", "src", "tests"],
        product=product,
        work=work,
        name="format_diff",
        steps=steps,
        timeout=300,
    )
    formatted = command(
        [py, "-m", "ruff", "format", "--check", "src", "tests"],
        product=product,
        work=work,
        name="format",
        steps=steps,
        timeout=300,
    )
    tested = command(
        [py, "-m", "pytest", "--junitxml=" + str(work / "source-quality.xml")],
        product=product,
        work=work,
        name="tests",
        steps=steps,
        timeout=1800,
    )
    package = wheel_smoke(product, work, steps)
    return {
        "prerequisites": True,
        "lint": lint,
        "format": formatted,
        "tests": tested,
        "package": package,
    }


def retain_proof(work, receipt, workspace):
    path = work / "source-quality-receipt.json"
    path.write_text(json.dumps(receipt, indent=2) + "\n")
    files = [path] + sorted(work.glob("*.log")) + sorted(work.glob("*.xml"))
    require(
        sum(p.stat().st_size for p in files) <= MAX_RAW_BYTES,
        "Finite private source-quality proof exceeds bound",
    )
    archive = work / "source-quality.zip"
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as output:
        for source in files:
            require(
                source.is_file() and not source.is_symlink(),
                "Private proof source refused",
            )
            output.write(source, source.name)
    name = (
        f"run-{receipt['run_id']}-attempt-{receipt['run_attempt']}-source-quality.zip"
    )
    workspace.upload(name, archive)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--product-head", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    options = parser.parse_args(argv)
    require(
        options.allow_private_draft_staging, "Explicit private proof retention required"
    )
    runner_guard()
    require(
        re.fullmatch(r"[a-f0-9]{40}", options.product_head),
        "Real source revision required",
    )
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    require(
        re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
        "Real hosted execution identity required",
    )
    product = options.product.resolve()
    actual = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=product, env=child_environment(), text=True
    ).strip()
    require(actual == options.product_head, "Exact reviewed source checkout differs")
    require(
        not options.work.exists() and not options.work.is_symlink(),
        "Fresh private work directory required",
    )
    options.work.mkdir()
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    workspace = DraftWorkspace(
        {"repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG},
        token,
        allow_private_draft_staging=True,
    )
    workspace._assert_release()
    receipt = {
        "schema_version": 1,
        "source_head": options.product_head,
        "controller_sha": os.environ["GITHUB_SHA"],
        "run_id": int(run_id),
        "run_attempt": int(attempt),
        "runner_os": "Linux",
        "ruff_version": "0.17.3",
        "passed": False,
        "beta_qualified": False,
        "public_release": False,
        "steps": [],
    }
    try:
        receipt["quality"] = execute(product, options.work, receipt["steps"])
        receipt["passed"] = all(receipt["quality"].values())
    except Exception as error:  # noqa: BLE001 -- retain finite private failure proof
        receipt["failure_kind"] = type(error).__name__
    finally:
        retain_proof(options.work, receipt, workspace)
    print(
        json.dumps(
            {
                "source_quality_passed": receipt["passed"],
                "phase_count": len(receipt["steps"]),
                "beta_qualified": False,
            },
            sort_keys=True,
        )
    )
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- no raw private error text in public log
        print(
            json.dumps(
                {
                    "source_quality_passed": False,
                    "failure_kind": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
