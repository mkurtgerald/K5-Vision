"""Compile actual product custody code and exercise native adversarial controls.

This is maintainer-only component qualification. It never installs K5 or starts
the recorder, and cannot qualify an installer or beta by itself.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

MANDATORY = (
    "runtime/python.exe",
    "runtime/python312._pth",
    "K5VisionRecorder.exe",
    "K5VisionRecorder.xml",
    "licenses/WinSW-MIT.txt",
    "workers/donor-downloads.json",
    "workers/mediamtx.exe",
    "workers/caddy.exe",
    "workers/mediamtx-LICENSE",
    "workers/caddy-LICENSE",
)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fixture_manifest():
    paths = [*MANDATORY]
    paths.extend(f"samples/d{i % 24:02d}/f{i:04d}.bin" for i in range(1200))
    rows = []
    for relative in paths:
        raw = ("inert native custody component: " + relative + "\n").encode("ascii")
        rows.append(
            {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        )
    return (json.dumps({"schema_version": 1, "head_sha": "f" * 40, "files": rows}) + "\n").encode()


def failure_projection(raw, phase):
    """Expose only finite schema-checked component facts, never raw output."""
    require(re.fullmatch(r"(?:baseline|candidate)-(?:compile|native)", phase), "Unknown phase")
    fallback = {"phase": phase, "passed": False, "component_only": True}
    if phase.endswith("-compile"):
        fallback["compiler_error_codes"] = sorted(
            set(
                re.findall(r"\berror (CS[0-9]{4})\b", raw[: 1024 * 1024].decode("utf-8", "replace"))
            )
        )[:16]
        return fallback
    try:
        require(len(raw) <= 16384, "Finite native failure exceeds bound")
        value = json.loads(raw.decode("utf-8-sig"))
        require(
            value.get("schema_version") == 1
            and value.get("component_only") is True
            and value.get("beta_qualified") is False
            and value.get("native_windows") is True
            and value.get("passed") is False
            and type(value.get("owned_cleanup")) is bool,
            "Native failure schema differs",
        )
        kind, stage = value.get("failure_kind"), value.get("stage")
        require(
            type(kind) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", kind),
            "Failure class refused",
        )
        require(
            type(stage) is str and re.fullmatch(r"[a-z0-9_]{1,100}", stage), "Failure stage refused"
        )
        cases = value.get("cases")
        require(type(cases) is list and len(cases) <= 16, "Native failure case bound differs")
        projected = []
        for case in cases:
            name, elapsed = case.get("case"), case.get("milliseconds")
            require(
                type(name) is str and re.fullmatch(r"[a-z0-9_]{1,100}", name), "Case name refused"
            )
            require(type(case.get("passed")) is bool, "Case outcome refused")
            require(
                type(elapsed) in (int, float) and math.isfinite(elapsed) and 0 <= elapsed <= 600000,
                "Case duration refused",
            )
            projected.append({"case": name, "passed": case["passed"], "milliseconds": elapsed})
        return fallback | {
            "native_windows": True,
            "owned_cleanup": value["owned_cleanup"],
            "failure_kind": kind,
            "stage": stage,
            "cases": projected,
        }
    except (ValueError, TypeError, AttributeError, RuntimeError):
        return fallback | {"finite_failure_witness_refused": True}


def execute(arguments, *, work, name, timeout):
    log = work / (name + ".log")
    with log.open("xb") as stream:
        try:
            completed = subprocess.run(
                list(map(str, arguments)),
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                creationflags=subprocess.CREATE_NO_WINDOW,
                check=False,
            )
        except subprocess.TimeoutExpired:
            print(
                json.dumps(
                    {
                        "phase": name,
                        "passed": False,
                        "component_only": True,
                        "failure_kind": "TimeoutExpired",
                    }
                ),
                flush=True,
            )
            raise RuntimeError("Native component phase timed out: " + name) from None
    require(log.stat().st_size <= 1024 * 1024, "Finite component log exceeds bound")
    if completed.returncode != 0:
        print(json.dumps(failure_projection(log.read_bytes(), name), sort_keys=True), flush=True)
    require(completed.returncode == 0, "Native component phase failed: " + name)
    return log


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--candidate-source", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--driver-sha256", required=True)
    parser.add_argument("--expected-product-head", required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(argv)
    require(
        sys.platform == "win32"
        and sys.maxsize > 2**32
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == "mkurtgerald/K5-Vision"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Actual hosted native Windows x64 runner required",
    )
    require(
        re.fullmatch(r"[0-9a-f]{40}", options.expected_product_head)
        and re.fullmatch(r"[0-9a-f]{64}", options.candidate_sha256)
        and re.fullmatch(r"[0-9a-f]{64}", options.driver_sha256),
        "Exact source identities required",
    )
    actual_head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=options.product, text=True
    ).strip()
    require(actual_head == options.expected_product_head, "Reviewed product checkout differs")
    driver = Path(__file__).with_name("native_custody_cache.cs")
    require(
        options.candidate_source.is_file()
        and not options.candidate_source.is_symlink()
        and digest(options.candidate_source) == options.candidate_sha256
        and driver.is_file()
        and not driver.is_symlink()
        and digest(driver) == options.driver_sha256,
        "Exact reviewed native source or driver differs",
    )
    require(
        not options.output.exists() and not options.output.is_symlink(),
        "Fresh component output required",
    )
    options.output.mkdir()
    work = options.output.resolve()
    manifest = work / "fixture-manifest.json"
    manifest.write_bytes(fixture_manifest())
    identity = work / "PayloadIdentity.generated.cs"
    identity.write_text(
        "namespace K5VisionDesktop { internal static class PayloadIdentity {\n"
        + ' internal const string ManifestSha256 = "'
        + digest(manifest)
        + '";\n'
        + ' internal const string HeadSha = "'
        + "f" * 40
        + '";\n} }\n',
        encoding="utf-8",
    )
    spec = importlib.util.spec_from_file_location(
        "_actual_native_compiler_inventory", options.product / "scripts/compile_desktop_launcher.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source_root = options.product / "windows/desktop"
    original = [source_root / name for name in module.SOURCES]
    require(
        all(path.is_file() and not path.is_symlink() for path in original),
        "Actual source inventory refused",
    )
    for source in original:
        expected = subprocess.check_output(
            ["git", "show", "HEAD:windows/desktop/" + source.name], cwd=options.product
        )
        require(
            hashlib.sha256(expected).hexdigest() == digest(source),
            "Actual compiler source bytes differ from the reviewed Git blob",
        )
    compiler = Path(os.environ["SYSTEMROOT"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    require(compiler.is_file(), "Inbox Framework 4 native compiler required")
    rows = []
    for baseline in (True, False):
        name = "baseline" if baseline else "candidate"
        sources = (
            original
            if baseline
            else [options.candidate_source if p.name == "K5Vision.cs" else p for p in original]
        )
        binary = work / (name + ".exe")
        arguments = [
            compiler,
            "/nologo",
            "/target:exe",
            "/main:K5CustodyCacheProof",
            "/platform:x64",
            "/optimize+",
            "/warn:4",
            "/warnaserror+",
            "/codepage:65001",
            *("/reference:" + reference for reference in module.REFERENCES),
            "/out:" + str(binary),
            *(str(path) for path in sources),
            identity,
            driver,
        ]
        if baseline:
            arguments.insert(1, "/define:K5_CUSTODY_BASELINE")
        execute(arguments, work=work, name=name + "-compile", timeout=120)
        log = execute([binary, manifest, "3"], work=work, name=name + "-native", timeout=180)
        value = json.loads(log.read_text(encoding="utf-8-sig"))
        require(
            value.get("native_windows") is True
            and value.get("component_only") is True
            and value.get("beta_qualified") is False
            and value.get("passed") is True
            and value.get("owned_cleanup") is True
            and len(value.get("cases", [])) == (6 if baseline else 16)
            and all(case.get("passed") is True for case in value["cases"]),
            "Original native component assertions or cleanup did not pass",
        )
        rows.append({"kind": name, "binary_sha256": digest(binary), "result": value})
        print(json.dumps({"phase": name, "passed": True, "component_only": True}), flush=True)
    receipt = {
        "schema_version": 1,
        "scope": "native custody component only",
        "product_head": actual_head,
        "controller_sha": os.environ["GITHUB_SHA"],
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "candidate_source_sha256": options.candidate_sha256,
        "driver_sha256": options.driver_sha256,
        "source_inventory": [{"path": p.name, "sha256": digest(p)} for p in original],
        "all_native_cases_passed": True,
        "beta_qualified": False,
        "results": rows,
    }
    (work / "component-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    # Only finite component facts and source hashes; no binaries, paths, tokens,
    # process identities, fixture data or exception messages enter the job log.
    print("K5_CUSTODY_COMPONENT_RECEIPT=" + json.dumps(receipt, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
