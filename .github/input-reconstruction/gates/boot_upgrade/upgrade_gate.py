"""Adapter for exact historical-source native migration/reversal qualification."""

import json
import os
from pathlib import Path


def run(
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
):
    del metadata_root
    root = Path(__file__).parent
    baseline = options.work / "baseline-aux"
    if not (baseline / "baseline-source-manifest.json").is_file():
        raise RuntimeError("Retained exact historical source/worker input is required")
    compiler_tools = options.work / "baseline-compiler-tools"
    command(
        [
            str(python),
            "-I",
            "-B",
            str(product / "scripts/bootstrap_offline_builder.py"),
            "--dependency-root",
            str(options.work / "inputs/dependencies"),
            "--output",
            str(compiler_tools),
            "--install-compiler",
        ],
        product,
        result_dir,
        "legacy_local_compiler_bootstrap",
        steps,
        environment=environment,
        timeout=300,
    )
    shell = (
        Path(os.environ["SYSTEMROOT"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    argv = [
        str(shell),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(root / "run_legacy_upgrade.ps1"),
        "-HistoricalInputs",
        str(baseline),
        "-CurrentInputs",
        str(options.work / "inputs"),
        "-WorkRoot",
        str(result_dir),
        "-Python",
        str(python),
        "-Caddy",
        str(tools / "workers/caddy.exe"),
        "-ISCC",
        str(compiler_tools / "compiler/ISCC.exe"),
        "-CandidateSetup",
        environment["K5_DESKTOP_SETUP"],
        "-ProductHead",
        package["head_sha"],
        "-SetupSha256",
        package["setup_sha256"],
        "-LauncherSha256",
        package["launcher_sha256"],
    ]
    command(
        argv,
        product,
        result_dir,
        "legacy_migration_and_reversal",
        steps,
        environment=environment,
        timeout=24 * 60,
    )
    receipt = json.loads(
        (result_dir / "legacy-migration-receipt.json").read_text(encoding="utf-8-sig")
    )
    if (
        receipt["candidate_head"] != package["head_sha"]
        or receipt["candidate_installer_sha256"] != package["setup_sha256"]
        or receipt["baseline_head"] != "b21cdfb1bb5b8605c77f7dac0957cc6651bd0bd5"
    ):
        raise RuntimeError(
            "Historical/current native migration receipt binding differs"
        )
    return receipt
