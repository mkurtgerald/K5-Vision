"""Adapter for the pinned actual guest planned-boot/sign-out journey."""

import hashlib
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
    del tools, metadata_root
    root = Path(__file__).parent
    manifest = json.loads((root / "boot-tool-manifest.json").read_bytes())
    for row in manifest["files"]:
        path = root / row["path"]
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size != row["bytes"]
        ):
            raise RuntimeError("Pinned native guest helper differs")
        if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            raise RuntimeError("Pinned native guest helper digest differs")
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
        str(root / "run_planned_boot.ps1"),
        "-QaRoot",
        str(root / "qa"),
        "-WorkRoot",
        str(result_dir),
        "-SetupPath",
        environment["K5_DESKTOP_SETUP"],
        "-ProductHead",
        package["head_sha"],
        "-SetupSha256",
        package["setup_sha256"],
        "-Python",
        str(python),
        "-MediaMTX",
        environment["K5_MEDIAMTX_DONOR_EXE"],
        "-FFmpeg",
        environment["K5_DONOR_FFMPEG"],
        "-FFprobe",
        environment["K5_DONOR_FFPROBE"],
    ]
    command(
        argv,
        product,
        result_dir,
        "planned_guest_boot",
        steps,
        environment=environment,
        timeout=33 * 60,
    )
    receipt = json.loads(
        (result_dir / "guest-qualified-receipt.json").read_text(encoding="utf-8-sig")
    )
    if (
        receipt["source_head"] != package["head_sha"]
        or receipt["setup_sha256"] != package["setup_sha256"]
        or receipt["scope"] != "planned-shutdown-start-recording"
        or receipt["hard_reset_qualified"] is not False
        or any(
            receipt[key] is not True
            for key in (
                "actual_guest_boot",
                "recording_after_reboot_before_login",
                "recording_after_actual_signout",
                "retained_media_decoded",
                "postboot_prelogin_media_decoded",
            )
        )
    ):
        raise RuntimeError("Actual planned guest outcome is incomplete")
    with (result_dir / "windows-guest-recording.json").open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if receipt["raw_proof_sha256"] != actual:
        raise RuntimeError("Guest raw evidence changed")
    return receipt
