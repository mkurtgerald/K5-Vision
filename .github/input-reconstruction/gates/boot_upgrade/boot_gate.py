"""Adapter for the pinned actual guest planned-boot/sign-out journey."""

import hashlib
import importlib.util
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
        if path.is_symlink() or not path.is_file() or path.stat().st_size != row["bytes"]:
            raise RuntimeError("Pinned native guest helper differs")
        if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            raise RuntimeError("Pinned native guest helper digest differs")
    shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"

    def companion(name):
        spec = importlib.util.spec_from_file_location("_k5_positive_" + name, root / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    outer, extension = companion("prepare_positive_ntp").prepare(
        result_dir / "positive-boot-controller"
    )
    argv = [
        str(shell),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(outer),
        "-QaRoot",
        str(outer.parent),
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
        "-GuardSource",
        str(product / "tests/integration/windows_time_configuration.py"),
        "-LauncherSha",
        package["launcher_sha256"],
        "-ManifestSha",
        package["payload_manifest_sha256"],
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
    raw = json.loads((result_dir / "windows-guest-recording.json").read_text(encoding="utf-8-sig"))
    if receipt.get("positive_native_time") != raw.get("positive_native_time"):
        raise RuntimeError("Positive native time receipt changed")
    receipt.update(
        companion("positive_ntp_receipt").verify(
            raw.get("positive_native_time"),
            package=package,
            boot_id=raw["signout_witness"]["boot_id"],
            vm_id=raw["planned_final_off_checkpoint"]["owned_vm_id"],
            transfer_id=raw["transfer_id"],
        )
    )
    receipt["positive_native_time_extension"] = extension
    return receipt
