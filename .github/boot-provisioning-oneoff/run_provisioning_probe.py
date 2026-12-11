"""One owned Windows provisioning diagnostic; never a recording qualification."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
BRANCH = "refs/heads/codex/private-boot-provisioning-probe-20261211"
SOURCE = "6431a97cebf1653355c0d1ed83b8b8e3253bbf63"
IMAGE_SHA = "2d175924c8e647969a82e36f931b22397108bd94a030e0e947b7e66e47e0be9a"
R4_CONTROLLER = "6ea30d66f8437995554fe745401e466b4c8b78ff"
R4_RUN, R4_ATTEMPT = 48884088126, 1
MANIFEST = (
    867443176,
    9965,
    "abd92c58d9c6e8d2202a435d6449101b2249367e95a57d45168bfa2d455b2f20",
)
SETUP = (
    867455801,
    294700536,
    "95d622dc0f38f36fbbc0683cffb3858071af730f5d7cf7ec43510f22486dec3b",
)
METADATA = (
    867459364,
    839199,
    "4b00f9c0a069bec8a8a208f90aa7c3dd823a9b1303c4408a796287f19744ef21",
)
CODE_PINS = {
    "private-transfer/private_transfer.py": "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5",
    "private-beta-proposal/draft_entry.py": "730b8ec1888456f191a01f70350cb4849ebbbfbbeb020ba42160b0780fc59c82",
    "private-beta-proposal/draft_transport.py": "5102b2f38acb97bd6c8cd26511d4a5d1eb2abca8d250e75e804300ea70048a8c",
    "private-beta-proposal/draft_namespace.py": "9d6d71e8ae3e1f6d5d9fa018c408ba99c950ec673f69f45ef22aab12fde9029a",
    "private-beta-proposal/fetch_manifest.py": "5d22f9477df4b8ac5da9364461d7e2da095ddd7e3b4474a173f1779ca657d333",
}
OVERLAYS = {
    "boot_upgrade/qa/probe_windows_guest_recording.ps1": "58cc1451082ccec3c44e327ed789e0390f720eceb74a2e68a704c1c4baf6b466",
    "boot_upgrade/qa/windows_guest_witness.ps1": "a2f7fd0964254b16dd09c6d3b7d5e538e5ecd1dbc3cdb9c10e5f963f2f4a9ea3",
    "boot_upgrade/run_planned_boot.ps1": "5aed126897f14ca6d078ff6057ea2221e092ec048a9ba479212067caec183038",
    "boot_upgrade/boot-tool-manifest.json": "2bf5018a94c6b55bd340ca29a4e482863e04452d2f3c5b1898b10e7885332955",
    "rollback/pending_boot.py": "848ef1b5c111f75cac9dc0b2607506ded6303a51b5bd39c1c94dcfb2bb225a2b",
}
BOOTSTRAP_SHA = "b8ef1a885d876d0a66833b3350221bd66794f972843e418815628278b9163909"
BEGIN = "<!-- K5-PROVISIONING-PROBE-INDEX-V1 -->\n"
END = "<!-- END-K5-PROVISIONING-PROBE-INDEX-V1 -->"
CLAIMS_FALSE = (
    "actual_guest_boot",
    "recording_after_reboot_before_login",
    "recording_after_actual_signout",
    "retained_media_decoded",
    "postboot_prelogin_media_decoded",
    "reboot_operation_executed",
)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate diagnostic JSON key")
        result[key] = value
    return result


def document(path):
    require(
        path.is_file()
        and not path.is_symlink()
        and 0 < path.stat().st_size <= 16 * 1024**2,
        "Finite diagnostic document required",
    )
    return json.loads(
        path.read_text(encoding="utf-8-sig"),
        object_pairs_hook=unique_object,
        parse_constant=lambda _: (_ for _ in ()).throw(
            RuntimeError("Nonfinite diagnostic JSON")
        ),
    )


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def context(transfer):
    transfer.runner_guard()
    require(
        sys.platform == "win32"
        and sys.maxsize > 2**32
        and os.environ.get("GITHUB_REF") == BRANCH
        and os.environ.get("GITHUB_EVENT_NAME") == "push",
        "Exact native diagnostic launch required",
    )
    run, attempt, head = (
        os.environ.get("GITHUB_RUN_ID", ""),
        os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        os.environ.get("GITHUB_SHA", ""),
    )
    require(
        re.fullmatch(r"[1-9][0-9]*", run)
        and re.fullmatch(r"[1-9][0-9]*", attempt)
        and transfer.HEAD.fullmatch(head),
        "Actual diagnostic Actions identity absent",
    )
    require(
        int(run) != R4_RUN and head != R4_CONTROLLER,
        "Provisioning probe must have its own real Actions identity",
    )
    return int(run), int(attempt), head


def helpers():
    github = HERE.parent
    for relative, checksum in CODE_PINS.items():
        path = github / relative
        require(
            path.is_file() and not path.is_symlink() and digest(path) == checksum,
            "Exact inherited private helper changed",
        )
    sys.path.insert(0, str(github / "private-beta-proposal"))
    transfer = load(
        "_provisioning_private_transfer",
        github / "private-transfer/private_transfer.py",
    )
    entry = load(
        "_provisioning_draft_entry", github / "private-beta-proposal/draft_entry.py"
    )
    return transfer, entry


def workspace(entry, work):
    return entry.DraftWorkspace(
        {
            "repository": "mkurtgerald/K5-Vision",
            "release_id": 462633257,
            "tag": "k5-private-beta-transfer-20261129-f0f75069",
            "manifestfile": str(work / "input-manifest.json"),
        },
        os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"),
        allow_private_draft_staging=True,
    )


def asset_binding(workspace, name, pin):
    asset = workspace._asset_index().get(name)
    require(
        isinstance(asset, dict)
        and asset.get("id") == pin[0]
        and asset.get("size") == pin[1]
        and asset.get("digest") == "sha256:" + pin[2]
        and asset.get("state") == "uploaded",
        "Exact retained R4 input asset differs",
    )


def admitted_overlays(root):
    for relative, checksum in OVERLAYS.items():
        path = root / relative
        require(
            path.is_file() and not path.is_symlink() and digest(path) == checksum,
            "Reviewed provisioning lifecycle overlay changed",
        )
    manifest = document(root / "boot_upgrade/boot-tool-manifest.json")
    require(len(manifest["files"]) == 7, "Exact bootstrap source inventory required")
    for row in manifest["files"]:
        path = root / "boot_upgrade" / row["path"]
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == row["bytes"]
            and digest(path) == row["sha256"],
            "Pinned native bootstrap source differs",
        )
    require(
        digest(root / "boot_upgrade/qa/windows_guest_bootstrap.cs") == BOOTSTRAP_SHA,
        "Original native bootstrap C# changed",
    )
    return manifest


def invocation_source(root):
    """Keep the reviewed outer compile/control prefix; omit its recording tail."""
    admitted_overlays(root)
    outer = (root / "boot_upgrade/run_planned_boot.ps1").read_text()
    anchor = "$ErrorActionPreference='Stop'\n$controller="
    require(
        outer.count(anchor) == 1, "Exact reviewed native preparation boundary absent"
    )
    prefix = outer.split(anchor, 1)[0]
    require(
        "$sourceHashes['windows_guest_bootstrap.exe']" in prefix
        and "native_logon_identity_controls=$logon" in prefix,
        "Original compile and native controls must precede this probe",
    )
    return (
        prefix
        + r"""
$controller=(Resolve-Path guest-native-build/probe_windows_guest_recording.ps1).Path
$setup=(Resolve-Path -LiteralPath $SetupPath).Path
if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SetupSha256) { throw 'Supplied private installer identity differs' }
$helper=(Resolve-Path guest-native-build/windows_guest_bootstrap.exe).Path
$raw=@(& (Join-Path $env:SYSTEMROOT 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $controller -SetupPath $setup -ProductHead $ProductHead -SetupSha256 $SetupSha256 -BootstrapExe $helper -MediaMTX $MediaMTX -FFmpeg $FFmpeg -FFprobe $FFprobe -RebootOperation planned-shutdown-start -ProvisioningObservation)
$probeExit=$LASTEXITCODE
[IO.File]::WriteAllText((Join-Path $WorkRoot 'raw-provisioning-proof.json'),($raw -join "`n"),[Text.UTF8Encoding]::new($false))
if ($probeExit -ne 0) { throw 'Provisioning diagnostic did not complete owned cleanup' }
} finally { Pop-Location }
"""
    )


def admit_observation(raw, provenance, package, *, run_id, attempt, head):
    require(
        type(raw.get("schema_version")) is int
        and raw["schema_version"] == 1
        and raw.get("diagnostic_only") is True
        and raw.get("product_qualification") is False
        and raw.get("github_credentials_entered_guest") is False
        and raw.get("cleanup_complete") is True
        and raw.get("image_sha256") == IMAGE_SHA,
        "Owned provisioning diagnostic or cleanup incomplete",
    )
    require(
        raw.get("product_head") == SOURCE
        and raw.get("installer_sha256") == SETUP[2]
        and raw.get("provisioning_observation_only") is True
        and raw.get("bootstrap_observation_only") is False
        and raw.get("outcome") == "guest_provisioning_setup_observed",
        "Provisioning observation scope differs",
    )
    require(
        all(raw.get(key) is False for key in CLAIMS_FALSE)
        and raw.get("provisioning_controlled_restart", False) is False,
        "Setup-only diagnostic attempted a recording or reboot claim",
    )
    transfer = raw.get("transfer_id")
    require(
        isinstance(transfer, str)
        and str(UUID(transfer)) == transfer
        and UUID(transfer).int != 0,
        "Fresh owned provisioning transfer identity absent",
    )
    for key, mode in (
        ("provisioning_ready_state", "Ready"),
        ("provisioning_system_setup", "Setup"),
    ):
        state = raw.get(key, {})
        require(
            state.get("schema_version") == 1
            and state.get("mode") == mode
            and state.get("source_head") == SOURCE
            and state.get("setup_sha256") == SETUP[2]
            and state.get("harness_head") == head
            and state.get("transfer_id") == transfer,
            "Actual provisioning state identity differs",
        )
        require(
            all(
                state.get(k) is True
                for k in (
                    "ready",
                    "builtin_administrator_verified",
                    "image_complete",
                    "scheduler_running",
                )
            ),
            "Windows provisioning is incomplete",
        )
        for field in (
            "system_setup_in_progress",
            "oobe_in_progress",
            "setup_type",
            "native_interactive_sessions",
        ):
            require(
                type(state.get(field)) is int and state[field] == 0,
                "Windows setup flags or native WTS census refused",
            )
    setup = raw["provisioning_system_setup"]
    require(
        setup.get("system_setup_task_completed") is True
        and type(setup.get("system_setup_task_exit_code")) is int
        and setup["system_setup_task_exit_code"] == 0
        and setup.get("setup_task_retired") is True,
        "Original SYSTEM Setup did not finish and retire",
    )
    offline = raw.get("bootstrap_failure_offline", {})
    require(
        all(
            offline.get(key) is True
            for key in (
                "read_only_mount",
                "disk_is_readonly",
                "disk_unique_id_matches",
                "inspection_complete",
            )
        )
        and offline.get("setup_state", {}).get("hives_unloaded") is True,
        "Owned readonly post-setup inspection incomplete",
    )
    require(
        offline.get("known_files", {}).get("installed_launcher") is True,
        "Installed launcher was not observed",
    )
    receipts = offline.get("own_receipts", {})
    entry = receipts.get("setup-entry.json", {})
    require(
        entry.get("system_account_verified") is True
        and type(entry.get("observer_session")) is int
        and entry["observer_session"] == 0
        and entry.get("setup_session_admitted") is True,
        "Actual SYSTEM/session0 Setup entry absent",
    )
    require(
        "setup-failure.json" not in receipts
        and "setup-preflight-failure.json" not in receipts,
        "Original Setup retained a failure",
    )
    require(
        provenance.get("harness_head") == head
        and provenance.get("run_id") == str(run_id)
        and provenance.get("run_attempt") == str(attempt)
        and provenance.get("product_head") == SOURCE
        and provenance.get("installer_sha256") == SETUP[2]
        and provenance.get("image_sha256") == IMAGE_SHA
        and provenance.get("diagnostic_only") is True
        and provenance.get("product_qualification") is False,
        "Native provisioning provenance differs",
    )
    hashes = provenance.get("source_hashes", {})
    require(
        hashes.get("probe_windows_guest_recording.ps1")
        == OVERLAYS["boot_upgrade/qa/probe_windows_guest_recording.ps1"]
        and hashes.get("windows_guest_witness.ps1")
        == OVERLAYS["boot_upgrade/qa/windows_guest_witness.ps1"]
        and hashes.get("windows_guest_bootstrap.cs") == BOOTSTRAP_SHA
        and re.fullmatch(
            r"[a-f0-9]{64}", hashes.get("windows_guest_bootstrap.exe", "")
        ),
        "Actual compiled bootstrap source identity differs",
    )
    require(
        package["head_sha"] == SOURCE
        and package["setup_sha256"] == SETUP[2]
        and package["setup_bytes"] == SETUP[1],
        "Observation used another installer",
    )
    observer = receipts.get("observer-entry-bootstrap.json")
    return {
        "windows_provisioning_complete_observed": True,
        "original_system_session0_setup_completed": True,
        "original_setup_task_retired": True,
        "installed_launcher_observed": True,
        "owned_cleanup_observed": True,
        "observer_entry_diagnostic_if_present": observer,
        "observer_execution_qualified": False,
        "recording_qualified": False,
        "beta_qualified": False,
    }


def outputs(asset, head, *, run_id, attempt):
    path = os.environ.get("GITHUB_OUTPUT")
    require(path, "Actual Actions output channel required")
    with Path(path).open("a", encoding="utf-8") as stream:
        stream.writelines(
            str(key) + "=" + str(value) + "\n"
            for key, value in {
                "proof_id": asset["asset_id"],
                "proof_bytes": asset["bytes"],
                "proof_sha256": asset["sha256"],
                "proof_name": asset["name"],
                "producer_head": head,
                "producer_run": run_id,
                "producer_attempt": attempt,
            }.items()
        )


def retain_proof(work, draft, transfer, receipt, *, run_id, attempt, head):
    receipt_path = work / "provisioning-probe-receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, indent=2, allow_nan=False) + "\n"
    )
    candidates = [receipt_path, work / "preparation.log", work / "execution.log"]
    native = work / "native"
    candidates += [
        native / name
        for name in (
            "raw-provisioning-proof.json",
            "windows-guest-recording-provenance.json",
            "native-provisioning.log",
            "guest-installer-private.log",
            "run-provisioning.ps1",
        )
    ]
    candidates += sorted(work.glob("candidate-metadata/*.json"))
    files = [p for p in candidates if p.is_file() and not p.is_symlink()]
    require(
        all(p.stat().st_size <= 32 * 1024**2 for p in files)
        and sum(p.stat().st_size for p in files) <= 64 * 1024**2,
        "Finite provisioning proof bound exceeded",
    )
    proof = work / f"provisioning-probe-{run_id}-attempt-{attempt}.zip"
    with zipfile.ZipFile(
        proof, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as archive:
        for path in files:
            archive.write(path, str(path.relative_to(work)).replace("\\", "/"))
    with zipfile.ZipFile(proof) as archive:
        require(archive.testzip() is None, "Provisioning proof CRC readback failed")
    transfer.guard_release(
        transfer.GitHub(
            os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        ).release()
    )
    draft.upload(proof.name, proof)
    asset = draft.uploaded[-1]
    require(
        asset["name"] == proof.name
        and asset["bytes"] == proof.stat().st_size
        and asset["sha256"] == digest(proof),
        "Private provisioning proof upload identity differs",
    )
    outputs(asset, head, run_id=run_id, attempt=attempt)
    print(
        json.dumps(
            {
                "proof_id": asset["asset_id"],
                "proof_bytes": asset["bytes"],
                "proof_sha256": asset["sha256"],
                "diagnostic_only": True,
                "beta_qualified": False,
            },
            sort_keys=True,
        )
    )


def prepare(transfer, entry, work, run_id, attempt, head):
    require(not work.exists(), "Fresh diagnostic workspace required")
    work.mkdir(parents=True)
    draft = workspace(entry, work)
    receipt = identity(run_id, attempt, head)
    try:
        with (
            (work / "preparation.log").open("x", encoding="utf-8") as log,
            contextlib.redirect_stdout(log),
        ):
            fetch = load(
                "_provisioning_fetch_manifest",
                HERE.parent / "private-beta-proposal/fetch_manifest.py",
            )
            fetch.main(
                [
                    "--asset-id",
                    str(MANIFEST[0]),
                    "--bytes",
                    str(MANIFEST[1]),
                    "--sha256",
                    MANIFEST[2],
                    "--output",
                    str(work / "input-manifest.json"),
                ]
            )
            entry.prepare(SimpleNamespace(work=work, lane="boot"), draft)
        print(
            json.dumps(
                {
                    "retained_inputs_prepared": True,
                    "diagnostic_only": True,
                    "beta_qualified": False,
                }
            )
        )
        return 0
    except Exception as error:  # noqa: BLE001 -- diagnostic failure must remain private and finite.
        receipt.update(
            failure_kind=type(error).__name__,
            failure_stage="retained_input_preparation",
        )
        retain_proof(
            work, draft, transfer, receipt, run_id=run_id, attempt=attempt, head=head
        )
        return 1


def identity(run_id, attempt, head):
    return {
        "schema_version": 1,
        "scope": "owned_windows_provisioning_setup_observation",
        "diagnostic_only": True,
        "source_head": SOURCE,
        "controller_sha": head,
        "run_id": run_id,
        "run_attempt": attempt,
        "r4_setup_producer_controller": R4_CONTROLLER,
        "r4_setup_producer_run_id": R4_RUN,
        "r4_setup_producer_attempt": R4_ATTEMPT,
        "setup_sha256": SETUP[2],
        "setup_bytes": SETUP[1],
        "lifecycle_overlay_sha256": OVERLAYS,
        "provisioning_observation_passed": False,
        "recording_qualified": False,
        "observer_execution_qualified": False,
        "beta_qualified": False,
        "public_release": False,
    }


def run(transfer, entry, work, run_id, attempt, head):
    require(sys.version_info[:3] == (3, 12, 10), "Pinned seed CPython required")
    draft = workspace(entry, work)
    receipt, steps = identity(run_id, attempt, head), []
    receipt["steps"] = steps
    try:
        with (
            (work / "execution.log").open("x", encoding="utf-8") as log,
            contextlib.redirect_stdout(log),
        ):
            sys.path[:0] = [str(work / "controller"), str(work / "gates")]
            import gate_runner as gate
            import private_beta as pb

            entry.install_boundary(pb, gate, draft, draft.config)
            product, store = pb.verify_inputs(work / "inputs")
            asset_binding(
                draft, f"run-{R4_RUN}-attempt-{R4_ATTEMPT}-candidate-setup.exe", SETUP
            )
            asset_binding(
                draft,
                f"run-{R4_RUN}-attempt-{R4_ATTEMPT}-candidate-metadata.zip",
                METADATA,
            )
            r4 = entry.NamespacedWorkspace(
                draft, run_id=str(R4_RUN), attempt=str(R4_ATTEMPT)
            )
            setup, package, _metadata = gate.admit_candidate(
                r4, work, producer_run_id=R4_RUN, producer_attempt=R4_ATTEMPT
            )
            python, environment, _tools = gate.prepare_environment(
                work, product, store, steps
            )
            overlays = HERE.parent / "input-reconstruction/gates"
            source = invocation_source(overlays)
            native = work / "native"
            native.mkdir()
            script = native / "run-provisioning.ps1"
            script.write_text(source, encoding="utf-8", newline="\n")
            shell, environment = gate.native_powershell_environment(
                entry.sanitized_environment(environment)
            )
            argv = [
                str(shell),
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script),
                "-QaRoot",
                str(overlays / "boot_upgrade/qa"),
                "-WorkRoot",
                str(native),
                "-SetupPath",
                str(setup),
                "-ProductHead",
                SOURCE,
                "-SetupSha256",
                SETUP[2],
                "-Python",
                str(python),
                "-MediaMTX",
                environment["K5_MEDIAMTX_DONOR_EXE"],
                "-FFmpeg",
                environment["K5_DONOR_FFMPEG"],
                "-FFprobe",
                environment["K5_DONOR_FFPROBE"],
            ]
            # The reviewed probe owns its original aggregate720/operation guards
            # and finally cleanup. No extra process kill bypasses that cleanup;
            # the disposable hosted workflow retains its33-minute outer lease.
            with (native / "native-provisioning.log").open("xb") as output:
                result = subprocess.run(
                    argv,
                    cwd=product,
                    env=environment,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    check=False,
                )
            require(result.returncode == 0, "Owned provisioning process failed")
            raw_path = native / "raw-provisioning-proof.json"
            admitted = admit_observation(
                document(raw_path),
                document(native / "windows-guest-recording-provenance.json"),
                package,
                run_id=run_id,
                attempt=attempt,
                head=head,
            )
            receipt.update(
                admitted,
                provisioning_observation_passed=True,
                raw_proof_sha256=digest(raw_path),
                generated_invocation_sha256=digest(script),
            )
    except Exception as error:  # noqa: BLE001 -- retain finite diagnostic failure without URLs or secret text.
        receipt.update(
            failure_kind=type(error).__name__,
            failure_stage="native_provisioning_observation",
        )
    finally:
        retain_proof(
            work, draft, transfer, receipt, run_id=run_id, attempt=attempt, head=head
        )
    return 0 if receipt["provisioning_observation_passed"] else 1


def replace_marker(body, envelope):
    require(
        isinstance(body, str)
        and body.count(BEGIN) == body.count(END)
        and body.count(BEGIN) <= 1,
        "Existing provisioning marker differs",
    )
    if BEGIN in body:
        start, finish = body.index(BEGIN), body.index(END) + len(END)
        require(start < finish, "Provisioning marker order differs")
        body = body[:start] + body[finish:]
    text = (
        body
        + "\n\n"
        + BEGIN
        + json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        + "\n"
        + END
    )
    require(
        len(text.encode("utf-8")) <= 120000, "Private provisioning index exceeds bound"
    )
    return text


def index(
    transfer, api, *, run_id, attempt, head, asset_id, size, checksum, current_attempt
):
    require(
        type(attempt) is int
        and 0 < attempt <= current_attempt
        and transfer.HEAD.fullmatch(head),
        "Original diagnostic producer attempt required",
    )
    require(
        type(asset_id) is int
        and asset_id > 0
        and type(size) is int
        and 0 < size <= 64 * 1024**2
        and transfer.SHA.fullmatch(checksum),
        "Exact diagnostic asset descriptor required",
    )
    actual = api.json(transfer.API + "/actions/runs/" + str(run_id))
    require(
        actual.get("id") == run_id
        and actual.get("head_sha") == head
        and actual.get("head_branch") == BRANCH.removeprefix("refs/heads/")
        and actual.get("event") == "push"
        and actual.get("repository", {}).get("full_name") == transfer.REPOSITORY,
        "Actual provisioning producer run differs",
    )
    api.release()
    name = f"provisioning-probe-{run_id}-attempt-{attempt}.zip"
    rows = [a for a in api.assets() if a.get("id") == asset_id or a.get("name") == name]
    require(len(rows) == 1, "Unique actual provisioning proof required")
    asset = rows[0]
    require(
        asset.get("id") == asset_id
        and asset.get("name") == name
        and asset.get("size") == size
        and asset.get("digest") == "sha256:" + checksum
        and asset.get("state") == "uploaded"
        and asset.get("url") == transfer.API + "/releases/assets/" + str(asset_id),
        "Current private provisioning asset differs",
    )
    with api.request(asset["url"], accept="application/octet-stream") as response:
        require(
            response.status == 302, "Official private provisioning redirect required"
        )
        url = response.headers.get("Location")
    now = transfer.utcnow()
    expires = transfer.signed_url(url, now)
    value = {
        "schema_version": 1,
        "scope": "owned_windows_provisioning_setup_diagnostic_transfer",
        "repository": transfer.REPOSITORY,
        "release_id": transfer.RELEASE_ID,
        "tag": transfer.TAG,
        "source_head": SOURCE,
        "controller_head": head,
        "run_id": run_id,
        "run_attempt": attempt,
        "collector_run_id": int(os.environ["GITHUB_RUN_ID"]),
        "collector_run_attempt": current_attempt,
        "collector_head": os.environ["GITHUB_SHA"],
        "created_at": transfer.timestamp(now),
        "expires_at": transfer.timestamp(expires),
        "diagnostic_only": True,
        "observer_execution_qualified": False,
        "recording_qualified": False,
        "beta_qualified": False,
        "public_release": False,
        "asset": {
            "asset_id": asset_id,
            "name": name,
            "logical_name": name,
            "bytes": size,
            "sha256": checksum,
            "url": url,
        },
    }
    envelope = {
        "index": value,
        "index_sha256": hashlib.sha256(transfer.canonical(value)).hexdigest(),
    }
    current = api.release()
    body = replace_marker(current.get("body", ""), envelope)
    updated = api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"tag_name": transfer.TAG, "draft": True, "body": body},
    )
    transfer.guard_release(updated)
    require(
        updated.get("body") == body and api.release().get("body") == body,
        "Private provisioning index readback differs",
    )
    print(
        json.dumps(
            {
                "proof_id": asset_id,
                "proof_bytes": size,
                "proof_sha256": checksum,
                "index_sha256": envelope["index_sha256"],
                "diagnostic_only": True,
                "beta_qualified": False,
            },
            sort_keys=True,
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("prepare", "run", "index"), required=True)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--producer-attempt", type=int)
    parser.add_argument("--asset-id", type=int)
    parser.add_argument("--asset-bytes", type=int)
    parser.add_argument("--asset-sha256")
    args = parser.parse_args()
    transfer, entry = helpers()
    run_id, attempt, head = context(transfer)
    if args.mode == "index":
        index(
            transfer,
            transfer.GitHub(
                os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
            ),
            run_id=run_id,
            attempt=args.producer_attempt,
            head=head,
            asset_id=args.asset_id,
            size=args.asset_bytes,
            checksum=args.asset_sha256,
            current_attempt=attempt,
        )
        return 0
    require(args.work is not None, "Diagnostic work directory required")
    return (prepare if args.mode == "prepare" else run)(
        transfer, entry, args.work, run_id, attempt, head
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- never expose signed URLs or credential-bearing exception text.
        print(
            json.dumps(
                {
                    "diagnostic_only": True,
                    "failure_kind": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
