"""Owned evaluation-guest checkpoint for planned boot during a pending update.

This is qualification infrastructure. It pauses only the exactly admitted SYSTEM
recovery actor so a real pending transaction survives until the host's original
planned shutdown. Windows then reaps that actor; the real boot trigger must
recover the installation without Setup or an interactive operator.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_PHASE = "arguments"
_FIRST_FAILURE = None
_PHASES = {
    "arguments",
    "stage_runtime",
    "stage_environment",
    "stage_manifest",
    "stage_files",
    "stage_input",
    "rollback_import",
    "canonical_setup",
    "snapshot_service_import",
    "snapshot_service",
    "snapshot_app",
    "snapshot_registry",
    "snapshot_scm",
    "snapshot_authorities",
    "canonical_payload",
    "native_import",
    "native_owner",
    "setup_launch",
    "setup_birth",
    "pending_journal",
    "pending_replacement",
    "pending_directories",
    "setup_owner",
    "recovery_actor",
    "recovery_authority",
    "actor_command",
    "recovery_task",
    "setup_pins",
    "actor_pause",
    "setup_termination",
    "pending_checkpoint",
    "checkpoint_write",
    "pending_timeout",
    "prepare_cleanup",
    "verify_checkpoint",
    "verify_recovery",
    "verify_directory",
    "verify_snapshot",
    "verify_actor",
    "result_output",
    "unavailable",
}
_FAILURE_TYPES = {
    "OSError",
    "PermissionError",
    "FileNotFoundError",
    "FileExistsError",
    "TimeoutError",
    "ValueError",
    "TypeError",
    "RuntimeError",
    "AssertionError",
    "KeyError",
    "ImportError",
    "ModuleNotFoundError",
    "AttributeError",
    "NameError",
    "SyntaxError",
    "OperationalError",
    "DatabaseError",
    "IntegrityError",
    "ProgrammingError",
    "InterfaceError",
    "DataError",
    "InternalError",
    "NotSupportedError",
    "Error",
    "AccessDenied",
    "NoSuchProcess",
    "ZombieProcess",
    "ArgumentError",
    "TimeoutExpired",
    "WindowsIdentitySecurityError",
    "OwnershipFailure",
    "JSONDecodeError",
    "UnicodeDecodeError",
    "other",
}


def failure_witness(error):
    mode = (
        sys.argv[1]
        if len(sys.argv) == 2 and sys.argv[1] in {"prepare", "verify"}
        else "unavailable"
    )
    code, kind = None, "none"
    for attribute, label in (
        ("winerror", "winerror"),
        ("errno", "errno"),
        ("hresult", "hresult_low16"),
    ):
        value = getattr(error, attribute, None)
        if type(value) is not int:
            continue
        if attribute == "hresult" and -(2**31) <= value <= 2**32 - 1:
            code, kind = value & 65535, label
            break
        if 0 <= value <= 65535:
            code, kind = value, label
            break
    name = type(error).__name__
    frames = []
    trace = error.__traceback__
    allowed = {
        "guest_pending_update.py",
        "test_windows_update_rollback.py",
        "windows_service_acceptance.py",
        "windows_process_identity.py",
        "windows_identity_security.py",
    }
    while trace is not None:
        filename = Path(trace.tb_frame.f_code.co_filename).name
        if filename in allowed and 1 <= trace.tb_lineno <= 20000:
            frames.append({"file": filename, "line": trace.tb_lineno})
        trace = trace.tb_next
    return {
        "schema_version": 1,
        "status": "failed",
        "mode": mode,
        "phase": _PHASE if _PHASE in _PHASES else "unavailable",
        "failure_type": name if name in _FAILURE_TYPES else "other",
        "native_code": code,
        "native_code_kind": kind,
        "source_frames": frames[-6:],
    }


def save_failure_witness(value):
    """Negative-only bounded evidence; never replace an existing private file."""
    try:
        if value["mode"] not in {"prepare", "verify"} or ROOT.is_symlink():
            return
        if getattr(ROOT.lstat(), "st_file_attributes", 0) & 0x400:
            return
        raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        if len(raw) > 4096:
            return
        with (ROOT / ("pending-failure-" + value["mode"] + ".json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        pass  # A diagnostic write cannot replace the original failure.


def remember_failure(error):
    global _FIRST_FAILURE
    if _FIRST_FAILURE is None:
        _FIRST_FAILURE = failure_witness(error)
        save_failure_witness(_FIRST_FAILURE)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hashed(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def load(name):
    path = ROOT / "tests/integration" / (name + ".py")
    spec = importlib.util.spec_from_file_location("k5_pending_boot_" + name, path)
    require(spec is not None and spec.loader is not None, "Guest helper unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def admit_stage():
    global _PHASE
    _PHASE = "stage_runtime"
    require(
        os.name == "nt" and sys.flags.isolated and sys.dont_write_bytecode,
        "Isolated Windows fixture required",
    )
    require(
        Path(sys.executable).resolve() == ROOT / "runtime/python.exe",
        "External fixture interpreter differs",
    )
    _PHASE = "stage_environment"
    require(
        not any(
            os.environ.get(name) for name in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN")
        ),
        "Provider credentials entered guest",
    )
    _PHASE = "stage_manifest"
    manifest = json.loads((ROOT / "stage-manifest.json").read_bytes())
    require(
        type(manifest) is dict and manifest["schema_version"] == 1,
        "Guest fixture inventory differs",
    )
    require(0 < len(manifest["files"]) <= 2048, "Guest fixture inventory exceeds bound")
    _PHASE = "stage_files"
    for row in manifest["files"]:
        name = row["path"]
        require(
            type(name) is str
            and "\\" not in name
            and ":" not in name
            and ".." not in Path(name).parts
            and not Path(name).is_absolute(),
            "Guest fixture path differs",
        )
        path = ROOT / name
        info = path.lstat()
        require(
            not path.is_symlink()
            and not info.st_file_attributes & 0x410
            and info.st_size == row["bytes"]
            and digest(path) == row["sha256"],
            "Guest fixture content differs",
        )
    _PHASE = "stage_input"
    return json.loads((ROOT / "input.json").read_bytes())


def authority(profile):
    """Hash stable logical authorities; audit history may append after restart."""
    result = {}
    identity = profile / "identity"
    result["identity"] = hashed(json.loads((identity / "identity.json").read_bytes()))
    queries = {
        "users": (
            "users.sqlite3",
            "SELECT site_id,id,username,display_name,role,enabled FROM users ORDER BY id",
        ),
        "cameras": (
            "operator-cameras.sqlite3",
            "SELECT device_id,device_json,source_uri FROM camera_sources ORDER BY device_id",
        ),
        "mfa": (
            "operator-account-security.sqlite3",
            "SELECT user_id,generation,secret FROM mfa ORDER BY user_id",
        ),
        "grants": (
            "users.sqlite3",
            "SELECT site_id,user_id,mode,camera_ids_json FROM user_camera_access ORDER BY user_id",
        ),
        "credentials": (
            "users.sqlite3",
            "SELECT site_id,user_id,scheme,credential_kind,salt,verifier,expires_at,issued_at FROM user_credentials ORDER BY user_id",
        ),
    }
    for role, (name, query) in queries.items():
        with sqlite3.connect(
            (identity / name).as_uri() + "?mode=ro", uri=True, timeout=3
        ) as connection:
            rows = connection.execute(query).fetchall()
        require(
            (0 if role == "grants" else 1) <= len(rows) <= 256,
            "Guest logical authority absent",
        )
        result[role] = hashed(
            [[value.hex() if type(value) is bytes else value for value in row] for row in rows]
        )
    for name in (
        "operator-storage.json",
        "role-profiles.json",
        "operator-recording-policy.json",
    ):
        path = identity / name
        result[name] = hashed(json.loads(path.read_bytes())) if path.is_file() else None
    return result


def snapshot(rollback, installed, profile):
    global _PHASE
    _PHASE = "snapshot_service_import"
    helper = load("windows_service_acceptance")
    _PHASE = "snapshot_service"
    service = helper.InstalledService(installed)
    _PHASE = "snapshot_app"
    app = rollback._app_inventory(installed)
    _PHASE = "snapshot_registry"
    registry = rollback._registry_hash()
    _PHASE = "snapshot_scm"
    scm = rollback._scm(service)
    _PHASE = "snapshot_authorities"
    authorities = authority(profile)
    return {
        "app": app,
        "uninstall_registry_sha256": registry,
        "scm": scm,
        "authorities": authorities,
    }


def prepare(config, rollback):
    global _PHASE
    installed, profile = Path(config["installed"]), Path(config["profile"])
    _PHASE = "canonical_setup"
    require(
        digest(Path(config["setup"])) == config["setup_sha256"],
        "Canonical guest Setup differs",
    )
    before = snapshot(rollback, installed, profile)
    _PHASE = "canonical_payload"
    prior_directory = rollback._ordinary(installed, directory=True)
    require(
        before["app"]["launcher_sha256"] == config["launcher_sha256"]
        and before["app"]["manifest_sha256"] == config["manifest_sha256"],
        "Guest canonical payload differs",
    )
    _PHASE = "native_import"
    helper = load("windows_process_identity")
    _PHASE = "native_owner"
    native = helper.NativeProcessTree()
    current = native.details((os.getpid(), native.birth(os.getpid())))
    require(current["elevated"] is True, "Elevated fixture required")
    _PHASE = "setup_launch"
    process = subprocess.Popen(
        [
            config["setup"],
            "/SP-",
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/DIR=" + str(installed),
            "/LOG=" + str(ROOT / "pending-setup-private.log"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    _PHASE = "setup_birth"
    root = process.pid, native.birth(process.pid, handle=process._handle)
    require(root[1] is not None, "Owned Setup birth unavailable")
    upgrade_root = installed.parent / "K5 Vision Upgrade State"
    deadline, actor, pins = time.monotonic() + 180, None, []
    held = False
    try:
        while process.poll() is None and time.monotonic() < deadline:
            _PHASE = "pending_journal"
            journal = rollback._journal(upgrade_root, {}, guard_sha256=config["launcher_sha256"])
            _PHASE = "pending_replacement"
            if (
                journal is None
                or not (upgrade_root / "previous").is_dir()
                or not rollback._replacement_visible(installed, config["launcher_sha256"])
            ):
                time.sleep(0.02)
                continue
            _PHASE = "pending_directories"
            previous_directory = rollback._ordinary(upgrade_root / "previous", directory=True)
            replacement_directory = rollback._ordinary(installed, directory=True)
            require(
                (previous_directory.st_dev, previous_directory.st_ino)
                == (prior_directory.st_dev, prior_directory.st_ino)
                and replacement_directory.st_dev == prior_directory.st_dev
                and replacement_directory.st_ino != prior_directory.st_ino,
                "Actual pending replacement directory was not observed",
            )
            _PHASE = "setup_owner"
            identities = native.descendants(root)
            owner = int(journal["setup_pid"]), int(journal["setup_created"])
            require(owner in identities, "Journal Setup is outside the exact owned tree")
            _PHASE = "recovery_actor"
            actor = rollback._actor(native, upgrade_root, config["launcher_sha256"])
            if actor is None:
                time.sleep(0.02)
                continue
            _PHASE = "recovery_authority"
            authority_receipt = rollback._recovery_authority(upgrade_root)
            _PHASE = "actor_command"
            arguments = rollback.psutil.Process(actor.identity[0]).cmdline()
            require(
                len(arguments) == 2
                and Path(arguments[0]).resolve()
                == (upgrade_root / "K5VisionUpgradeGuard.exe").resolve()
                and arguments[1] == "--installation-upgrade-recover",
                "Recovery actor command differs",
            )
            _PHASE = "recovery_task"
            task = Path(os.environ["SYSTEMROOT"]) / "System32/Tasks/K5 Vision Upgrade Recovery"
            task_xml = rollback.ET.fromstring(rollback._shared_bytes(task, 65536))
            ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
            require(
                task_xml.findtext("t:Settings/t:MultipleInstancesPolicy", namespaces=ns)
                == "IgnoreNew",
                "Pending actor hold is not exclusive",
            )
            _PHASE = "setup_pins"
            for identity in identities:
                pins.append(
                    rollback._ProcessPin(
                        native,
                        identity,
                        sid=current["sid"],
                        session=current["session"],
                        terminate=True,
                    )
                )
            _PHASE = "actor_pause"
            actor.pause()
            held = True
            _PHASE = "setup_termination"
            for pin in reversed(pins):
                pin.terminate()
            for pin in pins:
                pin.wait(15)
            process.wait(timeout=15)
            require(process.returncode != 0, "Prepared Setup unexpectedly succeeded")
            _PHASE = "pending_checkpoint"
            pending = rollback._journal(upgrade_root, {}, guard_sha256=config["launcher_sha256"])
            require(
                pending is not None
                and pending["setup_pid"] == journal["setup_pid"]
                and pending["setup_created"] == journal["setup_created"],
                "Pending transaction disappeared before planned shutdown",
            )
            checkpoint = {
                "schema_version": 1,
                "head_sha": config["head_sha"],
                "setup_sha256": config["setup_sha256"],
                "before": before,
                "pending_journal_sha256": digest(upgrade_root / "pending.json"),
                "setup_pid": owner[0],
                "setup_created_100ns": str(owner[1]),
                "actor_pid": actor.identity[0],
                "actor_created_100ns": str(actor.identity[1]),
                "actor_guard_sha256": config["launcher_sha256"],
                "prior_directory_file_id": str(prior_directory.st_ino),
                "prior_directory_volume": str(prior_directory.st_dev),
                "replacement_directory_file_id": str(replacement_directory.st_ino),
                "replacement_directory_identity_changed": True,
                "owned_setup_terminated_after_replacement": True,
                "owned_system_actor_held_until_planned_shutdown": True,
                "pending_transaction_verified": True,
                **authority_receipt,
            }
            _PHASE = "checkpoint_write"
            target = ROOT / "pending-checkpoint.json"
            with target.open("x", encoding="utf-8") as stream:
                json.dump(checkpoint, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            return {key: value for key, value in checkpoint.items() if key != "before"}
        _PHASE = "pending_timeout"
        raise RuntimeError("Canonical pending upgrade was not observed in its owned time bound")
    except Exception as error:
        remember_failure(error)
        raise
    finally:
        _PHASE = "prepare_cleanup"
        for pin in pins:
            pin.close()
        if actor is not None:
            actor.close(resume=False)
        if process.poll() is None:
            # The normal timeout path still retires only the exact root object.
            # An intentional held actor is left solely for the immediate
            # planned shutdown; host cleanup disposes the whole owned guest.
            process.kill()
            process.wait(timeout=15)
        require(
            held or not (ROOT / "pending-checkpoint.json").exists(),
            "Unheld pending checkpoint refused",
        )


def verify(config, rollback):
    global _PHASE
    _PHASE = "verify_checkpoint"
    checkpoint = json.loads((ROOT / "pending-checkpoint.json").read_bytes())
    require(
        checkpoint["head_sha"] == config["head_sha"]
        and checkpoint["setup_sha256"] == config["setup_sha256"],
        "Pending boot checkpoint source differs",
    )
    _PHASE = "verify_recovery"
    installed, profile = Path(config["installed"]), Path(config["profile"])
    upgrade_root = installed.parent / "K5 Vision Upgrade State"
    require(
        not (upgrade_root / "pending.json").exists(),
        "Automatic boot recovery remains pending",
    )
    task = Path(os.environ["SYSTEMROOT"]) / "System32/Tasks/K5 Vision Upgrade Recovery"
    require(not task.exists(), "Completed boot recovery left its scheduled task registered")
    _PHASE = "verify_directory"
    restored_directory = rollback._ordinary(installed, directory=True)
    require(
        str(restored_directory.st_ino) == checkpoint["prior_directory_file_id"]
        and str(restored_directory.st_dev) == checkpoint["prior_directory_volume"],
        "Automatic boot recovery did not restore the original directory identity",
    )
    _PHASE = "verify_snapshot"
    after = snapshot(rollback, installed, profile)
    _PHASE = "verify_snapshot"
    require(
        after == checkpoint["before"],
        "Planned boot recovery changed code, SCM, registry or compatible authorities",
    )
    _PHASE = "verify_actor"
    guard = upgrade_root / "K5VisionUpgradeGuard.exe"
    for process in rollback.psutil.process_iter(["pid", "name"]):
        if (process.info["name"] or "").casefold() != guard.name.casefold():
            continue
        try:
            require(
                Path(process.exe()).resolve() != guard.resolve(),
                "Recovery actor survived completed boot recovery",
            )
        except rollback.psutil.NoSuchProcess:
            pass
    return {
        "schema_version": 1,
        "head_sha": config["head_sha"],
        "setup_sha256": config["setup_sha256"],
        "actual_pending_transaction_before_planned_shutdown": True,
        "automatic_boot_trigger_recovery_without_setup_retry": True,
        "complete_prior_app_and_uninstaller_restored": True,
        "complete_scm_and_uninstall_registry_restored": True,
        "compatible_users_cameras_mfa_storage_retained": True,
        "recovery_actor_retired_after_boot": True,
        "recovery_task_retired_after_boot": True,
        "prior_directory_file_id": checkpoint["prior_directory_file_id"],
        "restored_directory_file_id": str(restored_directory.st_ino),
        "app_inventory_sha256_before": checkpoint["before"]["app"]["app_inventory_sha256"],
        "app_inventory_sha256_after": after["app"]["app_inventory_sha256"],
        "authorities_sha256_before": hashed(checkpoint["before"]["authorities"]),
        "authorities_sha256_after": hashed(after["authorities"]),
        "setup_retry_performed": False,
        "hard_reset_performed": False,
    }


def main():
    global _PHASE
    _PHASE = "arguments"
    require(
        len(sys.argv) == 2 and sys.argv[1] in {"prepare", "verify"},
        "Guest checkpoint mode differs",
    )
    config = admit_stage()
    _PHASE = "rollback_import"
    rollback = load("test_windows_update_rollback")
    result = prepare(config, rollback) if sys.argv[1] == "prepare" else verify(config, rollback)
    _PHASE = "result_output"
    print(json.dumps(result, sort_keys=True))


def entry():
    global _FIRST_FAILURE
    _FIRST_FAILURE = None
    try:
        main()
    except Exception as error:
        remember_failure(error)
        print(json.dumps(_FIRST_FAILURE, sort_keys=True, allow_nan=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(entry())
