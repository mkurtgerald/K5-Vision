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
    require(
        os.name == "nt" and sys.flags.isolated and sys.dont_write_bytecode,
        "Isolated Windows fixture required",
    )
    require(
        Path(sys.executable).resolve() == ROOT / "runtime/python.exe",
        "External fixture interpreter differs",
    )
    require(
        not any(
            os.environ.get(name)
            for name in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN")
        ),
        "Provider credentials entered guest",
    )
    manifest = json.loads((ROOT / "stage-manifest.json").read_bytes())
    require(
        type(manifest) is dict and manifest["schema_version"] == 1,
        "Guest fixture inventory differs",
    )
    require(0 < len(manifest["files"]) <= 2048, "Guest fixture inventory exceeds bound")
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
            [
                [value.hex() if type(value) is bytes else value for value in row]
                for row in rows
            ]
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
    service = load("windows_service_acceptance").InstalledService(installed)
    return {
        "app": rollback._app_inventory(installed),
        "uninstall_registry_sha256": rollback._registry_hash(),
        "scm": rollback._scm(service),
        "authorities": authority(profile),
    }


def prepare(config, rollback):
    installed, profile = Path(config["installed"]), Path(config["profile"])
    require(
        digest(Path(config["setup"])) == config["setup_sha256"],
        "Canonical guest Setup differs",
    )
    before = snapshot(rollback, installed, profile)
    prior_directory = rollback._ordinary(installed, directory=True)
    require(
        before["app"]["launcher_sha256"] == config["launcher_sha256"]
        and before["app"]["manifest_sha256"] == config["manifest_sha256"],
        "Guest canonical payload differs",
    )
    native = load("windows_process_identity").NativeProcessTree()
    current = native.details((os.getpid(), native.birth(os.getpid())))
    require(current["elevated"] is True, "Elevated fixture required")
    process = subprocess.Popen(
        [
            config["setup"],
            "/SP-",
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/DIR=" + str(installed),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    root = process.pid, native.birth(process.pid, handle=process._handle)
    require(root[1] is not None, "Owned Setup birth unavailable")
    upgrade_root = installed.parent / "K5 Vision Upgrade State"
    deadline, actor, pins = time.monotonic() + 180, None, []
    held = False
    try:
        while process.poll() is None and time.monotonic() < deadline:
            journal = rollback._journal(
                upgrade_root, {}, guard_sha256=config["launcher_sha256"]
            )
            if (
                journal is None
                or not (upgrade_root / "previous").is_dir()
                or not rollback._replacement_visible(
                    installed, config["launcher_sha256"]
                )
            ):
                time.sleep(0.02)
                continue
            previous_directory = rollback._ordinary(
                upgrade_root / "previous", directory=True
            )
            replacement_directory = rollback._ordinary(installed, directory=True)
            require(
                (previous_directory.st_dev, previous_directory.st_ino)
                == (prior_directory.st_dev, prior_directory.st_ino)
                and replacement_directory.st_dev == prior_directory.st_dev
                and replacement_directory.st_ino != prior_directory.st_ino,
                "Actual pending replacement directory was not observed",
            )
            identities = native.descendants(root)
            owner = int(journal["setup_pid"]), int(journal["setup_created"])
            require(
                owner in identities, "Journal Setup is outside the exact owned tree"
            )
            actor = rollback._actor(native, upgrade_root, config["launcher_sha256"])
            if actor is None:
                time.sleep(0.02)
                continue
            authority_receipt = rollback._recovery_authority(upgrade_root)
            arguments = rollback.psutil.Process(actor.identity[0]).cmdline()
            require(
                len(arguments) == 2
                and Path(arguments[0]).resolve()
                == (upgrade_root / "K5VisionUpgradeGuard.exe").resolve()
                and arguments[1] == "--installation-upgrade-recover",
                "Recovery actor command differs",
            )
            task = (
                Path(os.environ["SYSTEMROOT"])
                / "System32/Tasks/K5 Vision Upgrade Recovery"
            )
            task_xml = rollback.ET.fromstring(rollback._shared_bytes(task, 65536))
            ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
            require(
                task_xml.findtext("t:Settings/t:MultipleInstancesPolicy", namespaces=ns)
                == "IgnoreNew",
                "Pending actor hold is not exclusive",
            )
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
            actor.pause()
            held = True
            for pin in reversed(pins):
                pin.terminate()
            for pin in pins:
                pin.wait(15)
            process.wait(timeout=15)
            require(process.returncode != 0, "Prepared Setup unexpectedly succeeded")
            pending = rollback._journal(
                upgrade_root, {}, guard_sha256=config["launcher_sha256"]
            )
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
            target = ROOT / "pending-checkpoint.json"
            with target.open("x", encoding="utf-8") as stream:
                json.dump(checkpoint, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            return {key: value for key, value in checkpoint.items() if key != "before"}
        raise RuntimeError(
            "Canonical pending upgrade was not observed in its owned time bound"
        )
    finally:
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
    checkpoint = json.loads((ROOT / "pending-checkpoint.json").read_bytes())
    require(
        checkpoint["head_sha"] == config["head_sha"]
        and checkpoint["setup_sha256"] == config["setup_sha256"],
        "Pending boot checkpoint source differs",
    )
    installed, profile = Path(config["installed"]), Path(config["profile"])
    upgrade_root = installed.parent / "K5 Vision Upgrade State"
    require(
        not (upgrade_root / "pending.json").exists(),
        "Automatic boot recovery remains pending",
    )
    task = Path(os.environ["SYSTEMROOT"]) / "System32/Tasks/K5 Vision Upgrade Recovery"
    require(
        not task.exists(), "Completed boot recovery left its scheduled task registered"
    )
    restored_directory = rollback._ordinary(installed, directory=True)
    require(
        str(restored_directory.st_ino) == checkpoint["prior_directory_file_id"]
        and str(restored_directory.st_dev) == checkpoint["prior_directory_volume"],
        "Automatic boot recovery did not restore the original directory identity",
    )
    after = snapshot(rollback, installed, profile)
    require(
        after == checkpoint["before"],
        "Planned boot recovery changed code, SCM, registry or compatible authorities",
    )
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
        "app_inventory_sha256_before": checkpoint["before"]["app"][
            "app_inventory_sha256"
        ],
        "app_inventory_sha256_after": after["app"]["app_inventory_sha256"],
        "authorities_sha256_before": hashed(checkpoint["before"]["authorities"]),
        "authorities_sha256_after": hashed(after["authorities"]),
        "setup_retry_performed": False,
        "hard_reset_performed": False,
    }


def main():
    require(
        len(sys.argv) == 2 and sys.argv[1] in {"prepare", "verify"},
        "Guest checkpoint mode differs",
    )
    config = admit_stage()
    rollback = load("test_windows_update_rollback")
    result = (
        prepare(config, rollback)
        if sys.argv[1] == "prepare"
        else verify(config, rollback)
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        AssertionError,
        KeyError,
    ) as error:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "status": "failed",
                    "failure_type": type(error).__name__,
                }
            )
        )
        raise SystemExit(1) from None
