"""Portable instrumentation/refusal controls; never native GUI acceptance."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

SPEC = importlib.util.spec_from_file_location(
    "installer_profile_worker", Path(__file__).with_name("profile_gui.py")
)
subject = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(subject)


def fake_runner():
    calls = []

    def popen(arguments, *args, **kwargs):
        calls.append((arguments, args, kwargs))
        return "native-process-object"

    return SimpleNamespace(Popen=popen, DEVNULL=object()), calls


def test_exact_setup_receives_only_one_private_log_argument(tmp_path):
    original, calls = fake_runner()
    desktop = SimpleNamespace(subprocess=original)
    setup, installed, log = tmp_path / "Setup.exe", tmp_path / "K5 Vision", tmp_path / "private.log"
    options = {"stdin": original.DEVNULL, "stdout": original.DEVNULL, "stderr": original.DEVNULL}
    with subject.setup_log(desktop, setup, installed, log) as proxy:
        command = list(proxy.command)
        assert desktop.subprocess.Popen(command, **options) == "native-process-object"
        assert command == proxy.command
        assert calls == [([*command, "/LOG=" + str(log)], (), options)]
        assert desktop.subprocess.DEVNULL is original.DEVNULL
        assert original.Popen is not desktop.subprocess.Popen
    assert desktop.subprocess is original


def test_other_process_commands_are_not_modified(tmp_path):
    original, calls = fake_runner()
    proxy = subject.SetupLogProxy(original, tmp_path / "Setup.exe", tmp_path, tmp_path / "log")
    command = [str(tmp_path / "K5Vision.exe"), "--installation-service-stop"]
    marker = object()
    assert proxy.Popen(command, env=marker) == "native-process-object"
    assert calls == [(command, (), {"env": marker})]
    assert proxy.calls == 0


@pytest.mark.parametrize("change", ["silent", "second_launch", "existing_log", "symlink_log"])
def test_proxy_refuses_changed_setup_or_existing_log(tmp_path, change):
    original, calls = fake_runner()
    log = tmp_path / "log"
    proxy = subject.SetupLogProxy(original, tmp_path / "Setup.exe", tmp_path, log)
    command = list(proxy.command)
    if change == "silent":
        command.append("/VERYSILENT")
    elif change == "second_launch":
        proxy.Popen(command)
    elif change == "existing_log":
        log.write_text("must preserve")
    else:
        log.symlink_to(tmp_path / "absent")
    before = len(calls)
    with pytest.raises(RuntimeError):
        proxy.Popen(command)
    assert len(calls) == before


def test_helper_binding_restored_when_original_gui_fails(tmp_path):
    original, _ = fake_runner()
    desktop = SimpleNamespace(subprocess=original)
    with pytest.raises(ValueError):
        with subject.setup_log(desktop, tmp_path / "Setup.exe", tmp_path, tmp_path / "log"):
            raise ValueError("synthetic private message must not escape diagnostics")
    assert desktop.subprocess is original


def test_successful_helper_must_actually_launch_exact_setup(tmp_path):
    original, _ = fake_runner()
    desktop = SimpleNamespace(subprocess=original)
    with pytest.raises(RuntimeError):
        with subject.setup_log(desktop, tmp_path / "Setup.exe", tmp_path, tmp_path / "log"):
            pass
    assert desktop.subprocess is original


def package(tmp_path):
    setup = tmp_path / "Setup.exe"
    setup.write_bytes(b"MZ exact synthetic installer admission control")
    value = {
        "schema_version": 1,
        "qualification_status": "unqualified",
        "run_id": subject.PRODUCER_RUN,
        "run_attempt": 1,
        "head_sha": subject.PRODUCT_HEAD,
        "setup_sha256": subject.sha(setup),
        "setup_bytes": setup.stat().st_size,
        "launcher_sha256": "c" * 64,
        "payload_manifest_sha256": "d" * 64,
    }
    path = tmp_path / "desktop-package.json"
    return path, setup, value


@pytest.mark.parametrize(
    "change", [None, "head", "producer", "attempt", "hash", "length", "duplicate", "extra"]
)
def test_package_is_bound_to_exact_r6_producer_and_bytes(tmp_path, change):
    path, setup, value = package(tmp_path)
    if change == "head":
        value["head_sha"] = "e" * 40
    elif change == "producer":
        value["run_id"] += 1
    elif change == "attempt":
        value["run_attempt"] = True
    elif change == "hash":
        value["setup_sha256"] = "e" * 64
    elif change == "length":
        value["setup_bytes"] += 1
    elif change == "extra":
        value["private_url"] = "synthetic-unadmitted-material"
    raw = json.dumps(value)
    if change == "duplicate":
        raw = raw[:-1] + ',"schema_version":1}'
    path.write_text(raw)
    if change is None:
        assert subject.admit_package(path, setup) == value
    else:
        with pytest.raises(RuntimeError):
            subject.admit_package(path, setup)


def test_finite_failures_never_render_messages_paths_or_exception_arguments():
    try:
        raise ValueError("secret-token https://private.example.test/credential")
    except ValueError as error:
        value = subject.failure(error)
    encoded = json.dumps(value)
    assert value["exception_class"] == "ValueError"
    assert not any(text in encoded for text in ("secret-token", "private.example", "credential"))


def test_installer_projection_refuses_raw_text_and_unbounded_values():
    value = subject.installer_diagnostic(
        {
            "installer_action": "install_wait",
            "installer_failed_stage": "secret/path",
            "installer_guard_exit_code": 2**70,
            "installer_next_clicks": 3,
            "unknown": "private-value",
        }
    )
    assert value["installer_action"] == "install_wait" and value["installer_next_clicks"] == 3
    assert "installer_failed_stage" not in value and "installer_guard_exit_code" not in value
    assert "private" not in json.dumps(value)
