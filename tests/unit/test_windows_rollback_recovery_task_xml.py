"""SYSTEM task XML normalization retains every recovery-authority check."""

from __future__ import annotations

import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

import pytest

NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"


@pytest.fixture
def authority(tmp_path, monkeypatch):
    from k5vision import windows_identity_security as security

    path = Path(__file__).parents[1] / "integration/test_windows_update_rollback.py"
    spec = importlib.util.spec_from_file_location("rollback_task_xml", path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    upgrade = tmp_path / "owned upgrade"
    upgrade.mkdir()
    (upgrade / "K5VisionUpgradeGuard.exe").write_bytes(b"MZ synthetic pinned actor file")
    windows = tmp_path / "Windows"
    task = windows / "System32/Tasks/K5 Vision Upgrade Recovery"
    task.parent.mkdir(parents=True)
    monkeypatch.setenv("SYSTEMROOT", str(windows))
    native = SimpleNamespace(owner="S-1-5-18", foreign_allow=False)

    def descriptor(_path):
        entries = [
            security.AccessEntry(0, 0, 0x001F01FF, sid) for sid in ("S-1-5-18", "S-1-5-32-544")
        ]
        if native.foreign_allow:
            entries.append(security.AccessEntry(0, 0, 0x02, "S-1-1-0"))
        return native.owner, tuple(entries)

    native.descriptor = descriptor
    monkeypatch.setattr(security, "_native_security", lambda: native)
    reads = []

    def shared(path, maximum):
        reads.append((path, maximum))
        return path.read_bytes()

    monkeypatch.setattr(helper, "_shared_bytes", shared)
    return helper, upgrade, task, native, reads


def task_xml(upgrade, logon=None):
    def child(parent, name, text=None):
        node = ET.SubElement(parent, "{" + NAMESPACE + "}" + name)
        node.text = text
        return node

    root = ET.Element("{" + NAMESPACE + "}Task")
    principal = child(child(root, "Principals"), "Principal")
    child(principal, "UserId", "S-1-5-18")
    if logon is not None:
        child(principal, "LogonType", logon)
    child(principal, "RunLevel", "HighestAvailable")
    triggers = child(root, "Triggers")
    child(triggers, "BootTrigger")
    child(child(child(triggers, "TimeTrigger"), "Repetition"), "Interval", "PT1M")
    action = child(child(root, "Actions"), "Exec")
    child(action, "Command", str(upgrade / "K5VisionUpgradeGuard.exe"))
    child(action, "Arguments", "--installation-upgrade-recover")
    child(action, "WorkingDirectory", str(upgrade))
    return root


def write_task(path, root):
    path.write_bytes(ET.tostring(root, encoding="utf-16", xml_declaration=True))


@pytest.mark.parametrize("logon", [None, "ServiceAccount"])
def test_system_task_xml_accepts_native_omission_and_existing_service_label(authority, logon):
    helper, upgrade, task, _, reads = authority
    write_task(task, task_xml(upgrade, logon))
    result = helper._recovery_authority(upgrade)
    assert result["recovery_task_configuration_verified"] is True
    assert result["recovery_task_acl_verified"] is True
    assert result["recovery_guard_acl_verified"] is True
    assert len(result["recovery_task_xml_sha256"]) == 64
    assert reads == [(task, 65536)]


@pytest.mark.parametrize(
    "logon",
    [
        "",
        " ",
        "Password",
        "S4U",
        "InteractiveToken",
        "InteractiveTokenOrPassword",
        "Group",
        "None",
        "serviceaccount",
        "unknown",
    ],
)
def test_explicit_other_logon_modes_do_not_become_system_service_tasks(authority, logon):
    helper, upgrade, task, _, _ = authority
    write_task(task, task_xml(upgrade, logon))
    with pytest.raises(AssertionError):
        helper._recovery_authority(upgrade)


@pytest.mark.parametrize("sid", ["S-1-5-32-544", "S-1-5-19", "SYSTEM", "", "foreign"])
def test_omitted_logon_never_admits_another_user(authority, sid):
    helper, upgrade, task, _, _ = authority
    root = task_xml(upgrade)
    root.find(".//{" + NAMESPACE + "}UserId").text = sid
    write_task(task, root)
    with pytest.raises(AssertionError):
        helper._recovery_authority(upgrade)


@pytest.mark.parametrize(
    "change",
    [
        "run_level",
        "boot_trigger",
        "extra_trigger",
        "interval",
        "command",
        "arguments",
        "working_directory",
        "foreign_owner",
        "foreign_acl",
        "linked_task",
    ],
)
def test_xml_normalization_preserves_other_authority_boundaries(authority, change):
    helper, upgrade, task, native, _ = authority
    root = task_xml(upgrade)

    def tag(name):
        return "{" + NAMESPACE + "}" + name

    if change == "run_level":
        root.find(".//" + tag("RunLevel")).text = "LeastPrivilege"
    elif change == "boot_trigger":
        triggers = root.find(tag("Triggers"))
        triggers.remove(triggers.find(tag("BootTrigger")))
    elif change == "extra_trigger":
        ET.SubElement(root.find(tag("Triggers")), tag("BootTrigger"))
    elif change == "interval":
        root.find(".//" + tag("Interval")).text = "PT2M"
    elif change == "command":
        root.find(".//" + tag("Command")).text = str(upgrade / "foreign.exe")
    elif change == "arguments":
        root.find(".//" + tag("Arguments")).text = "--foreign-operation"
    elif change == "working_directory":
        root.find(".//" + tag("WorkingDirectory")).text = str(upgrade.parent)
    elif change == "foreign_owner":
        native.owner = "S-1-1-0"
    elif change == "foreign_acl":
        native.foreign_allow = True
    write_task(task, root)
    if change == "linked_task":
        other = task.with_suffix(".other")
        task.replace(other)
        task.symlink_to(other)
    with pytest.raises(AssertionError):
        helper._recovery_authority(upgrade)
