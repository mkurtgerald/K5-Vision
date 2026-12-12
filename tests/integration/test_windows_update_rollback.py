"""Actual bad-upgrade and terminated-Setup recovery on a disposable Windows VM.

Only generated accounts, cameras and media are used. The unhealthy Setup is a
separate sealed engineering fixture. No product fault switch, manual repair,
Setup retry, real reboot or transfer of fixture acceptance to the beta is used.
"""

from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import secrets
import sqlite3
import stat
import subprocess
import time
import xml.etree.ElementTree as ET
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import psutil
import pytest

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.getenv("K5_NATIVE_UPDATE_ROLLBACK_ACCEPTANCE") != "1",
    reason="Upgrade rollback requires actual Windows and both exactly admitted Setups",
)
SYSTEM_SID = bytes.fromhex("010100000000000512000000")
_FAILURE_TYPES = {
    "AssertionError",
    "RuntimeError",
    "OSError",
    "ValueError",
    "TimeoutExpired",
    "TimeoutError",
    "Failed",
    "AccessDenied",
    "NoSuchProcess",
    "ProcessLookupError",
}


def _rollback_failure_kind(error):
    name = type(error).__name__
    return name if name in _FAILURE_TYPES else "Other"


def _rollback_failure_frames(error):
    """Retain fixed source locations, never messages, locals or native values."""
    here = Path(__file__).resolve()
    locations = {
        here: {
            "test_native_windows_failed_upgrade_and_interrupted_setup_recovery",
            "_qualify_native_rollback",
            "_bad_upgrade",
            "__init__",
            "terminate",
            "wait",
            "pause",
            "resume",
            "close",
            "_actor",
            "_recovery_authority",
            "_journal",
            "_shared_bytes",
            "_ordinary",
            "_state",
            "_scm",
            "_app_inventory",
            "_registry_hash",
            "observe_actor",
            "accepted_pending_write",
        },
        here.with_name("windows_process_identity.py"): {
            "details",
            "birth",
            "_handle_birth",
            "_handle_creation",
            "descendants",
            "parents",
            "_verify_console_parent",
            "admit_console_host",
        },
        here.with_name("test_windows_desktop_app.py"): {
            "_wait",
            "_require",
            "_install_gui",
            "_attach_installed_service",
            "_service_control",
            "_wait_owned_cleanup",
            "_admit_service",
            "_snapshot",
            "snapshot",
            "finish",
            "click",
            "post_click",
            "control",
            "message",
        },
        here.with_name("windows_service_acceptance.py"): {
            "_query",
            "status",
            "configuration",
            "processes",
            "direct_children",
            "observe",
        },
    }
    chain, pending, seen = [], [("current", 0, error)], set()
    while pending and len(chain) < 3:
        relation, depth, current_error = pending.pop(0)
        if id(current_error) in seen:
            continue
        seen.add(id(current_error))
        frames = []
        trace = current_error.__traceback__
        while trace is not None:
            code = trace.tb_frame.f_code
            # Compare lexical filenames only: resolving an untrusted traceback
            # path could itself access an unrelated directory or network share.
            filename = Path(code.co_filename)
            if code.co_name in locations.get(filename, set()):
                frames.append(
                    {
                        "file": filename.name,
                        "function": code.co_name,
                        "line": min(10000, max(1, trace.tb_lineno)),
                    }
                )
                frames = frames[-4:]
            trace = trace.tb_next
        chain.append(
            {
                "relation": relation,
                "depth": depth,
                "failure_type": _rollback_failure_kind(current_error),
                "frames": frames,
            }
        )
        for label, following in (
            ("cause", current_error.__cause__),
            ("context", current_error.__context__),
        ):
            if following is not None and id(following) not in seen:
                pending.append((label, min(2, depth + 1), following))
    return chain


def _helpers(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location("k5_rollback_" + name, path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def _verifier():
    path = Path(__file__).parents[2] / "scripts/verify_windows_update_rollback_receipt.py"
    spec = importlib.util.spec_from_file_location("k5_rollback_native_verifier", path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _hash(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _ordinary(path, *, directory=False):
    value = path.lstat()
    assert not stat.S_ISLNK(value.st_mode) and not getattr(value, "st_file_attributes", 0) & 0x400
    assert stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode)
    return value


def _shared_bytes(path, maximum):
    """Observe mutable native files without blocking their atomic replacement."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.GetFileSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong)]
    kernel.GetFileSizeEx.restype = wintypes.BOOL
    kernel.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel.ReadFile.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes, kernel.CloseHandle.restype = [wintypes.HANDLE], wintypes.BOOL
    handle = kernel.CreateFileW(str(path), 0x80000000, 7, None, 3, 0x00200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        _ordinary(path)
        size = ctypes.c_longlong()
        assert kernel.GetFileSizeEx(handle, ctypes.byref(size)) and 0 < size.value <= maximum
        buffer = ctypes.create_string_buffer(size.value)
        read = wintypes.DWORD()
        assert kernel.ReadFile(handle, buffer, len(buffer), ctypes.byref(read), None)
        assert read.value == size.value
        return buffer.raw
    finally:
        assert kernel.CloseHandle(handle)


def _replacement_visible(installed, expected):
    try:
        return (
            hashlib.sha256(_shared_bytes(installed / "K5Vision.exe", 16 * 1024**2)).hexdigest()
            == expected
        )
    except (OSError, AssertionError):
        return False


def _app_inventory(installed):
    _ordinary(installed, directory=True)
    files = {}
    for parent, directories, names in os.walk(installed, followlinks=False):
        for name in directories:
            _ordinary(Path(parent) / name, directory=True)
        for name in names:
            path = Path(parent) / name
            value = _ordinary(path)
            files[path.relative_to(installed).as_posix()] = {
                "bytes": value.st_size,
                "sha256": _digest(path),
            }
            assert len(files) <= 100000
    assert "unins000.exe" in files and "unins000.dat" in files
    return {
        "app_inventory_sha256": _hash(files),
        "uninstaller_sha256": _hash(
            {key: value for key, value in files.items() if key.startswith("unins")}
        ),
        "launcher_sha256": files["K5Vision.exe"]["sha256"],
        "manifest_sha256": files["payload-manifest.json"]["sha256"],
    }


def _registry_hash():
    import winreg

    name = (
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
        r"{B495C557-C6B7-4DF6-B0B8-4D2A16E940F8}_is1"
    )
    result = {}

    def visit(relative):
        assert len(result) < 256
        values = {}
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            name + ("\\" + relative if relative else ""),
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            for index in range(1024):
                try:
                    field, value, kind = winreg.EnumValue(key, index)
                except OSError as error:
                    assert error.winerror == 259
                    break
                values[field] = [value.hex() if isinstance(value, bytes) else value, kind]
            else:
                raise AssertionError("Uninstaller registry inventory exceeds bound")
            result[relative] = values
            for index in range(256):
                try:
                    child = winreg.EnumKey(key, index)
                except OSError as error:
                    assert error.winerror == 259
                    break
                visit(relative + "\\" + child if relative else child)
            else:
                raise AssertionError("Uninstaller registry subkey inventory exceeds bound")

    visit("")
    assert result
    return _hash(result)


def _state(client, profile, service_test):
    state = service_test._retained_state(client, profile)
    with sqlite3.connect(
        (profile / "identity/operator-account-security.sqlite3").as_uri() + "?mode=ro",
        uri=True,
        timeout=3,
    ) as connection:
        rows = connection.execute("SELECT secret,generation FROM mfa ORDER BY user_id").fetchall()
    assert len(rows) == 1 and bytes(rows[0][0]).startswith(b"dpapi-v1:")
    return state | {
        "mfa_cipher_hash": _hash([hashlib.sha256(bytes(row[0])).hexdigest() for row in rows]),
        "mfa_generation_hash": _hash([row[1] for row in rows]),
        "uninstall_registry_hash": _registry_hash(),
    }


def _scm(service):
    query = service.api.QueryServiceObjectSecurity
    query.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    query.restype = wintypes.BOOL

    def security(handle):
        needed = wintypes.DWORD()
        query(handle, 4, None, 0, ctypes.byref(needed))
        assert 1 <= needed.value <= 65536
        buffer = ctypes.create_string_buffer(needed.value)
        assert query(handle, 4, buffer, len(buffer), ctypes.byref(needed))
        return hashlib.sha256(buffer.raw[: needed.value]).hexdigest()

    class Configuration(ctypes.Structure):
        _fields_ = [
            ("type", wintypes.DWORD),
            ("start", wintypes.DWORD),
            ("error", wintypes.DWORD),
            ("binary", ctypes.c_void_p),
            ("group", ctypes.c_void_p),
            ("tag", wintypes.DWORD),
            ("dependencies", ctypes.c_void_p),
            ("account", ctypes.c_void_p),
            ("display", ctypes.c_void_p),
        ]

    def text(pointer, buffer, *, multiple=False):
        if pointer is None:
            return [] if multiple else None
        start, end = ctypes.addressof(buffer), ctypes.addressof(buffer) + len(buffer)
        assert start <= pointer < end and (end - pointer) % ctypes.sizeof(ctypes.c_wchar) == 0
        parts, current = [], []
        for address in range(pointer, end, ctypes.sizeof(ctypes.c_wchar)):
            character = ctypes.c_wchar.from_address(address).value
            if character == "\0":
                if not multiple:
                    return "".join(current)
                if not current:
                    return parts
                parts.append("".join(current))
                current = []
            else:
                current.append(character)
        raise AssertionError("SCM string exceeds returned buffer")

    def extended(handle):
        raw = service._buffer(service.api.QueryServiceConfigW, handle)
        value = ctypes.cast(raw, ctypes.POINTER(Configuration)).contents
        result = {key: getattr(value, key) for key in ("type", "start", "error", "tag")}
        result.update(
            {
                key: text(getattr(value, key), raw, multiple=key == "dependencies")
                for key in ("binary", "group", "dependencies", "account", "display")
            }
        )
        description = service._buffer(service.api.QueryServiceConfig2W, handle, 1)
        result["description"] = text(ctypes.c_void_p.from_buffer(description).value, description)
        for kind in (3, 4, 5):
            flag = service._buffer(service.api.QueryServiceConfig2W, handle, kind)
            assert len(flag) >= ctypes.sizeof(wintypes.DWORD)
            result["flag" + str(kind)] = wintypes.DWORD.from_buffer(flag).value
        raw_failure = service._buffer(service.api.QueryServiceConfig2W, handle, 2)
        failure = ctypes.cast(
            raw_failure, ctypes.POINTER(_helpers("windows_service_acceptance")._FailureActions)
        ).contents
        assert 0 <= failure.count <= 8
        result["failure"] = {
            "reset": failure.reset_seconds,
            "reboot": failure.reboot,
            "command": failure.command,
            "actions": [
                {"type": failure.actions[index].type, "delay": failure.actions[index].delay_ms}
                for index in range(failure.count)
            ],
        }
        return _hash(result)

    return {
        "configuration": service.configuration(),
        "security_sha256": service._query(security, access=1 | 4 | 0x20000),
        "extended_sha256": service._query(extended),
    }


class _ProcessPin:
    """Retain exact native objects; PID reuse never authorizes termination."""

    def __init__(
        self, native, identity, *, sid, session, image=None, terminate=False, suspend=False
    ):
        self.native, self.identity, self.handle, self.suspended = native, identity, None, False
        handle = native.api.OpenProcess(
            0x101000 | (1 if terminate else 0) | (0x0800 if suspend else 0), False, identity[0]
        )
        assert handle
        try:
            assert native.birth(identity[0], handle=handle) == identity[1]
            details = native.details(identity)
            assert details["sid"] == sid and details["session"] == session
            if image is not None:
                assert Path(details["image"]).resolve() == image.resolve()
            assert native.birth(identity[0], handle=handle) == identity[1]
        except BaseException:
            native.api.CloseHandle(handle)
            raise
        self.handle = handle

    def terminate(self):
        if self.native.api.WaitForSingleObject(self.handle, 0) == 0:
            return
        assert self.native.birth(self.identity[0], handle=self.handle) == self.identity[1]
        call = self.native.api.TerminateProcess
        call.argtypes, call.restype = [wintypes.HANDLE, wintypes.UINT], wintypes.BOOL
        assert call(self.handle, 1)
        self.suspended = False

    def wait(self, timeout, *, observe=None):
        deadline = time.monotonic() + timeout
        while self.native.api.WaitForSingleObject(self.handle, 50) != 0:
            assert time.monotonic() < deadline, "Exact owned process did not exit"
            if observe is not None:
                observe()
        code = wintypes.DWORD()
        assert self.native.api.GetExitCodeProcess(self.handle, ctypes.byref(code))
        return code.value

    def pause(self):
        assert (
            not self.suspended
            and self.native.birth(self.identity[0], handle=self.handle) == self.identity[1]
        )
        call = ctypes.WinDLL("ntdll").NtSuspendProcess
        call.argtypes, call.restype = [wintypes.HANDLE], ctypes.c_long
        assert call(self.handle) == 0
        self.suspended = True
        assert self.native.birth(self.identity[0], handle=self.handle) == self.identity[1]

    def resume(self):
        assert self.suspended
        call = ctypes.WinDLL("ntdll").NtResumeProcess
        call.argtypes, call.restype = [wintypes.HANDLE], ctypes.c_long
        assert call(self.handle) == 0
        self.suspended = False

    def close(self, *, resume=True):
        if self.handle is not None:
            if self.suspended and resume:
                self.resume()
            assert self.native.api.CloseHandle(self.handle)
            self.handle = None


def _actor(native, upgrade_root, guard_hash):
    guard = upgrade_root / "K5VisionUpgradeGuard.exe"
    if not guard.is_file() or _digest(guard) != guard_hash:
        return None
    seen = 0
    for process in psutil.process_iter(["pid", "name"]):
        seen += 1
        assert seen <= 4096
        if (process.info["name"] or "").casefold() != guard.name.casefold():
            continue
        try:
            identity = process.pid, native.birth(process.pid)
            if identity[1] is None:
                continue
            return _ProcessPin(
                native, identity, sid=SYSTEM_SID, session=0, image=guard, suspend=True
            )
        except (psutil.NoSuchProcess, ProcessLookupError):
            continue
    return None


def _recovery_authority(upgrade_root):
    from k5vision.windows_identity_security import _native_security

    security = _native_security()
    descriptors = {}
    for path in (upgrade_root, upgrade_root / "K5VisionUpgradeGuard.exe"):
        _ordinary(path, directory=path == upgrade_root)
        owner, entries = security.descriptor(str(path))
        assert owner in {"S-1-5-18", "S-1-5-32-544"}
        assert all(
            entry.sid in {"S-1-5-18", "S-1-5-32-544"} for entry in entries if entry.kind == 0
        )
        descriptors[path.name] = {
            "owner": owner,
            "entries": [[entry.kind, entry.flags, entry.mask, entry.sid] for entry in entries],
        }
    task = Path(os.environ["SYSTEMROOT"]) / "System32/Tasks/K5 Vision Upgrade Recovery"
    info = _ordinary(task)
    owner, entries = security.descriptor(str(task))
    assert owner in {"S-1-5-18", "S-1-5-32-544"}
    assert all(entry.sid in {"S-1-5-18", "S-1-5-32-544"} for entry in entries if entry.kind == 0)
    assert 0 < info.st_size <= 65536
    raw = _shared_bytes(task, 65536)
    root = ET.fromstring(raw)
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.findtext("t:Principals/t:Principal/t:UserId", namespaces=ns) == "S-1-5-18"
    # Task Scheduler omits this optional XML field for SYSTEM. Native task
    # admission still requires COM logon type 5 and a SYSTEM/Session 0 actor.
    assert root.findtext("t:Principals/t:Principal/t:LogonType", namespaces=ns) in {
        None,
        "ServiceAccount",
    }
    assert root.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=ns) == "HighestAvailable"
    assert root.find("t:Triggers/t:BootTrigger", ns) is not None
    assert len(root.findall("t:Triggers/*", ns)) == 2
    assert (
        root.findtext("t:Triggers/t:TimeTrigger/t:Repetition/t:Interval", namespaces=ns) == "PT1M"
    )
    actions = root.findall("t:Actions/t:Exec", ns)
    assert len(actions) == 1
    assert (
        Path(actions[0].findtext("t:Command", namespaces=ns)).resolve()
        == (upgrade_root / "K5VisionUpgradeGuard.exe").resolve()
    )
    assert actions[0].findtext("t:Arguments", namespaces=ns) == "--installation-upgrade-recover"
    assert (
        Path(actions[0].findtext("t:WorkingDirectory", namespaces=ns)).resolve()
        == upgrade_root.resolve()
    )
    return {
        "recovery_task_configuration_verified": True,
        "recovery_task_acl_verified": True,
        "recovery_guard_acl_verified": True,
        "recovery_task_xml_sha256": hashlib.sha256(raw).hexdigest(),
        "recovery_guard_acl_sha256": _hash(descriptors),
    }


def _journal(upgrade_root, metadata, *, guard_sha256=None):
    path = upgrade_root / "pending.json"
    if not path.is_file():
        return None
    try:
        raw = _shared_bytes(path, 32 * 1024**2)
    except FileNotFoundError as error:
        # The mutable journal may disappear after the existence observation.
        # Only native file absence is "not observed"; other failures propagate.
        if getattr(error, "winerror", None) == 2:
            return None
        raise
    envelope = json.loads(raw)
    assert type(envelope) is dict and set(envelope) == {"schema_version", "payload_json", "sha256"}
    assert type(envelope["schema_version"]) is int and envelope["schema_version"] == 1
    assert type(envelope["payload_json"]) is str
    payload = envelope["payload_json"].encode("utf-8", errors="strict")
    assert (
        0 < len(payload) <= 16 * 1024**2
        and hashlib.sha256(payload).hexdigest() == envelope["sha256"]
    )
    journal = json.loads(payload)
    assert journal["schema_version"] == journal["profile_format"] == 1
    assert journal["guard_sha256"] == (guard_sha256 or metadata["fixture_launcher_sha256"])
    if journal["phase"] != "replacing":
        return None
    assert journal["prior"] is True and journal["site_snapshot"] is True
    return journal


def _cohort_descendants(cohort, identity):
    """Keep one native snapshot and its admission edges under the observer lock."""
    with cohort.lock:
        return cohort.native.descendants(identity)


def _bad_upgrade(
    setup,
    installed,
    api,
    cohort,
    metadata,
    *,
    interrupt,
    prepare_for_boot=False,
    canonical_interruption=False,
    pending_write=None,
):
    """Drive the failed Finish page, or kill exact owned Setup after replacement."""
    upgrade_root = installed.parent / "K5 Vision Upgrade State"
    desktop = _helpers("test_windows_desktop_app")
    assert not prepare_for_boot or interrupt
    assert not canonical_interruption or (
        interrupt and not prepare_for_boot and callable(pending_write)
    )
    expected_guard = metadata[
        "canonical_launcher_sha256" if canonical_interruption else "fixture_launcher_sha256"
    ]
    expected_setup = metadata[
        "canonical_setup_sha256" if canonical_interruption else "fixture_setup_sha256"
    ]
    assert _digest(setup) == expected_setup
    prior_directory = _ordinary(installed, directory=True)
    process = subprocess.Popen(
        [str(setup), "/SP-", "/SUPPRESSMSGBOXES", "/NORESTART", "/DIR=" + str(installed)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    root_identity = process.pid, cohort.native.birth(process.pid, handle=process._handle)
    assert root_identity[1] is not None
    cohort.add(process, expected_identity=root_identity)
    current = cohort.native.details((os.getpid(), cohort.native.birth(os.getpid())))
    deadline, owner_pin, actor_pin = time.monotonic() + 240, None, None
    posted, last_page, failure_seen, install_posted = None, None, False, False
    authority = None
    journal = None
    diagnostic = {}
    transferred = False
    accepted = None
    replacement_directory = None

    def observe_actor():
        if actor_pin is None or cohort.native.api.WaitForSingleObject(actor_pin.handle, 0) == 0:
            return
        identities = _cohort_descendants(cohort, actor_pin.identity)
        # Recovery itself uses native SCM, filesystem and scheduler APIs. It
        # must not manufacture a shell/console process under the SYSTEM actor.
        assert all(identity == actor_pin.identity for identity in identities)
        assert not any(
            api.pid(window) == actor_pin.identity[0]
            and api.class_name(window) == "ConsoleWindowClass"
            for window in api.windows()
        )

    try:
        while process.poll() is None:
            assert time.monotonic() < deadline, (
                "Failed-upgrade GUI exceeded its independent four-minute bound"
            )
            identities = _cohort_descendants(cohort, root_identity)
            pids = {pid for pid, _ in identities}
            if owner_pin is None:
                candidate = _journal(upgrade_root, metadata, guard_sha256=expected_guard)
                if (
                    candidate is not None
                    and (upgrade_root / "previous").is_dir()
                    and _replacement_visible(installed, expected_guard)
                ):
                    replacement_directory = _ordinary(installed, directory=True)
                    previous_directory = _ordinary(upgrade_root / "previous", directory=True)
                    assert (previous_directory.st_dev, previous_directory.st_ino) == (
                        prior_directory.st_dev,
                        prior_directory.st_ino,
                    )
                    assert (
                        replacement_directory.st_dev == prior_directory.st_dev
                        and replacement_directory.st_ino != prior_directory.st_ino
                    )
                    identity = int(candidate["setup_pid"]), int(candidate["setup_created"])
                    assert identity in identities
                    owner_pin = _ProcessPin(
                        cohort.native,
                        identity,
                        sid=current["sid"],
                        session=current["session"],
                        terminate=True,
                        suspend=True,
                    )
                    journal = candidate
            if actor_pin is None and owner_pin is not None:
                actor_pin = _actor(cohort.native, upgrade_root, expected_guard)
                if actor_pin is not None:
                    authority = _recovery_authority(upgrade_root)
                    arguments = psutil.Process(actor_pin.identity[0]).cmdline()
                    assert (
                        len(arguments) == 2
                        and Path(arguments[0]).resolve()
                        == (upgrade_root / "K5VisionUpgradeGuard.exe").resolve()
                    )
                    assert arguments[1] == "--installation-upgrade-recover"
            observe_actor()
            if interrupt and owner_pin is not None and actor_pin is not None:
                if canonical_interruption and accepted is None:
                    guard_identity = None
                    for identity in identities:
                        if identity == owner_pin.identity:
                            continue
                        try:
                            details = cohort.native.details(identity)
                        except ProcessLookupError:
                            # This is only a snapshot candidate. Discard it;
                            # a positively verified start guard is still required.
                            continue
                        if (
                            details["parent_pid"] != owner_pin.identity[0]
                            or Path(details["image"]).resolve()
                            != (installed / "K5Vision.exe").resolve()
                        ):
                            continue
                        arguments = psutil.Process(identity[0]).cmdline()
                        if len(arguments) == 2 and arguments[1] == "--installation-service-start":
                            assert (
                                details["sid"] == current["sid"]
                                and details["session"] == current["session"]
                            )
                            guard_identity = identity
                            break
                    if guard_identity is None:
                        time.sleep(0.005)
                        continue
                    owner_pin.pause()
                    assert cohort.native.birth(guard_identity[0]) == guard_identity[1]
                    accepted = pending_write()
                    assert (
                        owner_pin.suspended
                        and cohort.native.birth(owner_pin.identity[0], handle=owner_pin.handle)
                        == owner_pin.identity[1]
                    )
                    assert (
                        _journal(upgrade_root, metadata, guard_sha256=expected_guard)["phase"]
                        == "replacing"
                    )
                    identities = _cohort_descendants(cohort, root_identity)
                if prepare_for_boot:
                    actor_pin.pause()
                # Pin every currently owned descendant before the first kill.
                # SCM children and the independent SYSTEM recovery task are
                # outside this exact Setup descendant tree and stay untouched.
                pins = []
                try:
                    for identity in reversed(identities):
                        if identity == owner_pin.identity:
                            continue
                        pins.append(
                            _ProcessPin(
                                cohort.native,
                                identity,
                                sid=current["sid"],
                                session=current["session"],
                                terminate=True,
                            )
                        )
                    for pin in pins:
                        pin.terminate()
                    owner_pin.terminate()
                    for pin in pins:
                        pin.wait(10)
                finally:
                    for pin in pins:
                        pin.close()
                break
            if posted is not None and not api.click_completed(posted):
                time.sleep(0.02)
                continue
            posted = None
            for form in api.windows():
                if api.pid(form) not in pids:
                    continue
                controls = [
                    window
                    for window in api.windows(form)
                    if api.api.IsWindowVisible(window) and api.api.IsWindowEnabled(window)
                ]
                captions = {
                    desktop._normalized_caption(api.text(window)): window for window in controls
                }
                if desktop._installer_finish_refusal(captions, diagnostic):
                    failure_seen = True
                if "i accept the agreement" in captions:
                    if api.message(captions["i accept the agreement"], 0x00F0) != 1:
                        api.click(captions["i accept the agreement"])
                if "launch k5 vision" in captions:
                    if api.message(captions["launch k5 vision"], 0x00F0) == 1:
                        api.click(captions["launch k5 vision"])
                for caption in ("finish", "install", "next >", "next"):
                    if caption not in captions or api.button_caption(captions[caption]) != caption:
                        continue
                    if caption == "finish":
                        assert failure_seen and owner_pin is not None and actor_pin is not None
                        api.click(captions[caption])
                    elif caption.startswith("next"):
                        page = desktop._installer_page_signature(api, controls)
                        if page == last_page:
                            break
                        last_page = page
                        posted = api.post_click(captions[caption])
                    else:
                        if install_posted:
                            break
                        posted = api.post_click(captions[caption])
                        install_posted = True
                    break
                if posted is not None:
                    break
            time.sleep(0.02)
        assert (
            owner_pin is not None
            and actor_pin is not None
            and journal is not None
            and authority is not None
        )
        exit_code = owner_pin.wait(15)
        assert exit_code != 0
        process.wait(timeout=15)
        if not interrupt:
            assert failure_seen and diagnostic.get("installer_failed_stage") == "start"
        if prepare_for_boot:
            assert actor_pin.suspended
            assert (
                _journal(upgrade_root, metadata, guard_sha256=expected_guard)["phase"]
                == "replacing"
            )
            transferred = True
            return {
                "actor_pin": actor_pin,
                "owner_pin": owner_pin,
                "setup_process": process,
                "journal": journal,
                "authority": authority,
                "upgrade_root": upgrade_root,
                "setup_exit_code": exit_code,
                "actor_paused_before_setup_termination": True,
                "actual_replacement_observed": True,
                "owner_setup_terminated": True,
            }
        began = time.monotonic()
        assert actor_pin.wait(90, observe=observe_actor) == 0
        recovery_seconds = time.monotonic() - began
        assert not (upgrade_root / "pending.json").exists()
        task_file = Path(os.environ["SYSTEMROOT"]) / "System32/Tasks/K5 Vision Upgrade Recovery"
        desktop._wait(lambda: not task_file.exists(), "Completed recovery task retired", timeout=5)
        restored_directory = _ordinary(installed, directory=True)
        assert (restored_directory.st_dev, restored_directory.st_ino) == (
            prior_directory.st_dev,
            prior_directory.st_ino,
        )
        return {
            "durable_journal_observed": True,
            "prior_directory_observed": True,
            "replacement_launcher_observed": True,
            "system_recovery_actor_observed": True,
            "system_recovery_actor_exited_successfully": True,
            "pending_journal_removed": True,
            "recovery_task_retired": True,
            "setup_pid": owner_pin.identity[0],
            "setup_created_100ns": owner_pin.identity[1],
            "actor_pid": actor_pin.identity[0],
            "actor_created_100ns": actor_pin.identity[1],
            "actor_guard_sha256": expected_guard,
            "upgrade_setup_sha256": expected_setup,
            "prior_directory_file_id": prior_directory.st_ino,
            "replacement_directory_file_id": replacement_directory.st_ino,
            "restored_directory_file_id": restored_directory.st_ino,
            "replacement_directory_identity_changed": True,
            "phase": journal["phase"],
            "setup_exit_code": exit_code,
            "setup_terminated_by_test": interrupt,
            "failed_start_stage_observed": failure_seen if not interrupt else False,
            "recovery_seconds": round(max(0.001, recovery_seconds), 3),
            "actor_command_verified": True,
            "actor_no_console_windows": True,
            "setup_paused_before_commit": canonical_interruption,
            "accepted_write_before_setup_termination": canonical_interruption,
            "_accepted_write": accepted,
            **authority,
        }
    finally:
        if process.poll() is None:
            identities = _cohort_descendants(cohort, root_identity)
            for identity in reversed(identities):
                try:
                    pin = _ProcessPin(
                        cohort.native,
                        identity,
                        sid=current["sid"],
                        session=current["session"],
                        terminate=True,
                    )
                    try:
                        pin.terminate()
                        pin.wait(10)
                    finally:
                        pin.close()
                except ProcessLookupError:
                    pass
            process.wait(timeout=15)
        for pin in (owner_pin, actor_pin):
            if pin is not None and not transferred:
                pin.close()


def _qualify_native_rollback(record_testsuite_property, diagnostic):
    assert (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    )
    started = time.monotonic()
    desktop, runtime, browser_helpers, settings, service_test = (
        _helpers(name)
        for name in (
            "test_windows_desktop_app",
            "test_operator_product_runtime",
            "test_operator_beta_browser",
            "installed_settings_acceptance",
            "test_windows_service_recording",
        )
    )
    verifier = _verifier()
    setup, fault_setup, metadata_path = (
        Path(os.environ[name]).resolve(strict=True)
        for name in (
            "K5_DESKTOP_SETUP",
            "K5_DESKTOP_ROLLBACK_FAULT_SETUP",
            "K5_DESKTOP_ROLLBACK_FAULT_METADATA",
        )
    )
    metadata = json.loads(metadata_path.read_bytes())
    head, setup_hash, manifest_hash = (
        os.environ[name]
        for name in ("K5_DESKTOP_HEAD_SHA", "K5_DESKTOP_SETUP_SHA256", "K5_DESKTOP_MANIFEST_SHA256")
    )
    verifier.fixture_metadata(
        metadata, expected_head=head, installer_sha256=setup_hash, manifest_sha256=manifest_hash
    )
    assert _digest(setup) == setup_hash and _digest(fault_setup) == metadata["fixture_setup_sha256"]
    assert fault_setup.stat().st_size == metadata["fixture_setup_bytes"]
    installed, profile = desktop._machine_paths()
    assert not installed.exists() and not profile.exists()
    parent = Path(os.environ["LOCALAPPDATA"]) / ("K5 Rollback Proof-" + uuid4().hex)
    parent.mkdir(mode=0o700)
    api = desktop._Windows()
    cohort = desktop._Cohort(api)
    helpers = runtime._helpers()
    processes, camera, playwright, browser, context, app, service = (
        [],
        None,
        None,
        None,
        None,
        None,
        None,
    )
    receipt = {}
    diagnostic["stage"] = "canonical_install"
    removed = False
    try:
        desktop._install_gui(setup, installed, api, diagnostic=diagnostic)
        desktop._wait(
            lambda: not (installed.parent / "K5 Vision Upgrade State/pending.json").exists(),
            "Canonical transaction committed and cleaned",
            timeout=30,
        )
        app = desktop._start_app(installed, profile, 8000, cohort)
        service = cohort.service
        form = desktop._wait(lambda: api.form(app.pid), "Rollback account setup", process=app)
        desktop._wait(
            lambda: api.api.IsWindowEnabled(api.control(form, desktop._CREATE)),
            "Rollback account controls",
            process=app,
        )
        username, password = "rollback-fixture-admin", secrets.token_urlsafe(32)
        api.set_text(form, desktop._USERNAME, username)
        api.set_text(form, desktop._PASSWORD, password)
        api.set_text(form, desktop._CONFIRM, password)
        api.click(api.control(form, desktop._CREATE))
        client = runtime._Client(8000)
        desktop._wait(
            lambda: desktop._healthy(client, diagnostic), "Canonical backend ready", timeout=60
        )
        runtime._login(client, username, password)
        administrator_id = client.json("/api/v1/auth/me")["id"]
        reservations, ports = helpers._reserve_ports(1)
        for reservation in reservations:
            reservation.close()
        uri = f"rtsp://127.0.0.1:{ports[0]}/generated"
        camera = _helpers("onvif_camera_fixture").OnvifCameraFixture(
            host="127.0.0.1", stream_uri=uri
        )
        credentials = ("rollback-fixture-publisher", secrets.token_urlsafe(24))
        media, ffmpeg, ffprobe = (
            helpers._tool(name)
            for name in ("K5_MEDIAMTX_DONOR_EXE", "K5_DONOR_FFMPEG", "K5_DONOR_FFPROBE")
        )
        generated, _ = desktop._generate_fixture(
            parent,
            media,
            ffmpeg,
            ports[0],
            helpers,
            camera_credentials=(camera.username, camera.password),
            publisher_credentials=credentials,
        )
        processes.extend(generated)
        from playwright.sync_api import sync_playwright

        playwright = sync_playwright().start()
        browser = playwright.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(
            viewport={"width": 1440, "height": 900}, accept_downloads=True
        )
        page = context.new_page()
        page.set_default_timeout(25_000)
        page.goto(client.origin + "/operator/")
        page.locator("#username").fill(username)
        page.locator("#password").fill(password)
        with page.expect_response(
            lambda r: r.request.method == "POST" and r.url.endswith("/api/v1/auth/login")
        ) as login:
            page.locator("#sign-in-button").click()
        assert login.value.status == 200
        client.token = login.value.json()["session_token"]
        page.locator("#workspace").wait_for(state="visible")
        enrolled, _ = browser_helpers._onvif_enroll(
            page, name="Generated rollback camera", fixture=camera
        )
        camera_id = enrolled["device_id"]
        client.json(
            "/api/v1/operator/admin/users",
            method="POST",
            expected=201,
            data={
                "username": "rollback-selected-viewer",
                "display_name": "Retained selected-camera viewer",
                "role": "viewer",
                "enabled": False,
                "camera_access": {"mode": "selected", "camera_ids": [camera_id]},
            },
        )
        storage = client.json("/api/v1/operator/admin/storage")
        client.json(
            "/api/v1/operator/admin/storage",
            method="PATCH",
            data={"expected_revision": storage["revision"], "retention_seconds": 86400},
        )
        enrollment = client.json(
            "/api/v1/operator/security/mfa/enroll",
            method="POST",
            data={"current_password": password},
        )
        confirmed = client.json(
            "/api/v1/operator/security/mfa/confirm",
            method="POST",
            data={
                "enrollment_token": enrollment["enrollment_token"],
                "code": settings._totp(enrollment["secret"]),
            },
        )
        codes = confirmed["recovery_codes"]
        # MFA confirmation revokes the browser's original session. Authenticate
        # through the visible GUI and share that session with the API observer.
        signed_in = settings._mfa_login(
            page,
            client.origin,
            {"username": username, "password": password, "id": administrator_id},
            codes[0],
        )
        client.token = signed_in["session_token"]
        service_test._growth(service, desktop, profile, client, camera_id, minimum_seconds=8)
        helpers._stop_owned(generated[-1])
        closed = desktop._wait(
            lambda: desktop._closed_hashes(profile), "Closed rollback footage", timeout=20
        )
        history = client.json(f"/api/v1/operator/cameras/{camera_id}/history")["spans"]
        windows = [
            (
                datetime.fromisoformat(span["started_at"].replace("Z", "+00:00")).timestamp(),
                span["duration_seconds"],
            )
            for span in history
            if span["duration_seconds"] >= 4
        ]
        assert windows
        browser_helpers._open_camera_recordings(page, camera_id)
        browser_helpers._timeline_play(page, "red", device_id=camera_id)
        browser_helpers._download_recording(
            page, ffprobe, parent / "before rollback export.mp4", helpers, "red"
        )
        old_exports = {
            path: _digest(path)
            for path in (profile / "identity/exports").iterdir()
            if path.is_file()
        }
        assert old_exports and any(path.suffix == ".mp4" for path in old_exports)
        context.close()
        context = None
        browser.close()
        browser = None
        api.click(api.control(form, desktop._STOP))
        assert app.wait(timeout=15) == 0
        app = None
        publisher = desktop._publish_fixture(parent, ffmpeg, uri, helpers, credentials=credentials)
        processes.append(publisher)
        service_test._growth(service, desktop, profile, client, camera_id)
        before, before_scm, before_app = (
            _state(client, profile, service_test),
            _scm(service),
            _app_inventory(installed),
        )
        assert (
            before_app["launcher_sha256"] == metadata["canonical_launcher_sha256"]
            and before_app["manifest_sha256"] == manifest_hash
        )
        receipt.update(
            {
                "before_state": before,
                "before_scm": before_scm,
                **{"before_" + key: value for key, value in before_app.items()},
                "retained_recording_hashes": sorted(value.hex() for value in closed.values()),
                "retained_export_hashes": sorted(old_exports.values()),
            }
        )

        def accepted_pending_write():
            desktop._wait(
                lambda: desktop._healthy(client, diagnostic),
                "Healthy pending canonical service",
                timeout=45,
            )
            service_test._factor_login(client, username, password, codes[2])
            pending_before = _state(client, profile, service_test)
            assert all(
                pending_before[key] == before[key]
                for key in before
                if key != "uninstall_registry_hash"
            )
            created = client.json(
                "/api/v1/operator/admin/users",
                method="POST",
                expected=201,
                data={
                    "username": "accepted-during-upgrade-viewer",
                    "display_name": "Accepted before interrupted commit",
                    "role": "viewer",
                    "enabled": False,
                    "camera_access": {"mode": "selected", "camera_ids": [camera_id]},
                },
            )
            assert created["account"]["camera_access"] == {
                "mode": "selected",
                "camera_ids": [camera_id],
            }
            pending_after = _state(client, profile, service_test)
            assert pending_after["user_count"] == before["user_count"] + 1
            assert pending_after["users_hash"] != before["users_hash"]
            assert all(
                pending_after[key] == before[key]
                for key in before
                if key not in {"uninstall_registry_hash", "users_hash", "user_count"}
            )
            return {
                "new_user_id_sha256": _hash(created["account"]["id"]),
                "users_hash_before": before["users_hash"],
                "users_hash_accepted": pending_after["users_hash"],
                "user_count_before": before["user_count"],
                "user_count_accepted": pending_after["user_count"],
                "mfa_factor_consumed_while_pending": True,
            }

        for index, name in enumerate(("failure_recovery", "interruption_recovery"), 1):
            diagnostic["stage"] = name
            result = _bad_upgrade(
                setup if index == 2 else fault_setup,
                installed,
                api,
                cohort,
                metadata,
                interrupt=index == 2,
                canonical_interruption=index == 2,
                pending_write=accepted_pending_write if index == 2 else None,
            )
            accepted_write = result.pop("_accepted_write")
            expected_state = before
            if index == 2:
                assert accepted_write is not None
                receipt["accepted_write"] = accepted_write
                expected_state = before | {
                    "users_hash": accepted_write["users_hash_accepted"],
                    "user_count": accepted_write["user_count_accepted"],
                }
            else:
                assert accepted_write is None
            desktop._attach_installed_service(installed, cohort)
            service = cohort.service
            desktop._wait(
                lambda: desktop._healthy(client, diagnostic),
                "Automatically recovered backend",
                timeout=30,
            )
            service_test._factor_login(
                client, username, password, codes[3] if index == 2 else codes[1]
            )
            if index == 2:
                retained_session = client.token
                challenge = client.json(
                    "/api/v1/auth/login",
                    method="POST",
                    expected=202,
                    data={"username": username, "password": password},
                )
                rejected = client.json(
                    "/api/v1/auth/mfa",
                    method="POST",
                    expected=401,
                    data={"challenge_token": challenge["challenge_token"], "code": codes[2]},
                )
                assert "session_token" not in rejected
                client.token = retained_session
            result["consumed_mfa_factor_still_rejected"] = index == 2
            after = _state(client, profile, service_test)
            assert after == expected_state and _scm(service) == before_scm
            app_state = _app_inventory(installed)
            assert app_state == before_app
            assert desktop._hashes_preserved(closed)
            assert all(
                path.is_file() and _digest(path) == value for path, value in old_exports.items()
            )
            growth = service_test._growth(service, desktop, profile, client, camera_id)
            result.update(
                {
                    "backend_healthy": True,
                    "mfa_login_succeeded": True,
                    "recording_growth_observed": True,
                    "after_state": after,
                    "after_scm": _scm(service),
                    **app_state,
                    "recording_bytes_before": growth["recording_bytes_before"],
                    "recording_bytes_after": growth["recording_bytes_after"],
                }
            )
            receipt[name] = result
        diagnostic["stage"] = "retained_playback_export"
        browser = playwright.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(
            viewport={"width": 1440, "height": 900}, accept_downloads=True
        )
        page = context.new_page()
        page.set_default_timeout(25_000)
        settings._mfa_login(
            page,
            client.origin,
            {"username": username, "password": password, "id": administrator_id},
            codes[4],
        )
        browser_helpers._open_camera_recordings(page, camera_id)
        receipt["playback_decoded_frames"] = browser_helpers._timeline_play(
            page, "red", device_id=camera_id
        )
        selected = (
            datetime.fromisoformat(page.locator("#playback-start").input_value())
            .replace(tzinfo=UTC)
            .timestamp()
        )
        assert any(
            start <= selected and selected + 2 <= start + duration for start, duration in windows
        )
        exported = {}
        receipt["export_decoded_frames"] = browser_helpers._download_recording(
            page, ffprobe, parent / "after rollback export.mp4", helpers, "red", evidence=exported
        )
        receipt.update(export_bytes=exported["bytes"], export_sha256=exported["sha256"])
        context.close()
        context = None
        browser.close()
        browser = None
        code, _ = _helpers("test_windows_desktop_upgrade")._uninstall_through_clone_completion(
            installed / "unins000.exe"
        )
        assert code == 0
        desktop._wait(service.absent, "Rollback qualification service removed", timeout=10)
        cohort.service_stopped = True
        removed = True
    finally:
        for resource in (context, browser):
            if resource is not None:
                resource.close()
        if playwright is not None:
            playwright.stop()
        if service is not None and not removed and not service.absent():
            desktop._service_control(installed, "stop")
            desktop._wait(
                lambda: service.status()["state"] == 1,
                "Rollback cleanup service stopped",
                timeout=60,
            )
            cohort.service_stopped = True
        cohort.finish()
        for process in reversed(cohort.snapshot()):
            cohort.terminate_owned(process)
        for process in reversed(processes):
            helpers._stop_owned(process)
        if camera is not None:
            camera.close()
        desktop._remove_owned_temporary_tree(parent)
        # Existing bounded ownership facts belong in the private proof only.
        record_testsuite_property(
            "update_rollback_windows_ownership",
            json.dumps(cohort.ownership_diagnostic(), sort_keys=True),
        )
    assert removed and not cohort.failed and not cohort.console_seen
    receipt.update(
        {
            **dict.fromkeys(verifier.TRUE, True),
            **dict.fromkeys(verifier.FALSE, False),
            "schema_version": 1,
            "head_sha": head,
            "platform": platform.system(),
            "duration_seconds": round(time.monotonic() - started, 3),
            **{
                key: metadata[key]
                for key in (
                    "canonical_setup_sha256",
                    "canonical_payload_manifest_sha256",
                    "canonical_launcher_sha256",
                    "fixture_setup_sha256",
                    "fixture_payload_manifest_sha256",
                    "fixture_launcher_sha256",
                    "native_source_sha256",
                )
            },
            "fixture_metadata_sha256": _digest(metadata_path),
        }
    )
    verifier.validate(
        receipt,
        expected_head=head,
        installer_sha256=setup_hash,
        manifest_sha256=manifest_hash,
        fault_metadata=metadata,
        fault_metadata_sha256=_digest(metadata_path),
    )
    record_testsuite_property(
        "update_rollback_windows_receipt", json.dumps(receipt, sort_keys=True)
    )


def test_native_windows_failed_upgrade_and_interrupted_setup_recovery(record_testsuite_property):
    diagnostic = {"stage": "input_admission"}
    try:
        _qualify_native_rollback(record_testsuite_property, diagnostic)
    except BaseException as error:
        # Public finite failure facts only; never render assertion operands,
        # credentials, private paths, camera URIs or native exception messages.
        allowed = {
            "input_admission",
            "canonical_install",
            "failure_recovery",
            "interruption_recovery",
            "retained_playback_export",
        }
        note = {
            "stage": diagnostic["stage"] if diagnostic["stage"] in allowed else "other",
            "failure_type": _rollback_failure_kind(error),
            "source_frames": _rollback_failure_frames(error),
        }
        record_testsuite_property(
            "update_rollback_windows_failure", json.dumps(note, sort_keys=True)
        )
        pytest.fail(
            "Native Windows upgrade rollback qualification failed: "
            + json.dumps(note, sort_keys=True),
            pytrace=False,
        )
