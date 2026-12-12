"""One strict accepted-local-reference witness inside the owned Windows guest.

The surrounding VM controller owns restoration and the reference server. This
helper exercises the installed native time backend as an already elevated test
administrator. It makes no graphical approval or absolute-accuracy claim.
"""

from __future__ import annotations

import ctypes
import hashlib
import importlib.machinery
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from uuid import UUID

SCOPE = "native-accepted-local-reference"
FIXTURE_ROOT = Path(r"C:\K5GuestWitness")
FIELDS = {
    "schema_version",
    "head_sha",
    "setup_sha256",
    "launcher_sha256",
    "payload_manifest_sha256",
    "guest_boot_id",
    "peer",
    "profile",
    "receipt",
    "nonce",
}


class Refused(RuntimeError):
    pass


def require(value, code):
    if not value:
        raise Refused(code)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ordinary(path, *, directory=False):
    value = path.lstat()
    require(
        not path.is_symlink() and not getattr(value, "st_file_attributes", 0) & 0x400,
        "path_refused",
    )
    require(path.is_dir() if directory else path.is_file() and value.st_nlink == 1, "path_refused")
    return value


def admit_system_query(path, directory):
    """Admit only the native System32 utility under immutable Windows code ACLs.

    Serviced Windows executables can have WinSxS hardlinks. Their shared file
    ACL protects every alias; the private payload single-link rule is not the
    right policy for that exact OS file. No caller-provided executable is used.
    """
    from k5vision.installed_code_security import _code_policy, _identity
    from k5vision.windows_identity_security import _native_security, check_windows_volume

    require(path.is_absolute() and path == directory / "w32tm.exe", "query_refused")
    check_windows_volume(str(path))
    native, checked = _native_security(), []
    for component in reversed((path, *path.parents)):
        before = component.lstat()
        require(
            not component.is_symlink() and not getattr(before, "st_file_attributes", 0) & 0x400,
            "query_refused",
        )
        require(
            component.is_file() and before.st_nlink >= 1
            if component == path
            else component.is_dir(),
            "query_refused",
        )
        _code_policy(
            native, PureWindowsPath(str(component)), within=component.is_relative_to(directory)
        )
        checked.append((component, _identity(before)))
    require(
        all(_identity(component.lstat()) == before for component, before in checked),
        "query_refused",
    )


def system_query_executable():
    buffer = ctypes.create_unicode_buffer(1024)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetSystemDirectoryW.restype = ctypes.c_uint32
    require(0 < kernel.GetSystemDirectoryW(buffer, len(buffer)) < len(buffer), "query_refused")
    directory = Path(buffer.value)
    path = directory / "w32tm.exe"
    admit_system_query(path, directory)
    return path


def admitted_configuration(config):
    require(type(config) is dict and set(config) == FIELDS, "config_refused")
    require(
        type(config["schema_version"]) is int and config["schema_version"] == 1, "config_refused"
    )
    for key, count in (
        ("head_sha", 40),
        ("setup_sha256", 64),
        ("launcher_sha256", 64),
        ("payload_manifest_sha256", 64),
        ("nonce", 32),
    ):
        require(
            type(config[key]) is str and re.fullmatch("[a-f0-9]{" + str(count) + "}", config[key]),
            "config_refused",
        )
    boot = UUID(config["guest_boot_id"])
    require(boot.int != 0 and str(boot) == config["guest_boot_id"], "config_refused")
    peer = ipaddress.ip_address(config["peer"])
    local = tuple(
        ipaddress.ip_network(value)
        for value in (
            "10.0.0.0/8",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
        )
    )
    require(
        peer.version == 4
        and not peer.is_loopback
        and not peer.is_multicast
        and not peer.is_unspecified
        and any(peer in network for network in local),
        "peer_refused",
    )
    require(str(peer) == config["peer"], "peer_refused")
    require(
        Path(config["profile"]) == FIXTURE_ROOT / "positive-clock-profile"
        and Path(config["receipt"]) == FIXTURE_ROOT / "positive-clock-receipt.json",
        "config_refused",
    )
    return config


def native_boot_id():
    class Guid(ctypes.Structure):
        _fields_ = [
            ("a", ctypes.c_uint32),
            ("b", ctypes.c_uint16),
            ("c", ctypes.c_uint16),
            ("d", ctypes.c_ubyte * 8),
        ]

    class Boot(ctypes.Structure):
        _fields_ = [("identifier", Guid), ("firmware", ctypes.c_uint32), ("flags", ctypes.c_uint64)]

    require(ctypes.sizeof(Guid) == 16 and ctypes.sizeof(Boot) == 32, "native_boot_refused")
    library = ctypes.WinDLL("ntdll", use_last_error=True)
    library.NtQuerySystemInformation.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(Boot),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    library.NtQuerySystemInformation.restype = ctypes.c_long
    value, returned = Boot(), ctypes.c_uint32()
    require(
        library.NtQuerySystemInformation(
            90, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(returned)
        )
        == 0,
        "native_boot_refused",
    )
    identifier = UUID(bytes_le=bytes(value.identifier))
    require(identifier.int != 0, "native_boot_refused")
    return str(identifier)


def installed_subject(config):
    require(
        os.name == "nt"
        and sys.flags.isolated
        and sys.dont_write_bytecode
        and sys.maxsize > 2**32
        and sys.version_info[:3] == (3, 12, 10),
        "scope_refused",
    )
    require(ctypes.WinDLL("shell32").IsUserAnAdmin() != 0, "scope_refused")
    installed = Path(sys.executable).resolve(strict=True).parents[1]
    require(
        installed == (Path(os.environ["ProgramFiles"]) / "K5 Vision").resolve(strict=True)
        and Path(sys.prefix).resolve(strict=True) == installed / "runtime"
        and Path(sys.executable).resolve(strict=True) == installed / "runtime/python.exe",
        "subject_refused",
    )
    ordinary(installed, directory=True)
    manifest = installed / "payload-manifest.json"
    ordinary(manifest)
    require(sha(manifest) == config["payload_manifest_sha256"], "subject_refused")
    data = json.loads(manifest.read_bytes())
    require(
        data["head_sha"] == config["head_sha"]
        and data["schema_version"] == 1
        and type(data["files"]) is list
        and 0 < len(data["files"]) <= 20000,
        "subject_refused",
    )
    seen = set()
    for row in data["files"]:
        relative = Path(row["path"])
        require(
            not relative.is_absolute() and ".." not in relative.parts and row["path"] not in seen,
            "subject_refused",
        )
        seen.add(row["path"])
        path = installed / relative
        require(path.resolve(strict=True).is_relative_to(installed), "subject_refused")
        info = ordinary(path)
        require(info.st_size == row["bytes"] and sha(path) == row["sha256"], "subject_refused")
    executable = installed / "K5Vision.exe"
    setup = FIXTURE_ROOT / "K5VisionSetup.exe"
    ordinary(executable)
    ordinary(setup)
    require(
        sha(executable) == config["launcher_sha256"] and sha(setup) == config["setup_sha256"],
        "subject_refused",
    )
    require(native_boot_id() == config["guest_boot_id"], "native_boot_refused")
    return installed, executable


def decode_query(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 16384, "query_refused")
    if raw.startswith(b"\xff\xfe") or raw[1:2] == b"\0":
        return (
            raw.decode("utf-16").strip()
            if raw.startswith(b"\xff\xfe")
            else raw.decode("utf-16-le").strip()
        )
    return raw.decode("utf-8-sig", errors="replace").strip()


def parse_status(text, source, peer, *, requested_at, observed_at, local_timezone=None):
    require(type(text) is str and type(source) is str and len(text) <= 16384, "query_refused")
    require(
        source.strip().split(",", 1)[0] == peer and "\n" not in source.strip(), "source_refused"
    )
    values = {}
    wanted = {"Leap Indicator", "Stratum", "Last Successful Sync Time", "Source", "Last Sync Error"}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        key = key.strip()
        if separator and key in wanted:
            require(key not in values, "query_refused")
            values[key] = value.strip()
    require(wanted - {"Last Sync Error"} <= set(values), "query_refused")
    require(values["Source"].split(",", 1)[0] == peer, "source_refused")

    def integer(name):
        match = re.match(r"^([0-9]+)(?:\s|\(|$)", values[name])
        require(match is not None, "query_refused")
        return int(match[1])

    require(integer("Leap Indicator") == 0 and 1 <= integer("Stratum") <= 15, "source_refused")
    require("Last Sync Error" not in values or integer("Last Sync Error") == 0, "source_refused")
    last = None
    for pattern in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
        try:
            last = datetime.strptime(values["Last Successful Sync Time"], pattern)
        except ValueError:
            continue
        break
    require(last is not None, "query_refused")
    last = last.replace(tzinfo=local_timezone).astimezone(UTC)
    require(
        last <= observed_at and requested_at.tzinfo is not None and observed_at.tzinfo is not None,
        "query_refused",
    )
    return {
        "last_successful_sync_utc": last.isoformat(),
        "last_successful_sync_fresh": last > requested_at,
        "private_source_verified": True,
        "leap_indicator": 0,
        "stratum": integer("Stratum"),
    }


def verify_reference(value):
    require(
        type(value) is dict
        and value.get("status") == "measured"
        and value.get("authenticated") is False
        and value.get("sync_verified") is True,
        "reference_refused",
    )
    offset, uncertainty = value.get("offset_seconds"), value.get("uncertainty_seconds")
    require(
        type(offset) in (int, float)
        and type(uncertainty) in (int, float)
        and math.isfinite(offset)
        and math.isfinite(uncertainty)
        and uncertainty >= 0
        and abs(offset) + uncertainty <= 1.0,
        "reference_refused",
    )
    return {
        "reference_measured": True,
        "offset_seconds": offset,
        "uncertainty_seconds": uncertainty,
        "absolute_accuracy_certified": False,
    }


def query(executable, arguments):
    from k5vision.operator_native_process import _WindowsJob

    process, job = None, _WindowsJob()
    try:
        process = subprocess.Popen(
            [str(executable), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
            close_fds=True,
        )
        job.assign(process)
        output, _ = process.communicate(timeout=10)
        require(process.returncode == 0, "query_refused")
        return decode_query(output)
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        job.close()


def _module_origin(name, module, root):
    """Keep namespace search locations inside their exact installed directories."""
    path = getattr(module, "__file__", None)
    if path is not None:
        require(Path(path).resolve(strict=True).is_relative_to(root), "subject_refused")
        return
    spec = getattr(module, "__spec__", None)
    locations = getattr(module, "__path__", None)
    require(
        re.fullmatch("k5vision(?:\\.[A-Za-z_]\\w*)+", name) is not None
        and isinstance(spec, importlib.machinery.ModuleSpec)
        and (spec.name == name)
        and (spec.origin is None)
        and (not spec.has_location)
        and isinstance(spec.loader, importlib.machinery.NamespaceLoader)
        and (getattr(module, "__loader__", None) is spec.loader)
        and (getattr(module, "__package__", None) == name)
        and (locations is spec.submodule_search_locations)
        and (locations is not None),
        "subject_refused",
    )
    paths = list(locations)
    require(0 < len(paths) <= 64, "subject_refused")
    expected = root.joinpath(*name.split(".")[1:])
    for value in paths:
        require(type(value) is str and Path(value).is_absolute(), "subject_refused")
        location = Path(value)
        info = location.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and (not stat.S_ISLNK(info.st_mode))
            and (not getattr(info, "st_file_attributes", 0) & 1024)
            and location.resolve(strict=True).is_relative_to(root)
            and (location.resolve(strict=True) == expected),
            "subject_refused",
        )


def execute(config):
    installed, executable = installed_subject(config)
    from k5vision.operator_native_process import OwnedNativeProcess
    from k5vision.operator_product_service import _private_directory
    from k5vision.operator_time_admin import WindowsTimeAdministrator, measure_reference
    from k5vision.operator_time_probe import local_reference_server

    require(local_reference_server(config["peer"]) == config["peer"], "peer_refused")
    for name, module in tuple(sys.modules.items()):
        if name == "k5vision" or name.startswith("k5vision."):
            _module_origin(name, module, installed / "runtime/Lib/site-packages/k5vision")
    profile = Path(config["profile"])
    require(not profile.exists() and not profile.is_symlink(), "profile_refused")
    _private_directory(profile)

    def invoke(native_executable, request, response):
        process = OwnedNativeProcess(
            [str(native_executable), "--time-admin", str(request), str(response)], cwd=profile
        )
        try:
            deadline = time.monotonic() + 50
            while process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            require(process.poll() == 0, "native_helper_refused")
        finally:
            process.stop()

    administrator = WindowsTimeAdministrator(profile, executable=executable, invoke=invoke)
    try:
        configured = administrator.operate("configure", ntp_servers=[config["peer"]])
        host = configured["host"]
        require(
            configured["operation"]["action"] == "configure"
            and configured["operation"]["status"] in {"configured", "verified"}
            and host["mode"] == "manual"
            and host["ntp_servers"] == [config["peer"]]
            and host["service_running"] is True
            and configured["capabilities"]["resynchronize"] is True,
            "configure_refused",
        )
        w32tm = system_query_executable()
        requested = datetime.now(UTC)
        observed = None
        for attempt in (1, 2):
            result = administrator.operate("resync")
            require(
                result["operation"]["action"] == "resync"
                and result["operation"]["status"] in {"completed", "verified"},
                "resync_refused",
            )
            source = query(w32tm, ["/query", "/source"])
            status = query(w32tm, ["/query", "/status", "/verbose"])
            observed = parse_status(
                status,
                source,
                config["peer"],
                requested_at=requested,
                observed_at=datetime.now(UTC),
            )
            if observed["last_successful_sync_fresh"]:
                break
            require(attempt == 1, "sync_stale")
            time.sleep(1.1)
        require(observed is not None and observed["last_successful_sync_fresh"], "sync_stale")
        reference = verify_reference(measure_reference(config["peer"]))
        require(native_boot_id() == config["guest_boot_id"], "native_boot_refused")
        return {
            "schema_version": 1,
            "scope": SCOPE,
            "scope_backend_os": True,
            **{
                key: config[key]
                for key in (
                    "head_sha",
                    "setup_sha256",
                    "launcher_sha256",
                    "payload_manifest_sha256",
                    "nonce",
                )
            },
            "boot_id": config["guest_boot_id"],
            "actual_native_configure_completed": True,
            "actual_native_resync_completed": True,
            "resync_attempts": attempt,
            "peer": config["peer"],
            "first_resync_requested_utc": requested.isoformat(),
            "completed_utc": datetime.now(UTC).isoformat(),
            **observed,
            **reference,
            "ui_elevation_exercised": False,
            "passed": True,
        }
    finally:
        administrator.close()


def main():
    phase = "configuration"
    try:
        require(len(sys.argv) == 2, "config_refused")
        config_path = Path(sys.argv[1])
        require(config_path == FIXTURE_ROOT / "positive-clock-config.json", "config_refused")
        require(ordinary(config_path).st_size <= 4096, "config_refused")
        config = admitted_configuration(json.loads(config_path.read_bytes()))
        phase = "native_time_backend"
        receipt = execute(config)
        path = Path(config["receipt"])
        require(not path.exists() and not path.is_symlink(), "receipt_refused")
        raw = json.dumps(receipt, sort_keys=True, allow_nan=False).encode("utf-8")
        require(len(raw) <= 4096, "receipt_refused")
        with path.open("xb") as stream:
            stream.write(raw)
        require(path.read_bytes() == raw, "receipt_refused")
        print(raw.decode("utf-8"))
        return 0
    except Exception as error:
        code = str(error) if type(error) is Refused else getattr(error, "code", "unavailable")
        allowed = {
            "config_refused",
            "scope_refused",
            "subject_refused",
            "native_boot_refused",
            "path_refused",
            "peer_refused",
            "query_refused",
            "source_refused",
            "sync_stale",
            "reference_refused",
            "profile_refused",
            "configure_refused",
            "resync_refused",
            "native_helper_refused",
            "receipt_refused",
            "time_operation_timeout",
            "time_ntp_unreachable",
            "time_operation_failed",
            "time_local_reference_required",
        }
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "scope": SCOPE,
                    "passed": False,
                    "phase": phase,
                    "code": code if code in allowed else "unavailable",
                    "absolute_accuracy_certified": False,
                    "ui_elevation_exercised": False,
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
