"""Private timings for the unchanged R6 GUI installer, never beta qualification."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import platform
import re
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path

PRODUCT_HEAD = "81a0624c7cadd367924cea2079f896ed9b083c00"
PRODUCER_RUN = 48909821434
HELPERS = {
    "test_windows_desktop_app": "d4d516fa50900c132bdd9c47726456c5c5ebf5848779aa513605eae203dad4d9",
    "test_windows_desktop_upgrade": (
        "6d8de5a2dabb1783ad6483ca9cfd5c828c714fc419544b4d22993fec91c32fa1"
    ),
    "windows_service_acceptance": (
        "2a1240ada1d63bb0454fa11e9f30e0591d3b1c9fd5f394857ecfc5174603764f"
    ),
    "windows_process_identity": "2197f975e473316f4e99e54dad3b7da70932852a378f0873766c21f0bbab4ede",
}
LOGS = ("first-install-private.log", "stopped-reinstall-private.log")
MAX_LOG = 8 * 1024**2
EXCEPTIONS = {
    "AssertionError",
    "RuntimeError",
    "ValueError",
    "TimeoutError",
    "TimeoutExpired",
    "Failed",
    "OSError",
    "PermissionError",
    "FileNotFoundError",
    "AccessDenied",
    "NoSuchProcess",
    "NativeProcessError",
}


def require(value):
    if not value:
        raise RuntimeError("Native installer profile refused")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def ordinary(path, *, directory=False):
    info = path.lstat()
    require(
        not stat.S_ISLNK(info.st_mode)
        and not getattr(info, "st_file_attributes", 0) & 0x400
        and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    )
    return info


def failure(error):
    frames = []
    trace = error.__traceback__
    allowed = {"profile_gui.py", *(name + ".py" for name in HELPERS)}
    while trace is not None:
        filename = Path(trace.tb_frame.f_code.co_filename).name
        function = trace.tb_frame.f_code.co_name
        if filename in allowed and re.fullmatch(r"[A-Za-z_]\w{0,63}", function):
            frames.append(
                {"file": filename, "function": function, "line": min(20000, trace.tb_lineno)}
            )
        trace = trace.tb_next
    name = type(error).__name__
    return {"exception_class": name if name in EXCEPTIONS else "Other", "frames": frames[-6:]}


def installer_diagnostic(value):
    result = {}
    for name in (
        "installer_action",
        "installer_failed_stage",
        "installer_guard_exit_code",
        "installer_guard_phase",
        "installer_guard_win32",
        "installer_install_posted",
        "installer_next_clicks",
        "installer_launch_unchecked",
        "installer_exit_code",
    ):
        item = value.get(name)
        if item is None or type(item) is bool or type(item) is int and -(2**31) <= item < 2**31:
            result[name] = item
        elif type(item) is str and re.fullmatch(r"[a-z_]{1,64}", item):
            result[name] = item
    return result


class SetupLogProxy:
    """Replace only this helper's subprocess binding, never the shared module."""

    def __init__(self, original, setup, installed, log):
        self.original, self.setup, self.log = original, setup, log
        self.command = [
            str(setup),
            "/SP-",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/DIR=" + str(installed),
            "/TASKS=desktopicon",
        ]
        self.calls = 0

    def __getattr__(self, name):
        return getattr(self.original, name)

    def Popen(self, arguments, *args, **kwargs):
        if isinstance(arguments, (list, tuple)) and arguments and arguments[0] == str(self.setup):
            require(type(arguments) is list and arguments == self.command and self.calls == 0)
            require(not self.log.exists() and not self.log.is_symlink())
            self.calls += 1
            return self.original.Popen([*arguments, "/LOG=" + str(self.log)], *args, **kwargs)
        return self.original.Popen(arguments, *args, **kwargs)


@contextmanager
def setup_log(desktop, setup, installed, log):
    ordinary(log.parent, directory=True)
    require(not log.exists() and not log.is_symlink())
    original = desktop.subprocess
    proxy = SetupLogProxy(original, setup, installed, log)
    desktop.subprocess = proxy
    try:
        yield proxy
        require(proxy.calls == 1)
    finally:
        desktop.subprocess = original


def load(product, name):
    path = product / "tests/integration" / (name + ".py")
    ordinary(path)
    require(sha(path) == HELPERS[name])
    spec = importlib.util.spec_from_file_location("k5_install_profile_" + name, path)
    require(spec is not None and spec.loader is not None)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def admit_package(path, setup):
    ordinary(path)
    require(0 < path.stat().st_size <= 4096)
    value = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(
        type(value) is dict
        and set(value)
        == {
            "schema_version",
            "qualification_status",
            "run_id",
            "run_attempt",
            "head_sha",
            "setup_sha256",
            "setup_bytes",
            "launcher_sha256",
            "payload_manifest_sha256",
        }
    )
    require(type(value["schema_version"]) is int and value["schema_version"] == 1)
    require(value["qualification_status"] == "unqualified" and value["head_sha"] == PRODUCT_HEAD)
    require(type(value["run_id"]) is int and value["run_id"] == PRODUCER_RUN)
    require(type(value["run_attempt"]) is int and value["run_attempt"] == 1)
    for name in ("setup_sha256", "launcher_sha256", "payload_manifest_sha256"):
        require(type(value[name]) is str and re.fullmatch(r"[a-f0-9]{64}", value[name]))
    info = ordinary(setup)
    require(type(value["setup_bytes"]) is int and 0 < value["setup_bytes"] < 350 * 1024**2)
    require(info.st_size == value["setup_bytes"] and sha(setup) == value["setup_sha256"])
    return value


def installed_identity(installed, package):
    for name, field in (
        ("K5Vision.exe", "launcher_sha256"),
        ("payload-manifest.json", "payload_manifest_sha256"),
    ):
        ordinary(installed / name)
        require(sha(installed / name) == package[field])


def run(options):
    require(os.name == "nt" and platform.machine().casefold() in {"amd64", "x86_64"})
    require(os.environ.get("GITHUB_ACTIONS") == "true")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    require(os.environ.get("GITHUB_REPOSITORY") == "mkurtgerald/K5-Vision")
    require(sys.flags.isolated and sys.dont_write_bytecode)
    product, setup, package_path = (
        path.resolve(strict=True) for path in (options.product, options.setup, options.package)
    )
    output = options.output.absolute()
    temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(output.is_relative_to(temporary) and output != temporary)
    require(not output.exists() and not output.is_symlink())
    ordinary(output.parent, directory=True)
    require(output.parent.resolve(strict=True).is_relative_to(temporary))
    output.mkdir()
    receipt = {
        "schema_version": 1,
        "diagnostic_only": True,
        "beta_qualified": False,
        "profile_scope": "pre_account_stopped_reinstall",
        "product_head": PRODUCT_HEAD,
        "producer_run_id": PRODUCER_RUN,
        "phases": [],
        "logs": {},
        "passed": False,
    }
    desktop = api = cohort = service = None
    installed = profile = package = None
    owns_site = False
    phase = "input_admission"
    try:
        package = admit_package(package_path, setup)
        receipt["setup_sha256"] = package["setup_sha256"]
        for name, checksum in HELPERS.items():
            require(sha(product / "tests/integration" / (name + ".py")) == checksum)
        sys.path.insert(0, str(product / "src"))
        desktop, upgrade, scm = (
            load(product, name)
            for name in (
                "test_windows_desktop_app",
                "test_windows_desktop_upgrade",
                "windows_service_acceptance",
            )
        )
        import k5vision

        require(
            Path(k5vision.__file__).resolve(strict=True).is_relative_to(product / "src/k5vision")
        )
        installed, profile = desktop._machine_paths()
        require(not installed.exists() and not installed.is_symlink())
        require(not profile.exists() and not profile.is_symlink())
        # absent() queries only SCM; its installed-path field is unused here.
        require(scm.InstalledService(installed.parent).absent())
        owns_site = True
        api = desktop._Windows()
        for index, name in enumerate(("first_install", "stopped_reinstall")):
            phase = name
            diagnostic, began, completed = {}, time.monotonic(), False
            try:
                with setup_log(desktop, setup, installed, output / LOGS[index]):
                    desktop._install_gui(setup, installed, api, diagnostic=diagnostic)
                logged = ordinary(output / LOGS[index])
                require(0 < logged.st_size <= MAX_LOG)
                installed_identity(installed, package)
                completed = True
            finally:
                elapsed = time.monotonic() - began
                require(math.isfinite(elapsed) and 0 <= elapsed < 600)
                receipt["phases"].append(
                    {
                        "name": name,
                        "passed": completed,
                        "elapsed_seconds": round(elapsed, 6),
                        "installer": installer_diagnostic(diagnostic),
                    }
                )
            phase = name + "_service"
            cohort = desktop._Cohort(api)
            desktop._attach_installed_service(installed, cohort)
            service = cohort.service
            desktop._service_control(installed, "stop")
            desktop._wait(
                lambda service=service: service.status()["state"] == 1, "Profile service stopped"
            )
            cohort.service_stopped = True
            desktop._wait_owned_cleanup(cohort, service_only=True)
            finished = cohort
            cohort = None
            finished.finish()
            require(not finished.failed and not finished.console_seen)
        receipt["passed"] = True
    except BaseException as error:
        receipt["failure"] = {"phase": phase, **failure(error)}
    finally:
        try:
            if cohort is not None:
                finished = cohort
                cohort = None
                finished.finish()
                require(not finished.failed and not finished.console_seen)
            if owns_site and installed is not None and installed.exists():
                # Execute cleanup only from the exact Setup's admitted installation.
                installed_identity(installed, package)
                if service is None:
                    service = desktop._helpers("windows_service_acceptance").InstalledService(
                        installed
                    )
                if not service.absent():
                    desktop._service_control(installed, "stop")
                    desktop._wait(lambda: service.status()["state"] == 1, "Profile cleanup stopped")
                uninstaller = installed / "unins000.exe"
                ordinary(uninstaller)
                code, _ = upgrade._uninstall_through_clone_completion(uninstaller)
                require(code == 0)
                desktop._wait(service.absent, "Profile service removed", timeout=10)
                desktop._wait(
                    lambda: not installed.exists(), "Profile application removed", timeout=10
                )
            receipt["owned_cleanup"] = owns_site and service is not None and service.absent()
            receipt["profile_preserved"] = profile is not None and profile.exists()
        except BaseException as error:
            receipt["cleanup_failure"] = failure(error)
            receipt["owned_cleanup"] = False
        for name in LOGS:
            path = output / name
            if path.exists():
                info = ordinary(path)
                require(info.st_size <= MAX_LOG)
                receipt["logs"][name] = {"bytes": info.st_size, "sha256": sha(path)}
        receipt["passed"] = receipt["passed"] and receipt.get("owned_cleanup") is True
        raw = json.dumps(receipt, sort_keys=True, allow_nan=False).encode("utf-8")
        require(len(raw) <= 16384)
        with (output / "summary.json").open("xb") as stream:
            stream.write(raw)
    return 0 if receipt["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("product", "setup", "package", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    try:
        return run(parser.parse_args())
    except BaseException as error:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "diagnostic_only": True,
                    "passed": False,
                    "failure": failure(error),
                },
                sort_keys=True,
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
