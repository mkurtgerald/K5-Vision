"""A separate real installed lane for all cross-process admission regressions.

The primary graphical journey retains its existing 360-second deadline. This
lane installs the same exact Setup and executes the 25 regressions in its sealed
embedded interpreter, including the helper's full before/after payload hashes.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import platform
import time
from pathlib import Path
from uuid import uuid4

import psutil
import pytest

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.getenv("K5_NATIVE_INTEGRATION_ADMISSION_ACCEPTANCE") != "1",
    reason="Installed integration admission requires the exact native Windows candidate",
)


def _helpers(name):
    spec = importlib.util.spec_from_file_location(
        "k5_admission_" + name, Path(__file__).with_name(name + ".py")
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def test_native_windows_installed_integration_admission(record_testsuite_property):
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    started = time.monotonic()
    desktop = _helpers("test_windows_desktop_app")
    upgrade = _helpers("test_windows_desktop_upgrade")
    admission = _helpers("installed_integration_admission")
    setup = Path(os.environ["K5_DESKTOP_SETUP"]).resolve(strict=True)
    assert _digest(setup) == os.environ["K5_DESKTOP_SETUP_SHA256"]
    installed, profile = desktop._machine_paths()
    assert not installed.exists() and not profile.exists(), "Disposable site is already occupied"
    parent = Path(os.environ["LOCALAPPDATA"]) / ("K5 Admission Proof-" + uuid4().hex)
    parent.mkdir(mode=0o700)
    api = desktop._Windows()
    cohort = desktop._Cohort(api)
    service = None
    result = None
    removed = False
    observed_processes = set()

    def observe_regressions(worker):
        try:
            root = psutil.Process(worker.pid)
            identity = (root.pid, cohort.native.birth(root.pid))
            assert identity[1] is not None
            # Serialize the native topology snapshot with the SCM observer.
            with cohort.lock:
                identities = [identity, *cohort.native.descendants(identity)]
            for current in identities:
                if current in observed_processes:
                    continue
                try:
                    admitted = cohort.add(
                        psutil.Process(current[0]), role="gui", expected_identity=current
                    )
                    if admitted is not None:
                        observed_processes.add(admitted)
                except psutil.NoSuchProcess:
                    pass
        except psutil.NoSuchProcess:
            assert worker.poll() is not None, "Live owned regression root became unreadable"

    try:
        desktop._install_gui(setup, installed, api)
        desktop._attach_installed_service(installed, cohort)
        service = cohort.service
        result = admission.qualify(installed, setup, parent, process_observer=observe_regressions)
        assert result["passed"] == 25 and result["failed"] == result["skipped"] == 0
        assert len(observed_processes) >= 2, "Installed regression descendants were not observed"
        code, _ = upgrade._uninstall_through_clone_completion(installed / "unins000.exe")
        assert code == 0
        desktop._wait(service.absent, "Admission service registration removed", timeout=10)
        cohort.service_stopped = True
        removed = True
    finally:
        if service is not None and not removed and not service.absent():
            desktop._service_control(installed, "stop")
            desktop._wait(lambda: service.status()["state"] == 1, "Admission cleanup stopped")
            cohort.service_stopped = True
            if (installed / "unins000.exe").is_file():
                code, _ = upgrade._uninstall_through_clone_completion(installed / "unins000.exe")
                assert code == 0 and service.absent()
        cohort.finish()
        for process in reversed(cohort.snapshot()):
            try:
                cohort.terminate_owned(process)
            except psutil.NoSuchProcess:
                pass
        desktop._remove_owned_temporary_tree(parent)
    assert result is not None and removed
    assert not cohort.console_seen and not cohort.failed
    duration = time.monotonic() - started
    assert duration < 300, "Separate installed-admission lane exceeded its own five-minute budget"
    record_testsuite_property(
        "integration_admission_windows_receipt",
        json.dumps(
            {
                "schema_version": 1,
                "head_sha": os.environ["K5_DESKTOP_HEAD_SHA"],
                "installer_sha256": _digest(setup),
                "platform": platform.system(),
                "duration_seconds": round(duration, 3),
                "actual_gui_installer": True,
                "actual_scm_service": True,
                "all_installed_process_regressions": result,
                "service_removed_on_uninstall": removed,
                "owned_cleanup": True,
                "no_console_windows": True,
                "regression_processes_observed": len(observed_processes),
            },
            sort_keys=True,
        ),
    )
