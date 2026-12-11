"""Run the exact process regressions in the GUI-installed embedded interpreter.

Test dependencies stay outside the installation. Only finite evidence is returned;
raw pytest output, temporary database paths and fixture credentials are discarded.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import time
from pathlib import Path

_TEST_HASHES = {
    "test_operator_integration_admission_processes.py": (
        "b1c9c17027c7b348cc52f2381301bea631ae0e33443607a76c8fd5a33249b7e9"
    ),
    "test_operator_pull_revocation_processes.py": (
        "1ca5741d6bd21a5c3e0716359fe2544a4143824b297c8a21b9c5841419693218"
    ),
}
_TEST_COUNTS = {
    "test_operator_integration_admission_processes.py": 17,
    "test_operator_pull_revocation_processes.py": 8,
}
_TOTAL_TESTS = sum(_TEST_COUNTS.values())
_SOURCE_SHA = "42f844f540b227d16cf9eec8f84ff5549a0fc80173a33c47716c9b247607e1ed"
_PHASES = {
    "bootstrap",
    "spawn_bootstrap_complete",
    "test_inventory",
    "manifest_before",
    "pytest",
    "pytest_complete",
    "imports_after",
    "manifest_after",
    "receipt",
    "completed",
}
_EXCEPTIONS = {
    "AssertionError",
    "RuntimeError",
    "ImportError",
    "ModuleNotFoundError",
    "OSError",
    "PermissionError",
    "FileNotFoundError",
    "TimeoutError",
    "ValueError",
    "TypeError",
    "KeyError",
    "EOFError",
    "SystemExit",
    "IdentityError",
    "OperatorIntegrationError",
    "NativeProcessError",
    "SyntaxError",
    "NameError",
    "AttributeError",
}
_MODULE_FAMILIES = set(sys.stdlib_module_names) | {
    "pytest",
    "_pytest",
    "py",
    "pluggy",
    "iniconfig",
    "packaging",
    "pygments",
    "httpx",
    "httpcore",
    "certifi",
    "colorama",
    "anyio",
    "sniffio",
    "exceptiongroup",
    "h11",
    "idna",
    "typing_extensions",
    "uvicorn",
    "k5vision",
    "fastapi",
    "starlette",
    "test_operator_integrations",
    *_TEST_HASHES,
}
_WITNESS = {"schema_version": 1, "phase": "bootstrap"}
_MAX_WITNESS = 16384


def _exception_name(error):
    name = type(error).__name__
    return name if name in _EXCEPTIONS else "other"


def _safe_node(node):
    parts = str(node).split("::")
    filename = Path(parts[0]).name
    if filename not in _TEST_HASHES or len(parts) != 2:
        return None
    if re.fullmatch(r"test_[a-z_]+(?:\[[A-Za-z0-9_-]{1,100}\])?", parts[1]) is None:
        return None
    return filename + "::" + parts[1]


def _note(config, phase, *, results=None, error=None):
    """Write only finite per-process facts; never exception messages or output."""
    if "diagnostics" not in config:
        return
    _require(phase in _PHASES)
    _WITNESS["phase"] = phase
    if results is not None:
        _WITNESS["collected"] = min(26, len(results.collected))
        _WITNESS["passed"] = min(26, len(results.calls))
        _WITNESS["bad"] = bool(results.bad)
        _WITNESS["failed_reports"] = results.failed_reports[:25]
    if error is not None:
        _WITNESS["exception_class"] = _exception_name(error)
        family = getattr(error, "name", "")
        if (
            isinstance(error, ImportError)
            and type(family) is str
            and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", family)
            and len(family) <= 128
        ):
            _WITNESS["module"] = family
        family = family.split(".", 1)[0] if type(family) is str else ""
        _WITNESS["module_family"] = family if family in _MODULE_FAMILIES else "other"
        frames = []
        trace = error.__traceback__
        allowed = {
            Path(__file__).name,
            "operator_integrations.py",
            "operator_events.py",
            "identity_state.py",
            "test_operator_integrations.py",
            *_TEST_HASHES,
        }
        while trace is not None:
            name = Path(trace.tb_frame.f_code.co_filename).name
            if name in allowed:
                frames.append({"file": name, "line": min(20000, trace.tb_lineno)})
            trace = trace.tb_next
        _WITNESS["source_frames"] = frames[-6:]
    encoded = json.dumps(_WITNESS, sort_keys=True).encode("utf-8")
    _require(len(encoded) <= _MAX_WITNESS)
    directory = Path(config["diagnostics"])
    path = directory / ("worker-" + str(os.getpid()) + ".json")
    temporary = path.with_suffix(".pending")
    with temporary.open("xb") as stream:
        stream.write(encoded)
    os.replace(temporary, path)


def _failure_witness(directory, worker):
    """Admit a bounded child witness before its owned directory is removed."""
    result = {
        "worker_exit_code": worker.poll() if worker is not None else None,
        "workers": [],
    }
    paths = sorted(directory.glob("worker-*.json"))
    _require(len(paths) <= 64)
    for path in paths:
        _require(path.is_file() and not path.is_symlink() and path.stat().st_size <= _MAX_WITNESS)
        value = json.loads(path.read_bytes())
        _require(type(value) is dict and value.get("schema_version") == 1)
        _require(value.get("phase") in _PHASES)
        _require(
            set(value)
            <= {
                "schema_version",
                "phase",
                "collected",
                "passed",
                "bad",
                "failed_reports",
                "exception_class",
                "module_family",
                "module",
                "source_frames",
            }
        )
        if "module" in value:
            _require(type(value["module"]) is str and len(value["module"]) <= 128)
            _require(re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", value["module"]) is not None)
        for name in ("collected", "passed"):
            _require(name not in value or type(value[name]) is int and 0 <= value[name] <= 26)
        _require("bad" not in value or type(value["bad"]) is bool)
        _require(value.get("exception_class", "other") in _EXCEPTIONS | {"other"})
        _require(value.get("module_family", "other") in _MODULE_FAMILIES | {"other"})
        reports = value.get("failed_reports", [])
        _require(type(reports) is list and len(reports) <= 25)
        for report in reports:
            _require(set(report) == {"node", "when", "outcome", "exception_class"})
            _require(_safe_node(report["node"]) == report["node"])
            _require(report["when"] in {"setup", "call", "teardown"})
            _require(report["outcome"] in {"failed", "skipped"})
            _require(report["exception_class"] in _EXCEPTIONS | {"other"})
        frames = value.get("source_frames", [])
        _require(type(frames) is list and len(frames) <= 6)
        for frame in frames:
            _require(set(frame) == {"file", "line"})
            _require(
                frame["file"]
                in {
                    Path(__file__).name,
                    "operator_integrations.py",
                    "operator_events.py",
                    "identity_state.py",
                    "test_operator_integrations.py",
                    *_TEST_HASHES,
                }
            )
            _require(type(frame["line"]) is int and 0 < frame["line"] <= 20000)
        result["workers"].append(value)
    _require(len(json.dumps(result)) <= 65536)
    return result


def _sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _require(value):
    if not value:
        raise RuntimeError("Installed integration qualification refused")


def _manifest(installed, expected_manifest, expected_head):
    path = installed / "payload-manifest.json"
    _require(_sha(path) == expected_manifest)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    _require(manifest["head_sha"] == expected_head and manifest["schema_version"] == 1)
    entries = manifest["files"]
    _require(type(entries) is list and 0 < len(entries) <= 20000)
    for entry in entries:
        target = (installed / entry["path"]).resolve(strict=True)
        _require(target.is_relative_to(installed))
        _require(target.stat().st_size == entry["bytes"] and _sha(target) == entry["sha256"])
    source = installed / "runtime/Lib/site-packages/k5vision/operator_integrations.py"
    _require(_sha(source) == _SOURCE_SHA)


def _module_origin(name, module, root):
    path = getattr(module, "__file__", None)
    if path is not None:
        _require(Path(path).resolve(strict=True).is_relative_to(root))
        return
    # Real namespace packages (including k5vision.media) have no source file.
    # Every search location must still identify its ordinary installed directory.
    spec = getattr(module, "__spec__", None)
    locations = getattr(module, "__path__", None)
    _require(
        re.fullmatch(r"k5vision(?:\.[A-Za-z_]\w*)+", name) is not None
        and isinstance(spec, importlib.machinery.ModuleSpec)
        and spec.name == name
        and spec.origin is None
        and not spec.has_location
        and isinstance(spec.loader, importlib.machinery.NamespaceLoader)
        and getattr(module, "__loader__", None) is spec.loader
        and getattr(module, "__package__", None) == name
        and locations is spec.submodule_search_locations
        and locations is not None
    )
    paths = list(locations)
    _require(0 < len(paths) <= 64)
    expected = root.joinpath(*name.split(".")[1:])
    for value in paths:
        _require(type(value) is str and Path(value).is_absolute())
        location = Path(value)
        info = location.lstat()
        _require(
            stat.S_ISDIR(info.st_mode)
            and not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & 0x400
            and location.resolve(strict=True).is_relative_to(root)
            and location.resolve(strict=True) == expected
        )


def _imports(installed):
    root = installed / "runtime/Lib/site-packages/k5vision"
    for name in (
        "k5vision.operator_integrations",
        "k5vision.operator_events",
        "k5vision.identity_state",
    ):
        importlib.import_module(name)
    for name, module in tuple(sys.modules.items()):
        if name == "k5vision" or name.startswith("k5vision."):
            _module_origin(name, module, root)
    _require(_sha(root / "operator_integrations.py") == _SOURCE_SHA)


class _Results:
    def __init__(self, config=None):
        self.config = {} if config is None else config
        self.collected = []
        self.calls = []
        self.bad = False
        self.failed_reports = []

    def pytest_collection_finish(self, session):
        self.collected = [item.nodeid for item in session.items]
        _note(self.config, "pytest", results=self)

    def pytest_runtest_logreport(self, report):
        if report.failed or report.skipped:
            self.bad = True
            node = _safe_node(getattr(report, "nodeid", ""))
            if node is not None and report.when in {"setup", "call", "teardown"}:
                crash = getattr(getattr(report, "longrepr", None), "reprcrash", None)
                text = getattr(crash, "message", "")
                candidate = text.split(":", 1)[0] if type(text) is str else ""
                self.failed_reports.append(
                    {
                        "node": node,
                        "when": report.when,
                        "outcome": "failed" if report.failed else "skipped",
                        "exception_class": candidate if candidate in _EXCEPTIONS else "other",
                    }
                )
        if report.when == "call" and report.passed:
            self.calls.append(report.nodeid)
        _note(self.config, "pytest", results=self)

    def accepted(self):
        return (
            not self.bad
            and len(self.collected) == len(set(self.collected)) == _TOTAL_TESTS
            and sorted(self.calls) == sorted(self.collected)
            and {
                name: sum(Path(node.split("::")[0]).name == name for node in self.collected)
                for name in _TEST_COUNTS
            }
            == _TEST_COUNTS
        )


def _stage_test_dependencies(destination):
    # Stage only pytest and the HTTP client used by the existing test fixtures. Never expose the
    # development site-packages directory or execute its .pth files.
    destination.mkdir()
    names = (
        "pytest",
        "_pytest",
        "py",
        "pluggy",
        "iniconfig",
        "packaging",
        "pygments",
        "httpx",
        "httpcore",
        "certifi",
    )
    if os.name == "nt":
        names += ("colorama",)
    for name in names:
        spec = importlib.util.find_spec(name)
        _require(spec is not None and spec.origin is not None)
        source = Path(spec.origin).resolve(strict=True)
        if spec.submodule_search_locations is not None:
            shutil.copytree(
                source.parent,
                destination / name,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        else:
            shutil.copyfile(source, destination / (name + ".py"))


def _bootstrap(config):
    installed = Path(config["installed"]).resolve(strict=True)
    _require(os.name == "nt" and sys.flags.isolated and sys.dont_write_bytecode)
    _require(Path(sys.executable).resolve(strict=True) == installed / "runtime/python.exe")
    _require(Path(sys.prefix).resolve(strict=True) == installed / "runtime")
    # Only the staged test dependency allowlist is externally available.
    # Installed product/dependency paths retain precedence in parent and spawn children.
    sys.path.append(config["test_dependencies"])
    sys.path.append(config["tests"])
    _imports(installed)
    return installed


def _test_paths(tests):
    for name, digest in _TEST_HASHES.items():
        _require(_sha(tests / name) == digest)
    return [str(tests / name) for name in _TEST_HASHES]


def _main(config, installed):
    import pytest

    tests = Path(config["tests"])
    _note(config, "test_inventory")
    test_paths = _test_paths(tests)
    _note(config, "manifest_before")
    _manifest(installed, config["manifest_sha256"], config["head_sha"])
    results = _Results(config)
    _note(config, "pytest", results=results)
    code = pytest.main(
        [
            *test_paths,
            "-c",
            str(tests / "pytest.ini"),
            "--confcutdir",
            str(tests),
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "--basetemp",
            str(tests / "state"),
            "-q",
            "--tb=no",
        ],
        plugins=[results],
    )
    _note(config, "pytest_complete", results=results)
    _require(code == 0 and results.accepted())
    _note(config, "imports_after")
    _imports(installed)
    _note(config, "manifest_after")
    _manifest(installed, config["manifest_sha256"], config["head_sha"])
    _note(config, "receipt")
    receipt = {
        "head_sha": config["head_sha"],
        "manifest_sha256": config["manifest_sha256"],
        "installer_sha256": config["installer_sha256"],
        "source_sha256": _SOURCE_SHA,
        "tests_sha256": _TEST_HASHES,
        "installed_imports": True,
        "spawned_installed_interpreter": True,
        "passed": _TOTAL_TESTS,
        "failed": 0,
        "skipped": 0,
    }
    Path(config["receipt"]).write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    _note(config, "completed", results=results)


def _await_owned_regressions(worker, process_observer):
    _require(process_observer is None or callable(process_observer))
    deadline = time.monotonic() + 120
    while worker.poll() is None and time.monotonic() < deadline:
        if process_observer is not None:
            process_observer(worker)
        time.sleep(0.05)
    _require(worker.poll() == 0)


def qualify(installed, setup, parent, *, process_observer=None):
    """Called after actual GUI installation, inside the existing test cleanup boundary."""
    from k5vision.operator_native_process import OwnedNativeProcess

    _require(os.name == "nt" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    _require(
        os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_OS") == "Windows"
    )
    head = os.environ.get("K5_DESKTOP_HEAD_SHA", "")
    _require(re.fullmatch(r"[0-9a-f]{40}", head) is not None)
    manifest_hash = _sha(Path(os.environ["K5_DESKTOP_PAYLOAD"]) / "payload-manifest.json")
    _manifest(installed, manifest_hash, head)
    test_root = parent / "integration-admission-proof"
    test_root.mkdir(mode=0o700)
    diagnostics = test_root / "diagnostics"
    diagnostics.mkdir(mode=0o700)
    worker = None
    try:
        source_tests = Path(__file__).resolve().parents[1] / "unit"
        _test_paths(source_tests)
        for name in (*_TEST_HASHES, "test_operator_integrations.py"):
            shutil.copyfile(source_tests / name, test_root / name)
        (test_root / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
        dependencies = test_root / "test-dependencies"
        _stage_test_dependencies(dependencies)
        receipt_path = test_root / "receipt.json"
        config = {
            "installed": str(installed.resolve(strict=True)),
            "tests": str(test_root.resolve(strict=True)),
            "test_dependencies": str(dependencies),
            "manifest_sha256": manifest_hash,
            "head_sha": head,
            "installer_sha256": _sha(setup),
            "receipt": str(receipt_path),
            "diagnostics": str(diagnostics),
        }
        config_path = test_root / "config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        # The existing owner puts a gated relay and every spawned descendant in
        # a kill-on-close Windows Job Object before allowing execution.
        worker = OwnedNativeProcess(
            [
                str(installed / "runtime/python.exe"),
                "-I",
                "-B",
                str(Path(__file__).resolve()),
                str(config_path),
            ],
            cwd=test_root,
        )
        _await_owned_regressions(worker, process_observer)
        _require(receipt_path.is_file() and receipt_path.stat().st_size < 4096)
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        _require(receipt["passed"] == _TOTAL_TESTS and receipt["failed"] == receipt["skipped"] == 0)
        _require(receipt["head_sha"] == head and receipt["manifest_sha256"] == manifest_hash)
    except Exception as error:
        witness = _failure_witness(diagnostics, worker)
        witness["parent_exception_class"] = _exception_name(error)
        raise RuntimeError(
            "Installed integration qualification refused: " + json.dumps(witness, sort_keys=True)
        ) from None
    finally:
        if worker is not None:
            worker.stop()
        shutil.rmtree(test_root)
    _require(not test_root.exists())
    return receipt | {"owned_cleanup": True}


# multiprocessing runs this top-level bootstrap as __mp_main__ before importing
# the unchanged regression worker. Every spawned worker must admit installed paths.
if __name__ in {"__main__", "__mp_main__"}:
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    _config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    try:
        _note(_config, "bootstrap")
        _installed = _bootstrap(_config)
        if __name__ == "__main__":
            _main(_config, _installed)
        else:
            _note(_config, "spawn_bootstrap_complete")
    except BaseException as _error:
        _note(_config, _WITNESS["phase"], error=_error)
        raise
