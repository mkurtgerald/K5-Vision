"""Portable refusal tests for the installed-only Windows regression controller."""

import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def _module():
    path = Path(__file__).parents[1] / "integration/installed_integration_admission.py"
    spec = importlib.util.spec_from_file_location("installed_admission_review", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fixture(tmp_path):
    module = _module()
    installed = tmp_path / "installed"
    source = installed / "runtime/Lib/site-packages/k5vision/operator_integrations.py"
    source.parent.mkdir(parents=True)
    source.write_bytes(
        (Path(__file__).parents[2] / "src/k5vision/operator_integrations.py").read_bytes()
    )
    manifest = installed / "payload-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "head_sha": "a" * 40,
                "files": [
                    {
                        "path": source.relative_to(installed).as_posix(),
                        "bytes": source.stat().st_size,
                        "sha256": module._sha(source),
                    }
                ],
            }
        )
    )
    return module, installed, source, manifest


def test_manifest_requires_exact_installed_bytes_and_source_identity(tmp_path):
    module, installed, source, manifest = _fixture(tmp_path)
    digest = module._sha(manifest)
    module._manifest(installed, digest, "a" * 40)
    original = source.read_bytes()
    source.write_bytes(original + b"\n")
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._manifest(installed, digest, "a" * 40)
    source.write_bytes(original)
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._manifest(installed, digest, "b" * 40)
    manifest.write_text(manifest.read_text() + " ")
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._manifest(installed, digest, "a" * 40)


def test_manifest_refuses_escaped_installed_file_even_with_valid_digest(tmp_path):
    module, installed, _, manifest = _fixture(tmp_path)
    outside = tmp_path / "outside"
    outside.write_bytes(b"synthetic")
    value = json.loads(manifest.read_text())
    value["files"].append({"path": "../outside", "bytes": 9, "sha256": module._sha(outside)})
    manifest.write_text(json.dumps(value))
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._manifest(installed, module._sha(manifest), "a" * 40)


def _nodes(original=17, pull=8):
    return [
        f"test_operator_integration_admission_processes.py::case{i}" for i in range(original)
    ] + [f"test_operator_pull_revocation_processes.py::case{i}" for i in range(pull)]


@pytest.mark.parametrize(
    "original,pull", [(0, 0), (17, 0), (17, 7), (17, 8), (17, 9), (25, 0), (16, 9)]
)
def test_only_complete_original_and_pull_suites_are_accepted(original, pull):
    results = _module()._Results()
    results.collected = _nodes(original, pull)
    results.calls = list(results.collected)
    assert results.accepted() is ((original, pull) == (17, 8))
    if results.accepted():
        results.calls[-1] = results.calls[0]
        assert not results.accepted()


@pytest.mark.parametrize(
    "when,failed,skipped",
    [("setup", True, False), ("call", False, True), ("teardown", True, False)],
)
def test_fixture_failure_skip_or_teardown_failure_cannot_pass(when, failed, skipped):
    results = _module()._Results()
    results.collected = _nodes()
    results.calls = list(results.collected)
    results.pytest_runtest_logreport(
        SimpleNamespace(when=when, failed=failed, skipped=skipped, passed=False)
    )
    assert not results.accepted()


def test_current_source_checkout_is_not_an_installed_import(tmp_path):
    with pytest.raises(RuntimeError, match="qualification refused"):
        _module()._imports(tmp_path)


def _namespace(root):
    path = root / "media"
    path.mkdir(parents=True)
    spec = importlib.machinery.ModuleSpec("k5vision.media", loader=None, is_package=True)
    spec.submodule_search_locations.append(str(path))
    return importlib.util.module_from_spec(spec)


def test_real_namespace_package_is_admitted_only_beneath_its_installed_root(tmp_path):
    module = _module()
    root = tmp_path / "k5vision"
    namespace = _namespace(root)
    assert namespace.__file__ is None
    assert isinstance(namespace.__loader__, importlib.machinery.NamespaceLoader)
    module._module_origin("k5vision.media", namespace, root)


@pytest.mark.parametrize(
    "change",
    [
        "empty",
        "outside",
        "missing",
        "wrong_directory",
        "relative",
        "symlink",
        "loader",
        "spec_name",
        "origin",
        "has_location",
        "package",
        "search_identity",
        "fileless_module",
        "root_namespace",
    ],
)
def test_namespace_admission_refuses_foreign_missing_or_unproven_origins(tmp_path, change):
    module = _module()
    root = tmp_path / "k5vision"
    namespace = _namespace(root)
    name = "k5vision.media"
    paths = namespace.__path__
    if change == "empty":
        paths.clear()
    elif change == "outside":
        outside = tmp_path / "outside"
        outside.mkdir()
        paths.append(str(outside))
    elif change == "missing":
        (root / "media").rmdir()
    elif change == "wrong_directory":
        other = root / "other"
        other.mkdir()
        paths[:] = [str(other)]
    elif change == "relative":
        paths[:] = ["media"]
    elif change == "symlink":
        (root / "media").rmdir()
        other = root / "other"
        other.mkdir()
        (root / "media").symlink_to(other, target_is_directory=True)
    elif change == "loader":
        namespace.__spec__.loader = object()
    elif change == "spec_name":
        namespace.__spec__.name = "k5vision.other"
    elif change == "origin":
        namespace.__spec__.origin = "unproven"
    elif change == "has_location":
        namespace.__spec__.has_location = True
    elif change == "package":
        namespace.__package__ = "k5vision.other"
    elif change == "search_identity":
        namespace.__path__ = list(paths)
    elif change == "fileless_module":
        namespace = SimpleNamespace(__file__=None)
    else:
        name = "k5vision"
    with pytest.raises((RuntimeError, FileNotFoundError)):
        module._module_origin(name, namespace, root)


def test_namespace_exception_preserves_file_module_origin_checks(tmp_path):
    module = _module()
    root = tmp_path / "k5vision"
    root.mkdir()
    inside = root / "present.py"
    inside.write_text("VALUE = 1\n")
    module._module_origin("k5vision.present", SimpleNamespace(__file__=str(inside)), root)
    outside = tmp_path / "foreign.py"
    outside.write_text("VALUE = 2\n")
    with pytest.raises(RuntimeError):
        module._module_origin("k5vision.present", SimpleNamespace(__file__=str(outside)), root)


def test_controller_selects_and_hash_binds_both_suites(tmp_path):
    module = _module()
    for name, digest in module._TEST_HASHES.items():
        data = Path(__file__).with_name(name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        (tmp_path / name).write_bytes(data)
    assert module._test_paths(tmp_path) == [str(tmp_path / name) for name in module._TEST_COUNTS]
    for name in module._TEST_HASHES:
        target = tmp_path / name
        original = target.read_bytes()
        target.write_bytes(original + b"\n")
        with pytest.raises(RuntimeError, match="qualification refused"):
            module._test_paths(tmp_path)
        target.write_bytes(original)


def test_external_dependencies_are_an_explicit_allowlist(tmp_path):
    module = _module()
    destination = tmp_path / "test-dependencies"
    module._stage_test_dependencies(destination)
    expected = {
        "pytest",
        "_pytest",
        "py.py",
        "pluggy",
        "iniconfig",
        "packaging",
        "pygments",
        "httpx",
        "httpcore",
        "certifi",
    }
    if module.os.name == "nt":
        expected.add("colorama")
    assert {path.name for path in destination.iterdir()} == expected
    assert not list(destination.glob("*.pth"))
    assert not (destination / "k5vision").exists()


def test_pytest_invocation_includes_both_hash_verified_suites(tmp_path, monkeypatch):
    module = _module()
    for name in module._TEST_HASHES:
        (tmp_path / name).write_bytes(Path(__file__).with_name(name).read_bytes())
    monkeypatch.setattr(module, "_manifest", lambda *args: None)
    observed = []

    class InvocationObserved(Exception):
        pass

    def observe(args, *, plugins):
        observed.extend(args)
        raise InvocationObserved

    monkeypatch.setattr(pytest, "main", observe)
    with pytest.raises(InvocationObserved):
        module._main({"tests": str(tmp_path), "manifest_sha256": "a", "head_sha": "b"}, tmp_path)
    assert observed[:2] == [str(tmp_path / name) for name in module._TEST_HASHES]


def test_installed_regression_observer_runs_during_the_existing_owned_process_bound(
    monkeypatch,
):
    module = _module()
    polls = iter([None, None, 0, 0])
    worker = SimpleNamespace(poll=lambda: next(polls))
    observed = []
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    module._await_owned_regressions(worker, observed.append)
    assert observed == [worker, worker]


def test_regression_observer_failure_cannot_be_accepted_as_success(monkeypatch):
    module = _module()
    worker = SimpleNamespace(poll=lambda: None)

    def unavailable(_worker):
        raise OSError("Owned native process observation unavailable")

    with pytest.raises(OSError, match="observation unavailable"):
        module._await_owned_regressions(worker, unavailable)


def test_process_observation_does_not_extend_the_original_120_second_bound(monkeypatch):
    module = _module()
    clock = iter([0, 0, 121])
    monkeypatch.setattr(module.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(module.time, "sleep", lambda _delay: None)
    worker = SimpleNamespace(poll=lambda: None)
    observed = []
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._await_owned_regressions(worker, observed.append)
    assert observed == [worker]


def test_finite_worker_witness_retains_phase_module_and_counts_without_private_text(
    tmp_path,
):
    module = _module()
    diagnostics = tmp_path / "diagnostics"
    diagnostics.mkdir()
    config = {"diagnostics": str(diagnostics)}
    results = module._Results(config)
    results.collected = _nodes()
    results.calls = list(results.collected[:4])
    results.bad = True
    try:
        raise ModuleNotFoundError("private-path synthetic-token", name="httpx._client")
    except ModuleNotFoundError as error:
        module._note(config, "pytest", results=results, error=error)
    observed = module._failure_witness(diagnostics, SimpleNamespace(poll=lambda: 1))
    assert observed["worker_exit_code"] == 1
    witness = observed["workers"][0]
    assert witness["phase"] == "pytest" and witness["exception_class"] == "ModuleNotFoundError"
    assert witness["module"] == "httpx._client" and witness["module_family"] == "httpx"
    assert witness["collected"] == 25 and witness["passed"] == 4 and witness["bad"] is True
    assert "private-path" not in json.dumps(observed) and "synthetic-token" not in json.dumps(
        observed
    )


def test_worker_reports_only_hash_bound_suite_node_and_fixed_status(tmp_path):
    module = _module()
    diagnostics = tmp_path / "diagnostics"
    diagnostics.mkdir()
    result = module._Results({"diagnostics": str(diagnostics)})
    node = (
        "test_operator_pull_revocation_processes.py::"
        "test_partial_batch_failure_rolls_back_attempts_and_leases"
    )
    result.pytest_runtest_logreport(
        SimpleNamespace(
            failed=True,
            skipped=False,
            passed=False,
            when="call",
            nodeid=node,
            longrepr=SimpleNamespace(
                reprcrash=SimpleNamespace(message="AssertionError: private-token")
            ),
        )
    )
    witness = module._failure_witness(diagnostics, SimpleNamespace(poll=lambda: 1))["workers"][0]
    assert witness["failed_reports"] == [
        {
            "node": node,
            "when": "call",
            "outcome": "failed",
            "exception_class": "AssertionError",
        }
    ]
    assert "private-token" not in json.dumps(witness)


@pytest.mark.parametrize(
    "change", [{"message": "private"}, {"module": "C:\\private"}, {"phase": "unknown"}]
)
def test_parent_rejects_unbounded_or_unapproved_child_data(tmp_path, change):
    module = _module()
    value = {"schema_version": 1, "phase": "bootstrap"} | change
    (tmp_path / "worker-1.json").write_text(json.dumps(value))
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._failure_witness(tmp_path, SimpleNamespace(poll=lambda: 1))


def test_parent_witness_refuses_oversized_and_aliased_files(tmp_path):
    module = _module()
    witness = tmp_path / "worker-1.json"
    witness.write_bytes(b"x" * (module._MAX_WITNESS + 1))
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._failure_witness(tmp_path, SimpleNamespace(poll=lambda: 1))
    witness.unlink()
    original = tmp_path / "private.json"
    original.write_text('{"schema_version":1,"phase":"bootstrap"}')
    witness.symlink_to(original)
    with pytest.raises(RuntimeError, match="qualification refused"):
        module._failure_witness(tmp_path, SimpleNamespace(poll=lambda: 1))


def test_unknown_and_private_node_ids_are_not_retained():
    module = _module()
    assert module._safe_node("C:/private/password.py::test_case") is None
    assert (
        module._safe_node("test_operator_pull_revocation_processes.py::test_case[secret token]")
        is None
    )
