"""Serialize shared snapshot evidence without changing process admission."""

from __future__ import annotations

import ast
import importlib.util
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def helper():
    path = Path(__file__).parents[1] / "integration/test_windows_update_rollback.py"
    spec = importlib.util.spec_from_file_location("rollback_cohort_observation", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ObservedLock:
    def __init__(self):
        self.native = threading.Lock()
        self.scan_attempted = threading.Event()

    def __enter__(self):
        if threading.current_thread().name == "snapshot-scan":
            self.scan_attempted.set()
        self.native.acquire()
        return self

    def __exit__(self, *_args):
        self.native.release()


@pytest.mark.parametrize("protected", [False, True])
def test_shared_edge_admission_is_protected_from_another_descendant_scan(helper, protected):
    """Force the real lock ordering; no scheduler delays or native process calls."""
    lock = ObservedLock()
    admission_ready, finish_admission = threading.Event(), threading.Event()
    scan_done, native_called = threading.Event(), threading.Event()
    service_child, parent, setup = (11, 111), (12, 112), (20, 120)
    facts, errors = {}, []
    native = SimpleNamespace(last_identity_edges={})

    def descendants(identity):
        assert identity == setup
        native.last_identity_edges = {setup: setup}
        native_called.set()
        return (setup,)

    native.descendants = descendants
    cohort = SimpleNamespace(lock=lock, native=native)

    def observe():
        try:
            with lock:
                native.last_identity_edges = {service_child: parent}
                admission_ready.set()
                assert finish_admission.wait(2)
                facts["admitted_parent"] = native.last_identity_edges.get(service_child)
        except BaseException as error:
            errors.append(error)

    def scan():
        try:
            if protected:
                facts["scan"] = helper._cohort_descendants(cohort, setup)
            else:
                facts["scan"] = native.descendants(setup)
        except BaseException as error:
            errors.append(error)
        finally:
            scan_done.set()

    observer = threading.Thread(target=observe, name="cohort-observer")
    scanner = threading.Thread(target=scan, name="snapshot-scan")
    observer.start()
    try:
        assert admission_ready.wait(2)
        scanner.start()
        if protected:
            assert lock.scan_attempted.wait(2)
            assert not native_called.is_set() and not scan_done.is_set()
        else:
            assert scan_done.wait(2) and native_called.is_set()
    finally:
        finish_admission.set()
        observer.join(2)
        if scanner.ident is not None:
            scanner.join(2)
    assert not observer.is_alive() and not scanner.is_alive() and not errors
    assert facts["scan"] == (setup,)
    assert facts["admitted_parent"] == (parent if protected else None)
    assert native_called.is_set()


@pytest.mark.parametrize("kind", [ProcessLookupError, PermissionError, RuntimeError, ValueError])
def test_snapshot_errors_propagate_and_release_the_original_lock(helper, kind):
    lock, error = threading.Lock(), kind("ownership proof unavailable")

    def descendants(_identity):
        assert lock.locked()
        raise error

    cohort = SimpleNamespace(lock=lock, native=SimpleNamespace(descendants=descendants))
    with pytest.raises(kind) as caught:
        helper._cohort_descendants(cohort, (20, 120))
    assert caught.value is error
    assert lock.acquire(blocking=False)
    lock.release()


def test_snapshot_preserves_the_exact_original_identity_and_result(helper):
    lock, identity, result, calls = threading.Lock(), (20, 120), (), []

    def descendants(value):
        assert lock.locked()
        calls.append(value)
        return result

    cohort = SimpleNamespace(lock=lock, native=SimpleNamespace(descendants=descendants))
    assert helper._cohort_descendants(cohort, identity) is result
    assert calls == [identity] and not lock.locked()


def source_function(helper, name):
    tree = ast.parse(Path(helper.__file__).read_text())
    return next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name
    )


def test_all_four_bad_upgrade_scans_use_the_shared_lock_and_no_scan_is_already_locked(helper):
    function = source_function(helper, "_bad_upgrade")
    calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)]
    wrapped = [node for node in calls if ast.unparse(node.func) == "_cohort_descendants"]
    assert len(wrapped) == 4
    assert all(ast.unparse(node.args[0]) == "cohort" for node in wrapped)
    assert [ast.unparse(node.args[1]) for node in wrapped].count("root_identity") == 3
    assert [ast.unparse(node.args[1]) for node in wrapped].count("actor_pin.identity") == 1
    assert not any(ast.unparse(node.func) == "cohort.native.descendants" for node in calls)
    for node in ast.walk(function):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            assert not any(ast.unparse(item.context_expr) == "cohort.lock" for item in node.items)


def test_private_ownership_property_is_after_finished_cleanup_before_unchanged_terminal_check(
    helper,
):
    function = source_function(helper, "_qualify_native_rollback")
    journey = next(node for node in function.body if isinstance(node, ast.Try))
    final = journey.finalbody
    assert ast.unparse(final[-1]) == (
        "record_testsuite_property('update_rollback_windows_ownership', "
        "json.dumps(cohort.ownership_diagnostic(), sort_keys=True))"
    )
    assert ast.unparse(final[-2]) == "desktop._remove_owned_temporary_tree(parent)"
    finish = next(
        index for index, node in enumerate(final) if ast.unparse(node) == "cohort.finish()"
    )
    assert finish < len(final) - 2
    terminal = function.body[function.body.index(journey) + 1]
    assert (
        ast.unparse(terminal)
        == "assert removed and (not cohort.failed) and (not cohort.console_seen)"
    )
    failure = source_function(
        helper, "test_native_windows_failed_upgrade_and_interrupted_setup_recovery"
    )
    assert "update_rollback_windows_ownership" not in ast.unparse(failure)


def test_private_ownership_serialization_preserves_native_uint64_without_using_public_failure(
    helper,
):
    function = source_function(helper, "_qualify_native_rollback")
    journey = next(node for node in function.body if isinstance(node, ast.Try))
    statement = ast.Module(body=[journey.finalbody[-1]], type_ignores=[])
    received = []
    witness = {
        "candidate_count": 1,
        "instances": [{"created_100ns": 2**64 - 59, "accepted": False}],
        "first_failure": {"phase": "observer_snapshot", "exception_type": "OwnershipFailure"},
    }
    cohort = SimpleNamespace(ownership_diagnostic=lambda: witness)
    exec(
        compile(statement, helper.__file__, "exec"),
        {
            "record_testsuite_property": lambda name, raw: received.append((name, raw)),
            "cohort": cohort,
            "json": json,
        },
    )
    assert len(received) == 1 and received[0][0] == "update_rollback_windows_ownership"
    assert json.loads(received[0][1]) == witness
