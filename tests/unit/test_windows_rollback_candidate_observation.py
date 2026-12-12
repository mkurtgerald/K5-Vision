"""Unadmitted snapshot candidates grant no process authority or failure secrecy."""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def helper():
    path = Path(__file__).parents[1] / "integration/test_windows_update_rollback.py"
    spec = importlib.util.spec_from_file_location("rollback_observation", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def actual_scan(helper, psutil):
    """Exercise the actual production loop, without launching a GUI or a process."""
    tree = ast.parse(Path(helper.__file__).read_text())
    driver = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_bad_upgrade"
    )
    branch = next(
        n
        for n in ast.walk(driver)
        if isinstance(n, ast.If)
        and ast.unparse(n.test) == "canonical_interruption and accepted is None"
    )
    loop = next(n for n in branch.body if isinstance(n, ast.For))
    function = ast.parse(
        "def scan(identities, owner_pin, cohort, installed, current):\n"
        "    guard_identity = None\n    return guard_identity\n"
    ).body[0]
    function.body.insert(1, copy.deepcopy(loop))
    compiled = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    namespace = {"Path": Path, "psutil": psutil}
    exec(compile(compiled, helper.__file__, "exec"), namespace)
    return namespace["scan"]


@pytest.fixture
def candidates(helper, tmp_path):
    owner, stale, good = (10, 100), (20, 200), (30, 300)
    current = {"sid": "expected-owner", "session": 4}
    facts = {"parent_pid": owner[0], "image": str(tmp_path / "K5Vision.exe"), **current}
    values = {stale: ProcessLookupError("unadmitted snapshot identity changed"), good: facts}
    queries, commands = [], []

    def details(identity):
        queries.append(identity)
        value = values[identity]
        if isinstance(value, BaseException):
            raise value
        return value

    argv = [str(tmp_path / "K5Vision.exe"), "--installation-service-start"]

    def process(pid):
        commands.append(pid)
        return SimpleNamespace(cmdline=lambda: argv)

    scan = actual_scan(helper, SimpleNamespace(Process=process))
    return SimpleNamespace(
        scan=scan,
        owner=owner,
        stale=stale,
        good=good,
        values=values,
        facts=facts,
        queries=queries,
        commands=commands,
        argv=argv,
        args=(
            [owner, stale, good],
            SimpleNamespace(identity=owner),
            SimpleNamespace(native=SimpleNamespace(details=details)),
            tmp_path,
            current,
        ),
    )


def test_changed_unadmitted_identity_is_discarded_before_a_fresh_positive_guard(candidates):
    assert candidates.scan(*candidates.args) == candidates.good
    assert candidates.queries == [candidates.stale, candidates.good]
    assert candidates.commands == [candidates.good[0]]


def test_reused_pid_candidate_is_never_admitted_or_queried_for_command(candidates):
    candidates.values[candidates.stale] = ProcessLookupError("PID belongs to another creation")
    assert candidates.scan(*candidates.args) == candidates.good
    assert candidates.stale[0] not in candidates.commands


def test_no_readable_owned_candidate_never_creates_a_positive_guard(candidates):
    candidates.values[candidates.good] = ProcessLookupError("original candidate exited")
    assert candidates.scan(*candidates.args) is None
    assert not candidates.commands


@pytest.mark.parametrize("kind", [PermissionError, OSError, RuntimeError, ValueError])
def test_other_candidate_failures_remain_hard_failures(candidates, kind):
    error = kind("unavailable ownership facts must fail")
    candidates.values[candidates.stale] = error
    with pytest.raises(kind) as caught:
        candidates.scan(*candidates.args)
    assert caught.value is error and not candidates.commands


def test_lookup_failure_outside_the_narrow_identity_lookup_still_propagates(helper, candidates):
    error = ProcessLookupError("command-query ownership failure")

    def process(_pid):
        raise error

    scan = actual_scan(helper, SimpleNamespace(Process=process))
    with pytest.raises(ProcessLookupError) as caught:
        scan(*candidates.args)
    assert caught.value is error


@pytest.mark.parametrize("field,value", [("sid", "foreign-owner"), ("session", 0)])
def test_positive_guard_still_requires_the_original_owner_and_session(candidates, field, value):
    candidates.facts[field] = value
    with pytest.raises(AssertionError):
        candidates.scan(*candidates.args)


@pytest.mark.parametrize("change", ["parent", "image", "argv", "extra_argv"])
def test_nonmatching_live_process_is_not_the_required_start_guard(candidates, change):
    if change == "parent":
        candidates.facts["parent_pid"] += 1
    elif change == "image":
        candidates.facts["image"] = str(Path(candidates.facts["image"]).with_name("foreign.exe"))
    elif change == "argv":
        candidates.argv[1] = "--installation-service-stop"
    else:
        candidates.argv.append("unadmitted")
    assert candidates.scan(*candidates.args) is None


def test_admitted_process_pin_still_propagates_changed_identity_and_closes_its_handle(helper):
    closed, births = [], []
    error = ProcessLookupError("pin ownership did not stabilize")

    def details(_identity):
        raise error

    def birth(pid, *, handle):
        births.append((pid, handle))
        return 200

    native = SimpleNamespace(
        api=SimpleNamespace(OpenProcess=lambda *_args: 77, CloseHandle=closed.append),
        birth=birth,
        details=details,
    )
    with pytest.raises(ProcessLookupError) as caught:
        helper._ProcessPin(native, (20, 200), sid="expected", session=4, terminate=True)
    assert caught.value is error and births == [(20, 77)] and closed == [77]


def raised(filename, function="_bad_upgrade", error=None):
    namespace = {"error": error if error is not None else ProcessLookupError("private-token")}
    exec(compile("def " + function + "():\n    raise error\n", str(filename), "exec"), namespace)
    try:
        namespace[function]()
    except BaseException as result:
        return result
    raise AssertionError("Synthetic traceback was not raised")


def test_actual_process_lookup_class_and_allowlisted_locations_are_retained(helper):
    error = raised(helper.__file__)
    assert helper._rollback_failure_kind(error) == "ProcessLookupError"
    result = helper._rollback_failure_frames(error)
    assert result == [
        {
            "relation": "current",
            "depth": 0,
            "failure_type": "ProcessLookupError",
            "frames": [
                {"file": "test_windows_update_rollback.py", "function": "_bad_upgrade", "line": 2}
            ],
        }
    ]


@pytest.mark.parametrize("change", ["foreign_path", "unknown_function"])
def test_foreign_or_unrecognized_traceback_locations_are_never_exposed(helper, tmp_path, change):
    filename = tmp_path / "private-customer" / "test_windows_update_rollback.py"
    function = "_bad_upgrade"
    if change == "unknown_function":
        filename, function = helper.__file__, "private_customer_function"
    result = helper._rollback_failure_frames(raised(filename, function))
    assert result[0]["frames"] == []
    assert "private" not in json.dumps(result)


def test_failure_messages_arguments_and_native_values_never_enter_projection(helper):
    class Hostile(Exception):
        def __str__(self):
            raise AssertionError("The diagnostic must never format private data")

    error = raised(helper.__file__, error=Hostile("secret-token", "C:\\private\\camera", 2**64 - 1))
    result = helper._rollback_failure_frames(error)
    text = json.dumps(result)
    assert result[0]["failure_type"] == "Other"
    assert not any(value in text for value in ("secret-token", "private", "18446744073709551615"))


def test_cause_and_cleanup_context_are_bounded_and_cycles_do_not_loop(helper):
    root = raised(helper.__file__)
    context = raised(helper.__file__, error=PermissionError("private-context"))
    cause = raised(helper.__file__, error=ValueError("private-cause"))
    root.__context__, root.__cause__ = context, cause
    context.__context__, cause.__cause__ = root, context
    value = helper._rollback_failure_frames(root)
    assert len(value) == 3 and [node["relation"] for node in value] == [
        "current",
        "cause",
        "context",
    ]
    assert all(len(node["frames"]) <= 4 and 0 <= node["depth"] <= 2 for node in value)
    assert len(json.dumps(value)) <= 4096 and "private" not in json.dumps(value)


def test_traceback_frame_count_and_line_numbers_have_fixed_bounds(helper):
    code = (
        "\n" * 10010 + "def _bad_upgrade(level):\n"
        "    if level:\n"
        "        _bad_upgrade(level-1)\n"
        "    else:\n"
        "        raise ProcessLookupError('secret')\n"
    )
    namespace = {}
    exec(compile(code, helper.__file__, "exec"), namespace)
    try:
        namespace["_bad_upgrade"](8)
    except ProcessLookupError as error:
        value = helper._rollback_failure_frames(error)
    assert len(value[0]["frames"]) == 4
    assert all(frame["line"] == 10000 for frame in value[0]["frames"])
