"""Exercise the actual historical-owner readiness predicate without Windows.

The native migration journey remains the proof for process and window ownership.
These controls prevent health alone from racing its single-use MFA request.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

SOURCE = Path(__file__).resolve().parents[2] / "tests/integration/test_windows_desktop_upgrade.py"


def _readiness_nodes():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    nodes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "historical_backend_ready"
    ]
    assert len(nodes) == 1
    for parent in ast.walk(tree):
        for _, body in ast.iter_fields(parent):
            if isinstance(body, list) and nodes[0] in body:
                index = body.index(nodes[0])
                return body[index], body[index + 1], body[index + 2], tree
    raise AssertionError("Readiness predicate has no containing statement block")


@pytest.mark.parametrize(
    ("status", "healthy", "ready", "health_calls"),
    [
        ("cameras_starting", True, False, 0),
        ("unknown", True, False, 0),
        ("recording_running", False, False, 1),
        ("recording_running", True, True, 1),
    ],
)
def test_actual_predicate_requires_owner_and_backend(status, healthy, ready, health_calls):
    node, _, _, _ = _readiness_nodes()
    api, form, client = object(), object(), object()
    diagnostic = {}
    calls = []

    def desktop_status(actual_api, actual_form):
        assert actual_api is api
        assert actual_form is form
        calls.append("owner")
        return status

    def health(actual_client, actual_diagnostic):
        assert actual_client is client
        assert actual_diagnostic is diagnostic
        calls.append("health")
        return healthy

    namespace = {
        "d": SimpleNamespace(_desktop_status=desktop_status, _healthy=health),
        "api": api,
        "old_form": form,
        "client": client,
        "diagnostic": diagnostic,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), "exec"), namespace)
    assert namespace["historical_backend_ready"]() is ready
    assert calls == ["owner"] + ["health"] * health_calls
    assert diagnostic == {"manual_reversal_native_status": status}


def test_readiness_uses_existing_single_bounded_wait():
    _, statement, _, _ = _readiness_nodes()
    assert isinstance(statement, ast.Expr)
    call = statement.value
    assert isinstance(call, ast.Call)
    assert ast.unparse(call.func) == "d._wait"
    assert [ast.unparse(arg) for arg in call.args] == [
        "historical_backend_ready",
        "'Historical original backend after service uninstall'",
    ]
    assert [(keyword.arg, ast.literal_eval(keyword.value)) for keyword in call.keywords] == [
        ("timeout", 60)
    ]


def test_single_use_recovery_request_follows_readiness_once():
    _, _, statement, tree = _readiness_nodes()
    assert isinstance(statement, ast.Expr)
    call = statement.value
    assert isinstance(call, ast.Call)
    assert ast.unparse(call.func) == "service_test._factor_login"
    assert [ast.unparse(arg) for arg in call.args] == [
        "client",
        "username",
        "password",
        "recovery[5]",
    ]
    assert call.keywords == []
    assert (
        sum(
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "service_test._factor_login"
            and any(ast.unparse(arg) == "recovery[5]" for arg in node.args)
            for node in ast.walk(tree)
        )
        == 1
    )
