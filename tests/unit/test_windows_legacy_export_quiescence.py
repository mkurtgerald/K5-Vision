"""Migration freezes legacy security after its completed browser work closes."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
JOURNEY = ROOT / "tests/integration/test_windows_desktop_upgrade.py"
NAME = "test_native_windows_legacy_service_migration_and_manual_reversal"


def _assignment(node, name):
    return isinstance(node, ast.Assign) and any(
        isinstance(target, ast.Name) and target.id == name for target in node.targets
    )


def _call(node, name):
    return any(
        isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr == name
        for item in ast.walk(node)
    )


def _body(tree):
    journey = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == NAME
    )
    blocks = [
        node.body
        for node in ast.walk(journey)
        if isinstance(node, ast.Try) and any(_assignment(item, "enrollment") for item in node.body)
    ]
    assert len(blocks) == 1
    return journey, blocks[0]


def _index(body, predicate):
    selected = [index for index, node in enumerate(body) if predicate(node)]
    assert len(selected) == 1
    return selected[0]


def _factor(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "_factor_login"
        and len(node.args) == 4
        and ast.unparse(node.args[3]) == "recovery[0]"
    )


def _validate(tree):
    journey, body = _body(tree)
    exported = _index(
        body,
        lambda node: (
            _call(node, "_download_recording")
            and any(
                isinstance(item, ast.Name) and item.id == "old_export" for item in ast.walk(node)
            )
        ),
    )
    hashes = _index(body, lambda node: _assignment(node, "exports_before"))
    enrolled = _index(body, lambda node: _assignment(node, "enrollment"))
    confirmed = _index(body, lambda node: _assignment(node, "confirmed"))
    recovered = _index(body, lambda node: _assignment(node, "recovery"))
    retained = _index(body, lambda node: _assignment(node, "before"))
    factor = _index(body, lambda node: isinstance(node, ast.Expr) and _factor(node.value))
    assert exported < hashes < enrolled < confirmed < recovered < factor < retained
    expected = ast.parse(
        "context.close()\ncontext = page = None\nbrowser.close()\nbrowser = None\n"
    ).body
    assert [ast.dump(node) for node in body[hashes + 1 : enrolled]] == [
        ast.dump(node) for node in expected
    ]
    calls = [node for node in ast.walk(journey) if _factor(node)]
    assert len(calls) == 1
    assert ast.unparse(calls[0]) == (
        "service_test._factor_login(client, username, password, recovery[0])"
    )


def test_legacy_browser_finishes_before_one_shot_mfa_and_retained_snapshot():
    _validate(ast.parse(JOURNEY.read_text(encoding="utf-8")))


@pytest.mark.parametrize("mutation", ["close_after_factor", "duplicate_factor", "retry_loop"])
def test_lifecycle_contract_refuses_late_close_and_factor_replay(mutation):
    tree = ast.parse(JOURNEY.read_text(encoding="utf-8"))
    _journey, body = _body(tree)
    hashes = _index(body, lambda node: _assignment(node, "exports_before"))
    factor = _index(body, lambda node: isinstance(node, ast.Expr) and _factor(node.value))
    if mutation == "close_after_factor":
        close = body[hashes + 1 : hashes + 5]
        del body[hashes + 1 : hashes + 5]
        factor = _index(body, lambda node: isinstance(node, ast.Expr) and _factor(node.value))
        body[factor + 1 : factor + 1] = close
    elif mutation == "duplicate_factor":
        body.insert(factor + 1, body[factor])
    else:
        body[factor] = ast.While(test=ast.Constant(value=True), body=[body[factor]], orelse=[])
    with pytest.raises(AssertionError):
        _validate(tree)


def _browser_cleanup(tree):
    journey, body = _body(tree)
    owner = next(
        node for node in ast.walk(journey) if isinstance(node, ast.Try) and node.body is body
    )
    cleanup = owner.finalbody[0]
    assert isinstance(cleanup, ast.For)
    assert isinstance(cleanup.iter, ast.Tuple)
    assert [node.id for node in cleanup.iter.elts] == ["context", "browser", "playwright"]
    return cleanup


def test_finally_keeps_all_browser_owners_and_close_or_stop_cleanup():
    tree = ast.parse(JOURNEY.read_text(encoding="utf-8"))
    cleanup = _browser_cleanup(tree)
    names = {
        node.func.attr
        for node in ast.walk(cleanup)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert {"close", "stop"}.issubset(names)
    assert any(
        isinstance(node, ast.Constant) and node.value == "browser_cleanup"
        for node in ast.walk(cleanup)
    )


@pytest.mark.parametrize("failing_owner", ["context", "browser"])
def test_close_failure_retains_owner_for_the_existing_finally_retry(failing_owner):
    tree = ast.parse(JOURNEY.read_text(encoding="utf-8"))
    _journey, body = _body(tree)
    hashes = _index(body, lambda node: _assignment(node, "exports_before"))
    close = body[hashes + 1 : hashes + 5]

    class Owned:
        def __init__(self, fails=False):
            self.calls = 0
            self.fails = fails

        def close(self):
            self.calls += 1
            if self.fails and self.calls == 1:
                raise RuntimeError("Controlled close failure")

    class Playwright:
        def __init__(self):
            self.calls = 0

        def stop(self):
            self.calls += 1

    context, browser, playwright = (
        Owned(failing_owner == "context"),
        Owned(failing_owner == "browser"),
        Playwright(),
    )
    page = object()
    state = {
        "context": context,
        "page": page,
        "browser": browser,
        "playwright": playwright,
        "cleanup_errors": [],
    }
    with pytest.raises(RuntimeError, match="Controlled close failure"):
        exec(
            compile(ast.Module(body=close, type_ignores=[]), "<actual browser closes>", "exec"),
            state,
        )
    assert state[failing_owner] is {"context": context, "browser": browser}[failing_owner]
    if failing_owner == "context":
        assert state["page"] is page and browser.calls == 0
    else:
        assert state["context"] is None and state["page"] is None
    cleanup = _browser_cleanup(tree)
    exec(
        compile(ast.Module(body=[cleanup], type_ignores=[]), "<actual finally cleanup>", "exec"),
        state,
    )
    assert context.calls == (2 if failing_owner == "context" else 1)
    assert browser.calls == (2 if failing_owner == "browser" else 1)
    assert playwright.calls == 1 and state["cleanup_errors"] == []
