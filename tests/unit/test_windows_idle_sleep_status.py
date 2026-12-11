"""Portable checks of finite Windows sleep diagnostics and readiness isolation."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

SOURCE = Path(__file__).parents[1] / "integration/test_windows_desktop_app.py"


@pytest.fixture(scope="module")
def projection():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"), filename=str(SOURCE))
    names = {"_idle_sleep_projection", "_desktop_probe"}
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == names
    isolated = ast.Module(body=nodes, type_ignores=[])
    namespace = {"json": json}
    exec(compile(isolated, str(SOURCE), "exec"), namespace)
    return SimpleNamespace(**{name: namespace[name] for name in names})


def probe(projection, **fields):
    payload = {"schema_version": 1, "ready": True, "phase": "running", "backend_status": "running"}
    payload.update(fields)
    api = SimpleNamespace(control_text=lambda *_arguments: json.dumps(payload))
    return projection._desktop_probe(api, 1)


@pytest.mark.parametrize(
    "value", ["unknown", "not_requested", "requested", "unavailable", "released"]
)
def test_only_admitted_request_states_are_retained(projection, value):
    result = probe(projection, idle_sleep_request=value)
    assert result["idle_sleep_request"] == value
    assert result["ready"] is True
    assert "sleep_prevented" not in result


@pytest.mark.parametrize("value", ["unknown", "requested", "unavailable", "stopping", "released"])
def test_only_admitted_notification_states_are_retained(projection, value):
    result = probe(projection, idle_sleep_resume_notifications=value)
    assert result["idle_sleep_resume_notifications"] == value


@pytest.mark.parametrize("key", ["idle_sleep_request", "idle_sleep_resume_notifications"])
@pytest.mark.parametrize(
    "value", [None, True, 1, 1.0, [], {}, "PRIVATE CAMERA rtsp://secret/", "", "REQUESTED"]
)
def test_untrusted_enum_types_and_text_are_omitted(projection, key, value):
    result = probe(projection, **{key: value, "unrelated": "PRIVATE PATH"})
    assert key not in result
    assert "PRIVATE" not in json.dumps(result)
    assert result["ready"] is True


@pytest.mark.parametrize("key", ["idle_sleep_error", "idle_sleep_resume_error"])
@pytest.mark.parametrize("value", [-(2**31), -1, 0, 5, 2**31 - 1])
def test_signed_native_error_boundaries_are_retained(projection, key, value):
    assert probe(projection, **{key: value})[key] == value


@pytest.mark.parametrize("key", ["idle_sleep_error", "idle_sleep_resume_error"])
@pytest.mark.parametrize("value", [True, False, None, "5", 5.0, [], {}, -(2**31) - 1, 2**31])
def test_non_integer_and_out_of_range_errors_are_omitted(projection, key, value):
    assert key not in probe(projection, **{key: value})


@pytest.mark.parametrize("key", ["idle_sleep_resume_count", "idle_sleep_generation"])
@pytest.mark.parametrize("value", [0, 1, 999_999, 1_000_000])
def test_saturated_counter_boundaries_are_retained(projection, key, value):
    assert probe(projection, **{key: value})[key] == value


@pytest.mark.parametrize("key", ["idle_sleep_resume_count", "idle_sleep_generation"])
@pytest.mark.parametrize("value", [True, False, None, "1", 1.0, [], {}, -1, 1_000_001])
def test_non_integer_and_out_of_range_counters_are_omitted(projection, key, value):
    assert key not in probe(projection, **{key: value})


def test_older_client_diagnostic_has_no_synthetic_power_claim(projection):
    result = probe(projection)
    assert not any(key.startswith("idle_sleep_") for key in result)
    assert result["available"] is True
    assert result["ready"] is True


def test_failed_power_request_does_not_change_recording_readiness(projection):
    result = probe(
        projection,
        idle_sleep_request="unavailable",
        idle_sleep_error=5,
        idle_sleep_resume_notifications="unavailable",
        idle_sleep_resume_error=50,
        idle_sleep_resume_count=0,
        idle_sleep_generation=0,
    )
    assert result["ready"] is True
    assert result["phase"] == "running"
    assert result["backend_status"] == "running"
    assert result["idle_sleep_request"] == "unavailable"
