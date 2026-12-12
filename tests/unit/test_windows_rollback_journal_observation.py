"""Mutable journal observations may miss a name, never bypass admission."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


@pytest.fixture
def helper():
    path = Path(__file__).parents[1] / "integration/test_windows_update_rollback.py"
    spec = importlib.util.spec_from_file_location("rollback_journal_observer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def envelope(journal):
    payload = json.dumps(journal, sort_keys=True)
    return json.dumps(
        {
            "schema_version": 1,
            "payload_json": payload,
            "sha256": hashlib.sha256(payload.encode()).hexdigest(),
        }
    ).encode()


@pytest.fixture
def observed(tmp_path):
    path = tmp_path / "pending.json"
    path.write_text("existence observation only")
    journal = {
        "schema_version": 1,
        "profile_format": 1,
        "guard_sha256": "a" * 64,
        "phase": "replacing",
        "prior": True,
        "site_snapshot": True,
    }
    return tmp_path, journal, {"fixture_launcher_sha256": "a" * 64}


def absent(code=2, kind=FileNotFoundError):
    error = kind("synthetic native observation failure")
    if code is not None:
        error.winerror = code
    return error


def test_missing_name_sample_can_be_followed_by_exact_admitted_journal(
    helper, observed, monkeypatch
):
    root, journal, metadata = observed
    samples = iter([absent(), envelope(journal)])
    calls = []

    def read(path, maximum):
        calls.append((path, maximum))
        value = next(samples)
        if isinstance(value, BaseException):
            raise value
        return value

    monkeypatch.setattr(helper, "_shared_bytes", read)
    assert helper._journal(root, metadata) is None
    assert helper._journal(root, metadata) == journal
    assert calls == [(root / "pending.json", 32 * 1024**2)] * 2


def test_persistent_missing_name_never_yields_positive_journal(helper, observed, monkeypatch):
    root, _, metadata = observed
    calls = []

    def read(path, maximum):
        calls.append((path, maximum))
        raise absent()

    monkeypatch.setattr(helper, "_shared_bytes", read)
    # The unchanged callers retain their own 180s/240s bounds and require an
    # actual admitted replacing journal before claiming prepared recovery.
    assert all(helper._journal(root, metadata) is None for _ in range(4))
    assert len(calls) == 4


def test_absence_before_read_retains_original_non_observation(helper, tmp_path, monkeypatch):
    def unexpected(*_args):
        raise AssertionError("Absent name must not cause a native read")

    monkeypatch.setattr(helper, "_shared_bytes", unexpected)
    assert helper._journal(tmp_path, {}) is None


@pytest.mark.parametrize(
    "kind,code",
    [
        (FileNotFoundError, None),
        (FileNotFoundError, 3),
        (FileNotFoundError, 5),
        (FileNotFoundError, 32),
        (PermissionError, 2),
        (PermissionError, 5),
        (OSError, 2),
        (AssertionError, None),
    ],
)
def test_other_native_failures_propagate_without_retry(helper, observed, monkeypatch, kind, code):
    root, _, metadata = observed
    error = absent(code, kind)
    count = 0

    def read(_path, _maximum):
        nonlocal count
        count += 1
        raise error

    monkeypatch.setattr(helper, "_shared_bytes", read)
    with pytest.raises(kind) as caught:
        helper._journal(root, metadata)
    assert caught.value is error and count == 1


@pytest.mark.parametrize(
    "change", ["malformed", "hash", "extra", "schema", "guard", "prior", "snapshot"]
)
def test_readable_but_unadmitted_journal_is_still_refused(helper, observed, monkeypatch, change):
    root, journal, metadata = observed
    if change == "malformed":
        raw = b"{invalid"
    else:
        if change == "guard":
            journal["guard_sha256"] = "b" * 64
        elif change == "prior":
            journal["prior"] = False
        elif change == "snapshot":
            journal["site_snapshot"] = False
        value = json.loads(envelope(journal))
        if change == "hash":
            value["sha256"] = "b" * 64
        elif change == "extra":
            value["unadmitted"] = True
        elif change == "schema":
            value["schema_version"] = 2
        raw = json.dumps(value).encode()
    monkeypatch.setattr(helper, "_shared_bytes", lambda *_args: raw)
    with pytest.raises((AssertionError, json.JSONDecodeError)):
        helper._journal(root, metadata)


def test_missing_error_outside_shared_read_is_not_swallowed(helper, observed, monkeypatch):
    root, _, metadata = observed
    error = absent()
    monkeypatch.setattr(helper, "_shared_bytes", lambda *_args: b"{}")

    def decode(_raw):
        raise error

    monkeypatch.setattr(helper.json, "loads", decode)
    with pytest.raises(FileNotFoundError) as caught:
        helper._journal(root, metadata)
    assert caught.value is error


def test_linked_journal_admission_failure_is_not_swallowed(helper, observed, tmp_path, monkeypatch):
    root, journal, metadata = observed
    outside = tmp_path / "other.json"
    outside.write_bytes(envelope(journal))
    (root / "pending.json").unlink()
    (root / "pending.json").symlink_to(outside)

    def read(path, _maximum):
        helper._ordinary(path)
        return path.read_bytes()

    monkeypatch.setattr(helper, "_shared_bytes", read)
    with pytest.raises(AssertionError):
        helper._journal(root, metadata)


@pytest.mark.parametrize(
    "phase", ["preparing", "stopping", "stopped", "site-saved", "committed", "restored"]
)
def test_other_durable_phases_do_not_become_replacing(helper, observed, monkeypatch, phase):
    root, journal, metadata = observed
    journal["phase"] = phase
    monkeypatch.setattr(helper, "_shared_bytes", lambda *_args: envelope(journal))
    assert helper._journal(root, metadata) is None


def test_explicit_guard_pin_remains_mandatory(helper, observed, monkeypatch):
    root, journal, _ = observed
    monkeypatch.setattr(helper, "_shared_bytes", lambda *_args: envelope(journal))
    assert helper._journal(root, {}, guard_sha256="a" * 64) == journal
    with pytest.raises(AssertionError):
        helper._journal(root, {}, guard_sha256="b" * 64)
