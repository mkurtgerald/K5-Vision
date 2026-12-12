"""Exercise native-state observation boundaries and exact owned suspension cleanup."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def helper():
    path = Path(__file__).parents[1] / "integration/test_windows_desktop_upgrade.py"
    spec = importlib.util.spec_from_file_location("upgrade_copy_observer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def native_error(kind, code):
    error = kind("synthetic native read failure")
    if code is not None:
        error.winerror = code
    return error


@pytest.mark.parametrize("kind,code", [(FileNotFoundError, 2), (PermissionError, 32)])
def test_only_exact_native_absence_or_sharing_is_not_observed(helper, tmp_path, kind, code):
    calls = []

    def read(path, maximum):
        calls.append((path, maximum))
        raise native_error(kind, code)

    assert helper._observed_copy_state(tmp_path, read) is None
    assert calls == [(tmp_path, 32768)]


@pytest.mark.parametrize(
    "kind,code",
    [
        (PermissionError, 5),
        (PermissionError, None),
        (PermissionError, 2),
        (FileNotFoundError, 3),
        (FileNotFoundError, None),
        (FileNotFoundError, 32),
        (OSError, 2),
        (OSError, 32),
        (AssertionError, None),
    ],
)
def test_access_denial_and_other_failures_propagate(helper, tmp_path, kind, code):
    error = native_error(kind, code)

    def read(*_args):
        raise error

    with pytest.raises(kind) as caught:
        helper._observed_copy_state(tmp_path, read)
    assert caught.value is error


def test_parse_failure_is_outside_the_native_read_catch(helper, tmp_path, monkeypatch):
    error = native_error(PermissionError, 32)

    def decode(_raw):
        raise error

    monkeypatch.setattr(helper.json, "loads", decode)
    with pytest.raises(PermissionError) as caught:
        helper._observed_copy_state(tmp_path, lambda *_args: b"{}")
    assert caught.value is error


@pytest.mark.parametrize("raw", [b"null", b"[]", b"1", b"false", b"{invalid"])
def test_readable_invalid_state_never_becomes_unavailable(helper, tmp_path, raw):
    with pytest.raises((AssertionError, ValueError)):
        helper._observed_copy_state(tmp_path, lambda *_args: raw)


class PollObserved(Exception):
    pass


@pytest.fixture
def held(helper, tmp_path, monkeypatch):
    installed, machine, profile = (tmp_path / name for name in ("installed", "machine", "profile"))
    stage = machine / ".migration/generated-owned-stage"
    stage.mkdir(parents=True)
    (stage / "target-state.json").write_text("existence observation only")
    events = []
    process = SimpleNamespace(pid=2001, suspended=False, suspend_count=0, resume_count=0)

    def suspend():
        events.append("suspend")
        process.suspended = True
        process.suspend_count += 1

    def resume():
        events.append("resume")
        process.suspended = False
        process.resume_count += 1

    process.suspend, process.resume = suspend, resume
    process.exe = lambda: str(installed / "runtime/python.exe")
    window = SimpleNamespace(pid=1001, children=lambda **_kwargs: [process])

    def running():
        events.append("window_running")
        return True

    window.is_running = running
    native = SimpleNamespace()
    native.birth = lambda _pid: 41
    native.details = lambda _identity: {
        "parent_pid": 1001,
        "sid": "same-owner",
        "session": 3,
        "elevated": True,
    }
    samples = [b'{"phase":"copying","entry_count":1}'] * 2
    index = 0

    def read(path, maximum):
        nonlocal index
        events.append("read")
        assert path == stage / "target-state.json" and maximum == 32768
        value = samples[index]
        index += 1
        if isinstance(value, BaseException):
            raise value
        return value

    def observe():
        events.append("observe_service")
        return {
            "service_account_verified": True,
            "backend_account_verified": True,
            "service_session": 0,
            "backend_session": 0,
        }

    service = SimpleNamespace(observe=observe)
    rollback = SimpleNamespace(_shared_bytes=read)

    def helpers(name):
        assert name == "test_windows_update_rollback"
        return rollback

    desktop = SimpleNamespace(_machine_paths=lambda: (installed, machine), _helpers=helpers)
    clock = []

    def monotonic():
        clock.append(0)
        return 0

    def sleep(seconds):
        assert seconds == 0.005
        assert not process.suspended
        events.append("poll_sleep")
        raise PollObserved

    monkeypatch.setattr(helper.time, "monotonic", monotonic)
    monkeypatch.setattr(helper.time, "sleep", sleep)
    payload, authorities = {"sealed-payload": "hash"}, {"source-authority": "hash"}
    monkeypatch.setattr(helper, "_stage_payload", lambda _stage: payload)
    monkeypatch.setattr(helper, "_source_authorities", lambda _profile: authorities)
    return SimpleNamespace(
        args=(desktop, service, profile, window, SimpleNamespace(native=native)),
        process=process,
        stage=stage,
        machine=machine,
        samples=samples,
        events=events,
        native=native,
        payload=payload,
        authorities=authorities,
    )


@pytest.mark.parametrize("code,kind", [(2, FileNotFoundError), (32, PermissionError)])
@pytest.mark.parametrize("read_index", [0, 1])
def test_transient_second_read_resumes_before_original_poll(helper, held, read_index, code, kind):
    held.samples[read_index] = native_error(kind, code)
    with pytest.raises(PollObserved):
        helper._hold_copy(*held.args)
    assert held.process.suspend_count == read_index
    assert held.process.resume_count == read_index
    assert held.events[-2:] == ["window_running", "poll_sleep"]
    assert "observe_service" not in held.events
    if read_index:
        assert held.events.index("resume") < held.events.index("window_running")


@pytest.mark.parametrize("read_index", [0, 1])
def test_true_native_access_denial_still_fails_and_resumes_owned_helper(helper, held, read_index):
    error = native_error(PermissionError, 5)
    held.samples[read_index] = error
    with pytest.raises(PermissionError) as caught:
        helper._hold_copy(*held.args)
    assert caught.value is error
    assert held.process.suspend_count == read_index
    assert held.process.resume_count == read_index
    assert "poll_sleep" not in held.events


def test_persistent_unavailable_sample_keeps_original_45_second_bound(helper, held, monkeypatch):
    held.samples[0] = native_error(FileNotFoundError, 2)
    times = iter([10, 10, 55])
    monkeypatch.setattr(helper.time, "monotonic", lambda: next(times))

    def sleep(seconds):
        assert seconds == 0.005 and not held.process.suspended

    monkeypatch.setattr(helper.time, "sleep", sleep)
    with pytest.raises(AssertionError, match="native cancellation bound"):
        helper._hold_copy(*held.args)
    assert held.process.suspend_count == held.process.resume_count == 0


def test_success_still_requires_owned_suspended_helper_and_original_evidence(helper, held):
    process, stage, payload, authorities = helper._hold_copy(*held.args)
    assert (process, stage, payload, authorities) == (
        held.process,
        held.stage,
        held.payload,
        held.authorities,
    )
    assert process.suspended and process.suspend_count == 1 and process.resume_count == 0
    assert held.events == ["read", "suspend", "read", "observe_service"]


@pytest.mark.parametrize("failure", ["committed", "identity", "birth", "service", "payload"])
def test_original_post_suspend_failures_resume_without_positive_evidence(
    helper, held, failure, monkeypatch
):
    if failure == "committed":
        held.samples[1] = b'{"phase":"committed","entry_count":1}'
    elif failure == "identity":
        (held.machine / "identity").mkdir()
    elif failure == "birth":
        held.native.birth = lambda pid: (
            42 if pid == held.process.pid and held.process.suspended else 41
        )
    elif failure == "service":
        held.args[1].observe = lambda: {
            "service_account_verified": False,
            "backend_account_verified": True,
            "service_session": 0,
            "backend_session": 0,
        }
    else:
        monkeypatch.setattr(helper, "_stage_payload", lambda _stage: {})
    with pytest.raises(AssertionError):
        helper._hold_copy(*held.args)
    assert held.process.suspend_count == held.process.resume_count == 1
    assert not held.process.suspended


@pytest.mark.parametrize(
    "field,value",
    [("parent_pid", 1002), ("sid", "other-owner"), ("session", 4), ("elevated", False)],
)
def test_original_helper_parent_owner_session_and_elevation_guards_remain(
    helper, held, field, value
):
    original = held.native.details
    held.native.details = lambda identity: (
        dict(original(identity), **{field: value})
        if identity[0] == held.process.pid
        else original(identity)
    )
    with pytest.raises(AssertionError):
        helper._hold_copy(*held.args)
    assert held.process.suspend_count == held.process.resume_count == 0
