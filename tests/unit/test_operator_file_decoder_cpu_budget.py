"""File decoder CPU limits cannot silently fall back to backend auto threads."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from k5vision import operator_events_decoder as events
from k5vision import operator_export_validator as exports


@pytest.fixture
def backend(monkeypatch):
    state = SimpleNamespace(requested=[], transforms=[], reported=1, captures=[])

    class Capture:
        def __init__(self):
            self.reads = 0
            self.released = False
            state.captures.append(self)

        def isOpened(self):
            return True

        def get(self, key):
            return {3: 320, 4: 240, 5: 15, 7: 30, 0: 2000, 70: state.reported}[key]

        def set(self, key, value):
            return True

        def read(self):
            self.reads += 1
            return (True, SimpleNamespace(size=1)) if self.reads <= 2 else (False, None)

        def release(self):
            self.released = True

    def open_capture(path, api, options):
        state.requested.append((api, options))
        return Capture()

    cv2 = SimpleNamespace(
        CAP_FFMPEG=1900,
        CAP_PROP_OPEN_TIMEOUT_MSEC=53,
        CAP_PROP_READ_TIMEOUT_MSEC=54,
        CAP_PROP_N_THREADS=70,
        CAP_PROP_FRAME_WIDTH=3,
        CAP_PROP_FRAME_HEIGHT=4,
        CAP_PROP_FRAME_COUNT=7,
        CAP_PROP_FPS=5,
        CAP_PROP_POS_MSEC=0,
        COLOR_BGR2BGRA=123,
        setNumThreads=state.transforms.append,
        VideoCapture=open_capture,
        resize=lambda frame, size: frame,
        cvtColor=lambda frame, conversion: SimpleNamespace(tobytes=lambda **kwargs: b"pixels"),
    )
    monkeypatch.setitem(sys.modules, "cv2", cv2)
    return state, cv2


def run_decode(module, path, monkeypatch):
    if module is exports:
        monkeypatch.setattr(exports, "_presentation_duration", lambda path: 2.0)
        monkeypatch.setattr(exports, "_leading_video_offset", lambda path: 0.0)
    return module.decode(str(path))


@pytest.mark.parametrize("module", [events, exports])
def test_file_decoders_bound_transform_and_codec_threads(module, tmp_path, backend, monkeypatch):
    path = tmp_path / "private.mp4"
    path.write_bytes(b"owned synthetic file")
    state, _cv2 = backend
    result = run_decode(module, path, monkeypatch)
    assert result is not None
    assert state.transforms == [1]
    assert state.requested == [(1900, [53, 1500, 54, 1500, 70, 1])]
    assert state.captures[0].released


@pytest.mark.parametrize("module", [events, exports])
def test_ignored_codec_budget_refuses_before_reading_frames(module, tmp_path, backend, monkeypatch):
    path = tmp_path / "private.mp4"
    path.write_bytes(b"owned synthetic file")
    state, _cv2 = backend
    state.reported = 0
    if module is exports:
        with pytest.raises(ValueError):
            run_decode(module, path, monkeypatch)
    else:
        assert run_decode(module, path, monkeypatch) is None
    assert state.captures[0].reads == 0
    assert state.captures[0].released


@pytest.mark.parametrize("module", [events, exports])
def test_missing_codec_budget_property_never_opens_auto_decoder(
    module, tmp_path, backend, monkeypatch
):
    path = tmp_path / "private.mp4"
    path.write_bytes(b"owned synthetic file")
    state, cv2 = backend
    del cv2.CAP_PROP_N_THREADS
    with pytest.raises(AttributeError):
        run_decode(module, path, monkeypatch)
    assert state.requested == []
    assert state.captures == []
