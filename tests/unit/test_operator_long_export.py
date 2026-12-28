"""Real generated long-clip validation; no Windows installer qualification."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest
from pydantic import ValidationError

from k5vision.operator_exports import _duration, _verify_mp4
from k5vision.operator_exports_api import _ExportSelection

_START = "2026-10-28T12:30:00Z"
_LINUX_FIXTURE = pytest.mark.skipif(
    sys.platform != "linux",
    reason="Generated Linux source test; does not qualify a Windows installer",
)


@pytest.fixture(scope="module", params=[1800, 3600], ids=["30-minutes", "1-hour"])
def long_clip(request, tmp_path_factory):
    """Encode real samples quickly, without waiting for their presentation time."""
    if sys.platform != "linux":
        pytest.skip("Generated Linux source fixture")
    ffmpeg = shutil.which("ffmpeg")
    assert ffmpeg is not None, "Install system FFmpeg for long-export source tests"
    duration = request.param
    root = tmp_path_factory.mktemp("long-export")
    path = root / f"generated-{duration}.mp4"
    final_frame = (
        "drawbox=x=0:y=0:w=iw:h=ih:color=red:t=fill:"
        f"enable='gte(t,{duration - 1})'"
    )
    subprocess.run(
        [
            ffmpeg,
            "-nostdin",
            "-n",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:size=160x120:rate=1",
            "-vf",
            final_frame,
            "-t",
            str(duration),
            "-an",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-crf",
            "28",
            "-threads",
            "1",
            "-g",
            "30",
            "-bf",
            "0",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            str(path),
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    path.chmod(0o600)
    assert 32 < path.stat().st_size < 2 * 1024 * 1024
    return path, duration, ffmpeg


@_LINUX_FIXTURE
def test_real_long_mp4_passes_product_validation_and_decodes_late_frame(long_clip):
    path, duration, ffmpeg = long_clip
    _verify_mp4(path, expected_duration=duration)

    child = subprocess.run(
        [sys.executable, "-B", "-m", "k5vision.operator_export_validator"],
        input=json.dumps({"path": str(path)}).encode("utf-8"),
        capture_output=True,
        timeout=12,
        check=True,
    )
    metadata = json.loads(child.stdout)
    assert metadata["first"] is True
    assert metadata["last"] is True
    assert metadata["frame_count"] == pytest.approx(duration)
    assert metadata["fps"] == pytest.approx(1)
    assert metadata["duration"] == pytest.approx(duration, abs=0.001)
    assert metadata["leading_offset"] == pytest.approx(0, abs=0.001)
    assert duration - 1.5 <= metadata["tail_time"] <= duration

    # Independently decode the real final red frame rather than accepting metadata alone.
    decoded = subprocess.run(
        [
            ffmpeg,
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-ss",
            str(duration - 1),
            "-i",
            str(path),
            "-frames:v",
            "1",
            "-vf",
            "scale=1:1",
            "-threads",
            "1",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "pipe:1",
        ],
        check=True,
        capture_output=True,
        timeout=10,
    )
    assert len(decoded.stdout) == 3
    red, green, blue = decoded.stdout
    assert red > 180 and green < 70 and blue < 70


@_LINUX_FIXTURE
def test_real_long_mp4_rejects_duration_mismatch_and_truncation(long_clip):
    path, duration, _ffmpeg = long_clip
    with pytest.raises(ValueError):
        _verify_mp4(path, expected_duration=duration - 10)

    truncated = path.with_name(f"truncated-{duration}.mp4")
    raw = path.read_bytes()
    truncated.write_bytes(raw[: len(raw) // 2])
    truncated.chmod(0o600)
    with pytest.raises(ValueError):
        _verify_mp4(truncated, expected_duration=duration)


@pytest.mark.parametrize("duration", [1800, 3600])
def test_long_export_selection_is_accepted_by_api_and_manager_bounds(duration):
    selection = _ExportSelection.model_validate({"start": _START, "duration": duration})
    assert selection.duration == duration
    assert _duration(duration) == duration


def test_export_selection_above_one_hour_is_rejected():
    with pytest.raises(ValidationError):
        _ExportSelection.model_validate({"start": _START, "duration": 3601})
    with pytest.raises(ValueError):
        _duration(3601)
