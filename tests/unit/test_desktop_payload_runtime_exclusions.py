"""Runtime slimming must retain runtime bytes and reject ambiguous source trees."""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def builder():
    source = Path(__file__).resolve().parents[2] / "scripts/build_desktop_payload.py"
    spec = importlib.util.spec_from_file_location("runtime_exclusion_builder", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def staged(tmp_path):
    root = tmp_path / "site"
    removed = {
        "openvino/include/core.hpp": b"// development header\n",
        "openvino/cmake/OpenVINOConfig.cmake": b"# development build metadata\n",
        "openvino/lib/pkgconfig/openvino.pc": b"Name: OpenVINO\n",
    }
    retained = {
        "openvino/__init__.py": b"VALUE = 42\n",
        "openvino/libs/openvino.dll": b"native inference runtime\n",
        "openvino/libs/device.json": b'{"device":"CPU"}\n',
        "openvino-2026.3.1.dist-info/licenses/LICENSE": b"Apache 2.0 notice\n",
    }
    for name, raw in {**removed, **retained}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    rows = [
        {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        for name, raw in sorted(removed.items())
    ]
    return root, removed, retained, rows


def assert_no_removal(root, removed, retained):
    assert all((root / name).is_file() for name in removed)
    assert all((root / name).read_bytes() == raw for name, raw in retained.items())


def test_runtime_exclusions_remove_only_admitted_development_files(builder, staged):
    root, removed, retained, rows = staged
    builder._remove_checked_development_files(root, rows)
    assert all(not (root / name).exists() for name in removed)
    assert all((root / name).read_bytes() == raw for name, raw in retained.items())
    assert all(not (root / scope).exists() for scope in builder._OPENVINO_DEVELOPMENT_ROOTS)


def test_runtime_file_added_to_development_tree_refuses_before_any_removal(builder, staged):
    root, removed, retained, rows = staged
    unknown = root / "openvino/include/new-runtime.dll"
    unknown.write_bytes(b"must never silently remove new runtime files")
    with pytest.raises(ValueError, match="content differs"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)
    assert unknown.read_bytes() == b"must never silently remove new runtime files"


def test_changed_development_bytes_refuse_before_any_removal(builder, staged):
    root, removed, retained, rows = staged
    changed = root / rows[-1]["path"]
    changed.write_bytes(b"modified compiler metadata")
    with pytest.raises(ValueError, match="content differs"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)
    assert changed.read_bytes() == b"modified compiler metadata"


def test_missing_development_file_refuses_before_removing_present_files(builder, staged):
    root, removed, retained, rows = staged
    missing = rows[-1]["path"]
    (root / missing).unlink()
    with pytest.raises(ValueError, match="inventory differs"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, {k: v for k, v in removed.items() if k != missing}, retained)


@pytest.mark.parametrize("directory", [False, True])
def test_development_alias_refuses_before_any_removal(builder, staged, tmp_path, directory):
    root, removed, retained, rows = staged
    outside = tmp_path / "outside"
    if directory:
        outside.mkdir()
    else:
        outside.write_bytes(b"outside must remain untouched")
    alias = root / "openvino/include/alias"
    try:
        alias.symlink_to(outside, target_is_directory=directory)
    except OSError as error:
        pytest.skip(f"Platform cannot create test link: {type(error).__name__}")
    with pytest.raises(ValueError, match="Aliased"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)
    assert (
        outside.is_dir() if directory else outside.read_bytes() == b"outside must remain untouched"
    )


def test_hard_linked_development_file_refuses_before_any_removal(builder, staged, tmp_path):
    root, removed, retained, rows = staged
    os.link(root / rows[0]["path"], tmp_path / "outside-hard-link")
    with pytest.raises(ValueError, match="Aliased"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)


def test_unlisted_development_directory_refuses_before_any_removal(builder, staged):
    root, removed, retained, rows = staged
    (root / "openvino/include/new-directory").mkdir()
    with pytest.raises(ValueError, match="Unlisted development directory"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)


def test_another_wheel_cannot_authorize_development_file_removal(builder, staged, tmp_path):
    root, removed, retained, _rows = staged
    wheel = tmp_path / "different.whl"
    wheel.write_bytes(b"another upstream wheel requires an explicit inventory review")
    with pytest.raises(ValueError, match="Donor content identity mismatch"):
        builder.prune_openvino_development_files(root, wheel)
    assert_no_removal(root, removed, retained)


@pytest.mark.parametrize(
    "path",
    ["../outside", "openvino/include/../../runtime.py", "openvino/libs/openvino.dll"],
)
def test_unapproved_exclusion_path_refuses_before_any_removal(builder, staged, path):
    root, removed, retained, rows = staged
    rows = [
        *rows,
        {"path": path, "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()},
    ]
    with pytest.raises(ValueError, match="path refused"):
        builder._remove_checked_development_files(root, rows)
    assert_no_removal(root, removed, retained)
