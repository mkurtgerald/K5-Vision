"""Cache-selection controls with explicitly synthetic donor identities.

The real pinned Windows wheel is audited separately before native adoption.
These portable controls never claim a Windows installation or SDK result.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.fixture
def builder():
    path = Path(__file__).resolve().parents[2] / "scripts/build_desktop_payload.py"
    spec = importlib.util.spec_from_file_location("numpy_cache_builder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def donor(builder, tmp_path, monkeypatch):
    root = tmp_path / "site"
    files = {
        "numpy/__init__.py": b"",
        "numpy/runtime.py": b"def checked(value):\n    assert value\n    return 42\n",
        "numpy/_core/tests/_natype.py": b"VALUE = 42\n",
        "other/tests/test_kept.py": b"VALUE = 99\n",
    }
    for name, raw in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    wheel = tmp_path / "synthetic.whl"
    with ZipFile(wheel, "w") as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    name = "numpy/_core/tests/_natype.py"
    row = {
        "path": name,
        "bytes": len(files[name]),
        "sha256": hashlib.sha256(files[name]).hexdigest(),
    }
    canonical = json.dumps([row], sort_keys=True, separators=(",", ":")).encode()
    monkeypatch.setattr(builder, "_NUMPY_TEST_WHEEL_BYTES", wheel.stat().st_size)
    monkeypatch.setattr(
        builder, "_NUMPY_TEST_WHEEL_SHA256", hashlib.sha256(wheel.read_bytes()).hexdigest()
    )
    monkeypatch.setattr(builder, "_NUMPY_TEST_SOURCE_COUNT", 1)
    monkeypatch.setattr(builder, "_NUMPY_TEST_SOURCE_BYTES", row["bytes"])
    monkeypatch.setattr(
        builder, "_NUMPY_TEST_SOURCE_CATALOG_SHA256", hashlib.sha256(canonical).hexdigest()
    )
    return root, wheel, files


def test_omits_only_audited_cache_and_preserves_sources_headers_and_assertions(builder, donor):
    root, wheel, files = donor
    baseline = builder.compile_sealed_bytecode(root)
    assert baseline["omitted_test_caches"] == 0
    caches = {path.relative_to(root): path.read_bytes() for path in root.rglob("*.pyc")}
    for path in root.rglob("*.pyc"):
        path.unlink()
    report = builder.compile_sealed_bytecode(root, numpy_wheel=wheel)
    assert report["source_files"] == len(files)
    assert report["compiled_source_files"] == len(files) - 1
    assert report["omitted_test_caches"] == 1
    for name, raw in files.items():
        source = root / name
        assert source.read_bytes() == raw
        cache = Path(importlib.util.cache_from_source(str(source)))
        if name == "numpy/_core/tests/_natype.py":
            assert not cache.exists()
        else:
            content = cache.read_bytes()
            assert content == caches[cache.relative_to(root)]
            assert content[:4] == importlib.util.MAGIC_NUMBER
            assert int.from_bytes(content[4:8], "little") == 3
            assert content[8:16] == importlib.util.source_hash(raw)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from numpy._core.tests._natype import VALUE;assert VALUE==42;"
            "from numpy.runtime import checked;"
            "assert checked(True)==42;"
            "\ntry: checked(False)\nexcept AssertionError: pass"
            "\nelse: raise RuntimeError('Assertion lost')",
            str(root),
        ],
        capture_output=True,
        check=True,
        timeout=10,
    )
    assert result.returncode == 0
    assert not Path(
        importlib.util.cache_from_source(str(root / "numpy/_core/tests/_natype.py"))
    ).exists()


@pytest.mark.parametrize(
    "fault", ["changed_source", "missing_source", "wrong_wheel", "wrong_catalog"]
)
def test_identity_failures_happen_before_any_cache_is_created(builder, donor, fault, monkeypatch):
    root, wheel, _ = donor
    source = root / "numpy/_core/tests/_natype.py"
    if fault == "changed_source":
        source.write_text("VALUE = 43\n")
    elif fault == "missing_source":
        source.unlink()
    elif fault == "wrong_wheel":
        wheel.write_bytes(wheel.read_bytes() + b"changed")
    else:
        monkeypatch.setattr(builder, "_NUMPY_TEST_SOURCE_CATALOG_SHA256", "0" * 64)
    with pytest.raises(ValueError):
        builder.compile_sealed_bytecode(root, numpy_wheel=wheel)
    assert not list(root.rglob("*.pyc"))


@pytest.mark.parametrize("fault", ["source_alias", "preexisting_cache", "oversize_source"])
def test_excluded_source_paths_receive_full_original_admission(builder, donor, fault, tmp_path):
    root, wheel, _ = donor
    source = root / "numpy/_core/tests/_natype.py"
    if fault == "source_alias":
        outside = tmp_path / "outside.py"
        outside.write_bytes(source.read_bytes())
        source.unlink()
        source.symlink_to(outside)
        message = "Aliased"
    elif fault == "preexisting_cache":
        (source.parent / "preexisting.pyc").write_bytes(b"unadmitted")
        message = "Preexisting"
    else:
        source.write_bytes(b"#" * (2 * 1024**2 + 1))
        message = "size"
    with pytest.raises(ValueError, match=message):
        builder.compile_sealed_bytecode(root, numpy_wheel=wheel)
    assert not list(root.rglob("__pycache__"))


def test_unlisted_numpy_test_source_is_compiled_instead_of_wildcard_skipped(builder, donor):
    root, wheel, _ = donor
    source = root / "numpy/_core/tests/unlisted.py"
    source.write_text("VALUE = 100\n")
    report = builder.compile_sealed_bytecode(root, numpy_wheel=wheel)
    assert report["omitted_test_caches"] == 1
    assert Path(importlib.util.cache_from_source(str(source))).is_file()
