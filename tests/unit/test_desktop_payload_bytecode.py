"""Real CPython import/cache regressions; no SDK/model warmup is involved."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import marshal
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture(scope="module")
def builder():
    source = Path(__file__).resolve().parents[2] / "scripts/build_desktop_payload.py"
    spec = importlib.util.spec_from_file_location("bytecode_payload_builder", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_checked_hash_bytecode_is_identical_under_two_roots(builder, tmp_path):
    results = []
    for index in range(2):
        root = tmp_path / str(index)
        package = root / "sample"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("")
        source = package / "model.py"
        source.write_text("def check(value):\n    assert value\n    return 42\n")
        os.utime(source, (1000 + index * 1000, 1000 + index * 1000))
        report = builder.compile_sealed_bytecode(root)
        assert report["source_files"] == 2 and report["optimization"] == 0
        target = Path(importlib.util.cache_from_source(str(source), optimization=""))
        raw = target.read_bytes()
        assert int.from_bytes(raw[4:8], "little") == 3
        assert raw[8:16] == importlib.util.source_hash(source.read_bytes())
        code = marshal.loads(raw[16:])
        assert code.co_filename == "sample/model.py"
        namespace = {}
        exec(code, namespace)
        with pytest.raises(AssertionError):
            namespace["check"](False)
        results.append(raw)
    assert results[0] == results[1]


def test_isolated_no_write_import_reads_cache_and_invalidates_changed_source(builder, tmp_path):
    source = tmp_path / "probe.py"
    source.write_text("VALUE = 41\n")
    builder.compile_sealed_bytecode(tmp_path)
    cache = Path(importlib.util.cache_from_source(str(source), optimization=""))
    original_cache = cache.read_bytes()
    initial = source.stat()
    command = (
        "import builtins,json,sys; sys.path.insert(0,sys.argv[1]); "
        "real=builtins.compile; calls=[]; "
        "builtins.compile=lambda *a,**k:(calls.append(True),real(*a,**k))[1]; "
        "import probe; print(json.dumps({'value':probe.VALUE,'compile_calls':len(calls),"
        "'isolated':sys.flags.isolated,'no_write':sys.dont_write_bytecode}))"
    )

    def imported():
        run = subprocess.run(
            [sys.executable, "-I", "-B", "-c", command, str(tmp_path)],
            check=True,
            capture_output=True,
            timeout=10,
        )
        return json.loads(run.stdout)

    assert imported() == {"value": 41, "compile_calls": 0, "isolated": 1, "no_write": True}
    source.write_text("VALUE = 42\n")
    os.utime(source, ns=(initial.st_atime_ns, initial.st_mtime_ns))
    assert source.stat().st_size == initial.st_size
    changed = imported()
    assert changed["value"] == 42 and changed["compile_calls"] > 0
    assert cache.read_bytes() == original_cache


def test_bytecode_is_sealed_and_preexisting_cache_is_refused(builder, tmp_path):
    payload = tmp_path / "payload"
    site = payload / "runtime/Lib/site-packages"
    site.mkdir(parents=True)
    source = site / "probe.py"
    source.write_text("VALUE = 42\n")
    builder.compile_sealed_bytecode(site)
    cache = Path(importlib.util.cache_from_source(str(source), optimization=""))
    builder.write_manifest(payload, "1" * 40, tmp_path / "identity.cs")
    manifest = json.loads((payload / "payload-manifest.json").read_text())
    row = next(
        row for row in manifest["files"] if row["path"] == cache.relative_to(payload).as_posix()
    )
    assert row["sha256"] == hashlib.sha256(cache.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="Preexisting bytecode"):
        builder.compile_sealed_bytecode(site)


def test_bytecode_refuses_aliases_before_writing(builder, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("VALUE = 42\n")
    site = tmp_path / "site"
    site.mkdir()
    (site / "alias.py").symlink_to(outside)
    with pytest.raises(ValueError, match="Aliased"):
        builder.compile_sealed_bytecode(site)
    assert not list(site.rglob("*.pyc"))


def test_native_packaging_refuses_another_python_patch_before_output(
    builder, tmp_path, monkeypatch
):
    monkeypatch.setattr(builder.sys, "platform", "win32")
    monkeypatch.setattr(builder.sys, "version_info", (3, 12, 14))
    output = tmp_path / "not-created"
    with pytest.raises(ValueError, match="CPython 3.12.10"):
        builder.build(SimpleNamespace(output=output, head_sha="1" * 40))
    assert not output.exists()
