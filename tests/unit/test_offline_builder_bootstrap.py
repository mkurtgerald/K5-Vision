"""Offline tool assembly admits local bytes before creating or executing tools."""

import hashlib
import importlib.util
import io
import json
import socket
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.fixture
def bootstrap(tmp_path):
    source = Path(__file__).resolve().parents[2] / "scripts/bootstrap_offline_builder.py"
    spec = importlib.util.spec_from_file_location("k5_test_offline_bootstrap", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = tmp_path / "source"
    config = module.ROOT / "windows/desktop"
    config.mkdir(parents=True)
    store = tmp_path / "inputs"
    (store / "sha256").mkdir(parents=True)

    def artifact(files):
        stream = io.BytesIO()
        with ZipFile(stream, "w") as zipped:
            for name, data in files.items():
                zipped.writestr(name, data)
        raw = stream.getvalue()
        pin = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        (store / "sha256" / pin["sha256"]).write_bytes(raw)
        return pin

    python = artifact({"python.exe": b"admitted-runtime", "python312._pth": b".\n"})
    compiler = artifact({"compiler": b"admitted-compiler"})
    wheels = [
        {"name": name, "version": "1.0", **artifact({f"tool_{index}/__init__.py": b""})}
        for index, name in enumerate(sorted(module.TOOLS))
    ]
    (config / "donors.json").write_text(json.dumps({"python": python, "inno_setup": compiler}))
    (config / "build-tools.json").write_text(json.dumps({"wheels": wheels}))
    data = module.ROOT / "src/k5vision/data"
    data.mkdir(parents=True)
    for name in ("mediamtx", "caddy"):
        raw = ("admitted-" + name).encode()
        pin = artifact({name + ".exe": raw})
        row = {
            "platform": "windows_amd64",
            "archive_bytes": pin["bytes"],
            "sha256": pin["sha256"],
            "executable": name + ".exe",
            "executable_sha256": hashlib.sha256(raw).hexdigest(),
            "executable_bytes": len(raw),
        }
        (data / (name + "-donor-manifest.json")).write_text(json.dumps({"artifacts": [row]}))
    return module, store, tmp_path / "output", wheels


def test_assembles_all_local_tools_without_network_or_execution(bootstrap, monkeypatch):
    module, store, output, _wheels = bootstrap

    def forbidden(*args, **kwargs):
        pytest.fail("offline assembly attempted network or process execution")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(module.subprocess, "run", forbidden)
    result = module.assemble(store, output, assemble_only=True, install_compiler=False)
    assert result["network_required"] is False
    assert result["native_tool_execution_verified"] is False
    assert set(result["build_tool_versions"]) == module.TOOLS
    assert (output / "python/python.exe").read_bytes() == b"admitted-runtime"
    assert b"import site" in (output / "python/python312._pth").read_bytes()
    assert (output / "innosetup-6.4.3.exe").is_file()
    assert (output / "workers/mediamtx.exe").read_bytes() == b"admitted-mediamtx"
    assert (output / "workers/caddy.exe").read_bytes() == b"admitted-caddy"


@pytest.mark.parametrize("defect", ["missing", "changed", "symlink"])
def test_bad_input_fails_before_output_creation(bootstrap, defect):
    module, store, output, wheels = bootstrap
    path = store / "sha256" / wheels[0]["sha256"]
    original = path.read_bytes()
    path.unlink()
    if defect == "changed":
        path.write_bytes(bytes(len(original)))
    elif defect == "symlink":
        target = store / "elsewhere"
        target.write_bytes(original)
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("host does not support test symlinks")
    with pytest.raises((ValueError, FileNotFoundError)):
        module.assemble(store, output, assemble_only=True, install_compiler=False)
    assert not output.exists()


def test_existing_output_is_preserved(bootstrap):
    module, store, output, _ = bootstrap
    output.mkdir()
    (output / "keep").write_text("original")
    with pytest.raises(ValueError, match="must be new"):
        module.assemble(store, output, assemble_only=True, install_compiler=False)
    assert (output / "keep").read_text() == "original"


def test_assembly_only_cannot_execute_compiler(bootstrap):
    module, store, output, _ = bootstrap
    with pytest.raises(ValueError, match="cannot execute"):
        module.assemble(store, output, assemble_only=True, install_compiler=True)
    assert not output.exists()


def test_archive_path_traversal_is_rejected_before_extraction(bootstrap, tmp_path):
    module, _store, _output, _ = bootstrap
    archive = tmp_path / "bad.zip"
    with ZipFile(archive, "w") as zipped:
        zipped.writestr("../escaped", "not allowed")
    destination = tmp_path / "unpacked"
    destination.mkdir()
    with pytest.raises(ValueError, match="path or size"):
        module.extract_local(archive, destination)
    assert list(destination.iterdir()) == []
    assert not (tmp_path / "escaped").exists()
