"""Hosted acquisition cannot substitute bytes or leak pip's online configuration."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "_ci_offline_input_staging", ROOT / "scripts/stage_ci_offline_inputs.py"
)
STAGE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STAGE)


def row(data=b"fixed input"):
    return {
        "algorithm": "sha256",
        "digest": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "filename": "example.whl",
        "provenance": "https://example.org/pinned-artifact",
    }


@pytest.mark.parametrize("data", [b"wrong input", b"fixed input plus extra bytes"])
def test_changed_input_is_not_published(monkeypatch, tmp_path, data):
    monkeypatch.setattr(STAGE.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(data))
    identity = row()
    with pytest.raises(RuntimeError, match="size|pinned content"):
        STAGE.acquire(identity, tmp_path, {})
    assert list((tmp_path / "sha256").iterdir()) == []


def test_exact_input_is_retained_and_never_overwritten(monkeypatch, tmp_path):
    data = b"fixed input"
    monkeypatch.setattr(STAGE.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(data))
    identity = row(data)
    STAGE.acquire(identity, tmp_path, {})
    target = tmp_path / "sha256" / identity["digest"]
    assert target.read_bytes() == data
    with pytest.raises(RuntimeError, match="already exists"):
        STAGE.acquire(identity, tmp_path, {})
    assert target.read_bytes() == data


@pytest.mark.parametrize("mutation", ["digest", "size", "filename", "endpoint", "duplicate"])
def test_wheel_metadata_cannot_select_another_artifact(monkeypatch, mutation):
    identity = row()
    identity["provenance"] = "windows/desktop/donors.json"
    artifact = {
        "filename": identity["filename"],
        "size": identity["bytes"],
        "digests": {"sha256": identity["digest"]},
        "url": "https://files.pythonhosted.org/pinned.whl",
    }
    if mutation == "digest":
        artifact["digests"]["sha256"] = "0" * 64
    elif mutation == "size":
        artifact["size"] += 1
    elif mutation == "filename":
        artifact["filename"] = "another.whl"
    elif mutation == "endpoint":
        artifact["url"] = "https://example.org/other.whl"
    items = [artifact, artifact] if mutation == "duplicate" else [artifact]
    monkeypatch.setattr(
        STAGE.urllib.request,
        "urlopen",
        lambda *a, **k: io.BytesIO(json.dumps({"urls": items}).encode()),
    )
    donors = {"wheels": [{"name": "example", "version": "1.2", "filename": "example.whl"}]}
    with pytest.raises(RuntimeError, match="Pinned wheel|Unexpected wheel"):
        STAGE.artifact_url(identity, donors)


def test_backend_install_uses_local_wheels_and_ignores_inherited_pip_config(monkeypatch, tmp_path):
    product = tmp_path / "source"
    (product / "windows/desktop").mkdir(parents=True)
    identity = row()
    (product / "windows/desktop/build-tools.json").write_text(
        json.dumps({"wheels": [{**identity, "sha256": identity["digest"]}]})
    )
    store = tmp_path / "dependencies"
    (store / "sha256").mkdir(parents=True)
    (store / "sha256" / identity["digest"]).write_bytes(b"fixed input")
    work = tmp_path / "work"
    work.mkdir()
    calls = []
    monkeypatch.setattr(STAGE, "ROOT", product)
    monkeypatch.setenv("PIP_INDEX_URL", "https://example.org/")
    monkeypatch.setenv("PIP_FIND_LINKS", "https://example.org/wheels")
    monkeypatch.setattr(STAGE.subprocess, "run", lambda command, **kw: calls.append((command, kw)))
    STAGE.install_local_backend(store, work)
    command, arguments = calls.pop()
    assert {"--no-index", "--no-deps", "--no-cache-dir"} <= set(command)
    assert Path(command[-1]).read_bytes() == b"fixed input"
    assert "PIP_INDEX_URL" not in arguments["env"]
    assert "PIP_FIND_LINKS" not in arguments["env"]
    assert arguments["env"]["PIP_CONFIG_FILE"] == STAGE.os.devnull
    assert arguments["env"]["PIP_NO_INDEX"] == "1"
    assert arguments["check"] is True


def test_actual_supply_inventory_is_complete_without_resolving_new_versions():
    inputs = STAGE.owned_module(ROOT / "scripts/prepare_offline_build_inputs.py", "_ci_inventory")
    rows = inputs.required_inputs()
    assert len(rows) == STAGE.EXPECTED_OBJECTS
    assert sum(item["bytes"] for item in rows) == STAGE.EXPECTED_BYTES
    donors = json.loads((ROOT / "windows/desktop/donors.json").read_bytes())
    unresolved = [item for item in rows if not item["provenance"].startswith("https://")]
    assert {item["filename"] for item in unresolved} == {
        item["filename"] for item in donors["wheels"]
    }
