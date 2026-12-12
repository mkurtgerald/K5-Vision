"""Portable transport/admission controls; no Windows execution or network calls."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parent


def load():
    spec = importlib.util.spec_from_file_location(
        "owned_install_profile", ROOT / "profile_entry.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_actual_non_windows_context_cannot_execute_profile():
    if os.name == "nt":
        pytest.skip("This negative control is specific to a non-Windows host")
    with pytest.raises(RuntimeError):
        load().context()


@pytest.mark.parametrize("name", ["unlisted.exe", "../candidate-setup.exe", "C:\\other.exe"])
def test_frozen_candidate_refuses_another_name_before_transport(tmp_path, name):
    module = load()
    calls = []
    workspace = SimpleNamespace(_get_asset=lambda *args: calls.append(args))
    with pytest.raises(RuntimeError):
        module.FrozenCandidate(workspace).download(name, tmp_path / "setup")
    assert not calls and not (tmp_path / "setup").exists()


@pytest.mark.parametrize("keyword", ["expected_bytes", "expected_sha"])
def test_frozen_candidate_refuses_conflicting_identity_before_transport(tmp_path, keyword):
    module = load()
    calls = []
    workspace = SimpleNamespace(_get_asset=lambda *args: calls.append(args))
    with pytest.raises(RuntimeError):
        module.FrozenCandidate(workspace).download(
            "candidate-setup.exe", tmp_path / "setup", **{keyword: "wrong"}
        )
    assert not calls and not (tmp_path / "setup").exists()


def test_exact_download_refuses_existing_destination(tmp_path):
    module = load()
    target = tmp_path / "existing"
    target.write_bytes(b"retained")
    workspace = SimpleNamespace(_get_asset=lambda *args: pytest.fail("Transport was reached"))
    with pytest.raises(RuntimeError):
        module.exact_download(workspace, {}, target)
    assert target.read_bytes() == b"retained"


@pytest.mark.parametrize("corruption", ["none", "size", "digest"])
def test_actual_download_readback_admits_only_exact_bytes(tmp_path, corruption):
    module = load()
    raw = b"controlled private fixture"
    row = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    payload = raw + b"x" if corruption == "size" else raw
    if corruption == "digest":
        payload = raw[:-1] + b"x"
    workspace = SimpleNamespace(_get_asset=lambda _row, stream: stream.write(payload))
    if corruption == "none":
        module.exact_download(workspace, row, tmp_path / "result")
    else:
        with pytest.raises(RuntimeError):
            module.exact_download(workspace, row, tmp_path / "result")


def test_changed_transport_source_fails_before_loading_or_network(tmp_path):
    module = load()
    module.HERE = tmp_path / "component"
    module.HERE.mkdir()
    for name in module.HELPERS:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("raise AssertionError('unadmitted source executed')")
    with pytest.raises(RuntimeError, match="transport source changed"):
        module.transport()


@pytest.mark.parametrize("wrong_asset", [False, True])
def test_private_index_preserves_other_markers_and_never_logs_capability(
    monkeypatch, capsys, wrong_asset
):
    module = load()
    # This is a stubbed protocol control: it never executes profile mode,
    # asserts a real Actions context, contacts GitHub, or runs Windows code.
    module.context = lambda: (101, 1, "a" * 40)
    token_url = "https://controlled.invalid/SECRET-capability"
    body = (
        "owner text\n<!-- K5-PRIVATE-TRANSFER-INDEX-V1 -->retained"
        "<!-- END-K5-PRIVATE-TRANSFER-INDEX-V1 -->"
    )
    calls = []
    release = {"body": body}

    class API:
        def assets(self):
            return [
                {
                    "id": 23,
                    "name": "wrong.zip"
                    if wrong_asset
                    else "native-install-profile-101-attempt-1.zip",
                    "size": 10,
                    "state": "uploaded",
                    "digest": "sha256:" + "b" * 64,
                }
            ]

        def request(self, *args, **kwargs):
            calls.append("capability")
            return contextlib.nullcontext(
                SimpleNamespace(status=302, headers={"Location": token_url})
            )

        def release(self):
            return release.copy()

        def json(self, _url, *, method, data):
            assert method == "PATCH" and data["draft"] is True
            calls.append("private_patch")
            release.update(data)
            return release.copy()

    transfer = SimpleNamespace(
        API="https://controlled.invalid/repository",
        RELEASE_URL="https://controlled.invalid/private-draft",
        TAG="fixed-approved-tag",
        signed_url=lambda url, now: "finite-expiry",
        utcnow=lambda: None,
        timestamp=lambda value: value,
        guard_release=lambda value: None,
    )
    module.transport = lambda: (transfer, API(), None)
    for key, value in {
        "K5_COMPONENT_ASSET_ID": "23",
        "K5_COMPONENT_ASSET_BYTES": "10",
        "K5_COMPONENT_ASSET_SHA256": "b" * 64,
        "K5_COMPONENT_PRODUCER_ATTEMPT": "1",
    }.items():
        monkeypatch.setenv(key, value)
    if wrong_asset:
        with pytest.raises(RuntimeError):
            module.index()
        assert calls == [] and release["body"] == body
    else:
        assert module.index() == 0
        assert calls == ["capability", "private_patch"]
        assert body in release["body"]
        assert "K5-NATIVE-INSTALL-PROFILE-INDEX-V1" in release["body"]
    assert "SECRET" not in capsys.readouterr().out


def test_workflow_has_no_public_binary_outputs_and_uses_exact_source():
    workflow = yaml.load(
        (ROOT / "private-native-install-profile-20261212.yml").read_text(), Loader=yaml.BaseLoader
    )
    assert workflow["on"]["push"]["branches"] == ["codex/private-native-install-profile-20261212"]
    assert workflow["permissions"]["contents"] == "write"
    for job in workflow["jobs"].values():
        assert job["runs-on"] == "windows-2025"
        for step in job["steps"]:
            if "uses" in step:
                assert not any(value in step["uses"] for value in ["upload-artifact", "cache@"])
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["ref"] == "${{ github.sha }}"
                assert step["with"]["persist-credentials"] == "false"
                for name in load().HELPERS:
                    assert "/.github/" + name in step["with"]["sparse-checkout"]


def test_pinned_assets_and_helpers_match_authorized_r6_identity():
    module = load()
    assert module.PRODUCT == "81a0624c7cadd367924cea2079f896ed9b083c00"
    assert module.ASSETS["candidate-setup.exe"]["asset_id"] == 868029379
    assert module.ASSETS["candidate-metadata.zip"]["asset_id"] == 868031796
    assert module.MANIFEST["asset_id"] == 868018810
    source = ROOT.parent.parent / "private-r6-preparation/prepared/.github"
    # The immutable transport source was already independently reviewed; this
    # check catches accidental drift while composing this diagnostic packet.
    if source.exists():
        for name, digest in module.HELPERS.items():
            assert hashlib.sha256((source / name).read_bytes()).hexdigest() == digest
