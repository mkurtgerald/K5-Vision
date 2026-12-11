"""Local input supply is hash admitted, portable and never repaired online."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.fixture
def preparation():
    source = Path(__file__).resolve().parents[2] / "scripts/prepare_offline_build_inputs.py"
    spec = importlib.util.spec_from_file_location("k5_offline_preparation_test", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def supplied():
    result = []
    for algorithm, name, raw in (
        ("sha256", "runtime.whl", b"retained runtime bytes"),
        ("sha384", "model.bin", b"retained model"),
    ):
        row = {
            "algorithm": algorithm,
            "digest": hashlib.new(algorithm, raw).hexdigest(),
            "bytes": len(raw),
            "filename": name,
            "provenance": "https://provenance.invalid/" + name,
            "license": "Apache-2.0",
        }
        result.append((row, raw))
    return result


def populated(root, supplied):
    for row, raw in supplied:
        path = root / row["algorithm"] / row["digest"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return root


def test_inventory_reports_missing_and_damaged_inputs(preparation, supplied, tmp_path):
    root = tmp_path / "store"
    rows = [row for row, _ in supplied]
    assert preparation.inventory(root, rows)["verified_objects"] == 0
    populated(root, supplied)
    assert preparation.inventory(root, rows)["complete"] is True
    path = root / rows[0]["algorithm"] / rows[0]["digest"]
    path.write_bytes(b"x" * rows[0]["bytes"])
    report = preparation.inventory(root, rows)
    assert report["complete"] is False
    assert report["inputs"][0]["status"] == "damaged"
    assert report["inputs"][1]["status"] == "verified"


def test_import_uses_size_and_hash_from_multiple_local_folders(preparation, supplied, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "wrong.whl").write_bytes(b"x" * len(supplied[0][1]))
    (first / "renamed-with-no-package-extension").write_bytes(supplied[0][1])
    (second / "different-name").write_bytes(supplied[1][1])
    root = tmp_path / "store"
    rows = [row for row, _ in supplied]
    report = preparation.import_inputs(root, [first, second], rows)
    assert report["complete"] is True and report["verified_objects"] == 2
    assert report["network_used"] is False
    assert preparation.import_inputs(root, [first], rows)["complete"] is True
    for row, raw in supplied:
        assert (root / row["algorithm"] / row["digest"]).read_bytes() == raw


def test_partial_import_is_explicitly_incomplete(preparation, supplied, tmp_path):
    folder = tmp_path / "saved"
    folder.mkdir()
    (folder / "one-file").write_bytes(supplied[0][1])
    report = preparation.import_inputs(tmp_path / "store", [folder], [r for r, _ in supplied])
    assert report["complete"] is False and report["verified_objects"] == 1
    assert [row["status"] for row in report["inputs"]] == ["verified", "missing"]


def test_import_never_overwrites_a_damaged_existing_object(preparation, supplied, tmp_path):
    root = populated(tmp_path / "store", supplied[:1])
    row, raw = supplied[0]
    path = root / row["algorithm"] / row["digest"]
    corrupted = b"x" * len(raw)
    path.write_bytes(corrupted)
    folder = tmp_path / "saved"
    folder.mkdir()
    (folder / "good").write_bytes(raw)
    with pytest.raises(preparation.OfflineInputError, match="no object was overwritten"):
        preparation.import_inputs(root, [folder], [r for r, _ in supplied])
    assert path.read_bytes() == corrupted
    assert not (root / supplied[1][0]["algorithm"]).exists()


@pytest.mark.parametrize(
    "value", ["https://example.invalid/store", "//server/share", "\\\\server\\share"]
)
def test_remote_directories_are_refused(preparation, value):
    with pytest.raises(preparation.OfflineInputError, match="local directory"):
        preparation.inventory(Path(value), [])


def test_mapped_network_volume_is_refused(preparation, tmp_path, monkeypatch):
    monkeypatch.setattr(preparation, "_volume_type", lambda path: 4)
    with pytest.raises(preparation.OfflineInputError, match="local fixed or removable"):
        preparation.inventory(tmp_path, [])


def test_source_symlink_is_not_followed_or_imported(preparation, supplied, tmp_path):
    folder = tmp_path / "saved"
    folder.mkdir()
    external = tmp_path / "outside"
    external.write_bytes(supplied[0][1])
    try:
        (folder / "alias").symlink_to(external)
    except OSError:
        pytest.skip("Host does not permit symlink creation")
    report = preparation.import_inputs(tmp_path / "store", [folder], [supplied[0][0]])
    assert report["complete"] is False
    assert report["ignored_nonordinary_entries"] == 1


def test_store_directory_alias_is_refused(preparation, supplied, tmp_path):
    root = tmp_path / "store"
    root.mkdir()
    actual = tmp_path / "elsewhere"
    actual.mkdir()
    try:
        (root / "sha256").symlink_to(actual, target_is_directory=True)
    except OSError:
        pytest.skip("Host does not permit symlink creation")
    with pytest.raises(preparation.OfflineInputError, match="ordinary"):
        preparation.inventory(root, [supplied[0][0]])


def test_export_roundtrip_preserves_all_bytes_metadata_and_checksums(
    preparation, supplied, tmp_path
):
    root = populated(tmp_path / "store", supplied)
    rows = [row for row, _ in supplied]
    target = tmp_path / "bundle.zip"
    result = preparation.export_bundle(root, target, rows)
    assert result["complete"] and result["objects"] == 2 and not result["source_included"]
    with ZipFile(target) as archive:
        manifest = json.loads(archive.read("offline-input-manifest.json"))
        assert manifest["source"] is None
        assert manifest["inputs"][0]["provenance"] == rows[0]["provenance"]
        assert manifest["inputs"][0]["license"] == "Apache-2.0"
        for line in archive.read("SHA256SUMS").decode().splitlines():
            checksum, name = line.split("  ", 1)
            assert hashlib.sha256(archive.read(name)).hexdigest() == checksum
        extracted = tmp_path / "transferred"
        archive.extractall(extracted)
    report = preparation.import_inputs(tmp_path / "other", [extracted / "dependencies"], rows)
    assert report["complete"]
    for row, raw in supplied:
        assert (tmp_path / "other" / row["algorithm"] / row["digest"]).read_bytes() == raw


@pytest.mark.parametrize("defect", ["missing", "damaged"])
def test_incomplete_export_publishes_no_zip(preparation, supplied, tmp_path, defect):
    root = populated(tmp_path / "store", supplied)
    row = supplied[0][0]
    path = root / row["algorithm"] / row["digest"]
    if defect == "missing":
        path.unlink()
    else:
        path.write_bytes(b"wrong")
    target = tmp_path / "bundle.zip"
    with pytest.raises(preparation.OfflineInputError, match="every input"):
        preparation.export_bundle(root, target, [r for r, _ in supplied])
    assert not target.exists()
    assert not list(tmp_path.glob(".k5-bundle-*"))


def test_existing_export_is_never_replaced(preparation, supplied, tmp_path):
    target = tmp_path / "bundle.zip"
    target.write_bytes(b"original bundle")
    root = populated(tmp_path / "store", supplied)
    with pytest.raises(preparation.OfflineInputError, match="already exists"):
        preparation.export_bundle(root, target, [r for r, _ in supplied])
    assert target.read_bytes() == b"original bundle"


def test_changed_object_aborts_export_without_partial_output(
    preparation, supplied, tmp_path, monkeypatch
):
    root = populated(tmp_path / "store", supplied)
    verify = preparation._verify
    visits = []

    def changed(path, row):
        visits.append(path)
        if len(visits) == len(supplied) + 1:
            path.write_bytes(b"x" * row["bytes"])
        verify(path, row)

    monkeypatch.setattr(preparation, "_verify", changed)
    target = tmp_path / "bundle.zip"
    with pytest.raises(preparation.OfflineInputError, match="differs"):
        preparation.export_bundle(root, target, [r for r, _ in supplied])
    assert not target.exists() and not list(tmp_path.glob(".k5-bundle-*"))


def git(repo, *args):
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Offline input test",
            "-c",
            "user.email=offline@example.invalid",
            *args,
        ],
        stderr=subprocess.PIPE,
    )


def tracked_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "app.py").write_text("print('local source')\n")
    (repo / "LICENSE").write_text("Retained license notice\n")
    git(repo, "add", "app.py", "LICENSE")
    git(repo, "commit", "-qm", "Owned source")
    return repo


def test_source_export_uses_only_clean_tracked_head(preparation, supplied, tmp_path, monkeypatch):
    repo = tracked_repo(tmp_path)
    (repo / "private-untracked").write_text("must not be bundled")
    monkeypatch.setattr(preparation, "ROOT", repo)
    target = tmp_path / "bundle.zip"
    root = populated(tmp_path / "store", supplied)
    preparation.export_bundle(root, target, [r for r, _ in supplied], with_source=True)
    with ZipFile(target) as archive:
        source_names = {name for name in archive.namelist() if name.startswith("source/")}
        assert source_names == {"source/app.py", "source/LICENSE"}
        assert archive.read("source/LICENSE") == b"Retained license notice\n"
        manifest = json.loads(archive.read("offline-input-manifest.json"))
        assert manifest["source"]["commit"] == git(repo, "rev-parse", "HEAD").decode().strip()
        assert manifest["source"]["tree"] == git(repo, "rev-parse", "HEAD^{tree}").decode().strip()


def test_dirty_tracked_source_is_not_exported(preparation, supplied, tmp_path, monkeypatch):
    repo = tracked_repo(tmp_path)
    (repo / "app.py").write_text("changed source\n")
    monkeypatch.setattr(preparation, "ROOT", repo)
    target = tmp_path / "bundle.zip"
    with pytest.raises(preparation.OfflineInputError, match="clean tracked"):
        preparation.export_bundle(
            populated(tmp_path / "store", supplied),
            target,
            [r for r, _ in supplied],
            with_source=True,
        )
    assert not target.exists()


def test_tracked_source_symlink_aborts_without_publishing(
    preparation, supplied, tmp_path, monkeypatch
):
    repo = tracked_repo(tmp_path)
    external = tmp_path / "private-external"
    external.write_text("must not be exported")
    try:
        (repo / "alias").symlink_to(external)
    except OSError:
        pytest.skip("Host does not permit symlink creation")
    git(repo, "add", "alias")
    git(repo, "commit", "-qm", "Tracked alias must be refused")
    monkeypatch.setattr(preparation, "ROOT", repo)
    target = tmp_path / "bundle.zip"
    with pytest.raises(preparation.OfflineInputError, match="ordinary source"):
        preparation.export_bundle(
            populated(tmp_path / "store", supplied),
            target,
            [r for r, _ in supplied],
            with_source=True,
        )
    assert not target.exists() and not list(tmp_path.glob(".k5-bundle-*"))


def test_import_inventory_export_make_no_network_calls(
    preparation, supplied, tmp_path, monkeypatch
):
    def forbidden(*args, **kwargs):
        pytest.fail("Local input preparation attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    folder = tmp_path / "saved"
    folder.mkdir()
    for row, raw in supplied:
        (folder / row["filename"]).write_bytes(raw)
    rows = [r for r, _ in supplied]
    root = tmp_path / "store"
    assert preparation.import_inputs(root, [folder], rows)["complete"]
    assert preparation.inventory(root, rows)["complete"]
    assert preparation.export_bundle(root, tmp_path / "bundle.zip", rows)["complete"]


def test_required_supply_adds_local_inno_and_build_tools(
    preparation, supplied, tmp_path, monkeypatch
):
    repo = tmp_path / "source"
    (repo / "scripts").mkdir(parents=True)
    (repo / "windows/desktop").mkdir(parents=True)
    row = supplied[0][0]
    (repo / "scripts/build_desktop_payload.py").write_text(
        "def required_store_inputs():\n    return " + repr([row]) + "\n"
    )

    def identity(name, data):
        return {
            "filename": name,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "url": "https://provenance.invalid/" + name,
            "license": "MIT",
        }

    inno, tool = identity("inno.exe", b"installer"), identity("build.whl", b"backend")
    (repo / "windows/desktop/donors.json").write_text(json.dumps({"inno_setup": inno}))
    (repo / "windows/desktop/build-tools.json").write_text(
        json.dumps({"schema_version": 1, "wheels": [tool]})
    )
    monkeypatch.setattr(preparation, "ROOT", repo)
    result = preparation.required_inputs()
    assert {item["filename"] for item in result} == {row["filename"], "inno.exe", "build.whl"}
    assert all(item["references"] for item in result)
