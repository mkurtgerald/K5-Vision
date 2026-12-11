"""Verify qualification faults stay distinct and canonical payloads stay intact."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path

import pytest


@pytest.fixture
def helper():
    path = Path(__file__).parents[2] / "scripts/build_windows_rollback_fault_fixture.py"
    spec = importlib.util.spec_from_file_location("rollback_fault_fixture_test_helper", path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def canonical(tmp_path, helper):
    build = tmp_path / "canonical build"
    payload = build / "payload"
    bridge = payload / helper.SERVICE_SOURCE
    bridge.parent.mkdir(parents=True)
    bridge.write_text(
        '"""Service bridge fixture."""\n\n'
        'def main(argv=None):\n    """Original entry."""\n'
        "    value = argv or []\n    return len(value)\n\n"
        'if __name__ == "__main__":\n    raise SystemExit(main())\n'
    )
    (payload / "K5Vision.exe").write_bytes(b"MZcanonical launcher")
    (payload / "licenses").mkdir()
    (payload / "licenses/INSTALLATION-LICENSE.txt").write_text("Retained original notice")
    helper.load_helper("build_desktop_payload").write_manifest(
        payload, "a" * 40, build / "PayloadIdentity.generated.cs"
    )
    return build


def test_injects_exactly_one_failure_after_docstring_and_preserves_other_semantics(helper):
    original = (
        b'def unrelated():\n    return "retained"\n\n'
        b'def main(argv=None):\n    """Entry documentation."""\n'
        b"    # retained comment\n    return argv\n"
    )
    modified = helper.inject_startup_failure(original)
    tree = ast.parse(modified)
    main = tree.body[1]
    assert ast.get_docstring(main) == "Entry documentation."
    assert isinstance(main.body[1], ast.Raise)
    assert main.body[1].exc.args[0].value == helper.FAULT_MARKER
    del main.body[1]
    assert ast.dump(tree) == ast.dump(ast.parse(original))
    assert b"# retained comment" in modified
    namespace = {}
    exec(compile(modified, "qualification fixture", "exec"), namespace)
    assert namespace["unrelated"]() == "retained"
    with pytest.raises(RuntimeError, match="qualification-only rollback startup failure"):
        namespace["main"]([])


@pytest.mark.parametrize(
    "source",
    [
        b"def another():\n    return 0\n",
        b"async def main():\n    return 0\n",
        b'def main():\n    """No executable statement."""\n',
        b"def main():\n    pass\ndef main():\n    pass\n",
        b'def main():\n    raise RuntimeError("qualification-only rollback startup failure")\n',
    ],
)
def test_rejects_ambiguous_or_already_faulted_entry(helper, source):
    with pytest.raises(ValueError):
        helper.inject_startup_failure(source)


def test_preserves_crlf_service_source(helper):
    source = b'def main():\r\n    """Entry."""\r\n    return 0\r\n'
    changed = helper.inject_startup_failure(source)
    assert changed.count(b"\r\n") == source.count(b"\r\n") + 1


def test_admits_exact_manifest_and_separately_pinned_launcher(helper, canonical):
    payload = canonical / "payload"
    before = helper.verify_payload(
        payload, head_sha="a" * 40, launcher_sha256=helper.digest(payload / "K5Vision.exe")
    )
    assert set(before) == {
        helper.SERVICE_SOURCE,
        "licenses/INSTALLATION-LICENSE.txt",
        "payload-manifest.json",
        "K5Vision.exe",
    }


@pytest.mark.parametrize(
    "change",
    [
        "unlisted",
        "source",
        "launcher",
        "symlink",
        "case_alias",
        "traversal",
        "duplicate_key",
        "bytecode",
    ],
)
def test_refuses_untrusted_or_changed_canonical_payload(helper, canonical, change):
    payload = canonical / "payload"
    launcher_hash = helper.digest(payload / "K5Vision.exe")
    manifest_path = payload / "payload-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    if change == "unlisted":
        (payload / "unexpected.txt").write_text("extra")
    elif change == "source":
        (payload / helper.SERVICE_SOURCE).write_text("changed")
    elif change == "launcher":
        (payload / "K5Vision.exe").write_bytes(b"MZchanged launcher")
    elif change == "symlink":
        (payload / "linked").symlink_to(payload / "licenses", target_is_directory=True)
    elif change == "case_alias":
        manifest["files"].append(
            {**manifest["files"][0], "path": manifest["files"][0]["path"].upper()}
        )
        manifest_path.write_text(json.dumps(manifest))
    elif change == "traversal":
        manifest["files"][0]["path"] = "../outside"
        manifest_path.write_text(json.dumps(manifest))
    elif change == "duplicate_key":
        manifest_path.write_text('{"schema_version":1,"schema_version":1}')
    else:
        name = "runtime/Lib/site-packages/k5vision/__pycache__/service_setup.cpython-312.pyc"
        path = payload / name
        path.parent.mkdir()
        path.write_bytes(b"compiled bridge")
        manifest["files"].append(
            {"path": name, "bytes": path.stat().st_size, "sha256": helper.digest(path)}
        )
        manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        helper.verify_payload(payload, head_sha="a" * 40, launcher_sha256=launcher_hash)


def test_builds_only_separate_fault_artifacts_and_retains_canonical_payload(
    helper, canonical, tmp_path, monkeypatch
):
    builder = helper.load_helper("build_desktop_payload")
    compiler = helper.load_helper("compile_desktop_launcher")
    source_root = tmp_path / "fixture native source"
    native = source_root / "windows/desktop"
    native.mkdir(parents=True)
    (native / "QualificationNative.cs").write_text("class QualificationNative {}")
    (native / "K5Vision.iss").write_text("[Setup]\nAppName=Qualification")
    compiler.ROOT = source_root
    compiler.SOURCES = ("QualificationNative.cs",)
    monkeypatch.setattr(helper, "ROOT", source_root)
    monkeypatch.setattr(
        helper,
        "load_helper",
        lambda name: {"build_desktop_payload": builder, "compile_desktop_launcher": compiler}[name],
    )
    monkeypatch.setattr(helper.sys, "platform", "win32")
    windir = tmp_path / "Windows"
    csc = windir / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    csc.parent.mkdir(parents=True)
    csc.write_bytes(b"reviewed compiler fixture")
    monkeypatch.setenv("WINDIR", str(windir))
    iscc = tmp_path / "ISCC.exe"
    iscc.write_bytes(b"reviewed Inno fixture")
    commands = []

    def checked(argv, *, timeout):
        commands.append((argv, timeout))
        if argv[0] == str(csc):
            target = Path(
                next(value.removeprefix("/out:") for value in argv if value.startswith("/out:"))
            )
            target.write_bytes(
                b"MZfault launcher"
                + (target.parent.parent / "PayloadIdentity.generated.cs").read_bytes()
            )
            return b""
        assert argv[0] == str(iscc)
        target = Path(
            next(
                value.removeprefix("/DOutputRoot=")
                for value in argv
                if value.startswith("/DOutputRoot=")
            )
        )
        (target / "K5VisionSetup.exe").write_bytes(b"MZqualification-only fault Setup")
        return b"Compiler engine version: Inno Setup 6.4.3\r\n"

    monkeypatch.setattr(helper, "checked", checked)
    payload = canonical / "payload"
    original = helper.inventory(payload)
    output = tmp_path / "separate fault build"
    metadata = helper.build_fixture(
        canonical,
        output,
        head_sha="a" * 40,
        launcher_sha256=original["K5Vision.exe"]["sha256"],
        canonical_setup_sha256="b" * 64,
        iscc=iscc,
    )
    assert helper.inventory(payload) == original
    assert metadata["qualification_fault_fixture"] is True and metadata["beta_qualified"] is False
    assert metadata["canonical_setup_sha256"] == "b" * 64
    assert (
        metadata["canonical_payload_manifest_sha256"] == original["payload-manifest.json"]["sha256"]
    )
    assert metadata["canonical_payload_preserved"] is True
    assert metadata["base_source_head_sha"] == "a" * 40
    assert set(metadata["native_source_sha256"]) == {
        "windows/desktop/QualificationNative.cs",
        "windows/desktop/K5Vision.iss",
    }
    assert metadata["fixture_launcher_sha256"] != metadata["canonical_launcher_sha256"]
    assert metadata["source_sha256_before"] != metadata["source_sha256_after"]
    assert json.loads((output / "rollback-fault-package.json").read_text()) == metadata
    assert len(commands) == 2
    with pytest.raises(ValueError, match="must be new"):
        helper.build_fixture(
            canonical,
            output,
            head_sha="a" * 40,
            launcher_sha256=metadata["canonical_launcher_sha256"],
            canonical_setup_sha256="b" * 64,
            iscc=iscc,
        )


def test_native_compiler_receives_no_action_credentials(helper, monkeypatch):
    observed = {}

    def run(argv, **options):
        observed.update(options)
        return type("Completed", (), {"returncode": 0, "stdout": b"finite compiler result"})()

    monkeypatch.setattr(helper.subprocess, "run", run)
    monkeypatch.setenv("GH_TOKEN", "synthetic-test-only")
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-test-only")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "synthetic-test-only")
    monkeypatch.setenv("SYSTEMROOT", "retained-system-root")
    helper.checked(["compiler.exe"], timeout=180)
    assert not helper.SECRET_ENVIRONMENT & {key.upper() for key in observed["env"]}
    assert observed["env"]["SYSTEMROOT"] == "retained-system-root"
    assert observed["timeout"] == 180
