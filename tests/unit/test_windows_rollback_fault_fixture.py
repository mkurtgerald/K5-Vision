"""Verify qualification faults stay distinct and canonical payloads stay intact."""

from __future__ import annotations

import ast
import importlib.util
import json
import marshal
import py_compile
from pathlib import Path
from types import SimpleNamespace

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


@pytest.fixture
def pinned_compiler_contract(helper, monkeypatch):
    # Exercise the format algorithm on the portable interpreter. Actual Windows
    # CPython 3.12.10 compilation remains a separate native qualification.
    monkeypatch.setattr(
        helper,
        "sys",
        SimpleNamespace(
            implementation=SimpleNamespace(name="cpython", cache_tag="cpython-312"),
            version_info=(3, 12, 10),
            pycache_prefix=None,
            platform="win32",
        ),
    )


def seal_service_cache(helper, canonical, *, optimize=0, mode=None, filename=None, source=None):
    payload = canonical / "payload"
    original = payload / helper.SERVICE_SOURCE
    target = payload / helper.SERVICE_BYTECODE
    target.parent.mkdir(exist_ok=True)
    if source is not None:
        original.write_bytes(source)
    py_compile.compile(
        str(original),
        cfile=str(target),
        dfile=helper.SERVICE_FILENAME if filename is None else filename,
        doraise=True,
        optimize=optimize,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH if mode is None else mode,
    )
    helper.load_helper("build_desktop_payload").write_manifest(
        payload, "a" * 40, canonical / "PayloadIdentity.generated.cs"
    )
    return target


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


@pytest.mark.parametrize("with_bytecode", [False, True])
def test_builds_only_separate_fault_artifacts_and_retains_canonical_payload(
    helper, canonical, tmp_path, monkeypatch, pinned_compiler_contract, with_bytecode
):
    if with_bytecode:
        seal_service_cache(helper, canonical)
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
    expected_changes = [helper.SERVICE_SOURCE, "K5Vision.exe", "payload-manifest.json"]
    if with_bytecode:
        expected_changes.append(helper.SERVICE_BYTECODE)
        assert metadata["service_bytecode"] == {
            "compiler": "CPython 3.12.10",
            "cache_tag": "cpython-312",
            "invalidation": "checked-hash",
            "optimization": 0,
            "path": helper.SERVICE_BYTECODE,
            "source_filename": helper.SERVICE_FILENAME,
            "sha256_before": original[helper.SERVICE_BYTECODE]["sha256"],
            "sha256_after": helper.digest(output / "payload" / helper.SERVICE_BYTECODE),
        }
        raw = (output / "payload" / helper.SERVICE_BYTECODE).read_bytes()
        assert raw[8:16] == importlib.util.source_hash(
            (output / "payload" / helper.SERVICE_SOURCE).read_bytes()
        )
        code = marshal.loads(raw[16:])
        assert code.co_filename == helper.SERVICE_FILENAME
        namespace = {}
        exec(code, namespace)
        with pytest.raises(RuntimeError, match="qualification-only rollback startup failure"):
            namespace["main"]([])
    else:
        assert "service_bytecode" not in metadata
    assert metadata["changed_payload_members"] == sorted(expected_changes)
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


def test_admits_only_reproducible_opt_zero_checked_hash_cache(
    helper, canonical, pinned_compiler_contract
):
    target = seal_service_cache(helper, canonical)
    original = target.read_bytes()
    payload = canonical / "payload"
    before = helper.verify_payload(
        payload, head_sha="a" * 40, launcher_sha256=helper.digest(payload / "K5Vision.exe")
    )
    assert helper.SERVICE_BYTECODE in before
    assert (
        helper.compile_service_bytecode((payload / helper.SERVICE_SOURCE).read_bytes()) == original
    )
    assert target.read_bytes() == original


@pytest.mark.parametrize(
    "mode",
    [py_compile.PycInvalidationMode.TIMESTAMP, py_compile.PycInvalidationMode.UNCHECKED_HASH],
)
def test_refuses_unchecked_or_timestamp_service_cache(
    helper, canonical, pinned_compiler_contract, mode
):
    seal_service_cache(helper, canonical, mode=mode)
    payload = canonical / "payload"
    with pytest.raises(ValueError, match="does not reproduce"):
        helper.verify_payload(
            payload, head_sha="a" * 40, launcher_sha256=helper.digest(payload / "K5Vision.exe")
        )


@pytest.mark.parametrize("change", ["optimization", "filename", "stale_source", "code_body"])
def test_refuses_wrong_cache_code_even_when_its_manifest_is_resealed(
    helper, canonical, pinned_compiler_contract, change
):
    payload = canonical / "payload"
    original = (payload / helper.SERVICE_SOURCE).read_bytes()
    if change == "optimization":
        # A docstring gives -OO observably different semantics.
        target = seal_service_cache(helper, canonical, optimize=2)
    elif change == "filename":
        target = seal_service_cache(helper, canonical, filename="foreign/source.py")
    else:
        target = seal_service_cache(helper, canonical)
        if change == "stale_source":
            (payload / helper.SERVICE_SOURCE).write_bytes(original + b"\n# changed source\n")
        else:
            raw = target.read_bytes()
            other = compile(
                "raise RuntimeError('unrelated code')",
                helper.SERVICE_FILENAME,
                "exec",
                dont_inherit=True,
                optimize=0,
            )
            # Even a genuine checked-hash header cannot bless unrelated code.
            target.write_bytes(raw[:16] + marshal.dumps(other))
    helper.load_helper("build_desktop_payload").write_manifest(
        payload, "a" * 40, canonical / "PayloadIdentity.generated.cs"
    )
    with pytest.raises(ValueError, match="does not reproduce"):
        helper.verify_payload(
            payload, head_sha="a" * 40, launcher_sha256=helper.digest(payload / "K5Vision.exe")
        )


@pytest.mark.parametrize(
    "name",
    [
        "__pycache__/service_setup.cpython-312.opt-1.pyc",
        "__pycache__/service_setup.cpython-311.pyc",
        "__pycache__/SERVICE_SETUP.cpython-312.pyc",
        "service_setup.pyc",
        "service_setup.pyo",
    ],
)
def test_refuses_alternate_service_cache_import_paths(
    helper, canonical, pinned_compiler_contract, name
):
    target = seal_service_cache(helper, canonical)
    alternate = target.parents[1] / name
    alternate.parent.mkdir(exist_ok=True)
    target.replace(alternate)
    payload = canonical / "payload"
    helper.load_helper("build_desktop_payload").write_manifest(
        payload, "a" * 40, canonical / "PayloadIdentity.generated.cs"
    )
    with pytest.raises(ValueError, match="path or optimization"):
        helper.verify_payload(
            payload, head_sha="a" * 40, launcher_sha256=helper.digest(payload / "K5Vision.exe")
        )


@pytest.mark.parametrize("change", ["patch", "implementation", "cache_tag", "prefix"])
def test_bytecode_generation_refuses_an_unpinned_interpreter(
    helper, pinned_compiler_contract, change
):
    if change == "patch":
        helper.sys.version_info = (3, 12, 14)
    elif change == "implementation":
        helper.sys.implementation.name = "other"
    elif change == "cache_tag":
        helper.sys.implementation.cache_tag = "cpython-313"
    else:
        helper.sys.pycache_prefix = "/some/cache"
    with pytest.raises(ValueError, match="exact CPython 3.12.10"):
        helper.compile_service_bytecode(b"def main():\n    return 0\n")
