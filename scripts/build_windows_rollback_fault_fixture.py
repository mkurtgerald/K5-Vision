"""Build a deliberately unhealthy upgrade solely for native rollback qualification.

The production payload and product source are never edited. The caller must
retain this fixture separately from the candidate: its Setup, launcher and seal
have distinct identities, and this artifact can never qualify as a beta.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SERVICE_SOURCE = "runtime/Lib/site-packages/k5vision/service_setup.py"
SERVICE_BYTECODE = "runtime/Lib/site-packages/k5vision/__pycache__/service_setup.cpython-312.pyc"
SERVICE_FILENAME = "k5vision/service_setup.py"
FAULT_MARKER = "qualification-only rollback startup failure"
HASH = re.compile(r"[0-9a-f]{64}\Z")
SECRET_ENVIRONMENT = {
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_RESULTS_URL",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate manifest key")
        result[key] = value
    return result


def ordinary(path, *, directory=False):
    value = path.lstat()
    require(
        not stat.S_ISLNK(value.st_mode)
        and not getattr(value, "st_file_attributes", 0) & 0x400
        and (stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode)),
        "Ordinary fixture input required",
    )
    return value


def inventory(payload):
    ordinary(payload, directory=True)
    result = {}
    for parent, directories, files in os.walk(payload, followlinks=False):
        for name in directories:
            ordinary(Path(parent) / name, directory=True)
        for name in files:
            path = Path(parent) / name
            value = ordinary(path)
            relative = path.relative_to(payload).as_posix()
            result[relative] = {"sha256": digest(path), "bytes": value.st_size}
            require(len(result) <= 100000, "Fixture inventory exceeds bound")
    require(sum(item["bytes"] for item in result.values()) <= 4 * 1024**3, "Payload exceeds bound")
    return result


def compile_service_bytecode(source):
    """Reproduce the sealed cache without importing or executing its code."""
    require(
        sys.implementation.name == "cpython"
        and sys.version_info[:3] == (3, 12, 10)
        and sys.implementation.cache_tag == "cpython-312"
        and sys.pycache_prefix is None,
        "Service bytecode requires exact CPython 3.12.10 without a cache prefix",
    )
    require(type(source) is bytes and 0 < len(source) <= 1024**2, "Service source exceeds bound")
    with tempfile.TemporaryDirectory(prefix="k5-rollback-bytecode-") as owned:
        temporary = Path(owned)
        source_path, cache_path = temporary / "service_setup.py", temporary / "service_setup.pyc"
        source_path.write_bytes(source)
        py_compile.compile(
            str(source_path),
            cfile=str(cache_path),
            dfile=SERVICE_FILENAME,
            doraise=True,
            optimize=0,
            invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
        )
        require(cache_path.stat().st_size <= 16 * 1024**2, "Service bytecode exceeds bound")
        raw = cache_path.read_bytes()
    require(
        raw[:4] == importlib.util.MAGIC_NUMBER
        and int.from_bytes(raw[4:8], "little") == 3
        and raw[8:16] == importlib.util.source_hash(source),
        "Service checked-hash bytecode header differs",
    )
    return raw


def service_bytecode_member(names):
    """Admit only the canonical opt-zero cache, never an alternate import path."""
    prefix = "runtime/lib/site-packages/k5vision/"
    matches = [
        name
        for name in names
        if name.casefold().startswith(prefix + "__pycache__/service_setup.")
        or name.casefold() in {prefix + "service_setup.pyc", prefix + "service_setup.pyo"}
    ]
    require(
        not matches or matches == [SERVICE_BYTECODE],
        "Service bytecode path or optimization differs",
    )
    return bool(matches)


def verify_payload(payload, *, head_sha, launcher_sha256):
    """Require exact bytes and inventory, including the separately pinned launcher."""
    require(re.fullmatch(r"[0-9a-f]{40}", head_sha) is not None, "Source identity differs")
    require(HASH.fullmatch(launcher_sha256) is not None, "Canonical launcher pin required")
    manifest_path = payload / "payload-manifest.json"
    ordinary(manifest_path)
    require(0 < manifest_path.stat().st_size <= 16 * 1024**2, "Manifest exceeds bound")
    manifest = json.loads(manifest_path.read_bytes(), object_pairs_hook=unique_object)
    require(
        type(manifest) is dict
        and set(manifest) == {"schema_version", "head_sha", "files"}
        and type(manifest["schema_version"]) is int
        and manifest["schema_version"] == 1
        and manifest["head_sha"] == head_sha
        and type(manifest["files"]) is list
        and 1 <= len(manifest["files"]) <= 100000,
        "Canonical manifest identity differs",
    )
    expected, seen = {}, set()
    for row in manifest["files"]:
        require(
            type(row) is dict and set(row) == {"path", "bytes", "sha256"}, "Manifest row differs"
        )
        name = row["path"]
        require(type(name) is str and len(name) <= 1024, "Manifest path differs")
        path = PurePosixPath(name)
        require(
            name == path.as_posix()
            and not path.is_absolute()
            and not any(part in {"", ".", ".."} for part in path.parts)
            and "\\" not in name
            and ":" not in name
            and name not in {"K5Vision.exe", "payload-manifest.json"}
            and name.casefold() not in seen,
            "Unsafe or duplicate manifest path",
        )
        require(
            type(row["bytes"]) is int
            and 0 <= row["bytes"] <= 1024**3
            and type(row["sha256"]) is str
            and HASH.fullmatch(row["sha256"]) is not None,
            "Manifest content pin differs",
        )
        expected[name] = {"bytes": row["bytes"], "sha256": row["sha256"]}
        seen.add(name.casefold())
    require(SERVICE_SOURCE in expected, "Canonical service bridge is absent")
    has_bytecode = service_bytecode_member(expected)
    if has_bytecode:
        require(
            expected[SERVICE_SOURCE]["bytes"] <= 1024**2
            and 16 <= expected[SERVICE_BYTECODE]["bytes"] <= 16 * 1024**2,
            "Service source or bytecode exceeds bound",
        )
    observed = inventory(payload)
    require(
        set(observed) == set(expected) | {"K5Vision.exe", "payload-manifest.json"},
        "Canonical payload inventory differs",
    )
    require(
        all(observed[name] == row for name, row in expected.items()),
        "Canonical payload bytes differ",
    )
    require(observed["K5Vision.exe"]["sha256"] == launcher_sha256, "Canonical launcher differs")
    if has_bytecode:
        require(
            (payload / SERVICE_BYTECODE).read_bytes()
            == compile_service_bytecode((payload / SERVICE_SOURCE).read_bytes()),
            "Service bytecode does not reproduce its admitted source",
        )
    with (payload / "K5Vision.exe").open("rb") as stream:
        require(stream.read(2) == b"MZ", "Canonical native launcher is absent")
    return observed


def inject_startup_failure(source):
    """Insert exactly one raise after main's docstring, preserving other bytes."""
    require(type(source) is bytes and 0 < len(source) <= 1024**2, "Service source exceeds bound")
    text = source.decode("utf-8", errors="strict")
    require(FAULT_MARKER not in text, "Source already contains the fixture fault")
    tree = ast.parse(text)
    functions = [
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"
    ]
    require(len(functions) == 1 and functions[0].body, "Exact service main entry is required")
    function = functions[0]
    index = 1 if ast.get_docstring(function, clean=False) is not None else 0
    require(index < len(function.body), "Service main has no executable body")
    statement = function.body[index]
    lines = text.splitlines(keepends=True)
    target = lines[statement.lineno - 1]
    indentation = target[: len(target) - len(target.lstrip())]
    require(
        indentation and not indentation.strip() and "\t" not in indentation,
        "Main indentation differs",
    )
    newline = "\r\n" if target.endswith("\r\n") else "\n"
    lines.insert(
        statement.lineno - 1, indentation + f'raise RuntimeError("{FAULT_MARKER}")' + newline
    )
    result = "".join(lines).encode("utf-8")
    altered = ast.parse(result)
    changed_main = next(
        node for node in altered.body if isinstance(node, ast.FunctionDef) and node.name == "main"
    )
    require(isinstance(changed_main.body[index], ast.Raise), "Fault statement did not bind to main")
    del changed_main.body[index]
    require(
        ast.dump(tree, include_attributes=False) == ast.dump(altered, include_attributes=False),
        "Fault insertion changed unrelated source semantics",
    )
    return result


def load_helper(name):
    path = ROOT / "scripts" / (name + ".py")
    ordinary(path)
    spec = importlib.util.spec_from_file_location("k5_rollback_fixture_" + name, path)
    require(spec is not None and spec.loader is not None, "Build helper unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked(argv, *, timeout):
    environment = {
        key: value for key, value in os.environ.items() if key.upper() not in SECRET_ENVIRONMENT
    }
    completed = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=environment,
        timeout=timeout,
        check=False,
    )
    require(completed.returncode == 0, "Native fault fixture build failed")
    require(len(completed.stdout) <= 4 * 1024**2, "Compiler output exceeds bound")
    return completed.stdout


def build_fixture(
    canonical_build, output, *, head_sha, launcher_sha256, iscc, canonical_setup_sha256=None
):
    require(sys.platform == "win32", "Fault fixture compilation requires actual Windows")
    canonical_build, output, iscc = (path.absolute() for path in (canonical_build, output, iscc))
    ordinary(canonical_build, directory=True)
    ordinary(iscc)
    require(not output.exists() and not output.is_symlink(), "Fixture output must be new")
    require(
        type(canonical_setup_sha256) is str and HASH.fullmatch(canonical_setup_sha256) is not None,
        "Canonical Setup identity is required",
    )
    require(
        canonical_build.resolve() not in output.resolve().parents
        and output.resolve() not in canonical_build.resolve().parents,
        "Canonical and fixture trees must be independent",
    )
    canonical_payload = canonical_build / "payload"
    before = verify_payload(canonical_payload, head_sha=head_sha, launcher_sha256=launcher_sha256)
    output.mkdir(parents=True)
    payload = output / "payload"
    shutil.copytree(canonical_payload, payload)
    source = payload / SERVICE_SOURCE
    source.write_bytes(inject_startup_failure(source.read_bytes()))
    require(digest(source) != before[SERVICE_SOURCE]["sha256"], "Fixture startup fault is absent")
    has_bytecode = SERVICE_BYTECODE in before
    if has_bytecode:
        (payload / SERVICE_BYTECODE).write_bytes(compile_service_bytecode(source.read_bytes()))
    (payload / "K5Vision.exe").unlink()
    builder = load_helper("build_desktop_payload")
    builder.write_manifest(payload, head_sha, output / "PayloadIdentity.generated.cs")
    compiler = load_helper("compile_desktop_launcher")
    native_sources = [
        ROOT / "windows/desktop" / name for name in (*compiler.SOURCES, "K5Vision.iss")
    ]
    for path in native_sources:
        ordinary(path)
    native_source_hashes = {
        path.relative_to(ROOT).as_posix(): digest(path) for path in native_sources
    }
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    ordinary(csc)
    checked(compiler.command(output, csc), timeout=180)
    fixture_launcher = digest(payload / "K5Vision.exe")
    require(fixture_launcher != launcher_sha256, "Fixture launcher identity is not distinct")
    after = verify_payload(payload, head_sha=head_sha, launcher_sha256=fixture_launcher)
    require(set(before) == set(after), "Fault fixture inventory changed")
    changed = sorted(name for name in before if before[name] != after[name])
    expected_changes = [SERVICE_SOURCE, "K5Vision.exe", "payload-manifest.json"]
    if has_bytecode:
        expected_changes.append(SERVICE_BYTECODE)
    require(
        changed == sorted(expected_changes),
        "Fault fixture changed an unexpected payload member",
    )
    installer = output / "installer"
    installer.mkdir()
    compiled = checked(
        [
            str(iscc),
            "/DPayloadRoot=" + str(payload),
            "/DOutputRoot=" + str(installer),
            "/DLauncherSha=" + fixture_launcher,
            str(ROOT / "windows/desktop/K5Vision.iss"),
        ],
        timeout=600,
    )
    require(
        len(
            re.findall(
                rb"^Compiler engine version: Inno Setup 6\.4\.3(?:\s|$)", compiled, re.MULTILINE
            )
        )
        == 1,
        "Pinned Inno compiler engine differs",
    )
    setup = installer / "K5VisionSetup.exe"
    ordinary(setup)
    with setup.open("rb") as stream:
        require(stream.read(2) == b"MZ", "Native fault Setup is absent")
    require(
        verify_payload(canonical_payload, head_sha=head_sha, launcher_sha256=launcher_sha256)
        == before,
        "Canonical candidate changed during fixture compilation",
    )
    require(
        all(digest(ROOT / name) == value for name, value in native_source_hashes.items()),
        "Native rollback implementation changed during fixture compilation",
    )
    metadata = {
        "schema_version": 1,
        "qualification_fault_fixture": True,
        "fixture_kind": "sealed_service_bridge_main_startup_failure",
        "fixture_transformation": "insert_runtimeerror_after_service_setup_main_docstring",
        "beta_qualified": False,
        "head_sha": head_sha,
        "base_source_head_sha": head_sha,
        "canonical_setup_sha256": canonical_setup_sha256,
        "canonical_launcher_sha256": launcher_sha256,
        "canonical_payload_manifest_sha256": before["payload-manifest.json"]["sha256"],
        "canonical_payload_preserved": True,
        "native_source_sha256": native_source_hashes,
        "intentionally_changed_source": SERVICE_SOURCE,
        "source_sha256_before": before[SERVICE_SOURCE]["sha256"],
        "source_sha256_after": after[SERVICE_SOURCE]["sha256"],
        "changed_payload_members": changed,
        "fixture_launcher_sha256": fixture_launcher,
        "fixture_payload_manifest_sha256": after["payload-manifest.json"]["sha256"],
        "fixture_setup_sha256": digest(setup),
        "fixture_setup_bytes": setup.stat().st_size,
    }
    if has_bytecode:
        metadata["service_bytecode"] = {
            "compiler": "CPython 3.12.10",
            "cache_tag": "cpython-312",
            "invalidation": "checked-hash",
            "optimization": 0,
            "path": SERVICE_BYTECODE,
            "source_filename": SERVICE_FILENAME,
            "sha256_before": before[SERVICE_BYTECODE]["sha256"],
            "sha256_after": after[SERVICE_BYTECODE]["sha256"],
        }
    require(
        metadata["fixture_setup_sha256"] != canonical_setup_sha256,
        "Fault fixture Setup must differ from the canonical candidate",
    )
    (output / "rollback-fault-package.json").write_text(
        json.dumps(metadata, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--canonical-build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--canonical-launcher-sha256", required=True)
    parser.add_argument("--canonical-setup-sha256", required=True)
    parser.add_argument("--iscc", type=Path, required=True)
    options = parser.parse_args()
    metadata = build_fixture(
        options.canonical_build,
        options.output,
        head_sha=options.head_sha,
        launcher_sha256=options.canonical_launcher_sha256,
        canonical_setup_sha256=options.canonical_setup_sha256,
        iscc=options.iscc,
    )
    print(json.dumps(metadata, sort_keys=True))


if __name__ == "__main__":
    main()
