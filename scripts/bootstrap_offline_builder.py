"""Assemble native Windows build tools exclusively from admitted local objects.

This maintainer utility has no acquisition or package-index fallback. Operators
continue to install the ordinary graphical K5 installer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"pip", "hatchling", "packaging", "pathspec", "pluggy", "trove-classifiers"}


def admitted(store: Path, identity: dict) -> Path:
    digest = identity.get("sha256")
    size = identity.get("bytes")
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or type(size) is not int
        or not 0 < size < 512 * 1024**2
    ):
        raise ValueError("Build-tool identity is invalid")
    path = store / "sha256" / digest
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or path.is_symlink()
        or getattr(info, "st_file_attributes", 0) & 0x400
        or info.st_size != size
    ):
        raise ValueError("A required local build tool is missing or changed")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("A local build-tool checksum does not match")
    return path


def extract_local(archive: Path, destination: Path) -> None:
    with ZipFile(archive) as zipped:
        entries = zipped.infolist()
        if len({entry.filename for entry in entries}) != len(entries):
            raise ValueError("Build-tool archive has duplicate paths")
        total = 0
        for entry in entries:
            path = PurePosixPath(entry.filename)
            total += entry.file_size
            if (
                not entry.filename
                or "\\" in entry.filename
                or ":" in entry.filename
                or path.is_absolute()
                or ".." in path.parts
                or entry.external_attr >> 16 & 0o170000 == 0o120000
                or entry.file_size > 64 * 1024**2
                or total > 256 * 1024**2
            ):
                raise ValueError("Build-tool archive path or size is invalid")
            target = destination.joinpath(*path.parts)
            if target.exists() and not (entry.is_dir() and target.is_dir()):
                raise ValueError("Build-tool archive would overwrite another input")
        zipped.extractall(destination)


def assemble(store: Path, output: Path, *, assemble_only: bool, install_compiler: bool) -> dict:
    if not assemble_only and sys.platform != "win32":
        raise ValueError("Executing build tools requires native Windows")
    if install_compiler and assemble_only:
        raise ValueError("Assembly-only mode cannot execute an installer")
    if store.is_symlink() or not store.is_dir():
        raise ValueError("An ordinary local dependency-store directory is required")
    donors = json.loads((ROOT / "windows/desktop/donors.json").read_bytes())
    tools = json.loads((ROOT / "windows/desktop/build-tools.json").read_bytes())
    wheels = tools.get("wheels", [])
    if len(wheels) != len(TOOLS) or {item.get("name") for item in wheels} != TOOLS:
        raise ValueError("Build-tool wheel inventory differs")
    # Admit every input before creating output or executing any program.
    python = admitted(store, donors["python"])
    compiler = admitted(store, donors["inno_setup"])
    admitted_wheels = [(item, admitted(store, item)) for item in wheels]
    workers = []
    for name in ("mediamtx", "caddy"):
        manifest = json.loads((ROOT / f"src/k5vision/data/{name}-donor-manifest.json").read_bytes())
        entries = [item for item in manifest["artifacts"] if item["platform"] == "windows_amd64"]
        if len(entries) != 1:
            raise ValueError("Native worker inventory differs")
        item = entries[0]
        archive = admitted(
            store,
            {"sha256": item["sha256"], "bytes": item.get("archive_bytes", item.get("size_bytes"))},
        )
        with ZipFile(archive) as zipped:
            member = item["executable"]
            if member != name + ".exe" or zipped.namelist().count(member) != 1:
                raise ValueError("Native worker archive member differs")
            raw = zipped.read(member)
        if (
            len(raw) != item["executable_bytes"]
            or hashlib.sha256(raw).hexdigest() != item["executable_sha256"]
        ):
            raise ValueError("Native worker executable checksum differs")
        workers.append((name, raw))
    if output.exists() or output.is_symlink():
        raise ValueError("Build-tool output must be new")
    output.mkdir(parents=True)
    runtime = output / "python"
    runtime.mkdir()
    extract_local(python, runtime)
    site = runtime / "Lib/site-packages"
    site.mkdir(parents=True)
    for _identity, archive in admitted_wheels:
        extract_local(archive, site)
    (runtime / "python312._pth").write_bytes(
        b"python312.zip\r\n.\r\nLib/site-packages\r\nimport site\r\n"
    )
    installer = output / "innosetup-6.4.3.exe"
    shutil.copyfile(compiler, installer)
    worker_root = output / "workers"
    worker_root.mkdir()
    for name, raw in workers:
        (worker_root / (name + ".exe")).write_bytes(raw)
    expected = {item["name"]: item["version"] for item in wheels}
    native_verified = False
    compiler_installed = False
    if not assemble_only:
        environment = {
            key: value for key, value in os.environ.items() if not key.startswith("PIP_")
        }
        environment.update(
            PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1"
        )
        smoke = (
            "import importlib.metadata,json; "
            "import pip,hatchling,packaging,pathspec,pluggy,trove_classifiers; "
            f"expected={expected!r}; "
            "assert all(importlib.metadata.version(k)==v for k,v in expected.items()); "
            "print(json.dumps({'local_build_tools_verified':True}))"
        )
        subprocess.run(
            [str(runtime / "python.exe"), "-I", "-B", "-c", smoke],
            env=environment,
            check=True,
            timeout=30,
        )
        native_verified = True
        if install_compiler:
            subprocess.run(
                [
                    str(installer),
                    "/VERYSILENT",
                    "/SUPPRESSMSGBOXES",
                    "/NORESTART",
                    "/SP-",
                    "/DIR=" + str(output / "compiler"),
                ],
                check=True,
                timeout=180,
            )
            compiler_installed = (output / "compiler/ISCC.exe").is_file()
            if not compiler_installed:
                raise ValueError("The local installer compiler was not installed")
    result = {
        "schema_version": 1,
        "network_required": False,
        "assembled": True,
        "native_tool_execution_verified": native_verified,
        "compiler_installed": compiler_installed,
        "python_archive_sha256": donors["python"]["sha256"],
        "compiler_installer_sha256": donors["inno_setup"]["sha256"],
        "build_tool_versions": expected,
        "python": "python/python.exe",
        "compiler_installer": installer.name,
        "worker_executables": {name: "workers/" + name + ".exe" for name, _raw in workers},
    }
    (output / "offline-build-tools.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--assemble-only", action="store_true")
    parser.add_argument("--install-compiler", action="store_true")
    options = parser.parse_args()
    print(
        json.dumps(
            assemble(
                options.dependency_root,
                options.output,
                assemble_only=options.assemble_only,
                install_compiler=options.install_compiler,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
