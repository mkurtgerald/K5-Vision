"""Stage bounded, owner-retained test tools for the pending-update boot guest."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ordinary(path):
    info = path.lstat()
    require(
        not path.is_symlink() and not getattr(info, "st_file_attributes", 0) & 0x400,
        "Fixture source alias refused",
    )
    return info


def prepare(product, store, output, package):
    require(
        os.name == "nt" and sys.version_info[:3] == (3, 12, 10),
        "Pinned Windows test runtime required",
    )
    require(not output.exists(), "Pending boot fixture output already exists")
    output.mkdir()
    runtime = output / "runtime"
    runtime.mkdir()
    python = json.loads((product / "windows/desktop/donors.json").read_bytes())[
        "python"
    ]
    archive = store / "sha256" / python["sha256"]
    require(
        ordinary(archive).st_size == python["bytes"]
        and digest(archive) == python["sha256"],
        "Retained CPython test tool differs",
    )
    with ZipFile(archive) as zipped:
        entries = zipped.infolist()
        require(
            len({entry.filename for entry in entries}) == len(entries),
            "Duplicate Python test tool member",
        )
        require(
            sum(entry.file_size for entry in entries) <= 128 * 1024**2,
            "Python test tool exceeds bound",
        )
        for entry in entries:
            name = PurePosixPath(entry.filename)
            require(
                not name.is_absolute()
                and ".." not in name.parts
                and "\\" not in entry.filename
                and ":" not in entry.filename
                and entry.external_attr >> 16 & 0o170000 != 0o120000,
                "Python test tool path differs",
            )
        zipped.extractall(runtime)
    helper_path = product / "tests/integration/installed_integration_admission.py"
    spec = importlib.util.spec_from_file_location(
        "k5_boot_stage_dependencies", helper_path
    )
    require(
        spec is not None and spec.loader is not None,
        "Owned test dependency helper absent",
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    site = runtime / "Lib/site-packages"
    site.parent.mkdir()
    helper._stage_test_dependencies(site)
    psutil = importlib.util.find_spec("psutil")
    require(
        psutil is not None and psutil.origin is not None,
        "Admitted psutil test tool absent",
    )
    psutil_root = Path(psutil.origin).parent
    for parent, directories, files in os.walk(psutil_root):
        for name in (*directories, *files):
            ordinary(Path(parent) / name)
    shutil.copytree(
        psutil_root, site / "psutil", ignore=shutil.ignore_patterns("__pycache__")
    )
    package_root = site / "k5vision"
    package_root.mkdir()
    for name in ("__init__.py", "windows_identity_security.py"):
        source = product / "src/k5vision" / name
        ordinary(source)
        shutil.copyfile(source, package_root / name)
    for name in (
        "test_windows_update_rollback.py",
        "windows_service_acceptance.py",
        "windows_process_identity.py",
    ):
        source = product / "tests/integration" / name
        ordinary(source)
        target = output / "tests/integration" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    shutil.copyfile(
        ROOT / "guest_pending_update.py", output / "guest_pending_update.py"
    )
    (runtime / "python312._pth").write_text(
        "python312.zip\r\n.\r\nLib/site-packages\r\nimport site\r\n",
        encoding="ascii",
        newline="",
    )
    configuration = {
        "head_sha": package["head_sha"],
        "setup_sha256": package["setup_sha256"],
        "launcher_sha256": package["launcher_sha256"],
        "manifest_sha256": package["payload_manifest_sha256"],
        "installed": r"C:\Program Files\K5 Vision",
        "profile": r"C:\ProgramData\K5Vision",
        "setup": r"C:\K5GuestWitness\K5VisionSetup.exe",
    }
    (output / "input.json").write_text(json.dumps(configuration, sort_keys=True) + "\n")
    rows = []
    for path in sorted(output.rglob("*")):
        info = ordinary(path)
        if path.is_file():
            rows.append(
                {
                    "path": path.relative_to(output).as_posix(),
                    "bytes": info.st_size,
                    "sha256": digest(path),
                }
            )
    require(
        0 < len(rows) <= 2048 and sum(row["bytes"] for row in rows) <= 128 * 1024**2,
        "Pending boot test stage exceeds bound",
    )
    manifest = {"schema_version": 1, "scope": "qualification tools only", "files": rows}
    (output / "stage-manifest.json").write_text(
        json.dumps(manifest, sort_keys=True) + "\n"
    )
    return {
        "files": len(rows),
        "bytes": sum(row["bytes"] for row in rows),
        "manifest_sha256": digest(output / "stage-manifest.json"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--dependency-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--package", type=Path, required=True)
    options = parser.parse_args()
    package = json.loads(options.package.read_bytes())
    print(
        json.dumps(
            prepare(options.product, options.dependency_root, options.output, package),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
