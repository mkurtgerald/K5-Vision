"""Inventory, import and export exact local inputs; never acquire from a network."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]


class OfflineInputError(ValueError):
    """Local supply is incomplete, changed, aliased or not admitted."""


def _ordinary(path: Path, *, directory: bool) -> None:
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & 0x400
        or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    ):
        raise OfflineInputError("Local input is not an ordinary file or directory")


def _volume_type(path: Path) -> int:
    if os.name != "nt":
        return 3
    query = ctypes.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    query.argtypes = [ctypes.c_wchar_p]
    query.restype = ctypes.c_uint32
    return query(path.anchor)


def _local(path: Path, *, create: bool = False) -> Path:
    value = os.fspath(path)
    if (
        not value
        or value.startswith(("\\\\", "//"))
        or "://" in value
        or re.match(r"[A-Za-z][A-Za-z0-9+.-]+:", value)
    ):
        raise OfflineInputError("A local directory is required")
    path = Path(os.path.abspath(value))
    if _volume_type(path) not in {2, 3, 5, 6}:
        raise OfflineInputError("A local fixed or removable volume is required")
    for parent in reversed((path, *path.parents)):
        try:
            _ordinary(parent, directory=True)
        except FileNotFoundError:
            if create:
                parent.mkdir()
                _ordinary(parent, directory=True)
    return path


def _filename(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or PurePosixPath(value).name != value
        or value in {".", ".."}
        or any(c in value for c in "\\:\r\n\0")
    ):
        raise OfflineInputError("Input filename is invalid")
    return value


def _descriptor(row: dict) -> dict:
    if type(row) is not dict:
        raise OfflineInputError("Input content identity is invalid")
    algorithm = row.get("algorithm", "sha256")
    checksum = row.get("digest", row.get(algorithm))
    size = row.get("bytes")
    if (
        algorithm not in {"sha256", "sha384"}
        or type(size) is not int
        or size <= 0
        or not isinstance(checksum, str)
        or re.fullmatch(r"[0-9a-f]{" + str(64 if algorithm == "sha256" else 96) + r"}", checksum)
        is None
    ):
        raise OfflineInputError("Input content identity is invalid")
    provenance = row.get("provenance", row.get("url", row.get("source_url", "local declaration")))
    name = row.get("filename", PurePosixPath(str(provenance).split("?", 1)[0]).name)
    return {
        "algorithm": algorithm,
        "digest": checksum,
        "bytes": size,
        "filename": _filename(name),
        "provenance": str(provenance),
        **({"license": row["license"]} if "license" in row else {}),
    }


def required_inputs() -> list[dict]:
    """Read owned build declarations without importing any dependency runtime."""
    spec = importlib.util.spec_from_file_location(
        "_k5_offline_build_payload_inputs", ROOT / "scripts/build_desktop_payload.py"
    )
    if spec is None or spec.loader is None:
        raise OfflineInputError("Owned payload builder is unavailable")
    builder = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(spec.name)
    sys.modules[spec.name] = builder
    try:
        spec.loader.exec_module(builder)
        rows = list(builder.required_store_inputs())
    finally:
        if previous is None:
            sys.modules.pop(spec.name, None)
        else:
            sys.modules[spec.name] = previous
    donors = json.loads((ROOT / "windows/desktop/donors.json").read_bytes())
    rows.append(donors["inno_setup"])
    tools = ROOT / "windows/desktop/build-tools.json"
    if tools.exists() or tools.is_symlink():
        _ordinary(tools, directory=False)
        document = json.loads(tools.read_bytes())
        if document.get("schema_version") != 1 or not isinstance(document.get("wheels"), list):
            raise OfflineInputError("Local build-tool declaration is invalid")
        rows.extend(document["wheels"])
    result = {}

    def donor_licenses(value):
        if isinstance(value, dict):
            if "sha256" in value and "bytes" in value and "license" in value:
                yield (value["sha256"], value["bytes"]), value["license"]
            for nested in value.values():
                yield from donor_licenses(nested)
        elif isinstance(value, list):
            for nested in value:
                yield from donor_licenses(nested)

    licenses = dict(donor_licenses(donors))
    for raw in rows:
        row = _descriptor(raw)
        if "license" not in row and (row["digest"], row["bytes"]) in licenses:
            row["license"] = licenses[(row["digest"], row["bytes"])]
        if row["algorithm"] == "sha384":
            row["license"] = "Apache-2.0"
        key = (row["algorithm"], row["digest"])
        if key in result:
            if result[key]["bytes"] != row["bytes"]:
                raise OfflineInputError("Conflicting input sizes")
            if row not in result[key]["references"]:
                result[key]["references"].append(row)
        else:
            result[key] = {**row, "references": [row]}
    return [result[key] for key in sorted(result)]


def _identity(path: Path) -> tuple:
    info = path.lstat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _verify(path: Path, row: dict) -> None:
    _ordinary(path, directory=False)
    before = _identity(path)
    if before[2] != row["bytes"]:
        raise OfflineInputError("Local input size differs")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, row["algorithm"]).hexdigest()
    _ordinary(path, directory=False)
    if actual != row["digest"] or _identity(path) != before:
        raise OfflineInputError("Local input hash or identity differs")


def inventory(root: Path, rows: list[dict]) -> dict:
    root = _local(root)
    inputs = []
    for row in rows:
        path = root / row["algorithm"] / row["digest"]
        _local(path.parent)
        try:
            _verify(path, row)
        except FileNotFoundError:
            status = "missing"
        except (OfflineInputError, OSError):
            status = "damaged"
        else:
            status = "verified"
        inputs.append(
            {**row, "store_path": row["algorithm"] + "/" + row["digest"], "status": status}
        )
    return {
        "schema_version": 1,
        "network_used": False,
        "required_objects": len(rows),
        "verified_objects": sum(row["status"] == "verified" for row in inputs),
        "required_bytes": sum(row["bytes"] for row in rows),
        "complete": all(row["status"] == "verified" for row in inputs),
        "inputs": inputs,
    }


def _publish_new(temporary: Path, destination: Path) -> None:
    # Windows rename refuses an existing destination. POSIX link gives the same
    # atomic no-overwrite result without a check-then-replace window.
    if os.name == "nt":
        os.rename(temporary, destination)
    else:
        os.link(temporary, destination)
        temporary.unlink()


def _import_file(source: Path, target: Path, row: dict) -> None:
    _verify(source, row)
    parent = _local(target.parent, create=True)
    descriptor, name = tempfile.mkstemp(prefix=".k5-input-", dir=parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as original:
            copied = 0
            while block := original.read(min(1024 * 1024, row["bytes"] + 1 - copied)):
                copied += len(block)
                if copied > row["bytes"]:
                    raise OfflineInputError("A local candidate changed during import")
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        _verify(temporary, row)
        try:
            _publish_new(temporary, target)
        except FileExistsError:
            _verify(target, row)
    finally:
        temporary.unlink(missing_ok=True)


def import_inputs(root: Path, folders: list[Path], rows: list[dict]) -> dict:
    root = _local(root, create=True)
    before = inventory(root, rows)
    if any(row["status"] == "damaged" for row in before["inputs"]):
        raise OfflineInputError("Existing input store is damaged; no object was overwritten")
    missing = {
        (row["algorithm"], row["digest"]): row
        for row in before["inputs"]
        if row["status"] == "missing"
    }
    sizes = {row["bytes"] for row in missing.values()}
    ignored = 0
    for folder in folders:
        folder = _local(folder)
        _ordinary(folder, directory=True)
        for directory, directories, files in os.walk(folder, followlinks=False):
            ordinary_directories = []
            for name in directories:
                try:
                    _ordinary(Path(directory) / name, directory=True)
                except (OfflineInputError, OSError):
                    ignored += 1
                else:
                    ordinary_directories.append(name)
            directories[:] = ordinary_directories
            for name in files:
                candidate = Path(directory) / name
                try:
                    _ordinary(candidate, directory=False)
                    size = candidate.lstat().st_size
                except (OfflineInputError, OSError):
                    ignored += 1
                    continue
                if size not in sizes:
                    continue
                for key, row in list(missing.items()):
                    if row["bytes"] != size:
                        continue
                    try:
                        _verify(candidate, row)
                    except (OfflineInputError, OSError):
                        continue
                    _import_file(candidate, root / row["store_path"], row)
                    del missing[key]
            if not missing:
                break
    result = inventory(root, rows)
    result["ignored_nonordinary_entries"] = ignored
    return result


def _git(arguments: list[str]) -> bytes:
    result = subprocess.run(["git", "-C", str(ROOT), *arguments], capture_output=True)
    if result.returncode:
        raise OfflineInputError("Owned Git source could not be read")
    return result.stdout


def _clean_source() -> tuple[str, str]:
    if _git(["status", "--porcelain=v1", "--untracked-files=no"]):
        raise OfflineInputError("Source export requires a clean tracked tree")
    return (
        _git(["rev-parse", "HEAD"]).decode().strip(),
        _git(["rev-parse", "HEAD^{tree}"]).decode().strip(),
    )


def _source_files(head: str):
    entries = []
    for row in _git(["ls-tree", "-rz", "--full-tree", head]).split(b"\0"):
        if not row:
            continue
        identity, raw_name = row.split(b"\t", 1)
        mode, kind, checksum = identity.decode().split()
        name = raw_name.decode("utf-8")
        path = PurePosixPath(name)
        if (
            mode not in {"100644", "100755"}
            or kind != "blob"
            or path.is_absolute()
            or any(part in {".", ".."} or part.casefold() == ".git" for part in path.parts)
            or any(character in name for character in "\\:\r\n\0")
        ):
            raise OfflineInputError("Tracked source entry is not portable ordinary source")
        entries.append((name, checksum, mode))
    source = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "--batch"],
        input="".join(checksum + "\n" for _, checksum, _ in entries).encode(),
        capture_output=True,
    )
    if source.returncode:
        raise OfflineInputError("Tracked Git blobs could not be read")
    cursor = 0
    for name, checksum, mode in entries:
        end = source.stdout.index(b"\n", cursor)
        actual, kind, size = source.stdout[cursor:end].decode().split()
        size = int(size)
        cursor = end + 1
        if (
            actual != checksum
            or kind != "blob"
            or source.stdout[cursor + size : cursor + size + 1] != b"\n"
        ):
            raise OfflineInputError("Tracked Git blob identity differs")
        yield name, source.stdout[cursor : cursor + size], mode
        cursor += size + 1
    if cursor != len(source.stdout):
        raise OfflineInputError("Tracked Git blob response is incomplete")


def _entry(archive: ZipFile, name: str, raw: bytes, checksums: dict, *, executable=False) -> None:
    info = ZipInfo(name)
    info.create_system = 3
    info.compress_type = ZIP_DEFLATED
    info.external_attr = (0o100755 if executable else 0o100644) << 16
    archive.writestr(info, raw)
    checksums[name] = hashlib.sha256(raw).hexdigest()


def export_bundle(root: Path, output: Path, rows: list[dict], *, with_source=False) -> dict:
    report = inventory(root, rows)
    if not report["complete"]:
        raise OfflineInputError("Export requires every input object to be present and verified")
    output = Path(output).absolute()
    parent = _local(output.parent)
    _ordinary(parent, directory=True)
    if output.exists() or output.is_symlink():
        raise OfflineInputError("Export destination already exists")
    source_identity = _clean_source() if with_source else None
    descriptor, name = tempfile.mkstemp(prefix=".k5-bundle-", suffix=".zip", dir=parent)
    os.close(descriptor)
    temporary = Path(name)
    checksums = {}
    manifest = {
        "schema_version": 1,
        "network_used": False,
        "dependency_root": "dependencies",
        "inputs": report["inputs"],
        "source": None,
    }
    try:
        with ZipFile(temporary, "w", allowZip64=True) as archive:
            for row in report["inputs"]:
                path = root / row["store_path"]
                _verify(path, row)
                before = _identity(path)
                identity = hashlib.new(row["algorithm"])
                checksum = hashlib.sha256()
                info = ZipInfo("dependencies/" + row["store_path"])
                info.create_system = 3
                info.compress_type = ZIP_STORED
                info.external_attr = 0o100644 << 16
                size = 0
                with (
                    path.open("rb") as original,
                    archive.open(info, "w", force_zip64=True) as target,
                ):
                    while block := original.read(min(1024 * 1024, row["bytes"] + 1 - size)):
                        target.write(block)
                        size += len(block)
                        if size > row["bytes"]:
                            raise OfflineInputError("An input changed during export")
                        identity.update(block)
                        checksum.update(block)
                if (
                    size != row["bytes"]
                    or identity.hexdigest() != row["digest"]
                    or _identity(path) != before
                ):
                    raise OfflineInputError("An input changed during export")
                checksums[info.filename] = checksum.hexdigest()
            if source_identity is not None:
                head, tree = source_identity
                manifest["source"] = {"commit": head, "tree": tree, "root": "source", "files": []}
                for name, raw, mode in _source_files(head):
                    target = "source/" + name
                    _entry(archive, target, raw, checksums, executable=mode == "100755")
                    manifest["source"]["files"].append(
                        {"path": target, "bytes": len(raw), "sha256": checksums[target]}
                    )
                if _clean_source() != source_identity:
                    raise OfflineInputError("Source changed during export")
            _entry(
                archive,
                "offline-input-manifest.json",
                (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
                checksums,
            )
            sums = "".join(f"{checksum}  {name}\n" for name, checksum in sorted(checksums.items()))
            _entry(archive, "SHA256SUMS", sums.encode(), {})
        _publish_new(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    with output.open("rb") as stream:
        bundle_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "schema_version": 1,
        "network_used": False,
        "complete": True,
        "objects": len(rows),
        "source_included": with_source,
        "bundle_bytes": output.stat().st_size,
        "bundle_sha256": bundle_sha256,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "import", "export"):
        command = commands.add_parser(name)
        command.add_argument("--dependency-root", type=Path, required=True)
        if name == "import":
            command.add_argument(
                "--from", dest="folders", type=Path, action="append", required=True
            )
        if name == "export":
            command.add_argument("--output", type=Path, required=True)
            command.add_argument("--with-source", action="store_true")
    args = parser.parse_args()
    try:
        rows = required_inputs()
        if args.command == "inventory":
            result = inventory(args.dependency_root, rows)
        elif args.command == "import":
            result = import_inputs(args.dependency_root, args.folders, rows)
        else:
            result = export_bundle(
                args.dependency_root, args.output, rows, with_source=args.with_source
            )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["complete"] else 1
    except (OfflineInputError, OSError, ValueError) as error:
        message = (
            str(error) if isinstance(error, OfflineInputError) else "Local input preparation failed"
        )
        print(message, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
