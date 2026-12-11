"""Reproduce the exact owned historical baseline using retained transport inputs.

Only the old builder's URL opener is supplied locally. Its source, donor pins,
archive and executable checks, model checks, package build and smoke checks run
unchanged. This qualification helper does not modify the current installer.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from zipfile import ZipFile

BASELINE = "b21cdfb1bb5b8605c77f7dac0957cc6651bd0bd5"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def admitted(path, size, expected, algorithm="sha256"):
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size == size,
        "Retained input size/type differs",
    )
    require(digest(path, algorithm) == expected, "Retained input digest differs")
    return path


def source_manifest(root):
    manifest = json.loads((root / "baseline-source-manifest.json").read_bytes())
    require(manifest["source_head"] == BASELINE, "Historical source head differs")
    for row in manifest["files"]:
        name = PurePosixPath(row["path"])
        require(
            name.parts[0] == "source"
            and not name.is_absolute()
            and ".." not in name.parts
            and "\\" not in row["path"]
            and ":" not in row["path"],
            "Historical source path differs",
        )
        path = admitted(root / row["path"], row["bytes"], row["sha256"])
        raw = path.read_bytes()
        require(
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            == row["git_blob"],
            "Historical Git blob differs",
        )
    return manifest


def transport_rows(current_inputs, historical_inputs, baseline_manifest):
    current = json.loads((current_inputs / "offline-input-manifest.json").read_bytes())
    result = {}
    for row in current["inputs"]:
        source = admitted(
            current_inputs / "dependencies" / row["store_path"],
            row["bytes"],
            row["digest"],
            row["algorithm"],
        )
        for reference in row["references"]:
            url = reference["provenance"]
            if url.startswith("https://"):
                value = (source, row["bytes"], row["digest"], row["algorithm"])
                require(
                    url not in result or result[url] == value, "Ambiguous retained URL"
                )
                result[url] = value
    for row in baseline_manifest["extra_inputs"]:
        source = admitted(
            historical_inputs / row["path"],
            row["bytes"],
            row["digest"],
            row["algorithm"],
        )
        require(row["url"].startswith("https://"), "Historical URL differs")
        result[row["url"]] = (source, row["bytes"], row["digest"], row["algorithm"])
    return result


def local_opener(rows):
    def open_retained(url, *, timeout):
        require(
            timeout == 180 and type(url) is str and url in rows,
            "Unretained URL refused",
        )
        path, size, expected, algorithm = rows[url]
        admitted(path, size, expected, algorithm)
        return path.open("rb")

    return open_retained


def materialize_wheels(current_inputs, destination):
    require(not destination.exists(), "Historical wheel directory exists")
    destination.mkdir()
    source = current_inputs / "source/windows/desktop"
    donors = json.loads((source / "donors.json").read_bytes())
    tools = json.loads((source / "build-tools.json").read_bytes())
    rows = donors["wheels"] + tools["wheels"]
    for row in rows:
        archive = admitted(
            current_inputs / "dependencies/sha256" / row["sha256"],
            row["bytes"],
            row["sha256"],
        )
        target = destination / row["filename"]
        require(not target.exists(), "Duplicate historical wheel filename")
        shutil.copyfile(archive, target)
    return len(rows)


def extract_stock_worker(historical_inputs, manifest, destination):
    row = manifest["extra_inputs"][0]
    archive = admitted(historical_inputs / row["path"], row["bytes"], row["digest"])
    source = json.loads(
        (
            historical_inputs / "source/src/k5vision/data/mediamtx-donor-manifest.json"
        ).read_bytes()
    )
    matches = [x for x in source["artifacts"] if x["platform"] == "windows_amd64"]
    require(len(matches) == 1, "Historical worker declaration differs")
    pin = matches[0]
    require(pin["executable"] == "mediamtx.exe", "Historical worker name differs")
    with ZipFile(archive) as zipped:
        require(
            zipped.namelist().count("mediamtx.exe") == 1,
            "Historical worker member differs",
        )
        raw = zipped.read("mediamtx.exe")
    require(
        len(raw) == pin["executable_bytes"]
        and hashlib.sha256(raw).hexdigest() == pin["executable_sha256"],
        "Historical worker bytes differ",
    )
    require(not destination.exists(), "Historical worker output exists")
    destination.write_bytes(raw)
    return destination


def build(historical_inputs, current_inputs, output, caddy):
    require(
        sys.platform == "win32" and sys.maxsize > 2**32, "Native Windows x64 required"
    )
    manifest = source_manifest(historical_inputs)
    rows = transport_rows(current_inputs, historical_inputs, manifest)
    root = historical_inputs / "source"
    require(
        (root / "windows/desktop/donors.json").read_bytes()
        == (current_inputs / "source/windows/desktop/donors.json").read_bytes(),
        "Baseline donor declarations changed",
    )
    work = output.parent / "baseline-local-transport"
    require(not work.exists(), "Historical transport output exists")
    work.mkdir()
    worker = extract_stock_worker(historical_inputs, manifest, work / "mediamtx.exe")
    wheels = work / "wheels"
    count = materialize_wheels(current_inputs, wheels)
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("PIP_")
    }
    environment.update(
        PIP_CONFIG_FILE=os.devnull,
        PIP_NO_INDEX="1",
        PIP_FIND_LINKS=wheels.resolve().as_uri(),
        PIP_DISABLE_PIP_VERSION_CHECK="1",
    )
    os.environ.clear()
    os.environ.update(environment)
    path = root / "scripts/build_desktop_payload.py"
    spec = importlib.util.spec_from_file_location("_k5_historical_builder", path)
    require(
        spec is not None and spec.loader is not None, "Historical builder unavailable"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    # Transport-only injection: the original builder's admission and execution
    # functions remain intact, including archive/model checks and smoke tests.
    module.urlopen = local_opener(rows)
    donor = json.loads((root / "windows/desktop/donors.json").read_bytes())
    python_archive = admitted(
        current_inputs / "dependencies/sha256" / donor["python"]["sha256"],
        donor["python"]["bytes"],
        donor["python"]["sha256"],
    )
    module.build(
        SimpleNamespace(
            output=output,
            head_sha=BASELINE,
            media_exe=worker,
            gateway_exe=caddy,
            python_archive=python_archive,
        )
    )
    receipt = {
        "schema_version": 1,
        "source_head": BASELINE,
        "source_tree": manifest["source_tree"],
        "source_files": len(manifest["files"]),
        "builder_sha256": digest(path),
        "transport_only_adapter": True,
        "historical_builder_source_modified": False,
        "original_admission_checks_executed": True,
        "local_wheel_count": count,
        "media_worker_sha256": digest(worker),
        "media_worker_is_historical_stock": True,
        "current_media_worker_substituted": False,
    }
    (work / "baseline-build-receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n"
    )
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-inputs", type=Path, required=True)
    parser.add_argument("--current-inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--caddy", type=Path, required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            build(args.historical_inputs, args.current_inputs, args.output, args.caddy)
        )
    )


if __name__ == "__main__":
    main()
