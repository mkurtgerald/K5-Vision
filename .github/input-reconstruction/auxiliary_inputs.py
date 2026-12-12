"""Reconstruct unchanged private validation/baseline archives from pinned inputs."""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from bootstrap_inputs import admit_file, fetch_pin, owned_module, require, run

HERE = Path(__file__).resolve().parent
VALIDATION_BYTES = 154672264
VALIDATION_SHA = "d5a50e63e2757290e36f98669c7bbdc1c137d83473b7456fbec468ce2deea90c"
BASELINE_BYTES = 30729877
BASELINE_SHA = "788e8adaafa0cc856718d707f95c245f76de38def97d80066893e7367a16f0f9"
BASELINE_HEAD = "b21cdfb1bb5b8605c77f7dac0957cc6651bd0bd5"
BASELINE_TREE = "1047d2512f078e7562316eedaa029503d29b46a2"
STOCK_MEDIA = {
    "path": "extras/mediamtx_v1.21.2_windows_amd64.zip",
    "url": "https://github.com/bluenviron/mediamtx/releases/download/v1.21.2/mediamtx_v1.21.2_windows_amd64.zip",
    "algorithm": "sha256",
    "digest": "a84224f5a490855684e62ba6fb71e80ea2a5e16aed61883bb58380290e93e467",
    "bytes": 28583662,
}
PERSON_URL = "https://raw.githubusercontent.com/openvinotoolkit/open_model_zoo/6697dead54ed1cdd664b0313189c2cb52ee6335e/models/intel/person-detection-retail-0013/assets/person-detection-retail-0013.png"


def relative_path(value):
    require(isinstance(value, str) and value, "Input member path absent")
    path = PurePosixPath(value)
    require(
        not path.is_absolute()
        and ".." not in path.parts
        and "\\" not in value
        and ":" not in value
        and path.as_posix() == value,
        "Input member path refused",
    )
    return path


def pypi_exact_url(row):
    name = Path(row["path"]).name
    pieces = name.split("-")
    require(len(pieces) >= 5 and name.endswith(".whl"), "Wheel filename differs")
    distribution, version = pieces[:2]
    url = "https://pypi.org/pypi/{}/{}/json".format(
        urllib.parse.quote(distribution, safe=""), urllib.parse.quote(version, safe="")
    )
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read(2 * 1024**2 + 1)
    require(len(raw) <= 2 * 1024**2, "Pinned wheel metadata exceeds bound")
    matches = [
        r
        for r in json.loads(raw).get("urls", [])
        if r.get("filename") == name
        and r.get("size") == row["bytes"]
        and r.get("digests", {}).get("sha256") == row["sha256"]
    ]
    require(len(matches) == 1, "Exact validation wheel absent")
    selected = matches[0]["url"]
    parsed = urllib.parse.urlsplit(selected)
    require(
        parsed.scheme == "https"
        and parsed.hostname == "files.pythonhosted.org"
        and not parsed.username
        and not parsed.password,
        "Validation wheel host differs",
    )
    return selected


def write_validation_archive(members, output):
    manifest_path = HERE / "validation-tool-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    pins = {row["path"]: row for row in manifest["files"]}
    entries = json.loads((HERE / "validation-zip-entries.json").read_bytes())
    require(
        set(members) == set(pins) | {"validation-tool-manifest.json"}
        and set(members) == {r["filename"] for r in entries}
        and len(entries) == 15,
        "Validation archive member inventory differs",
    )
    for name, row in pins.items():
        relative_path(name)
        admit_file(members[name], row["bytes"], row["sha256"])
    require(
        members["validation-tool-manifest.json"].read_bytes()
        == manifest_path.read_bytes(),
        "Validation tool manifest differs",
    )
    require(not output.exists(), "Validation archive output exists")
    try:
        with zipfile.ZipFile(output, "x", allowZip64=True) as archive:
            for row in entries:
                relative_path(row["filename"])
                info = zipfile.ZipInfo(row["filename"], tuple(row["date_time"]))
                for key in (
                    "compress_type",
                    "external_attr",
                    "create_system",
                    "internal_attr",
                ):
                    setattr(info, key, row[key])
                with (
                    members[row["filename"]].open("rb") as source,
                    archive.open(info, "w") as target,
                ):
                    shutil.copyfileobj(source, target, length=1024**2)
        admit_file(output, VALIDATION_BYTES, VALIDATION_SHA)
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def acquire_validation(product, store, work, output):
    manifest_path = HERE / "validation-tool-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    members = {"validation-tool-manifest.json": manifest_path}
    tool = json.loads(
        (product / "src/k5vision/data/mediamtx-donor-test-tools.json").read_bytes()
    )
    for row in manifest["files"]:
        name = row["path"]
        relative_path(name)
        local = store / "sha256" / row["sha256"]
        if local.exists():
            admit_file(local, row["bytes"], row["sha256"])
            members[name] = local
            continue
        target = work / name
        if name.startswith("wheels/"):
            url = pypi_exact_url(row)
        elif name == manifest["ffmpeg_archive"]:
            require(tool["sha256"] == row["sha256"], "Development FFmpeg pin differs")
            url = tool["url"]
        elif name == manifest["person_fixture"]:
            url = PERSON_URL
        else:
            raise RuntimeError("Unknown validation input")
        fetch_pin(url, target, row["bytes"], row["sha256"])
        members[name] = target
    write_validation_archive(members, output)


def baseline_members(product, stock_archive):
    admit_file(stock_archive, STOCK_MEDIA["bytes"], STOCK_MEDIA["digest"])
    observed_tree = (
        run(["git", "rev-parse", BASELINE_HEAD + "^{tree}"], cwd=product)
        .decode()
        .strip()
    )
    require(observed_tree == BASELINE_TREE, "Historical baseline tree differs")
    source = owned_module(
        product / "scripts/prepare_offline_build_inputs.py", "_k5_baseline_source"
    )
    members, rows = {}, []
    for name, raw, mode in source._source_files(BASELINE_HEAD):
        relative_path(name)
        path = "source/" + name
        members[path] = raw
        checksum = hashlib.sha1(
            b"blob " + str(len(raw)).encode() + b"\0" + raw
        ).hexdigest()
        rows.append(
            {
                "path": path,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "git_blob": checksum,
                "mode": mode,
            }
        )
    require(len(rows) == 630, "Historical baseline source count differs")
    manifest = {
        "schema_version": 1,
        "source_head": BASELINE_HEAD,
        "source_tree": BASELINE_TREE,
        "files": rows,
        "extra_inputs": [STOCK_MEDIA],
    }
    members[STOCK_MEDIA["path"]] = stock_archive
    members["baseline-source-manifest.json"] = (
        json.dumps(manifest, indent=2) + "\n"
    ).encode()
    return members


def write_baseline_archive(product, stock_archive, output):
    members = baseline_members(product, stock_archive)
    require(not output.exists(), "Baseline archive output exists")
    try:
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                timestamp = (
                    (2026, 11, 27, 18, 10, 24)
                    if name == "baseline-source-manifest.json"
                    else (2026, 11, 27, 18, 10, 22)
                )
                info = zipfile.ZipInfo(name, timestamp)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system, info.external_attr, info.internal_attr = (
                    3,
                    0o600 << 16,
                    0,
                )
                if isinstance(data, Path):
                    with data.open("rb") as source, archive.open(info, "w") as target:
                        shutil.copyfileobj(source, target, length=1024**2)
                else:
                    archive.writestr(info, data)
        admit_file(output, BASELINE_BYTES, BASELINE_SHA)
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def acquire_auxiliary(product, store, work):
    require(not work.exists(), "Auxiliary reconstruction directory exists")
    work.mkdir(parents=True)
    validation = work / "validation-tools.zip"
    acquire_validation(product, store, work / "validation", validation)
    stock = work / "stock-mediamtx.zip"
    fetch_pin(STOCK_MEDIA["url"], stock, STOCK_MEDIA["bytes"], STOCK_MEDIA["digest"])
    baseline = work / "baseline-aux.zip"
    write_baseline_archive(product, stock, baseline)
    return {"validation-tools.zip": validation, "baseline-aux.zip": baseline}
