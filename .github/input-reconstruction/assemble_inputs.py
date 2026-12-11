"""Assemble five pinned inputs from reconstructed private supply and frozen source.

All binaries are admitted by existing hashes. Only source controller/gate files
are checked out with this orchestration. No product build runs during assembly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import zipfile
from pathlib import Path

from auxiliary_inputs import (
    BASELINE_BYTES,
    BASELINE_SHA,
    VALIDATION_BYTES,
    VALIDATION_SHA,
)
from bootstrap_inputs import (
    RELEASE_ID,
    REPOSITORY,
    SECRET_NAMES,
    TAG,
    admit_file,
    owned_module,
    require,
    run,
    safe_extract,
    sha,
)
from draft_transport import DraftWorkspace

INPUT_NAMES = {
    "source-and-inputs-r3-20261211.zip",
    "controller-r3-20261211.zip",
    "gates-r3-20261211.zip",
    "validation-tools-r3-20261211.zip",
    "baseline-aux-r3-20261211.zip",
}
PART_BYTES = 12 * 1024**2


def leaf(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)
        and ".." not in value,
        "Input name differs",
    )


def validate_recipe(value):
    require(
        value.get("schema_version") == 1
        and value.get("repository") == REPOSITORY
        and type(value.get("release_id")) is int
        and value["release_id"] == RELEASE_ID
        and value.get("tag") == TAG
        and re.fullmatch(r"[a-f0-9]{40}", value.get("product_head", ""))
        and type(value.get("source_file_count")) is int
        and value["source_file_count"] > 803
        and set(value.get("files", {})) == INPUT_NAMES,
        "Frozen input recipe scope differs",
    )
    for name, row in value["files"].items():
        leaf(name)
        require(
            type(row.get("bytes")) is int
            and 0 < row["bytes"] <= 1024**3
            and re.fullmatch(r"[a-f0-9]{64}", row.get("sha256", "")),
            "Frozen input pin differs",
        )
    for name, size, checksum in (
        ("validation-tools-r3-20261211.zip", VALIDATION_BYTES, VALIDATION_SHA),
        ("baseline-aux-r3-20261211.zip", BASELINE_BYTES, BASELINE_SHA),
    ):
        row = value["files"][name]
        require(
            row["bytes"] == size and row["sha256"] == checksum,
            "Unchanged auxiliary pin differs",
        )


def source_archive(row, helpers, output):
    entries = row.get("entries")
    require(
        isinstance(entries, list)
        and entries
        and len(entries) <= 128
        and len({r["filename"] for r in entries}) == len(entries),
        "Source input entries differ",
    )
    require(not output.exists(), "Source input archive output exists")
    try:
        with zipfile.ZipFile(output, "x", allowZip64=True) as archive:
            for item in entries:
                relative = item["source"]
                name = item["filename"]
                for value in (relative, name):
                    parts = Path(value).parts
                    require(
                        value
                        and not Path(value).is_absolute()
                        and ".." not in parts
                        and "\\" not in value
                        and ":" not in value,
                        "Source input path refused",
                    )
                path = helpers / relative
                admit_file(path, item["bytes"], item["sha256"])
                data = path.read_bytes()
                data.decode("utf-8", errors="strict")
                require(b"\0" not in data, "Source input is not ordinary text")
                info = zipfile.ZipInfo(name, tuple(item["date_time"]))
                for key in (
                    "compress_type",
                    "external_attr",
                    "create_system",
                    "internal_attr",
                ):
                    setattr(info, key, item[key])
                archive.writestr(info, data, compresslevel=item.get("compresslevel"))
        admit_file(output, row["bytes"], row["sha256"])
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def private_download(workspace, row, output):
    leaf(row["name"])
    require(
        type(row["asset_id"]) is int
        and row["asset_id"] > 0
        and type(row["bytes"]) is int
        and 0 < row["bytes"] <= 1024**3
        and re.fullmatch(r"[a-f0-9]{64}", row["sha256"]),
        "Actual private supply descriptor differs",
    )
    workspace._assert_release()
    with output.open("xb") as target:
        workspace._get_asset(row, target)
    admit_file(output, row["bytes"], row["sha256"])


def assemble(product, helpers, work, workspace, recipe, supply):
    validate_recipe(recipe)
    require(
        run(["git", "rev-parse", "HEAD"], cwd=product).decode().strip()
        == recipe["product_head"],
        "Frozen product checkout differs",
    )
    store_zip = work / "reconstructed-input-store.zip"
    private_download(workspace, supply["reconstructed_store"], store_zip)
    inputs = owned_module(
        product / "scripts/prepare_offline_build_inputs.py", "_k5_final_input_assembly"
    )
    rows = inputs.required_inputs()
    require(
        len(rows) == 45 and sum(r["bytes"] for r in rows) == 447697909,
        "Owned 45-object inventory differs",
    )
    with zipfile.ZipFile(store_zip) as archive:
        expected = {"dependencies/" + r["algorithm"] + "/" + r["digest"] for r in rows}
        require(
            set(archive.namelist())
            == expected | {"offline-input-manifest.json", "SHA256SUMS"}
            and len(archive.namelist()) == len(expected) + 2,
            "Reconstructed store archive inventory differs",
        )
    extracted = work / "owned-store"
    safe_extract(store_zip, extracted)
    store = extracted / "dependencies"
    verified = inputs.inventory(store, rows)
    require(
        verified["complete"] is True and verified["verified_objects"] == 45,
        "Reconstructed store content differs",
    )
    outputs = work / "inputs"
    outputs.mkdir()
    source_zip = outputs / "source-and-inputs-r3-20261211.zip"
    result = inputs.export_bundle(store, source_zip, rows, with_source=True)
    require(result["complete"] is True, "Owned source/input export failed")
    with zipfile.ZipFile(source_zip) as archive:
        manifest = json.loads(archive.read("offline-input-manifest.json"))
    require(
        manifest["source"]["commit"] == recipe["product_head"]
        and len(manifest["source"]["files"]) == recipe["source_file_count"],
        "Frozen source inventory differs",
    )
    for name in ("controller-r3-20261211.zip", "gates-r3-20261211.zip"):
        source_archive(recipe["files"][name], helpers, outputs / name)
    for name in ("validation-tools-r3-20261211.zip", "baseline-aux-r3-20261211.zip"):
        private_download(workspace, supply["auxiliary_inputs"][name], outputs / name)
    for name, row in recipe["files"].items():
        admit_file(outputs / name, row["bytes"], row["sha256"])
    return outputs


def stage_upload(workspace, files, work):
    """Bind actual server asset IDs only after all five whole files are admitted."""
    parts = work / "parts"
    parts.mkdir()
    manifest = {
        "schema_version": 1,
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "part_bytes": PART_BYTES,
        "files": {},
    }
    existing = workspace._asset_index()
    for name, source in sorted(files.items()):
        row = {"bytes": source.stat().st_size, "sha256": sha(source), "parts": []}
        with source.open("rb") as stream:
            while block := stream.read(PART_BYTES):
                part_name = name + ".part-" + f"{len(row['parts']):05d}"
                require(
                    part_name not in existing,
                    "Private input already exists; replacement refused",
                )
                path = parts / part_name
                with path.open("xb") as target:
                    target.write(block)
                workspace.upload(part_name, path)
                actual = workspace.uploaded[-1]
                checksum = hashlib.sha256(block).hexdigest()
                require(
                    actual["name"] == part_name
                    and actual["bytes"] == len(block)
                    and actual["sha256"] == checksum
                    and type(actual["asset_id"]) is int
                    and actual["asset_id"] > 0
                    and actual["draft"] is True
                    and actual["release_id"] == RELEASE_ID,
                    "Actual input upload differs",
                )
                row["parts"].append(
                    {
                        "name": part_name,
                        "asset_id": actual["asset_id"],
                        "bytes": len(block),
                        "sha256": checksum,
                    }
                )
                path.unlink()
        manifest["files"][name] = row
    require(len(manifest["files"]) == 5, "Five input archives are required")
    encoded = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    output = work / "input-manifest-r3-20261211.json"
    output.write_bytes(encoded)
    workspace.upload("input-manifest-r3-20261211.json", output)
    summary = {
        "schema_version": 1,
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "draft": True,
        "public_release": False,
        "actual_asset_ids_bound": True,
        "input_files": 5,
        "input_parts": sum(len(x["parts"]) for x in manifest["files"].values()),
        "bound_manifest_asset_id": workspace.uploaded[-1]["asset_id"],
        "bound_manifest_bytes": len(encoded),
        "bound_manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "beta_qualification_claimed": False,
    }
    print(
        "K5_PRIVATE_INPUT_ASSEMBLY=" + json.dumps(summary, sort_keys=True), flush=True
    )
    print(
        "K5_BOUND_INPUT_MANIFEST_JSON=" + encoded.decode().rstrip("\n"),
        flush=True,
    )
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--supply", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    options = parser.parse_args(argv)
    require(
        options.allow_private_draft_staging
        and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.name == "nt"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Approved Windows input assembly required",
    )
    require(not options.work.exists(), "Input assembly output exists")
    options.work.mkdir(parents=True)
    empty = options.work / "empty-download-index.json"
    empty.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "repository": REPOSITORY,
                "release_id": RELEASE_ID,
                "tag": TAG,
                "files": {},
            }
        )
    )
    workspace = DraftWorkspace(
        {
            "repository": REPOSITORY,
            "release_id": RELEASE_ID,
            "tag": TAG,
            "manifestfile": str(empty),
        },
        os.environ["GITHUB_TOKEN"],
        allow_private_draft_staging=True,
    )
    for name in list(os.environ):
        if name.upper() in SECRET_NAMES:
            del os.environ[name]
    release = workspace._assert_release()
    require(
        release.get("published_at") is None, "Private draft was previously published"
    )
    recipe = json.loads(options.recipe.read_bytes())
    supply = json.loads(options.supply.read_bytes())
    require(
        supply.get("repository") == REPOSITORY
        and supply.get("release_id") == RELEASE_ID
        and supply.get("tag") == TAG
        and supply.get("beta_qualified") is False,
        "Input reconstruction producer receipt scope differs",
    )
    outputs = assemble(
        options.product, options.helpers, options.work, workspace, recipe, supply
    )
    stage_upload(
        workspace, {name: outputs / name for name in INPUT_NAMES}, options.work
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print("Private input assembly failed: " + type(error).__name__, flush=True)
        raise SystemExit(1) from None
