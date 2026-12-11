"""Run the two reviewed input stages in one native maintainer preparation job.

The product builder still receives only the fully pinned offline archive. This
helper acquires build inputs before that builder runs; it does not relax pins.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from bootstrap_inputs import RELEASE_ID, REPOSITORY, SECRET_NAMES, TAG, require, sha
from draft_transport import DraftWorkspace


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--product-head", required=True)
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    options = parser.parse_args(argv)
    require(
        options.allow_private_draft_staging, "Explicit private preparation required"
    )
    require(not options.work.exists(), "Preparation directory already exists")
    options.work.mkdir()
    donor = options.work / "donor"
    assembly = options.work / "assembly"
    # The pinned preparation modules have explicit owned relative imports. Their
    # checked-out source directory is the only added import path.
    common = [sys.executable, "-B"]
    subprocess.run(
        common
        + [
            str(options.helpers / "bootstrap_inputs.py"),
            "--allow-private-draft-staging",
            "--product",
            str(options.product),
            "--expected-product-head",
            options.product_head,
            "--work",
            str(donor),
        ],
        check=True,
        timeout=3000,
    )
    receipt = json.loads((donor / "input-reconstruction-receipt.json").read_bytes())
    require(
        receipt["source_head"] == options.product_head
        and receipt["run_id"] == os.environ["GITHUB_RUN_ID"]
        and receipt["run_attempt"] == os.environ["GITHUB_RUN_ATTEMPT"]
        and receipt["verified_objects"] == 45
        and receipt["beta_qualified"] is False,
        "Fresh reconstruction producer differs",
    )
    supply = options.work / "reconstructed-supply.json"
    supply.write_text(
        json.dumps(
            {
                key: receipt[key]
                for key in (
                    "repository",
                    "release_id",
                    "tag",
                    "beta_qualified",
                    "reconstructed_store",
                    "auxiliary_inputs",
                )
            },
            sort_keys=True,
        )
        + "\n"
    )
    subprocess.run(
        common
        + [
            str(options.helpers / "assemble_inputs.py"),
            "--allow-private-draft-staging",
            "--product",
            str(options.product),
            "--helpers",
            str(options.helpers),
            "--recipe",
            str(options.helpers / "frozen-input-recipe.json"),
            "--supply",
            str(supply),
            "--work",
            str(assembly),
        ],
        check=True,
        timeout=1500,
    )
    manifest = assembly / "input-manifest.json"
    token = os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Short-lived preparation identity required")
    workspace = DraftWorkspace(
        {"repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG},
        token,
        allow_private_draft_staging=True,
    )
    for name in list(os.environ):
        if name.upper() in SECRET_NAMES:
            del os.environ[name]
    workspace._assert_release()
    asset = workspace._asset_index().get("input-manifest.json")
    checksum = sha(manifest)
    require(
        asset is not None
        and asset["state"] == "uploaded"
        and asset["size"] == manifest.stat().st_size
        and asset.get("digest") == "sha256:" + checksum,
        "Actual bound input manifest differs",
    )
    summary = {
        "manifest_asset_id": str(asset["id"]),
        "manifest_bytes": str(asset["size"]),
        "manifest_sha256": checksum,
    }
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.writelines(key + "=" + value + "\n" for key, value in summary.items())
    print(
        json.dumps(
            {
                "prepared_offline_objects": 45,
                "source_head": options.product_head,
                **summary,
                "beta_qualified": False,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
