"""Verify earlier pinned inputs and freshly assemble this run's R4 source.

This emits current staging evidence. It does not execute a new Go build or
relabel earlier reconstruction or native qualification as current evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from bootstrap_inputs import RELEASE_ID, REPOSITORY, SECRET_NAMES, TAG, require, sha
from draft_transport import DraftWorkspace

MANIFEST_NAME = "input-manifest-r5-20261211.json"
SUPPLY_NAME = "reconstructed-supply-r5-20261211.json"


def child_environment():
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in SECRET_NAMES
    }


def retain_receipt(work, receipt, workspace):
    suffix = str(receipt["run_id"]) + "-attempt-" + str(receipt["run_attempt"])
    path = work / "input-staging-reuse-receipt.json"
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    proof = work / "input-staging-reuse-proof.zip"
    with zipfile.ZipFile(proof, "x", compression=zipfile.ZIP_DEFLATED) as output:
        output.write(path, path.name)
        manifest = work / "assembly" / MANIFEST_NAME
        if manifest.is_file() and not manifest.is_symlink():
            output.write(manifest, manifest.name)
    workspace.upload("input-staging-reuse-receipt-" + suffix + ".json", path)
    workspace.upload("input-staging-reuse-proof-" + suffix + ".zip", proof)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--product-head", required=True)
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    options = parser.parse_args(argv)
    require(
        options.allow_private_draft_staging
        and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes"
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_REF")
        == "refs/heads/codex/private-beta-qualification-20261211-r5"
        and os.environ.get("GITHUB_EVENT_NAME") == "push"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.name == "nt",
        "Actual approved R4 Windows input staging required",
    )
    require(
        re.fullmatch(r"[a-f0-9]{40}", options.product_head),
        "Actual published R4 source required",
    )
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    require(
        re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
        "Actual R4 staging identity required",
    )
    actual = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=options.product,
        env=child_environment(),
        text=True,
    ).strip()
    require(actual == options.product_head, "Actual R4 checkout differs")
    require(
        not options.work.exists() and not options.work.is_symlink(),
        "Fresh input staging directory required",
    )
    options.work.mkdir()
    supply = options.helpers / SUPPLY_NAME
    original = json.loads(supply.read_bytes())
    recipe = options.helpers / "frozen-input-recipe.json"
    frozen = json.loads(recipe.read_bytes())
    require(frozen["product_head"] == options.product_head, "Fresh R4 recipe differs")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    workspace = DraftWorkspace(
        {"repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG},
        token,
        allow_private_draft_staging=True,
    )
    workspace._assert_release()
    receipt = {
        "schema_version": 1,
        "scope": "existing_pinned_input_reuse_and_fresh_source_assembly",
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "source_head": options.product_head,
        "controller_sha": os.environ["GITHUB_SHA"],
        "run_id": int(run_id),
        "run_attempt": int(attempt),
        "input_staging_passed": False,
        "reused_supply_provenance": original["provenance"],
        "public_dependency_acquisition": False,
        "new_go_build_executed": False,
        "new_reconstruction_proof_claimed": False,
        "native_tests_executed": False,
        "beta_qualified": False,
        "public_release": False,
    }
    summary = None
    try:
        subprocess.run(
            [
                sys.executable,
                "-B",
                str(options.helpers / "assemble_inputs.py"),
                "--allow-private-draft-staging",
                "--product",
                str(options.product),
                "--helpers",
                str(options.helpers),
                "--recipe",
                str(recipe),
                "--supply",
                str(supply),
                "--work",
                str(options.work / "assembly"),
            ],
            check=True,
            timeout=1500,
        )
        manifest = options.work / "assembly" / MANIFEST_NAME
        workspace._assert_release()
        asset = workspace._asset_index().get(MANIFEST_NAME)
        checksum = sha(manifest)
        require(
            asset is not None
            and asset["state"] == "uploaded"
            and asset["size"] == manifest.stat().st_size
            and asset.get("digest") == "sha256:" + checksum,
            "Actual R4 input manifest differs",
        )
        summary = {
            "manifest_asset_id": str(asset["id"]),
            "manifest_bytes": str(asset["size"]),
            "manifest_sha256": checksum,
        }
        receipt.update(
            input_staging_passed=True,
            verified_dependency_objects=45,
            frozen_archives_admitted=5,
            manifest_name=MANIFEST_NAME,
            **summary,
        )
    except Exception as error:  # noqa: BLE001 -- retain finite current staging failure proof
        receipt["failure_kind"] = type(error).__name__
    finally:
        retain_receipt(options.work, receipt, workspace)
    if summary is not None:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.writelines(
                key + "=" + value + "\n" for key, value in summary.items()
            )
    print(
        json.dumps(
            {
                "input_staging_passed": receipt["input_staging_passed"],
                "new_go_build_executed": False,
                "beta_qualified": False,
            },
            sort_keys=True,
        )
    )
    return 0 if receipt["input_staging_passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- no private response text in public log
        print(
            json.dumps(
                {
                    "input_staging_passed": False,
                    "failure_kind": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
