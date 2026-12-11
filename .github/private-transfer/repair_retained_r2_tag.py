"""Repair only the exact observed, locally retained R2 draft metadata state."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

import private_transfer as transfer

OBSERVED_TAG = "untagged-67f6967d71a96eceef46"
INDEX_SHA = "a799af54dfe0fa1c12e1c91fdbeab4c44b0127b1e2a3f1468becd303328a9a2f"
ASSET_SHA = "89c34bbd0d435b0e9624cf2aab0e0fb18c14f8b2138cf9406a52fa7e8e4d84cc"


def asset_fingerprint(assets):
    transfer.require(
        isinstance(assets, list) and len(assets) == 93,
        "Exact retained R2 asset count differs",
    )
    rows = [
        {key: asset[key] for key in ("id", "name", "size", "digest", "state", "url")}
        for asset in assets
    ]
    transfer.require(
        len({row["id"] for row in rows}) == 93
        and all(row["state"] == "uploaded" for row in rows),
        "Retained R2 asset identities differ",
    )
    rows.sort(key=lambda row: row["id"])
    return hashlib.sha256(transfer.canonical(rows)).hexdigest()


def repair(api):
    release = api.json(transfer.RELEASE_URL)
    if release.get("tag_name") == transfer.TAG:
        transfer.guard_release(release)
        return {"retained_r2_tag_repaired": False, "already_correct": True}
    transfer.guard_release(release, tag=OBSERVED_TAG)
    envelope = transfer.extract_index(release.get("body", ""))
    index = envelope["index"]
    transfer.require(
        envelope["index_sha256"] == INDEX_SHA
        and index["repository"] == transfer.REPOSITORY
        and index["release_id"] == transfer.RELEASE_ID
        and index["tag"] == transfer.TAG
        and index["source_head"] == "74c152c372b0148234b0555cec4f1f5661c5e000"
        and index["controller_head"] == "a1ffa7cc32c933e9b86ecfa7b29cdde83165f09d"
        and index["run_id"] == 48861359263
        and index["run_attempt"] == 1,
        "Exact retained R2 private index differs",
    )
    transfer.require(
        asset_fingerprint(api.assets()) == ASSET_SHA,
        "Exact retained R2 live asset set differs",
    )
    body = release["body"]
    updated = api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"tag_name": transfer.TAG, "draft": True, "body": body},
    )
    transfer.guard_release(updated)
    transfer.require(
        updated.get("body") == body
        and transfer.extract_index(updated["body"])["index_sha256"] == INDEX_SHA
        and asset_fingerprint(api.assets()) == ASSET_SHA,
        "Retained R2 metadata repair changed body or assets",
    )
    final = api.release()
    transfer.require(
        final.get("body") == body, "Retained R2 body final readback differs"
    )
    return {
        "retained_r2_tag_repaired": True,
        "preserved_asset_count": 93,
        "preserved_index_sha256": INDEX_SHA,
        "published": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-approved-private-draft-write", action="store_true")
    options = parser.parse_args()
    transfer.require(
        options.allow_approved_private_draft_write,
        "Explicit exact metadata repair required",
    )
    transfer.runner_guard()
    transfer.require(
        os.environ.get("GITHUB_REF")
        == "refs/heads/codex/private-beta-qualification-20261211-r4"
        and os.environ.get("GITHUB_EVENT_NAME") == "push",
        "Exact R3 repair launch required",
    )
    result = repair(
        transfer.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 -- private index contains signed URLs
        print(
            json.dumps(
                {
                    "retained_r2_tag_repaired": False,
                    "failure_kind": type(error).__name__,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
