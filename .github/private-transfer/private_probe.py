"""Prove the exact approved private asset route before expensive preparation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

import private_transfer as transfer

# Only the checked-out, owned transport implementation is admitted here.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "input-reconstruction"))
from draft_transport import DraftWorkspace


def download_probe(url, expected):
    transfer.signed_url(url, transfer.utcnow())
    opener = urllib.request.build_opener(transfer.NoRedirect())
    # This CDN request has no repository identity or Authorization header.
    request = urllib.request.Request(
        url, headers={"User-Agent": "K5-private-route-probe"}
    )
    with opener.open(request, timeout=60) as response:
        transfer.require(
            response.status == 200, "Private probe download status differs"
        )
        transfer.signed_url(response.geturl(), transfer.utcnow())
        raw = response.read(len(expected) + 1)
    transfer.require(
        raw == expected
        and hashlib.sha256(raw).digest() == hashlib.sha256(expected).digest(),
        "Private probe bytes differ",
    )
    return raw


def exact_asset(asset, *, name, descriptor):
    transfer.require(
        asset.get("id") == descriptor["asset_id"]
        and asset.get("name") == name
        and asset.get("state") == "uploaded"
        and asset.get("size") == descriptor["bytes"]
        and asset.get("digest") == "sha256:" + descriptor["sha256"]
        and asset.get("url")
        == transfer.API + "/releases/assets/" + str(descriptor["asset_id"]),
        "Exact private probe metadata differs",
    )


def probe(
    api,
    workspace,
    *,
    work,
    source_head,
    controller_head,
    run_id,
    attempt,
    download=download_probe,
):
    transfer.require(
        transfer.HEAD.fullmatch(source_head)
        and transfer.HEAD.fullmatch(controller_head),
        "Actual source and control revisions required",
    )
    transfer.namespace(run_id, attempt)
    name = f"transfer-probe-{run_id}-attempt-{attempt}.json"
    transfer.require(
        not work.exists() and not work.is_symlink(),
        "Fresh private probe directory required",
    )
    work.mkdir()
    raw = transfer.canonical(
        {
            "schema_version": 1,
            "repository": transfer.REPOSITORY,
            "release_id": transfer.RELEASE_ID,
            "tag": transfer.TAG,
            "source_head": source_head,
            "controller_sha": controller_head,
            "run_id": run_id,
            "run_attempt": attempt,
            "purpose": "Private transfer route only; no beta qualification",
            "beta_qualified": False,
        }
    )
    transfer.require(0 < len(raw) < 4096, "Tiny canonical private probe required")
    source = work / name
    source.write_bytes(raw)
    api.release()
    workspace.upload(name, source)
    descriptor = workspace.uploaded[-1]
    transfer.require(
        descriptor["name"] == name
        and descriptor["bytes"] == len(raw)
        and descriptor["sha256"] == hashlib.sha256(raw).hexdigest(),
        "Actual uploaded probe receipt differs",
    )
    url = transfer.API + "/releases/assets/" + str(descriptor["asset_id"])
    api.release()
    exact_asset(api.json(url), name=name, descriptor=descriptor)
    with api.request(url, accept="application/octet-stream") as response:
        transfer.require(
            response.status == 302, "Private asset endpoint did not issue a redirect"
        )
        signed = response.headers.get("Location")
    transfer.signed_url(signed, transfer.utcnow())
    downloaded = download(signed, raw)
    local = work / "verified-probe.json"
    local.write_bytes(downloaded)
    transfer.require(
        local.read_bytes() == raw and transfer.digest(local) == descriptor["sha256"],
        "Private probe local retention readback differs",
    )
    # Delete only this probe, after exact byte retention and a fresh identity check.
    api.release()
    exact_asset(api.json(url), name=name, descriptor=descriptor)
    api.json(url, method="DELETE")
    api.release()
    transfer.require(
        not any(
            asset.get("id") == descriptor["asset_id"] or asset.get("name") == name
            for asset in api.assets()
        ),
        "Verified private probe cleanup failed",
    )
    return {
        "private_transfer_probe_passed": True,
        "bytes": len(raw),
        "sha256": descriptor["sha256"],
        "probe_deleted": True,
        "beta_qualified": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-approved-private-draft-write", action="store_true")
    options = parser.parse_args(argv)
    transfer.require(
        options.allow_approved_private_draft_write,
        "Explicit private probe write required",
    )
    transfer.runner_guard()
    transfer.require(
        os.environ.get("GITHUB_REF")
        == "refs/heads/codex/private-beta-qualification-20261212-r6"
        and os.environ.get("GITHUB_EVENT_NAME") == "push",
        "Exact approved preparation launch required",
    )
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    transfer.require(
        re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
        "Actual private probe run required",
    )
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    workspace = DraftWorkspace(
        {
            "repository": transfer.REPOSITORY,
            "release_id": transfer.RELEASE_ID,
            "tag": transfer.TAG,
        },
        token,
        allow_private_draft_staging=True,
    )
    result = probe(
        transfer.GitHub(token),
        workspace,
        work=Path(os.environ["RUNNER_TEMP"])
        / f"k5-private-route-probe-{run_id}-{attempt}",
        source_head=os.environ["K5_PRODUCT_HEAD"],
        controller_head=os.environ["GITHUB_SHA"],
        run_id=int(run_id),
        attempt=int(attempt),
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- never print signed URLs or tokens
        print(
            json.dumps(
                {
                    "private_transfer_probe_passed": False,
                    "failure_kind": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
