"""Publish four existing private diagnostic download capabilities, without uploads."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

HELPER_SHA = "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5"
PRODUCER_RUN = 48872073596
PRODUCER_ATTEMPT = 1
PRODUCER_CONTROLLER = "c5975ffc4fcc4dcf0779f2cf03104046a396ab63"
SOURCE = "83b8c056348896114a0d7aeb98b457a62142c89a"
MOTION_JOB = 150298070526
PRODUCER_BRANCH = "codex/private-beta-qualification-20261211-r3"
BRANCH = "refs/heads/codex/private-motion-diagnostic-20261211"
EXPECTED = ["build-receipt.json", "motion-proof.zip"]


def load_transfer():
    helper = Path(__file__).resolve().parents[1] / "private-transfer/private_transfer.py"
    if hashlib.sha256(helper.read_bytes()).hexdigest() != HELPER_SHA:
        raise RuntimeError("Exact inherited private helper differs")
    sys.path.insert(0, str(helper.parent))
    import private_transfer
    return private_transfer


def collect(transfer, api, *, collector_run, collector_attempt, collector_head):
    transfer.require(type(collector_run) is int and collector_run > 0 and collector_run != PRODUCER_RUN and type(collector_attempt) is int and collector_attempt > 0 and transfer.HEAD.fullmatch(collector_head) and collector_head != PRODUCER_CONTROLLER, "Actual separate collector identity required")
    run = api.json(transfer.API + "/actions/runs/" + str(PRODUCER_RUN))
    transfer.require(run.get("id") == PRODUCER_RUN and run.get("head_sha") == PRODUCER_CONTROLLER and run.get("head_branch") == PRODUCER_BRANCH and run.get("event") == "push" and run.get("run_attempt") == PRODUCER_ATTEMPT and run.get("repository", {}).get("full_name") == transfer.REPOSITORY, "Actual original producer run differs")
    job = api.json(transfer.API + "/actions/jobs/" + str(MOTION_JOB))
    transfer.require(job.get("id") == MOTION_JOB and job.get("run_id") == PRODUCER_RUN and job.get("run_attempt") == PRODUCER_ATTEMPT and job.get("head_sha") == PRODUCER_CONTROLLER and job.get("head_branch") == PRODUCER_BRANCH and job.get("run_url") == transfer.API + "/actions/runs/" + str(PRODUCER_RUN) and job.get("name") == "private-native-gates (motion)" and job.get("status") == "completed" and job.get("conclusion") == "failure", "Actual completed Motion failure differs")
    prefix = transfer.namespace(PRODUCER_RUN, PRODUCER_ATTEMPT)
    allowed = transfer.inventory_names(EXPECTED)
    supplemental = transfer.supplemental_names(PRODUCER_RUN, PRODUCER_ATTEMPT)
    wanted = {prefix + name for name in allowed} | set(supplemental)
    api.release()
    assets = [asset for asset in api.assets() if asset.get("name") in wanted]
    transfer.require(len(assets) == 4 and {a["name"] for a in assets} == wanted and len({a["id"] for a in assets}) == 4, "Exactly four existing diagnostic assets required")
    now = transfer.utcnow()
    expires = now + transfer.dt.timedelta(seconds=transfer.TTL)
    rows = []
    for asset in sorted(assets, key=lambda value: value["name"]):
        row = transfer.asset_descriptor(asset, prefix, allowed, supplemental)
        api.release()
        with api.request(asset["url"], accept="application/octet-stream") as response:
            transfer.require(response.status == 302, "Private diagnostic redirect required")
            location = response.headers.get("Location")
        expires = min(expires, transfer.signed_url(location, transfer.utcnow()))
        row["url"] = location
        rows.append(row)
    transfer.require(expires > transfer.utcnow() + transfer.dt.timedelta(seconds=30), "Diagnostic transfer capability expired")
    index = {"schema_version": 1, "repository": transfer.REPOSITORY, "release_id": transfer.RELEASE_ID, "tag": transfer.TAG, "source_head": SOURCE, "controller_head": PRODUCER_CONTROLLER, "run_id": PRODUCER_RUN, "run_attempt": PRODUCER_ATTEMPT, "collector_run_attempt": collector_attempt, "collector_run_id": collector_run, "collector_controller_head": collector_head, "namespace": prefix, "created_at": transfer.timestamp(now), "expires_at": transfer.timestamp(expires), "diagnostic_only": True, "beta_qualified": False, "public_release": False, "expected_names": allowed, "supplemental_names": supplemental, "missing_names": [], "assets": rows}
    envelope = {"index": index, "index_sha256": hashlib.sha256(transfer.canonical(index)).hexdigest()}
    current = api.release()
    body = transfer.replace_index(current.get("body", ""), envelope)
    updated = api.json(transfer.RELEASE_URL, method="PATCH", data={"tag_name": transfer.TAG, "draft": True, "body": body})
    transfer.guard_release(updated)
    transfer.require(updated.get("body") == body and transfer.extract_index(updated["body"]) == envelope and api.release().get("body") == body, "Diagnostic index exact readback differs")
    return {"diagnostic_only": True, "private_index_updated": True, "existing_asset_count": 4, "producer_run_id": PRODUCER_RUN, "collector_run_id": collector_run, "collector_controller_head": collector_head, "index_sha256": envelope["index_sha256"], "expires_at": index["expires_at"], "beta_qualified": False}


def main():
    transfer = load_transfer()
    transfer.runner_guard()
    transfer.require(os.environ.get("GITHUB_REF") == BRANCH and os.environ.get("GITHUB_EVENT_NAME") == "push" and sys.platform == "win32", "Exact actual Windows diagnostic branch required")
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    transfer.require(re.fullmatch(r"[1-9][0-9]*", run) and re.fullmatch(r"[1-9][0-9]*", attempt), "Actual collector run identity absent")
    api = transfer.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    result = collect(transfer, api, collector_run=int(run), collector_attempt=int(attempt), collector_head=os.environ["GITHUB_SHA"])
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"diagnostic_only": True, "private_motion_transfer_failed": True, "failure_kind": type(error).__name__, "beta_qualified": False}), file=sys.stderr)
        raise SystemExit(1) from None
