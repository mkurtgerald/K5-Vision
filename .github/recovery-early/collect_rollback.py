"""Index only two existing records from the actual failed recovery rollback job."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BRANCH = "refs/heads/codex/private-r7-recovery-early-20261212"
CONSUMER_RUN = 48922282022
CONSUMER_ATTEMPT = 1
CONSUMER_HEAD = "533f6160ea0657b667be4bfdcc3ed67cc65be9a7"
CONSUMER_BRANCH = "codex/private-r7-recovery-qualification-20261212"
JOB = 150464152135
NAMES = ("rollback-proof.zip", "rollback-receipt.json")
BEGIN = "<!-- K5-R7-RECOVERY-EARLY-INDEX-V1 -->\n"
END = "<!-- END-K5-R7-RECOVERY-EARLY-INDEX-V1 -->"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def collect(transfer, api, entry, *, collector_run, collector_attempt, collector_head):
    require(
        type(collector_run) is int
        and collector_run > 0
        and collector_run != CONSUMER_RUN
        and type(collector_attempt) is int
        and collector_attempt > 0
        and re.fullmatch("[a-f0-9]{40}", collector_head)
        and collector_head != CONSUMER_HEAD,
        "Actual separate metadata collector identity required",
    )
    run = api.json(transfer.API + f"/actions/runs/{CONSUMER_RUN}")
    require(
        run["id"] == CONSUMER_RUN
        and run["head_sha"] == CONSUMER_HEAD
        and run["head_branch"] == CONSUMER_BRANCH
        and run["event"] == "push"
        and run["run_attempt"] == CONSUMER_ATTEMPT
        and run["repository"]["full_name"] == transfer.REPOSITORY,
        "Actual original recovery consumer run differs",
    )
    job = api.json(transfer.API + f"/actions/jobs/{JOB}")
    require(
        job["id"] == JOB
        and job["run_id"] == CONSUMER_RUN
        and job["run_attempt"] == CONSUMER_ATTEMPT
        and job["head_sha"] == CONSUMER_HEAD
        and job["head_branch"] == CONSUMER_BRANCH
        and job["run_url"] == transfer.API + f"/actions/runs/{CONSUMER_RUN}"
        and job["name"] == "recovery-rollback"
        and job["status"] == "completed"
        and job["conclusion"] == "failure",
        "Exact failed completed rollback job required",
    )
    prefix = transfer.namespace(CONSUMER_RUN, CONSUMER_ATTEMPT)
    api.release()
    assets = api.assets()
    by_name = {row["name"]: row for row in assets}
    require(len(by_name) == len(assets), "Duplicate private asset name refused")
    created = transfer.utcnow()
    expiry = created + transfer.dt.timedelta(seconds=300)
    rows = []
    for name in NAMES:
        item = by_name.get(prefix + name)
        require(item is not None, "Existing rollback proof pair absent")
        row = transfer.asset_descriptor(item, prefix, NAMES)
        require(
            row["bytes"] <= (128 if name.endswith(".zip") else 8) * 1024**2,
            "Finite rollback diagnostic exceeds bound",
        )
        api.release()
        with api.request(item["url"], accept="application/octet-stream") as response:
            require(response.status == 302, "Private header-only redirect required")
            location = response.headers.get("Location")
        expiry = min(expiry, transfer.signed_url(location, transfer.utcnow()))
        rows.append({**row, "url": location})
    require(
        len({row["asset_id"] for row in rows}) == 2
        and expiry > transfer.utcnow() + transfer.dt.timedelta(seconds=30),
        "Unique fresh rollback diagnostics required",
    )
    index = {
        "schema_version": 1,
        "scope": "same_installer_recovery_early_diagnostic",
        "diagnostic_only": True,
        "repository": transfer.REPOSITORY,
        "release_id": transfer.RELEASE_ID,
        "tag": transfer.TAG,
        "application_source_head": entry.PRODUCT,
        "producer_run_id": entry.PRODUCER_RUN,
        "producer_run_attempt": entry.PRODUCER_ATTEMPT,
        "producer_controller_head": entry.PRODUCER_CONTROLLER,
        "producer_artifacts": entry.ARTIFACTS,
        "input_manifest": entry.MANIFEST,
        "qa_overlay": entry.overlay_module().contract(),
        "consumer_run_id": CONSUMER_RUN,
        "consumer_run_attempt": CONSUMER_ATTEMPT,
        "consumer_controller_head": CONSUMER_HEAD,
        "collector_run_id": collector_run,
        "collector_run_attempt": collector_attempt,
        "collector_controller_head": collector_head,
        "completed_consumer_jobs": [
            {
                "id": JOB,
                "name": "recovery-rollback",
                "status": "completed",
                "conclusion": "failure",
            }
        ],
        "namespace": prefix,
        "expected_names": sorted(NAMES),
        "missing_names": [],
        "supplemental_names": [],
        "assets": rows,
        "created_at": transfer.timestamp(created),
        "expires_at": transfer.timestamp(expiry),
        "beta_qualified": False,
        "public_release": False,
    }
    envelope = {
        "index": index,
        "index_sha256": hashlib.sha256(transfer.canonical(index)).hexdigest(),
    }
    body = api.release().get("body", "")
    require(
        body.count(BEGIN) == body.count(END) and body.count(BEGIN) <= 1,
        "Existing early marker differs",
    )
    if BEGIN in body:
        start, end = body.index(BEGIN), body.index(END) + len(END)
        require(start < end, "Early marker order differs")
        body = body[:start] + body[end:]
    updated_body = (
        body.rstrip()
        + "\n\n"
        + BEGIN
        + transfer.canonical(envelope).decode()
        + "\n"
        + END
    )
    require(len(updated_body.encode()) <= 120000, "Private early index exceeds bound")
    observed = api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"tag_name": transfer.TAG, "draft": True, "body": updated_body},
    )
    transfer.guard_release(observed)
    require(
        observed["body"] == updated_body and api.release()["body"] == updated_body,
        "Private early rollback index readback differs",
    )
    return {
        "early_rollback_index_updated": True,
        "existing_assets": 2,
        "index_sha256": envelope["index_sha256"],
        "diagnostic_only": True,
        "beta_qualified": False,
    }


def main():
    helper = HERE.parent / "private-transfer/private_transfer.py"
    entry_path = HERE.parent / "recovery-qualification/recovery_entry.py"
    require(
        hashlib.sha256(helper.read_bytes()).hexdigest()
        == "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5"
        and hashlib.sha256(entry_path.read_bytes()).hexdigest()
        == "38c10c0e50330036da18d0a4ddcc416d91e178c94b117feb9af9fb4fd5a00144",
        "Exact inherited private recovery source required",
    )
    transfer = load(helper, "_early_recovery_private_transfer")
    transfer.runner_guard()
    require(
        sys.platform == "win32"
        and sys.version_info[:3] == (3, 12, 10)
        and os.environ.get("GITHUB_REF") == BRANCH
        and os.environ.get("GITHUB_EVENT_NAME") == "push",
        "Actual pinned Windows early collector required",
    )
    entry = load(entry_path, "_early_recovery_entry")
    entry.inherited()
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    require(
        re.fullmatch("[1-9][0-9]*", run) and re.fullmatch("[1-9][0-9]*", attempt),
        "Actual collector run required",
    )
    api = transfer.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    print(
        json.dumps(
            collect(
                transfer,
                api,
                entry,
                collector_run=int(run),
                collector_attempt=int(attempt),
                collector_head=os.environ["GITHUB_SHA"],
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 -- never disclose private capabilities or exception text
        print(
            json.dumps(
                {
                    "early_recovery_transfer_failed": True,
                    "failure_type": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
