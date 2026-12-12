"""Index only existing, completed-producer R5 private diagnostic assets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

HELPER_SHA = "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5"
PRODUCER_RUN = 48899837051
PRODUCER_ATTEMPT = 1
PRODUCER_CONTROLLER = "193a002521ddbeeb49ce0a521afef9f4b631c70e"
SOURCE = "4fc91f183ead44d539ed7ee730e647e00db52f4a"
PRODUCER_BRANCH = "codex/private-beta-qualification-20261211-r5"
BRANCH = "refs/heads/codex/private-r5-diagnostic-20261211"
GROUPS = (
    (
        150389613366,
        "native-candidate",
        "success",
        True,
        ("build-receipt.json", "primary-proof.zip"),
    ),
    (150389613383, "source-quality", "success", True, ("source-quality.zip",)),
    (
        150393604198,
        "private-native-gates (rollback)",
        "failure",
        True,
        ("rollback-receipt.json", "rollback-proof.zip"),
    ),
    (
        150393604022,
        "private-native-gates (service)",
        None,
        False,
        ("service-receipt.json", "service-proof.zip"),
    ),
    (
        150393604054,
        "private-native-gates (integration-admission)",
        None,
        False,
        ("integration-admission-receipt.json", "integration-admission-proof.zip"),
    ),
    (
        150393604061,
        "private-native-gates (focused-cameras)",
        None,
        False,
        ("focused-cameras-receipt.json", "focused-cameras-proof.zip"),
    ),
    (
        150393604065,
        "private-native-gates (time)",
        None,
        False,
        ("time-receipt.json", "time-proof.zip"),
    ),
    (
        150393604068,
        "private-native-gates (rollback-boot)",
        None,
        False,
        ("rollback-boot-receipt.json", "rollback-boot-proof.zip"),
    ),
    (
        150393604069,
        "private-native-gates (camera)",
        None,
        False,
        ("camera-receipt.json", "camera-proof.zip"),
    ),
    (
        150393604071,
        "private-native-gates (focused-setup)",
        None,
        False,
        ("focused-setup-receipt.json", "focused-setup-proof.zip"),
    ),
    (
        150393604082,
        "private-native-gates (clock1)",
        None,
        False,
        ("clock1-receipt.json", "clock1-proof.zip"),
    ),
    (
        150393604100,
        "private-native-gates (motion)",
        None,
        False,
        ("motion-receipt.json", "motion-proof.zip"),
    ),
    (
        150393604104,
        "private-native-gates (upgrade)",
        None,
        False,
        ("upgrade-receipt.json", "upgrade-proof.zip"),
    ),
    (
        150393604146,
        "private-native-gates (focused-onvif)",
        None,
        False,
        ("focused-onvif-receipt.json", "focused-onvif-proof.zip"),
    ),
    (
        150393604163,
        "private-native-gates (clock2)",
        None,
        False,
        ("clock2-receipt.json", "clock2-proof.zip"),
    ),
    (
        150393604203,
        "private-native-gates (boot)",
        None,
        False,
        ("boot-receipt.json", "boot-proof.zip"),
    ),
)
NATIVE_OPTIONAL_NAMES = ("candidate-metadata.zip", "rollback-fault-package.json")
EXPECTED = [name for group in GROUPS for name in group[4]] + list(NATIVE_OPTIONAL_NAMES)


def load_transfer():
    helper = (
        Path(__file__).resolve().parents[1] / "private-transfer/private_transfer.py"
    )
    if hashlib.sha256(helper.read_bytes()).hexdigest() != HELPER_SHA:
        raise RuntimeError("Exact inherited private helper differs")
    sys.path.insert(0, str(helper.parent))
    import private_transfer

    return private_transfer


def admitted_job(transfer, api, group):
    identifier, name, conclusion, required, _names = group
    job = api.json(transfer.API + "/actions/jobs/" + str(identifier))
    transfer.require(
        job.get("id") == identifier
        and job.get("run_id") == PRODUCER_RUN
        and job.get("run_attempt") == PRODUCER_ATTEMPT
        and job.get("head_sha") == PRODUCER_CONTROLLER
        and job.get("head_branch") == PRODUCER_BRANCH
        and job.get("run_url") == transfer.API + "/actions/runs/" + str(PRODUCER_RUN)
        and job.get("name") == name,
        "Exact diagnostic producer job identity differs",
    )
    completed = job.get("status") == "completed" and job.get("conclusion") in {
        "success",
        "failure",
    }
    if required:
        transfer.require(
            completed and job.get("conclusion") == conclusion,
            "Required completed producer outcome differs",
        )
    return completed


def collect(transfer, api, *, collector_run, collector_attempt, collector_head):
    transfer.require(
        type(collector_run) is int
        and collector_run > 0
        and collector_run != PRODUCER_RUN
        and type(collector_attempt) is int
        and collector_attempt > 0
        and transfer.HEAD.fullmatch(collector_head)
        and collector_head != PRODUCER_CONTROLLER,
        "Actual separate collector identity required",
    )
    run = api.json(transfer.API + "/actions/runs/" + str(PRODUCER_RUN))
    transfer.require(
        run.get("id") == PRODUCER_RUN
        and run.get("head_sha") == PRODUCER_CONTROLLER
        and run.get("head_branch") == PRODUCER_BRANCH
        and run.get("event") == "push"
        and run.get("run_attempt") == PRODUCER_ATTEMPT
        and run.get("repository", {}).get("full_name") == transfer.REPOSITORY,
        "Actual original R5 producer run differs",
    )
    prefix = transfer.namespace(PRODUCER_RUN, PRODUCER_ATTEMPT)
    allowed = transfer.inventory_names(EXPECTED)
    supplemental = transfer.supplemental_names(PRODUCER_RUN, PRODUCER_ATTEMPT)
    api.release()
    snapshot = api.assets()
    by_name = {asset.get("name"): asset for asset in snapshot}
    transfer.require(len(by_name) == len(snapshot), "Duplicate private asset names")
    selected = set(supplemental)
    selected_jobs = []
    for group in GROUPS:
        ready = admitted_job(transfer, api, group)
        names = {prefix + name for name in group[4]}
        present = names <= set(by_name)
        if group[3]:
            transfer.require(
                ready and present, "Required existing diagnostic assets absent"
            )
        if ready and present:
            selected.update(names)
            selected_jobs.append(group[0])
    # The required successful native producer also owns these optional small records.
    selected.update(
        prefix + name for name in NATIVE_OPTIONAL_NAMES if prefix + name in by_name
    )
    transfer.require(
        set(supplemental) <= set(by_name), "Current input staging proofs absent"
    )
    assets = [by_name[name] for name in sorted(selected)]
    transfer.require(
        len(assets) <= 35 and len({asset["id"] for asset in assets}) == len(assets),
        "Diagnostic asset identity cardinality differs",
    )
    now = transfer.utcnow()
    expires = now + transfer.dt.timedelta(seconds=transfer.TTL)
    rows = []
    for asset in assets:
        row = transfer.asset_descriptor(asset, prefix, allowed, supplemental)
        api.release()
        with api.request(asset["url"], accept="application/octet-stream") as response:
            transfer.require(
                response.status == 302, "Private diagnostic redirect required"
            )
            location = response.headers.get("Location")
        expires = min(expires, transfer.signed_url(location, transfer.utcnow()))
        row["url"] = location
        rows.append(row)
    transfer.require(
        expires > transfer.utcnow() + transfer.dt.timedelta(seconds=30),
        "Diagnostic transfer capability expired",
    )
    index = {
        "schema_version": 1,
        "repository": transfer.REPOSITORY,
        "release_id": transfer.RELEASE_ID,
        "tag": transfer.TAG,
        "source_head": SOURCE,
        "controller_head": PRODUCER_CONTROLLER,
        "run_id": PRODUCER_RUN,
        "run_attempt": PRODUCER_ATTEMPT,
        "collector_run_attempt": collector_attempt,
        "collector_run_id": collector_run,
        "collector_controller_head": collector_head,
        "namespace": prefix,
        "created_at": transfer.timestamp(now),
        "expires_at": transfer.timestamp(expires),
        "diagnostic_only": True,
        "beta_qualified": False,
        "public_release": False,
        "expected_names": allowed,
        "supplemental_names": supplemental,
        "missing_names": sorted(set(allowed) - {row["logical_name"] for row in rows}),
        "completed_producer_job_ids": selected_jobs,
        "assets": rows,
    }
    envelope = {
        "index": index,
        "index_sha256": hashlib.sha256(transfer.canonical(index)).hexdigest(),
    }
    current = api.release()
    body = transfer.replace_index(current.get("body", ""), envelope)
    updated = api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"tag_name": transfer.TAG, "draft": True, "body": body},
    )
    transfer.guard_release(updated)
    transfer.require(
        updated.get("body") == body
        and transfer.extract_index(updated["body"]) == envelope
        and api.release().get("body") == body,
        "Diagnostic index exact readback differs",
    )
    return {
        "diagnostic_only": True,
        "private_index_updated": True,
        "existing_asset_count": len(rows),
        "producer_run_id": PRODUCER_RUN,
        "collector_run_id": collector_run,
        "collector_controller_head": collector_head,
        "index_sha256": envelope["index_sha256"],
        "expires_at": index["expires_at"],
        "missing_diagnostic_name_count": len(index["missing_names"]),
        "beta_qualified": False,
    }


def main():
    transfer = load_transfer()
    transfer.runner_guard()
    transfer.require(
        os.environ.get("GITHUB_REF") == BRANCH
        and os.environ.get("GITHUB_EVENT_NAME") == "push"
        and sys.platform == "win32",
        "Exact actual Windows diagnostic branch required",
    )
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    transfer.require(
        re.fullmatch(r"[1-9][0-9]*", run) and re.fullmatch(r"[1-9][0-9]*", attempt),
        "Actual collector run identity absent",
    )
    api = transfer.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    result = collect(
        transfer,
        api,
        collector_run=int(run),
        collector_attempt=int(attempt),
        collector_head=os.environ["GITHUB_SHA"],
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- never expose private URLs or exception text
        print(
            json.dumps(
                {
                    "diagnostic_only": True,
                    "private_r5_transfer_failed": True,
                    "failure_kind": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
