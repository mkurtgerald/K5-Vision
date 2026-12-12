"""Read-only eligibility for truthful original, recovery, unused failed and final R2 cohorts.

This module never authorizes, deletes, uploads, or publishes an asset. The
reviewed paced cleanup helper remains the sole destructive implementation.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

REPOSITORY = "mkurtgerald/K5-Vision"
PRODUCT = "001a96c7c232bcae4bbefb5c8ba5dfb5d45b58b2"
QA_SOURCE = "5d92ac86830e30a20b505015a7b653665e3a89d2"
HELPER_SHA256 = "9fb33404c3fc4660d8c36c50988ab163d1f9ed74c7ca8dbe7f7f203e8b1b92b1"
ORIGINAL = {
    "run_id": 48916159261,
    "run_attempt": 1,
    "workflow_id": 450603304,
    "controller_sha": "f99e4edcbef8097e59c0a5174c4ee161c27dfddb",
    "branch": "codex/private-beta-qualification-20261212-r7",
    "conclusion": "failure",
}
ORIGINAL_JOBS_SHA256 = (
    "d8461f5013ec38d1d9981cb3ed05ce8e45c5b2d2ce4b085c94982ca8f0b171d4"
)
ORIGINAL_ASSETS_SHA256 = (
    "78f4e92995024a2ab1e236dce6fbdef796eb7df923a1dd83041970f2d2f411e6"
)
ORIGINAL_INDEX_SHA256 = (
    "7816f82724c37d84eb6dd5515d6c3d86f81fa4c2be4c84bc9980391bd45221fc"
)
LANES = {"rollback", "upgrade", "rollback-boot"}
ALL_LANES = {
    "focused-setup",
    "focused-onvif",
    "focused-cameras",
    "camera",
    "motion",
    "service",
    "time",
    "clock1",
    "clock2",
    "boot",
    "integration-admission",
    "upgrade",
    "rollback-boot",
    "rollback",
}
SETUP = "faaa4728a725341764c4c57952a9001f9095b153a6ade67ca69c7b2bb0b959d1"
FINAL_QA = "57a7dacd913c19971f7a071a49a13125a133145c"
PRIOR_MAP_SHA = "f7ff56c236430ef783911c061857091b2da36f7c95948a7054b585fe919f7353"
PRIOR_ASSETS_SHA = "af951feb5be6a77fb6f553bf7f6fca415065e7fbe1e6ebbbce18facb3f65975f"
SHA = re.compile(r"[a-f0-9]{64}\Z")
HEAD = re.compile(r"[a-f0-9]{40}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}\Z")
BINDINGS = {
    "final_run_id",
    "final_qa_source_head",
    "original_run_id",
    "recovery_qa_source_head",
    "setup_sha256",
    "original_run_attempt",
    "original_controller_sha",
    "recovery_run_attempt",
    "final_controller_sha",
    "recovery_controller_sha",
    "source_head",
    "final_run_attempt",
    "recovery_run_id",
}

RECOVERY = {
    "run_id": 48922282022,
    "run_attempt": 1,
    "workflow_id": 450644162,
    "controller_sha": "533f6160ea0657b667be4bfdcc3ed67cc65be9a7",
    "branch": "codex/private-r7-recovery-qualification-20261212",
    "conclusion": "failure",
    "qa_source_head": "5d92ac86830e30a20b505015a7b653665e3a89d2",
    "job_count": 4,
}
RECOVERY_JOBS_SHA = "fc77ca9922f0284477df3d5dd72b9e852d792f07565de43033737ea04e22bf3c"
RECOVERY_OUTPUTS_SHA = (
    "92408e2895a9ec2400c6411e6d57546eb3753fafdade234db4cd3cd7b872305e"
)
FINAL = {
    "run_id": 48927220091,
    "run_attempt": 1,
    "workflow_id": 450680582,
    "controller_sha": "0fe5828511267be5dfe20e95cdeffd0e6f073752",
    "controller_tree": "af5866742f26641a42108c8a000c73b1720910ca",
    "branch": "codex/private-r7-final-rollback-20261212-r2",
    "qa_source_head": "57a7dacd913c19971f7a071a49a13125a133145c",
    "qa_tree": "c899f0dfc9f519d26c84907156aa6d6dccbcc755",
    "qa_file_count": 6,
    "job_count": 2,
}


UNUSED_FAILED = {
    "run_id": 48925269873,
    "run_attempt": 1,
    "workflow_id": 450665230,
    "controller_sha": "e002bd14517395d311b514c65e35414395710504",
    "controller_tree": "d17457c2c49151c57b316955962d4c51bcdb396b",
    "branch": "codex/private-r7-final-rollback-20261212",
    "qa_source_head": "60afd2a8d4484e9a032dd22a73b0c6f6218b09cc",
    "qa_tree": "c02ea5d6783cd34443ca0ecbdd63cb3c3201564e",
    "qa_overlay_sha256": "09e10597f74a32a0868a14b0a50ff5aa7926154c547c6bcda9766068c871438a",
    "conclusion": "failure",
    "job_count": 2,
    "selected_as_qualification_evidence": False,
    "raw_assets_rehashed": 2,
    "index_sha256": "0543a2d9c340e6269e228e3c5f008dadbcb20286ce7044453af7f5d4b0e5340a",
    "retention_receipt_sha256": "bc0118df2fc14d4ac83173033355dd17da515f5ee849d8aad7a4cb132863cda5",
}
UNUSED_JOBS_SHA = "422174426f8395eb042135f393b7f86df642a011bd9169d1418384a5e005b915"
UNUSED_OUTPUTS_SHA = "03ccb244864cce7ff67a78781874a733b02fc270d23df913cab164a3159b936c"
UNUSED_REPORT_EXPECTED = {
    "run_id": 48925269873,
    "run_attempt": 1,
    "workflow_id": 450665230,
    "controller_sha": "e002bd14517395d311b514c65e35414395710504",
    "controller_tree": "d17457c2c49151c57b316955962d4c51bcdb396b",
    "branch": "codex/private-r7-final-rollback-20261212",
    "qa_source_head": "60afd2a8d4484e9a032dd22a73b0c6f6218b09cc",
    "qa_overlay_sha256": "09e10597f74a32a0868a14b0a50ff5aa7926154c547c6bcda9766068c871438a",
    "selected_as_qualification_evidence": False,
    "raw_assets_rehashed": 2,
    "index_sha256": "0543a2d9c340e6269e228e3c5f008dadbcb20286ce7044453af7f5d4b0e5340a",
    "workflow_conclusion": "failure",
}
FINAL_NATIVE_JOB = 150480546911
FINAL_COLLECTOR_JOB = 150482837597
FINAL_OUTPUTS_SHA = "027648a64d2cb3aedd466a7867c617600a54c2509a4d5d8dc286d769c7f767c7"
FINAL_RECEIPT_SHA = "f9b5a4a730d684531ceac1b23a8d23848b1b96492b7afc6d4bd7e9733fc77a71"
FINAL_INDEX_SHA = "cb4b0ef7fe3413ce66f2a681d847d0de0cb5e415db4d84ed26e6544760d12ce0"


def require(value, message="Composite cleanup eligibility refused"):
    if not value:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate evidence key refused")
        result[key] = value
    return result


def integer(value, maximum=2**63 - 1):
    return type(value) is int and 0 < value <= maximum


def is_sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def is_head(value):
    return type(value) is str and HEAD.fullmatch(value) is not None


def read_file(path):
    path = Path(path).absolute()
    for item in (path, *path.parents):
        info = item.lstat()
        require(
            not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & 0x400
        )
    require(stat.S_ISREG(path.stat().st_mode) and path.stat().st_size <= 2 * 1024**2)
    return path.read_bytes()


def read_json(path):
    raw = read_file(path)
    return raw, json.loads(raw, object_pairs_hook=unique)


def asset_rows(rows):
    require(type(rows) is list and 0 < len(rows) <= 600)
    result = []
    for row in rows:
        require(
            type(row) is dict and set(row) == {"asset_id", "name", "bytes", "sha256"}
        )
        require(integer(row["asset_id"]) and integer(row["bytes"], 1024**3))
        require(
            type(row["name"]) is str
            and NAME.fullmatch(row["name"])
            and ".." not in row["name"]
        )
        require(is_sha(row["sha256"]))
        result.append(row)
    require(len({row["asset_id"] for row in result}) == len(result))
    require(len({row["name"].casefold() for row in result}) == len(result))
    return sorted(result, key=lambda row: row["asset_id"])


def jobs_rows(document):
    require(type(document) is dict and type(document.get("jobs")) is list)
    rows = document["jobs"]
    require(
        type(document.get("total_count")) is int
        and document["total_count"] == len(rows)
    )
    require(0 < len(rows) <= 100 and len({row["id"] for row in rows}) == len(rows))
    require(len({row["name"] for row in rows}) == len(rows))
    return rows


def job_fingerprint(rows):
    minimal = [
        {key: row[key] for key in ("id", "name", "status", "conclusion")}
        for row in rows
    ]
    return checksum(canonical(sorted(minimal, key=lambda row: row["id"])))


def contract_path(value):
    return (
        type(value) is list
        and 0 < len(value) <= 12
        and all(
            type(key) is str
            and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}", key)
            or type(key) is int
            and 0 <= key <= 100
            for key in value
        )
    )


def lookup(document, path):
    require(contract_path(path), "Final strict-reader contract is pending")
    value = document
    for key in path:
        if type(key) is int:
            require(type(value) is list and key < len(value))
        else:
            require(type(value) is dict and key in value)
        value = value[key]
    return value


def ready(policy):
    require(
        type(policy) is dict
        and type(policy.get("schema_version")) is int
        and policy["schema_version"] == 1
    )
    require(
        policy.get("operation")
        == "cleanup_only_after_same_binary_composite_qualification"
    )
    require(
        policy.get("repository") == REPOSITORY and policy.get("source_head") == PRODUCT
    )
    require(
        policy.get("release_id") == 462633257
        and policy.get("tag") == "k5-private-beta-transfer-20261129-f0f75069"
    )
    require(
        policy.get("cleanup_branch")
        == "codex/private-beta-cleanup-20261212-r7-composite-v4"
    )
    require(policy.get("cleanup_helper_sha256") == HELPER_SHA256)
    require(
        type(policy.get("expected_asset_count")) is int
        and policy["expected_asset_count"] == 561
    )
    require(
        type(policy.get("prior_asset_count")) is int
        and policy["prior_asset_count"] == 559
    )
    require(
        policy.get("prior_raw_retention_map_sha256") == PRIOR_MAP_SHA
        and policy.get("prior_asset_set_sha256") == PRIOR_ASSETS_SHA
    )
    require(
        policy.get("original_asset_count") == 551
        and policy.get("original_asset_set_sha256") == ORIGINAL_ASSETS_SHA256
    )
    require(policy.get("original_index_sha256") == ORIGINAL_INDEX_SHA256)
    require(
        policy.get("original_retention_receipt_sha256")
        == "2cf47c99daed1d1337ead1aeb10e6007f450e687ce31ead66e5e8199600b8a13"
    )
    require(
        policy.get("first_recovery_retention_receipt_sha256")
        == "dc4d90a96d6f9575068d721fe61cd7f8cf3fcde711bd45f843fa002fec01eca6"
    )
    require(
        all(
            type(policy["original"].get(k)) is type(v) and policy["original"][k] == v
            for k, v in ORIGINAL.items()
        )
    )
    require(job_fingerprint(policy["original"]["jobs"]) == ORIGINAL_JOBS_SHA256)
    recovery = policy["recovery"]
    require(
        all(
            type(recovery.get(k)) is type(v) and recovery[k] == v
            for k, v in RECOVERY.items()
        )
    )
    require(job_fingerprint(recovery["jobs"]) == RECOVERY_JOBS_SHA)
    require(type(recovery["outputs"]) is list and len(recovery["outputs"]) == 6)
    require(
        checksum(
            canonical(sorted(recovery["outputs"], key=lambda row: row["asset_id"]))
        )
        == RECOVERY_OUTPUTS_SHA
    )
    for field in (
        "authorization_sha256",
        "strict_admission_sha256",
        "strict_reader_source_sha256",
    ):
        require(
            is_sha(policy.get(field)),
            "Actual final retention/admission identities are pending",
        )
    unused = policy["unused_failed"]
    require(
        type(unused) is dict
        and all(
            type(unused.get(k)) is type(v) and unused[k] == v
            for k, v in UNUSED_FAILED.items()
        )
    )
    require(job_fingerprint(unused["jobs"]) == UNUSED_JOBS_SHA)
    require(type(unused["outputs"]) is list and len(unused["outputs"]) == 2)
    require(
        checksum(canonical(sorted(unused["outputs"], key=lambda row: row["asset_id"])))
        == UNUSED_OUTPUTS_SHA
    )
    final = policy["final"]
    require(
        type(final) is dict
        and all(
            type(final.get(k)) is type(v) and final[k] == v for k, v in FINAL.items()
        ),
        "Actual final rollback identity differs",
    )
    require(
        all(integer(final.get(k)) for k in ("run_id", "run_attempt", "workflow_id")),
        "Actual final rollback run identity is pending",
    )
    require(
        final["run_attempt"] <= 1000
        and final["job_count"] == 2
        and type(final["job_count"]) is int
    )
    require(
        final["run_id"]
        not in {ORIGINAL["run_id"], RECOVERY["run_id"], UNUSED_FAILED["run_id"]}
    )
    require(
        is_head(final.get("controller_sha")) and final.get("qa_source_head") == FINAL_QA
    )
    require(final.get("qa_tree") == "c899f0dfc9f519d26c84907156aa6d6dccbcc755")
    require(final.get("branch") == "codex/private-r7-final-rollback-20261212-r2")
    jobs = final["jobs"]
    require(
        type(jobs) is list
        and len(jobs) == 2
        and {row["role"] for row in jobs} == {"rollback", "collector"}
    )
    require(
        all(
            integer(row.get("id"))
            and type(row.get("name")) is str
            and 0 < len(row["name"]) <= 200
            for row in jobs
        ),
        "Actual final rollback job identities are pending",
    )
    require(len({row["id"] for row in jobs}) == len({row["name"] for row in jobs}) == 2)
    require(
        next(row for row in jobs if row["role"] == "rollback")["name"]
        == "recovery-rollback"
    )
    require(
        next(row for row in jobs if row["role"] == "collector")["name"]
        == "collect-recovery-outputs"
    )
    require(
        next(row for row in jobs if row["role"] == "rollback")["id"] == FINAL_NATIVE_JOB
    )
    require(
        next(row for row in jobs if row["role"] == "collector")["id"]
        == FINAL_COLLECTOR_JOB
    )
    require(
        final.get("retention_receipt_sha256") == FINAL_RECEIPT_SHA
        and final.get("index_sha256") == FINAL_INDEX_SHA
    )
    outputs = final["outputs"]
    require(
        type(outputs) is list and len(outputs) == 2,
        "Actual final rollback asset descriptors are pending",
    )
    require(
        all(
            type(row) is dict
            and set(row) == {"lane", "role", "asset_id", "name", "bytes", "sha256"}
            for row in outputs
        )
    )
    require(
        {(row["lane"], row["role"]) for row in outputs}
        == {("rollback", "proof"), ("rollback", "receipt")}
    )
    for row in outputs:
        suffix = "proof.zip" if row["role"] == "proof" else "receipt.json"
        require(
            row["name"]
            == f"run-{final['run_id']}-attempt-{final['run_attempt']}-rollback-{suffix}"
        )
    asset_rows(
        [
            {k: row[k] for k in ("asset_id", "name", "bytes", "sha256")}
            for row in outputs
        ]
    )
    require(
        checksum(canonical(sorted(outputs, key=lambda row: row["asset_id"])))
        == FINAL_OUTPUTS_SHA
    )
    contract = policy["admission_contract"]
    paths = [
        contract.get("reader_passed_path"),
        contract.get("primary_gui_passed_path"),
    ]
    require(
        all(contract_path(path) for path in paths) and paths[0] != paths[1],
        "Final strict semantic verdict contract is pending",
    )
    require(
        type(contract.get("bindings")) is dict and set(contract["bindings"]) == BINDINGS
    )
    require(
        all(contract_path(path) for path in contract["bindings"].values()),
        "Final strict provenance contract is pending",
    )
    unused_contract = contract.get("unused_failed")
    require(
        type(unused_contract) is dict
        and set(unused_contract) == set(UNUSED_REPORT_EXPECTED)
    )
    require(
        all(contract_path(path) for path in unused_contract.values()),
        "Unused failed attempt report paths remain pending",
    )
    lanes = contract.get("lanes")
    fields = {
        "passed",
        "source_head",
        "setup_sha256",
        "consumer_run_id",
        "consumer_run_attempt",
        "consumer_controller_sha",
    }
    require(
        type(lanes) is dict and set(lanes) == ALL_LANES,
        "Final per-lane semantic contract is pending",
    )
    require(
        all(
            type(row) is dict
            and set(row) == fields
            and all(contract_path(path) for path in row.values())
            for row in lanes.values()
        ),
        "Final per-lane proof paths are pending",
    )
    require(
        len({tuple(row["passed"]) for row in lanes.values()}) == 14,
        "Each lane needs its own semantic verdict",
    )


def completed_run(actual, expected, *, conclusion):
    require(type(actual) is dict)
    for key, expected_key in (
        ("id", "run_id"),
        ("run_attempt", "run_attempt"),
        ("workflow_id", "workflow_id"),
    ):
        require(integer(actual.get(key)) and actual[key] == expected[expected_key])
    require(actual.get("repository", {}).get("full_name") == REPOSITORY)
    require(
        actual.get("head_sha") == expected["controller_sha"]
        and actual.get("head_branch") == expected["branch"]
    )
    require(
        actual.get("event") == "push"
        and actual.get("status") == "completed"
        and actual.get("conclusion") == conclusion
    )


def completed_jobs(document, expected_run):
    rows = jobs_rows(document)
    for row in rows:
        require(integer(row.get("id")) and row.get("status") == "completed")
        require(integer(row.get("run_id")) and integer(row.get("run_attempt"), 1000))
        require(
            row.get("run_id") == expected_run["run_id"]
            and row.get("run_attempt") == expected_run["run_attempt"]
        )
        require(row.get("head_sha") == expected_run["controller_sha"])
    return rows


def validate(
    policy,
    authorization_raw,
    admission_raw,
    original_run,
    original_jobs,
    recovery_run,
    recovery_jobs,
    unused_run,
    unused_jobs,
    final_run,
    final_jobs,
):
    ready(policy)
    require(checksum(authorization_raw) == policy["authorization_sha256"])
    authorization = json.loads(authorization_raw, object_pairs_hook=unique)
    require(
        canonical(authorization) == authorization_raw,
        "Exact canonical cleanup authorization required",
    )
    require(
        set(authorization)
        == {
            "assets",
            "index_sha256",
            "local_retention_verified",
            "operation",
            "release_id",
            "repository",
            "run_attempt",
            "run_id",
            "schema_version",
            "source_head",
            "tag",
            "verified_at",
        }
    )
    require(
        type(authorization["schema_version"]) is int
        and authorization["schema_version"] == 1
    )
    require(
        authorization["operation"] == "delete_exact_private_draft_after_local_retention"
        and authorization["local_retention_verified"] is True
    )
    require(
        authorization["repository"] == REPOSITORY
        and authorization["release_id"] == 462633257
    )
    require(
        authorization["source_head"] == PRODUCT
        and authorization["tag"] == policy["tag"]
    )
    require(
        integer(authorization["run_id"]) and integer(authorization["run_attempt"], 1000)
    )
    require(
        authorization["run_id"] == ORIGINAL["run_id"]
        and authorization["run_attempt"] == 1
        and authorization["index_sha256"] == ORIGINAL_INDEX_SHA256
    )
    assets = asset_rows(authorization["assets"])
    require(len(assets) == 561)
    final_outputs = asset_rows(
        [
            {key: row[key] for key in ("asset_id", "name", "bytes", "sha256")}
            for row in policy["final"]["outputs"]
        ]
    )
    by_id = {row["asset_id"]: row for row in assets}
    require(
        all(by_id.get(row["asset_id"]) == row for row in final_outputs),
        "Final retained rollback outputs differ",
    )
    final_ids = {row["asset_id"] for row in final_outputs}
    previous = [row for row in assets if row["asset_id"] not in final_ids]
    require(
        len(previous) == 559 and checksum(canonical(previous)) == PRIOR_ASSETS_SHA,
        "Exact559 prior retained assets differ",
    )
    completed_run(original_run, policy["original"], conclusion="failure")
    require(
        job_fingerprint(completed_jobs(original_jobs, policy["original"]))
        == ORIGINAL_JOBS_SHA256
    )
    completed_run(recovery_run, policy["recovery"], conclusion="failure")
    require(
        job_fingerprint(completed_jobs(recovery_jobs, policy["recovery"]))
        == RECOVERY_JOBS_SHA
    )
    completed_run(unused_run, policy["unused_failed"], conclusion="failure")
    require(
        job_fingerprint(completed_jobs(unused_jobs, policy["unused_failed"]))
        == UNUSED_JOBS_SHA
    )
    completed_run(final_run, policy["final"], conclusion="success")
    current = completed_jobs(final_jobs, policy["final"])
    require(
        len(current) == 2
        and all(row.get("conclusion") == "success" for row in current),
        "Both final jobs must actually succeed",
    )
    current_by_id = {row["id"]: row for row in current}
    require(
        all(
            row["id"] in current_by_id
            and current_by_id[row["id"]]["name"] == row["name"]
            for row in policy["final"]["jobs"]
        )
    )
    require(checksum(admission_raw) == policy["strict_admission_sha256"])
    admission = json.loads(admission_raw, object_pairs_hook=unique)
    require(
        canonical(admission) == admission_raw,
        "Canonical final composite admission required",
    )
    contract = policy["admission_contract"]
    require(
        lookup(admission, contract["reader_passed_path"]) is True
        and lookup(admission, contract["primary_gui_passed_path"]) is True
    )
    expected = {
        "source_head": PRODUCT,
        "setup_sha256": SETUP,
        "original_run_id": ORIGINAL["run_id"],
        "original_run_attempt": 1,
        "original_controller_sha": ORIGINAL["controller_sha"],
        "recovery_run_id": RECOVERY["run_id"],
        "recovery_run_attempt": 1,
        "recovery_controller_sha": RECOVERY["controller_sha"],
        "recovery_qa_source_head": QA_SOURCE,
        "final_run_id": policy["final"]["run_id"],
        "final_run_attempt": policy["final"]["run_attempt"],
        "final_controller_sha": policy["final"]["controller_sha"],
        "final_qa_source_head": FINAL_QA,
    }
    for key, value in expected.items():
        observed = lookup(admission, contract["bindings"][key])
        require(
            type(observed) is type(value) and observed == value,
            "Final composite provenance differs",
        )
    for key, value in UNUSED_REPORT_EXPECTED.items():
        observed = lookup(admission, contract["unused_failed"][key])
        require(
            type(observed) is type(value) and observed == value,
            "Unused failed attempt must remain retained and unselected",
        )
    for lane in ALL_LANES:
        identity = (
            policy["final"]
            if lane == "rollback"
            else (RECOVERY if lane in {"upgrade", "rollback-boot"} else ORIGINAL)
        )
        values = {
            "passed": True,
            "source_head": PRODUCT,
            "setup_sha256": SETUP,
            "consumer_run_id": identity["run_id"],
            "consumer_run_attempt": identity["run_attempt"],
            "consumer_controller_sha": identity["controller_sha"],
        }
        for key, value in values.items():
            observed = lookup(admission, contract["lanes"][lane][key])
            require(
                type(observed) is type(value) and observed == value,
                "Per-lane strict qualification provenance differs",
            )
    return {
        "cleanup_eligible": True,
        "asset_count": 561,
        "original_run_conclusion": "failure",
        "recovery_run_conclusion": "failure",
        "unused_failed_run_conclusion": "failure",
        "unused_failed_retained_assets": 2,
        "final_run_conclusion": "success",
        "original_lanes_retained": 11,
        "recovery_lanes_passed": 2,
        "final_lanes_passed": 1,
        "same_binary": True,
    }


def live_evidence(policy, helper):
    ready(policy)
    require(os.name == "nt", "Actual Windows cleanup interpreter required")
    for key, value in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/" + policy["cleanup_branch"],
        "RUNNER_OS": "Windows",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "K5_PRIVATE_DRAFT_USER_APPROVED": "yes",
    }.items():
        require(
            os.environ.get(key) == value, "Actual approved cleanup context required"
        )
    raw = read_file(helper)
    require(checksum(raw) == HELPER_SHA256)
    spec = importlib.util.spec_from_file_location("reviewed_paced_cleanup", helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    api = module.GitHub(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    module.guard_release(api.release())
    values = []
    for identity in (
        policy["original"],
        policy["recovery"],
        policy["unused_failed"],
        policy["final"],
    ):
        route = (
            module.API
            + "/actions/runs/"
            + str(identity["run_id"])
            + "/attempts/"
            + str(identity["run_attempt"])
        )
        values.extend(
            (
                api.json(route, method="GET"),
                api.json(route + "/jobs?per_page=100", method="GET"),
            )
        )
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--authorization", type=Path, required=True)
    parser.add_argument("--admission", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    args = parser.parse_args()
    _, policy = read_json(args.binding)
    ready(policy)  # Pending identities stop before the first network request.
    authorization, _ = read_json(args.authorization)
    admission, _ = read_json(args.admission)
    result = validate(
        policy, authorization, admission, *live_evidence(policy, args.helper)
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - Refuse external evidence with finite output.
        print(
            '{"cleanup_eligible":false,"reason":"binding_or_evidence_refused"}',
            file=sys.stderr,
        )
        raise SystemExit(1) from None
