"""Reconstruct hash-pinned cleanup evidence privately using read-only metadata."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

AUTH_SHA = "90ef42dc9b49868370d027e2829d7a4a0a3c550864187f4dff49456516c8cfe8"
POLICY_SHA = "b9290e5d6a3aedd129c86c1eb144c35138ac9d554a71a30652bbf4a829414214"
TEMPLATE_SHA = "07673f4fcd327bd566bb529304537c2a3ebdb55e0c69164abb3dee6f82f49d37"
HELPER_SHA = "9fb33404c3fc4660d8c36c50988ab163d1f9ed74c7ca8dbe7f7f203e8b1b92b1"
VERIFIED_AT = "2026-12-12T04:06:53.451187Z"
REPOSITORY = "mkurtgerald/K5-Vision"
RELEASE_ID = 462633257
TAG = "k5-private-beta-transfer-20261129-f0f75069"
API = "https://api.github.com/repos/" + REPOSITORY
BRANCH = "refs/heads/codex/private-beta-cleanup-20261212-r7-composite-v4"
COHORTS = (
    (
        "recovery",
        "K5-R7-RECOVERY-QUALIFICATION-INDEX-V1",
        {"rollback", "upgrade", "rollback-boot"},
    ),
    ("unused_failed", "K5-R7-FINAL-ROLLBACK-QUALIFICATION-INDEX-V1", {"rollback"}),
    ("final", "K5-R7-FINAL-ROLLBACK-QUALIFICATION-INDEX-V2", {"rollback"}),
)
SHA = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}\Z")


def require(value):
    if not value:
        raise ValueError("Private cleanup materialization refused")


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def document(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result

    def nonfinite(_value):
        raise ValueError("Private cleanup materialization refused")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def asset_inventory(assets):
    require(type(assets) is list and len(assets) == 561)
    rows = []
    for asset in assets:
        identifier, size, name, digest = (
            asset.get(key) for key in ("id", "size", "name", "digest")
        )
        require(type(identifier) is int and identifier > 0)
        require(type(size) is int and 0 < size <= 1024**3)
        require(type(name) is str and NAME.fullmatch(name) and ".." not in name)
        require(
            type(digest) is str
            and digest.startswith("sha256:")
            and SHA.fullmatch(digest[7:])
        )
        require(asset.get("state") == "uploaded")
        require(asset.get("url") == API + "/releases/assets/" + str(identifier))
        rows.append(
            {"asset_id": identifier, "bytes": size, "name": name, "sha256": digest[7:]}
        )
    require(len({row["asset_id"] for row in rows}) == len(rows))
    require(len({row["name"].casefold() for row in rows}) == len(rows))
    return sorted(rows, key=lambda row: row["asset_id"])


def cohort_outputs(body, marker, identity, lanes, inventory):
    begin, end = "<!-- " + marker + " -->\n", "<!-- END-" + marker + " -->"
    require(body.count(begin) == body.count(end) == 1)
    start, finish = body.index(begin) + len(begin), body.index(end)
    require(start < finish)
    envelope = document(body[start:finish])
    require(type(envelope) is dict and set(envelope) == {"index", "index_sha256"})
    index = envelope["index"]
    require(checksum(canonical(index)) == envelope["index_sha256"])
    require(type(index) is dict and type(index.get("schema_version")) is int)
    require(index["schema_version"] == 1 and index.get("repository") == REPOSITORY)
    require(index.get("release_id") == RELEASE_ID and index.get("tag") == TAG)
    require(index.get("consumer_run_id") == identity["run_id"])
    require(index.get("consumer_run_attempt") == identity["run_attempt"])
    require(index.get("consumer_controller_head") == identity["controller_sha"])
    require(
        index.get("beta_qualified") is False and index.get("public_release") is False
    )
    require(index.get("missing_names") == [] and index.get("supplemental_names") == [])
    prefix = f"run-{identity['run_id']}-attempt-{identity['run_attempt']}-"
    require(index.get("namespace") == prefix)
    assets = index.get("assets")
    require(type(assets) is list and len(assets) == 2 * len(lanes))
    by_id, output, seen = {row["asset_id"]: row for row in inventory}, [], set()
    for row in assets:
        require(type(row) is dict)
        require(
            set(row) == {"asset_id", "bytes", "logical_name", "name", "sha256", "url"}
        )
        logical = row["logical_name"]
        require(type(logical) is str and row["name"] == prefix + logical)
        pairs = [
            (lane, role)
            for lane in lanes
            for role, suffix in (("proof", "-proof.zip"), ("receipt", "-receipt.json"))
            if logical == lane + suffix
        ]
        require(len(pairs) == 1 and pairs[0] not in seen)
        seen.add(pairs[0])
        descriptor = {key: row[key] for key in ("asset_id", "bytes", "name", "sha256")}
        require(by_id.get(row["asset_id"]) == descriptor)
        output.append({**descriptor, "lane": pairs[0][0], "role": pairs[0][1]})
    require(seen == {(lane, role) for lane in lanes for role in ("proof", "receipt")})
    return sorted(output, key=lambda row: row["name"])


def reconstruct(release, assets, template_raw):
    require(checksum(template_raw) == TEMPLATE_SHA)
    policy = document(template_raw)
    require(canonical(policy) == template_raw)
    require(type(release) is dict and release.get("id") == RELEASE_ID)
    require(release.get("draft") is True and release.get("published_at") is None)
    require(
        release.get("tag_name") == TAG
        and release.get("url") == API + "/releases/" + str(RELEASE_ID)
    )
    body = release.get("body")
    require(type(body) is str and len(body.encode()) <= 120000)
    inventory = asset_inventory(assets)
    authorization = {
        "schema_version": 1,
        "operation": "delete_exact_private_draft_after_local_retention",
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "source_head": policy["source_head"],
        "run_id": policy["original"]["run_id"],
        "run_attempt": policy["original"]["run_attempt"],
        "index_sha256": policy["original_index_sha256"],
        "local_retention_verified": True,
        "verified_at": VERIFIED_AT,
        "assets": inventory,
    }
    authorization_raw = canonical(authorization)
    require(checksum(authorization_raw) == AUTH_SHA)
    policy = copy.deepcopy(policy)
    for key, marker, lanes in COHORTS:
        require("outputs" not in policy[key])
        policy[key]["outputs"] = cohort_outputs(
            body, marker, policy[key], lanes, inventory
        )
    policy_raw = canonical(policy)
    require(checksum(policy_raw) == POLICY_SHA)
    return authorization_raw, policy_raw


def ordinary(path, *, directory):
    require(path.is_absolute())
    for item in (path, *path.parents):
        value = item.lstat()
        require(
            not stat.S_ISLNK(value.st_mode)
            and not getattr(value, "st_file_attributes", 0) & 0x400
        )
    require(
        stat.S_ISDIR(path.stat().st_mode)
        if directory
        else stat.S_ISREG(path.stat().st_mode)
    )


def context():
    require(os.name == "nt")
    for key, expected in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": BRANCH,
        "GITHUB_EVENT_NAME": "push",
        "RUNNER_OS": "Windows",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "K5_PRIVATE_DRAFT_USER_APPROVED": "yes",
    }.items():
        require(os.environ.get(key) == expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    context()
    temporary = Path(os.environ["RUNNER_TEMP"]).absolute()
    ordinary(temporary, directory=True)
    output = args.output_directory.absolute()
    require(
        output.parent == temporary and not output.exists() and not output.is_symlink()
    )
    for path in (args.template.absolute(), args.helper.absolute()):
        ordinary(path, directory=False)
    require(checksum(args.helper.read_bytes()) == HELPER_SHA)
    template_raw = args.template.read_bytes()
    require(checksum(template_raw) == TEMPLATE_SHA)
    spec = importlib.util.spec_from_file_location(
        "reviewed_cleanup_metadata", args.helper
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    api = helper.GitHub(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    authorization_raw, policy_raw = reconstruct(
        api.release(), api.assets(), template_raw
    )
    # Exact approved hashes are checked before any private file is written.
    output.mkdir(mode=0o700)
    for name, raw in (
        ("authorization.json", authorization_raw),
        ("eligibility-binding.json", policy_raw),
    ):
        path = output / name
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        ordinary(path, directory=False)
        require(path.read_bytes() == raw)
    print('{"private_runtime_evidence_materialized":true,"asset_count":561}')


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 -- Never disclose private metadata or token errors.
        print('{"private_runtime_evidence_materialized":false}', file=sys.stderr)
        raise SystemExit(1) from None
