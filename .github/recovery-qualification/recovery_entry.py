"""Run three original Windows gates against the exact existing R7 installers."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BRANCH = "refs/heads/codex/private-r7-recovery-qualification-20261212"
PRODUCT = "001a96c7c232bcae4bbefb5c8ba5dfb5d45b58b2"
PRODUCER_RUN = 48916159261
PRODUCER_ATTEMPT = 1
PRODUCER_CONTROLLER = "f99e4edcbef8097e59c0a5174c4ee161c27dfddb"
LANES = ("rollback", "upgrade", "rollback-boot")
MANIFEST = {
    "asset_id": 868179103,
    "bytes": 9965,
    "sha256": "7e2d03af9ccafbe32b907f4818143774ecb3da2426308b91135323c571003a07",
}
HELPERS = {
    "private-beta-proposal/draft_entry.py": "bf9cb74f49f05d36dc302c7dcb4b946ef838ba5a60a48cb73f746bd84609faa7",
    "private-beta-proposal/draft_transport.py": "5102b2f38acb97bd6c8cd26511d4a5d1eb2abca8d250e75e804300ea70048a8c",
    "private-beta-proposal/draft_namespace.py": "9d6d71e8ae3e1f6d5d9fa018c408ba99c950ec673f69f45ef22aab12fde9029a",
    "private-transfer/private_transfer.py": "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5",
}
BASE_GATE_SHA = "70c7f3009cb6872e3b0887a7d62bd7bd748155e92e297ec2cbc5112d6e918ad7"
CONTROL_PINS = {
    "gate_runner_recovery.py": "dcdd33cada73fa3ca49b67b72424a17a74cd3c4ec296000a5f449b816bdaca5c",
    "recovery_qa_overlay.py": "6878ebd12835aaf00d4e0aa965b2312aab10d81b1f60398edd9642acf940f692",
    "pending_boot_recovery.py": "80a82770dfa7a72bf6224b2951fe1ee91081baef60cb48ee74d583a6a1572471",
}
BASE_PENDING_SHA = "436a358f64b93cb304412af12620ac523278d9c55148c2bb2affcfee50753de4"
ARTIFACTS = {
    "candidate-setup.exe": {
        "asset_id": 868189010,
        "bytes": 292370455,
        "sha256": "faaa4728a725341764c4c57952a9001f9095b153a6ade67ca69c7b2bb0b959d1",
    },
    "candidate-metadata.zip": {
        "asset_id": 868189467,
        "bytes": 787534,
        "sha256": "db0d431713a8175b630067ea4759e162867f9911f82b3408deb8474f8342050d",
    },
    "rollback-fault-setup.exe": {
        "asset_id": 868205621,
        "bytes": 292369597,
        "sha256": "3f696b716d3ae12338c5c7425f57eb8e0d5257b50a15f60f5a8ff49d5c38d365",
    },
    "rollback-fault-package.json": {
        "asset_id": 868206153,
        "bytes": 2870,
        "sha256": "95e03e40f159cb9ecaadbbd7c5a52bdbc13fd3fef3922a5e1acaa6cd9f265ce9",
    },
}
OUTPUTS = frozenset(
    lane + suffix for lane in LANES for suffix in ("-receipt.json", "-proof.zip")
)
BEGIN = "<!-- K5-R7-RECOVERY-QUALIFICATION-INDEX-V1 -->\n"
END = "<!-- END-K5-R7-RECOVERY-QUALIFICATION-INDEX-V1 -->"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def context():
    require(
        sys.platform == "win32"
        and sys.version_info[:3] == (3, 12, 10)
        and sys.maxsize > 2**32,
        "Actual pinned Windows x64 interpreter required",
    )
    for name, expected in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "mkurtgerald/K5-Vision",
        "GITHUB_REF": BRANCH,
        "GITHUB_EVENT_NAME": "push",
        "RUNNER_OS": "Windows",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "K5_PRIVATE_DRAFT_USER_APPROVED": "yes",
    }.items():
        require(
            os.environ.get(name) == expected,
            "Actual owned recovery consumer scope differs",
        )
    run, attempt, head = (
        os.environ.get(name, "")
        for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")
    )
    require(
        re.fullmatch("[1-9][0-9]*", run)
        and re.fullmatch("[1-9][0-9]*", attempt)
        and re.fullmatch("[a-f0-9]{40}", head)
        and int(run) != PRODUCER_RUN
        and head != PRODUCER_CONTROLLER,
        "Actual separate consumer identity required",
    )
    return int(run), int(attempt), head


def inherited():
    for name, checksum in HELPERS.items():
        path = HERE.parent / name
        require(
            path.is_file() and not path.is_symlink() and sha(path) == checksum,
            "Exact inherited private control source differs",
        )
    sys.path.insert(0, str(HERE.parent / "private-beta-proposal"))
    sys.path.insert(0, str(HERE))
    import draft_entry

    return draft_entry


class RecoveryWorkspace:
    """Download only the original producer's binaries; upload only six consumer proofs."""

    def __init__(self, workspace):
        self.workspace = workspace
        run, attempt, _head = context()
        self.prefix = f"run-{run}-attempt-{attempt}-"

    def __getattr__(self, name):
        return getattr(self.workspace, name)

    def download(self, name, output, *, expected_bytes=None, expected_sha=None):
        if name in ARTIFACTS:
            item = ARTIFACTS[name]
            actual = f"run-{PRODUCER_RUN}-attempt-{PRODUCER_ATTEMPT}-" + name
            row = self.workspace._asset_index().get(actual)
            require(
                row is not None
                and row["id"] == item["asset_id"]
                and row["size"] == item["bytes"]
                and row["digest"] == "sha256:" + item["sha256"]
                and row["state"] == "uploaded",
                "Exact original R7 producer asset differs",
            )
            require(
                expected_bytes in (None, item["bytes"])
                and expected_sha in (None, item["sha256"]),
                "Original producer requested content differs",
            )
            return self.workspace.download(
                actual,
                output,
                expected_bytes=item["bytes"],
                expected_sha=item["sha256"],
            )
        require(
            name in inherited().PINS,
            "Only original five admitted input archives may download",
        )
        return self.workspace.download(
            name, output, expected_bytes=expected_bytes, expected_sha=expected_sha
        )

    def upload(self, name, path):
        require(
            name in OUTPUTS,
            "Only six consumer gate proof names may upload; no installers",
        )
        return self.workspace.upload(self.prefix + name, path)


def overlay_module():
    path = HERE / "recovery_qa_overlay.py"
    require(
        path.is_file()
        and not path.is_symlink()
        and sha(path) == CONTROL_PINS[path.name],
        "Frozen QA overlay control source differs",
    )
    return module(path, "_recovery_qa_overlay_contract")


def stage_controls(work):
    target = work / "gates/gate_runner.py"
    require(
        target.is_file() and not target.is_symlink() and sha(target) == BASE_GATE_SHA,
        "Original R7 gate archive source was not admitted",
    )
    pending = work / "gates/rollback/pending_boot.py"
    require(
        pending.is_file()
        and not pending.is_symlink()
        and sha(pending) == BASE_PENDING_SHA,
        "Original R7 pending controller source was not admitted",
    )
    for name, destination in [
        ("gate_runner_recovery.py", target),
        ("recovery_qa_overlay.py", work / "gates/recovery_qa_overlay.py"),
        ("pending_boot_recovery.py", pending),
    ]:
        source = HERE / name
        require(
            source.is_file()
            and not source.is_symlink()
            and sha(source) == CONTROL_PINS[name],
            "Frozen recovery controller source differs",
        )
        if name == "recovery_qa_overlay.py":
            require(
                not destination.exists() and not destination.is_symlink(),
                "Fresh overlay controller path required",
            )
        raw = source.read_bytes()
        destination.write_bytes(raw)
        require(
            destination.read_bytes() == raw,
            "Recovery controller staging readback differs",
        )


def execute(options):
    _run, _attempt, _head = context()
    require(
        options.lane in LANES
        and options.work is not None
        and options.config is not None,
        "One of the three original recovery lanes is required",
    )
    draft = inherited()
    config = json.loads(options.config.read_bytes())
    require(
        config["repository"] == draft.REPOSITORY
        and config["release_id"] == 462633257
        and config["tag"] == "k5-private-beta-transfer-20261129-f0f75069",
        "Exact approved private draft required",
    )
    manifest = Path(config["manifestfile"])
    require(
        manifest.is_file()
        and not manifest.is_symlink()
        and manifest.stat().st_size == MANIFEST["bytes"]
        and sha(manifest) == MANIFEST["sha256"],
        "Exact original R7 input manifest required",
    )
    base = draft.DraftWorkspace(
        config,
        os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
        allow_private_draft_staging=True,
    )
    workspace = RecoveryWorkspace(base)
    if options.mode == "prepare":
        draft.prepare(SimpleNamespace(work=options.work, lane=options.lane), workspace)
        stage_controls(options.work)
        return 0
    import gate_runner as gate
    import private_beta as pb

    require(
        pb.PRODUCT_HEAD == PRODUCT
        and sha(Path(gate.__file__)) == CONTROL_PINS["gate_runner_recovery.py"],
        "Original application source and explicit recovery controller must be separate",
    )
    draft.install_boundary(pb, gate, workspace, config)
    original = sys.argv
    sys.argv = [
        str(Path(gate.__file__)),
        "--work",
        str(options.work),
        "--lane",
        options.lane,
        "--base-url",
        "https://api.github.com",
        "--audience",
        "explicit-private-draft-consent",
        "--producer-run-id",
        str(PRODUCER_RUN),
        "--producer-attempt",
        str(PRODUCER_ATTEMPT),
    ]
    try:
        return gate.main()
    finally:
        sys.argv = original


def collect():
    run, collector_attempt, head = context()
    inherited()
    transfer = module(
        HERE.parent / "private-transfer/private_transfer.py",
        "_recovery_private_transfer",
    )
    api = transfer.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    attempt = int(os.environ.get("K5_RECOVERY_PRODUCER_ATTEMPT", "0"))
    require(0 < attempt <= collector_attempt, "Actual consumer proof attempt required")
    observed = api.json(transfer.API + f"/actions/runs/{run}")
    require(
        observed["id"] == run
        and observed["head_sha"] == head
        and observed["head_branch"] == BRANCH.removeprefix("refs/heads/")
        and observed["event"] == "push"
        and observed["repository"]["full_name"] == transfer.REPOSITORY,
        "Actual recovery workflow identity differs",
    )
    jobs = api.json(
        transfer.API + f"/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100"
    )["jobs"]
    admitted = []
    for lane in LANES:
        selected = [job for job in jobs if job["name"] == "recovery-" + lane]
        require(
            len(selected) == 1
            and selected[0]["run_id"] == run
            and selected[0]["run_attempt"] == attempt
            and selected[0]["head_sha"] == head
            and selected[0]["status"] == "completed"
            and selected[0]["conclusion"] in {"success", "failure"},
            "Exact completed consumer gate required",
        )
        admitted.append(
            {
                "id": selected[0]["id"],
                "name": selected[0]["name"],
                "status": selected[0]["status"],
                "conclusion": selected[0]["conclusion"],
            }
        )
    prefix = transfer.namespace(run, attempt)
    api.release()
    assets = api.assets()
    by_name = {item["name"]: item for item in assets}
    require(len(by_name) == len(assets), "Duplicate private output name refused")
    now = transfer.utcnow()
    expiry = now + transfer.dt.timedelta(seconds=transfer.TTL)
    rows = []
    for logical in sorted(OUTPUTS):
        asset = by_name.get(prefix + logical)
        require(asset is not None, "Actual recovery proof pair absent")
        row = transfer.asset_descriptor(asset, prefix, OUTPUTS)
        api.release()
        with api.request(asset["url"], accept="application/octet-stream") as response:
            require(response.status == 302, "Private header-only redirect required")
            location = response.headers.get("Location")
        expiry = min(expiry, transfer.signed_url(location, transfer.utcnow()))
        row["url"] = location
        rows.append(row)
    require(
        len(rows) == 6 and len({row["asset_id"] for row in rows}) == 6,
        "Exactly six unique consumer private proof assets required",
    )
    require(
        expiry > transfer.utcnow() + transfer.dt.timedelta(seconds=30),
        "Recovery transfer capability expired",
    )
    index = {
        "schema_version": 1,
        "scope": "same_installer_three_lane_recovery_qualification",
        "repository": transfer.REPOSITORY,
        "release_id": transfer.RELEASE_ID,
        "tag": transfer.TAG,
        "application_source_head": PRODUCT,
        "producer_run_id": PRODUCER_RUN,
        "producer_run_attempt": PRODUCER_ATTEMPT,
        "producer_controller_head": PRODUCER_CONTROLLER,
        "producer_artifacts": ARTIFACTS,
        "input_manifest": MANIFEST,
        "qa_overlay": overlay_module().contract(),
        "consumer_run_id": run,
        "consumer_run_attempt": attempt,
        "consumer_controller_head": head,
        "collector_run_attempt": collector_attempt,
        "completed_consumer_jobs": admitted,
        "namespace": prefix,
        "expected_names": sorted(OUTPUTS),
        "missing_names": [],
        "supplemental_names": [],
        "assets": rows,
        "created_at": transfer.timestamp(now),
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
        "Existing recovery marker differs",
    )
    if BEGIN in body:
        start, end = body.index(BEGIN), body.index(END) + len(END)
        require(start < end, "Recovery marker order differs")
        body = body[:start] + body[end:]
    updated_body = (
        body.rstrip()
        + "\n\n"
        + BEGIN
        + transfer.canonical(envelope).decode()
        + "\n"
        + END
    )
    require(
        len(updated_body.encode()) <= 120000, "Private recovery index exceeds bound"
    )
    observed = api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"tag_name": transfer.TAG, "draft": True, "body": updated_body},
    )
    transfer.guard_release(observed)
    require(
        observed["body"] == updated_body and api.release()["body"] == updated_body,
        "Private recovery index readback differs",
    )
    print(
        json.dumps(
            {
                "recovery_index_updated": True,
                "consumer_run_id": run,
                "asset_count": len(rows),
                "index_sha256": envelope["index_sha256"],
                "beta_qualified": False,
            }
        )
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "run", "collect"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--lane", choices=LANES)
    options = parser.parse_args()
    return collect() if options.mode == "collect" else execute(options)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 -- never print private transport errors or capabilities
        print(
            json.dumps(
                {
                    "recovery_qualification_failed": True,
                    "failure_type": type(error).__name__,
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
