"""Private same-installer native GUI timing diagnostic; no beta qualification."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BRANCH = "refs/heads/codex/private-native-install-profile-20261212"
PRODUCT = "81a0624c7cadd367924cea2079f896ed9b083c00"
PROBE_PHASE = "entry"
PROBE_SOURCE = None
WORKER_SHA256 = "b7c626173c72b2dd27b9fc4d6a4524dd7737328a42b435b4bf929512e5f7bfc4"
HELPERS = {
    "private-transfer/private_transfer.py": (
        "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5"
    ),
    "private-beta-proposal/draft_transport.py": (
        "5102b2f38acb97bd6c8cd26511d4a5d1eb2abca8d250e75e804300ea70048a8c"
    ),
    "private-beta-proposal/draft_entry.py": (
        "1c685ef0a912de91fcbb61aff6ed551e525a8bc761bb758f9155e56928edb186"
    ),
    "private-beta-proposal/draft_namespace.py": (
        "9d6d71e8ae3e1f6d5d9fa018c408ba99c950ec673f69f45ef22aab12fde9029a"
    ),
}
MANIFEST = {
    "name": "input-manifest-r6-20261212.json",
    "asset_id": 868018810,
    "bytes": 9965,
    "sha256": "7213960fcffa2a7726225747159a286ede4de9da598be7e75fc9a224a41c7f5c",
}
ASSETS = {
    "candidate-setup.exe": {
        "name": "run-48909821434-attempt-1-candidate-setup.exe",
        "asset_id": 868029379,
        "bytes": 294701426,
        "sha256": "e008d4d57e9e2264d0cbe6a091db663f944b635344b0dbe9e2cdecda8427c4e0",
    },
    "candidate-metadata.zip": {
        "name": "run-48909821434-attempt-1-candidate-metadata.zip",
        "asset_id": 868031796,
        "bytes": 839200,
        "sha256": "eba609d7fc7bbd4c516d03839cbc1bdd3c74b45498295c82a983805f30a5c3d7",
    },
}


def phase(name, source=None):
    global PROBE_PHASE, PROBE_SOURCE
    PROBE_PHASE, PROBE_SOURCE = name, source


def require(value, message="Owned host component refused"):
    if not value:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def context():
    require(os.name == "nt" and sys.version_info[:3] == (3, 12, 10) and sys.maxsize > 2**32)
    for key, value in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "mkurtgerald/K5-Vision",
        "RUNNER_OS": "Windows",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": BRANCH,
        "K5_PRIVATE_DRAFT_USER_APPROVED": "yes",
    }.items():
        require(os.environ.get(key) == value)
    run, attempt, head = (
        os.environ.get(k, "") for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")
    )
    require(
        re.fullmatch(r"[1-9][0-9]*", run)
        and re.fullmatch(r"[1-9][0-9]*", attempt)
        and re.fullmatch(r"[a-f0-9]{40}", head)
    )
    return int(run), int(attempt), head


def transport():
    github = HERE.parent
    for name, checksum in HELPERS.items():
        phase("private_transport_source", name)
        p = github / name
        require(
            p.is_file() and not p.is_symlink() and sha(p) == checksum,
            "Private transport source changed",
        )
    transfer = load(github / "private-transfer/private_transfer.py", "install_profile_transfer")
    draft = load(github / "private-beta-proposal/draft_transport.py", "install_profile_draft")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    phase("private_release_guard")
    api = transfer.GitHub(token)
    transfer.guard_release(api.release())
    workspace = draft.GitHubDraftWorkspace(
        {
            "repository": "mkurtgerald/K5-Vision",
            "release_id": 462633257,
            "tag": "k5-private-beta-transfer-20261129-f0f75069",
        },
        token,
        allow_private_draft_staging=True,
    )
    return transfer, api, workspace


def index():
    phase("index_context")
    run_id, attempt, head = context()
    transfer, api, _ = transport()
    asset_id = int(os.environ["K5_COMPONENT_ASSET_ID"])
    expected_size = int(os.environ["K5_COMPONENT_ASSET_BYTES"])
    checksum = os.environ["K5_COMPONENT_ASSET_SHA256"]
    require(
        0 < asset_id <= 2**63 - 1
        and 0 < expected_size <= 20 * 1024**2
        and re.fullmatch(r"[a-f0-9]{64}", checksum)
    )
    producer_attempt = int(os.environ["K5_COMPONENT_PRODUCER_ATTEMPT"])
    require(0 < producer_attempt <= 1000, "Private component producer attempt differs")
    name = f"native-install-profile-{run_id}-attempt-{producer_attempt}.zip"
    phase("index_asset_identity")
    rows = [v for v in api.assets() if v.get("id") == asset_id]
    require(
        len(rows) == 1
        and rows[0]["name"] == name
        and rows[0]["size"] == expected_size
        and rows[0].get("state") == "uploaded"
    )
    require(rows[0].get("digest") == "sha256:" + checksum)
    phase("index_private_capability")
    with api.request(
        transfer.API + "/releases/assets/" + str(asset_id),
        accept="application/octet-stream",
    ) as response:
        require(response.status == 302)
        url = response.headers.get("Location")
        expiry = transfer.signed_url(url, transfer.utcnow())
    payload = {
        "schema_version": 1,
        "diagnostic_only": True,
        "beta_qualified": False,
        "scope": "same_r6_installer_native_gui_timing_diagnostic",
        "source_product_head": PRODUCT,
        "repository": "mkurtgerald/K5-Vision",
        "release_id": 462633257,
        "controller_sha": head,
        "run_id": run_id,
        "run_attempt": int(os.environ["K5_COMPONENT_PRODUCER_ATTEMPT"]),
        "assets": [
            {
                "id": asset_id,
                "name": name,
                "bytes": expected_size,
                "sha256": checksum,
                "url": url,
                "expires_at": transfer.timestamp(expiry),
            }
        ],
    }
    begin = "<!-- K5-NATIVE-INSTALL-PROFILE-INDEX-V1 -->\n"
    end = "<!-- END-K5-NATIVE-INSTALL-PROFILE-INDEX-V1 -->"
    release = api.release()
    body = release.get("body") or ""
    require(
        body.count(begin) == body.count(end) and body.count(begin) in {0, 1},
        "Private component index markers differ",
    )
    if begin in body:
        require(
            body.index(begin) < body.index(end),
            "Private component index markers reversed",
        )
        left, rest = body.split(begin, 1)
        _, right = rest.split(end, 1)
        body = left + right
    expected_body = (
        body.rstrip() + "\n\n" + begin + json.dumps(payload, sort_keys=True) + "\n" + end
    )
    require(
        len(expected_body.encode("utf-8")) <= 120000,
        "Private component body exceeds bound",
    )
    transfer.guard_release(release)
    phase("index_exact_private_patch")
    api.json(
        transfer.RELEASE_URL,
        method="PATCH",
        data={"body": expected_body, "tag_name": transfer.TAG, "draft": True},
    )
    phase("index_private_readback")
    observed = api.release()
    transfer.guard_release(observed)
    require(
        observed.get("body") == expected_body,
        "Private component index readback differs",
    )
    print("Private host-component diagnostic index updated; no download capability logged")
    return 0


def exact_download(workspace, row, destination):
    require(not destination.exists() and not destination.is_symlink(), "Fresh asset path required")
    with destination.open("xb") as stream:
        workspace._get_asset(row, stream)
    require(
        destination.stat().st_size == row["bytes"] and sha(destination) == row["sha256"],
        "Exact asset readback differs",
    )


class FrozenCandidate:
    def __init__(self, workspace):
        self.workspace = workspace

    def download(self, name, destination, *, expected_bytes=None, expected_sha=None):
        require(name in ASSETS, "Unlisted candidate input refused")
        row = ASSETS[name]
        require(
            expected_bytes in (None, row["bytes"]) and expected_sha in (None, row["sha256"]),
            "Candidate descriptor differs",
        )
        exact_download(self.workspace, row, destination)


def verify_source(work):
    root = work / "inputs"
    manifest = json.loads((root / "offline-input-manifest.json").read_bytes())
    require(
        manifest["source"]["commit"] == PRODUCT
        and manifest["source"]["tree"] == "c58e2c07b98651886e34e27eb492c45e257aea94",
        "R6 source identity differs",
    )
    rows = manifest["source"]["files"]
    require(len(rows) == 826, "R6 source count differs")
    for row in rows:
        relative = Path(row["path"])
        require(
            not relative.is_absolute()
            and ".." not in relative.parts
            and row["path"].startswith("source/")
            and "\\" not in row["path"]
            and ":" not in row["path"],
            "R6 source member refused",
        )
        path = root / relative
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == row["bytes"]
            and sha(path) == row["sha256"],
            "R6 source member differs",
        )
    return root / "source"


def run(work):
    phase("context")
    run_id, attempt, head = context()
    require(not work.exists(), "Fresh profile directory required")
    work.mkdir(parents=True)
    private = work / "private-proof"
    private.mkdir()
    summary = {
        "schema_version": 1,
        "diagnostic_only": True,
        "beta_qualified": False,
        "scope": "same_r6_installer_native_gui_timing_diagnostic",
        "source_product_head": PRODUCT,
        "controller_sha": head,
        "run_id": run_id,
        "run_attempt": attempt,
        "same_installer_sha256": ASSETS["candidate-setup.exe"]["sha256"],
        "qualification_claimed": False,
    }
    steps = []
    succeeded = False
    try:
        transfer, api, workspace = transport()
        phase("exact_input_manifest")
        manifest = work / "input-manifest.json"
        exact_download(workspace, MANIFEST, manifest)
        config = {
            "repository": "mkurtgerald/K5-Vision",
            "release_id": 462633257,
            "tag": "k5-private-beta-transfer-20261129-f0f75069",
            "manifestfile": str(manifest),
        }
        draft_dir = HERE.parent / "private-beta-proposal"
        sys.path.insert(0, str(draft_dir))
        import draft_entry
        from draft_transport import GitHubDraftWorkspace

        inputs = GitHubDraftWorkspace(
            config,
            os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"),
            allow_private_draft_staging=True,
        )
        phase("exact_offline_input_staging")
        draft_entry.prepare(SimpleNamespace(work=work, lane="install-profile"), inputs)
        product = verify_source(work)
        sys.path.insert(0, str(work / "gates"))
        import gate_runner as gate
        import private_beta as pb

        require(pb.PRODUCT_HEAD == PRODUCT, "Frozen controller product differs")
        phase("exact_same_candidate_admission")
        setup, package, metadata = gate.admit_candidate(
            FrozenCandidate(workspace), work, producer_run_id=48909821434, producer_attempt=1
        )
        draft_entry.install_boundary(pb, gate, workspace, config)
        phase("unchanged_offline_qa_runtime")
        python, environment, _tools = gate.prepare_environment(
            work, product, work / "inputs/dependencies", steps
        )
        worker = HERE / "profile_gui.py"
        require(
            worker.is_file() and not worker.is_symlink() and sha(worker) == WORKER_SHA256,
            "Reviewed profile worker differs",
        )
        phase("same_setup_original_gui_helper")
        log = private / "worker-private.log"
        with log.open("xb") as stream:
            result = subprocess.run(
                [
                    str(python),
                    "-I",
                    "-B",
                    str(worker),
                    "--product",
                    str(product),
                    "--setup",
                    str(setup),
                    "--package",
                    str(metadata / "desktop-package.json"),
                    "--output",
                    str(private / "gui"),
                ],
                cwd=product,
                env=draft_entry.sanitized_environment(environment),
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=600,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        require(log.stat().st_size <= 1024**2, "Private worker log exceeds bound")
        summary["worker_exit_code"] = result.returncode
        summary["installer_and_reinstall_seconds_limit_each"] = 90
        summary["product_runtime_modified"] = False
        succeeded = result.returncode == 0
    except Exception as error:
        summary["failure_type"] = (
            type(error).__name__
            if type(error).__name__
            in {
                "RuntimeError",
                "OSError",
                "PermissionError",
                "ValueError",
                "KeyError",
                "TypeError",
                "TimeoutExpired",
                "ModuleNotFoundError",
                "ImportError",
            }
            else "other"
        )
        summary["failure_phase"] = PROBE_PHASE
    finally:
        summary["diagnostic_completed"] = succeeded
        (private / "profile-summary.json").write_text(
            json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        (private / "staging-steps.json").write_text(
            json.dumps(steps, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        rows = [p for p in private.rglob("*") if p.is_file()]
        require(
            0 < len(rows) <= 16
            and all(
                not p.is_symlink()
                and p.suffix in {".json", ".log"}
                and p.stat().st_size <= 8 * 1024**2
                for p in rows
            )
            and sum(p.stat().st_size for p in rows) <= 20 * 1024**2,
            "Private profile proof bounds differ",
        )
        proof = work / f"native-install-profile-{run_id}-attempt-{attempt}.zip"
        with zipfile.ZipFile(proof, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in rows:
                archive.write(path, path.relative_to(private).as_posix())
        require(proof.stat().st_size <= 20 * 1024**2, "Private profile archive exceeds bound")
        transfer, api, workspace = transport()
        workspace.upload(proof.name, proof)
        asset = workspace.uploaded[-1]
        require(
            asset["bytes"] == proof.stat().st_size and asset["sha256"] == sha(proof),
            "Private profile upload readback differs",
        )
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            for key, value in {
                "proof_id": asset["asset_id"],
                "proof_bytes": asset["bytes"],
                "proof_sha256": asset["sha256"],
                "producer_attempt": attempt,
            }.items():
                stream.write(f"{key}={value}\n")
        print(
            json.dumps(
                {
                    "diagnostic_only": True,
                    "beta_qualified": False,
                    "diagnostic_completed": succeeded,
                    "proof_id": asset["asset_id"],
                    "proof_bytes": asset["bytes"],
                    "proof_sha256": asset["sha256"],
                }
            )
        )
    return 0 if succeeded else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("run", "index"))
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    try:
        raise SystemExit(index() if args.mode == "index" else run(args.work))
    except Exception as error:
        print(
            json.dumps(
                {
                    "diagnostic_only": True,
                    "failed": True,
                    "failure_phase": PROBE_PHASE,
                    "failure_type": type(error).__name__
                    if type(error).__name__
                    in {
                        "RuntimeError",
                        "OSError",
                        "PermissionError",
                        "ValueError",
                        "KeyError",
                        "TypeError",
                    }
                    else "other",
                    "beta_qualified": False,
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
