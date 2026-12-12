"""Real hosted Windows PS5 host-component diagnostic; no VM or sync qualification."""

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

HERE = Path(__file__).resolve().parent
BRANCH = "refs/heads/codex/private-ntp-host-component-20261212"
PRODUCT = "4fc91f183ead44d539ed7ee730e647e00db52f4a"
PROBE_PHASE = "entry"
PROBE_SOURCE = None


def phase(name, source=None):
    global PROBE_PHASE, PROBE_SOURCE
    PROBE_PHASE, PROBE_SOURCE = name, source


PINS = {
    "boot_gate.py": "d28670c08ca474e338b78c7c6eeccd81ad247995b7423e6a3528e73ca8acf3e6",
    "prepare_positive_ntp.py": "d30097b02b785bde17676e78bd465aef79ec5d1a4d7a837469468cfab6705e2d",
    "positive_ntp_receipt.py": "45e2148b3bb737fc6144e2b8431b7432f07a36aa0509fccb711118b62b821e33",
    "positive-ntp/positive_ntp_host.py": (
        "92e0621ad0a47c34e6e46ef2a7b4aefb649b708d8fb260edb0ae8b1624392fc7"
    ),
    "positive-ntp/positive_ntp_guest.py": (
        "b60781d31212345b51573f60e85e5ec4f406627d40aea3242f3ceee9836d32fd"
    ),
    "positive-ntp/Invoke-OwnedPositiveNativeTime.ps1": (
        "f7a4a4bdee73690977ec3c75eca6e044899fbf4abe74a4592dbe2ef9994ebd54"
    ),
    "positive-ntp/positive-ntp-tools.json": (
        "82b969cd1f8ba40e7f16f953094439fce44671782bc741bf72e6dd27a05590b4"
    ),
}
GUARDS = {
    "windows_time_configuration.py": (
        "5674175dca9a9e1de8b9870f3546097529a9fc44cc913fb902f471ddaef83d15"
    ),
    "windows_vm_clock.py": "a43fb41cc3ad80ea84040c22691d20703906f884d6b586b6ccd3c86110ea10a5",
}
HELPERS = {
    "private-transfer/private_transfer.py": (
        "869a1be3641e374124168be270ed8c3cbd7b02ecb41bcfb06ef33002745c39e5"
    ),
    "private-beta-proposal/draft_transport.py": (
        "5102b2f38acb97bd6c8cd26511d4a5d1eb2abca8d250e75e804300ea70048a8c"
    ),
}
OLD = "        commands.put(sys.stdin.buffer.read(1))\n"
NEW = (
    "        raw = sys.stdin.buffer.read(5)\n"
    '        commands.put(raw[3:] if raw.startswith(b"\\xef\\xbb\\xbf") else raw)\n'
)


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


def candidate(source):
    require(source.count(OLD) == 1, "Frozen stdin boundary differs")
    return source.replace(OLD, NEW)


def protocol(path):
    host = load(path, "owned_component_protocol")
    checks = 0
    for version in (3, 4):
        request = bytes([(version << 3) | 3]) + bytes(39) + b"K5PUBLIC"
        response = host.response(request, 1710000000.25, 1710000000.5)
        require(len(response) == 48 and response[0] & 7 == 4)
        require(response[0] >> 3 & 7 == version and response[1] == 2)
        require(response[24:32] == request[40:48])
        require(
            response[32:40] == host.stamp(1710000000.25)
            and response[40:48] == host.stamp(1710000000.5)
        )
        checks += 4
    return {
        "scope": "pure_frozen_packet_functions_only",
        "checks": checks,
        "passed": True,
        "network_client_executed": False,
    }


def transport():
    github = HERE.parent
    for name, checksum in HELPERS.items():
        phase("private_transport_source", name)
        p = github / name
        require(
            p.is_file() and not p.is_symlink() and sha(p) == checksum,
            "Private transport source changed",
        )
    transfer = load(github / "private-transfer/private_transfer.py", "ntp_component_transfer")
    draft = load(github / "private-beta-proposal/draft_transport.py", "ntp_component_draft")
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


def run(work, gates, product):
    phase("context")
    run_id, attempt, head = context()
    phase("work_directory")
    require(not work.exists())
    work.mkdir(parents=True)
    for name, checksum in PINS.items():
        phase("frozen_source_pin", name)
        p = gates / name
        require(
            p.is_file() and not p.is_symlink() and sha(p) == checksum,
            "Frozen NTP source differs",
        )
    for name, checksum in GUARDS.items():
        phase("guard_source_pin", name)
        p = product / "tests/integration" / name
        require(
            p.is_file() and not p.is_symlink() and sha(p) == checksum,
            "Frozen host restoration source differs",
        )
    phase("candidate_and_protocol")
    host = gates / "positive-ntp/positive_ntp_host.py"
    (work / "positive_ntp_host_candidate.py").write_text(
        candidate(host.read_text()), encoding="utf-8", newline="\n"
    )
    summary = {
        "schema_version": 1,
        "scope": "owned_windows_ps5_sntp_host_component_diagnostic",
        "diagnostic_only": True,
        "guest_executed": False,
        "native_resynchronize_executed": False,
        "beta_qualified": False,
        "source_product_head": PRODUCT,
        "controller_sha": head,
        "run_id": run_id,
        "run_attempt": attempt,
        "frozen_source_sha256": PINS,
        "candidate_sha256": sha(work / "positive_ntp_host_candidate.py"),
        "candidate_change": "Optional exact UTF8 BOM then owned x and EOF; bounded5bytes",
        "protocol": protocol(host),
    }
    try:
        phase("native_ps5_execution")
        shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run(
            [
                str(shell),
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(HERE / "probe_host.ps1"),
                "-Python",
                sys.executable,
                "-Work",
                str(work),
                "-Frozen",
                str(gates / "positive-ntp"),
                "-Guard",
                str(product / "tests/integration/windows_time_configuration.py"),
                "-Driver",
                str(Path(__file__).resolve()),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=360,
        )
        require(
            len(result.stdout) <= 65536 and len(result.stderr) <= 65536,
            "Component native output exceeds bound",
        )
        (work / "native-stdout-private.log").write_bytes(result.stdout)
        (work / "native-stderr-private.log").write_bytes(result.stderr)
        summary["native_process_exit_code"] = result.returncode
        native = work / "host-component-summary.json"
        require(native.is_file() and native.stat().st_size <= 16384)
        summary["native"] = json.loads(native.read_bytes())
    except Exception as error:
        summary["failure_type"] = type(error).__name__
        summary["failure_phase"] = PROBE_PHASE
        summary["failure_source"] = PROBE_SOURCE
    finally:
        phase("private_proof_package")
        (work / "diagnostic-receipt.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n"
        )
        proof = work / f"ntp-host-component-{run_id}-attempt-{attempt}.zip"
        rows = [
            p
            for p in work.rglob("*")
            if p.is_file() and p != proof and p.suffix in {".json", ".log", ".py"}
        ]
        require(
            len(rows) <= 32
            and all(not p.is_symlink() and p.stat().st_size <= 1024**2 for p in rows)
            and sum(p.stat().st_size for p in rows) <= 4 * 1024**2
        )
        with zipfile.ZipFile(proof, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for p in rows:
                archive.write(p, p.relative_to(work).as_posix())
        transfer, api, workspace = transport()
        phase("private_proof_upload")
        workspace.upload(proof.name, proof)
        asset = workspace.uploaded[-1]
        require(asset["sha256"] == sha(proof) and asset["bytes"] == proof.stat().st_size)
        phase("private_proof_output")
        output = os.environ["GITHUB_OUTPUT"]
        with open(output, "a", encoding="utf-8") as stream:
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
                    "scope": summary["scope"],
                    "diagnostic_only": True,
                    "guest_executed": False,
                    "beta_qualified": False,
                    "proof_id": asset["asset_id"],
                    "proof_bytes": asset["bytes"],
                    "proof_sha256": asset["sha256"],
                }
            )
        )
    return 0 if "native" in summary else 1


def index():
    phase("index_context")
    run_id, attempt, head = context()
    transfer, api, _ = transport()
    asset_id = int(os.environ["K5_COMPONENT_ASSET_ID"])
    expected_size = int(os.environ["K5_COMPONENT_ASSET_BYTES"])
    checksum = os.environ["K5_COMPONENT_ASSET_SHA256"]
    require(
        0 < asset_id <= 2**63 - 1
        and 0 < expected_size <= 4 * 1024**2
        and re.fullmatch(r"[a-f0-9]{64}", checksum)
    )
    producer_attempt = int(os.environ["K5_COMPONENT_PRODUCER_ATTEMPT"])
    require(0 < producer_attempt <= 1000, "Private component producer attempt differs")
    name = f"ntp-host-component-{run_id}-attempt-{producer_attempt}.zip"
    phase("index_asset_identity")
    rows = [v for v in api.assets() if v.get("id") == asset_id]
    require(
        len(rows) == 1
        and rows[0]["name"] == name
        and rows[0]["size"] == expected_size
        and rows[0].get("state") == "uploaded"
    )
    require(rows[0].get("digest") in (None, "sha256:" + checksum))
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
        "scope": "owned_windows_ps5_sntp_host_component_diagnostic",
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
    begin = "<!-- K5-NTP-HOST-COMPONENT-INDEX-V1 -->\n"
    end = "<!-- END-K5-NTP-HOST-COMPONENT-INDEX-V1 -->"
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("run", "index", "pipe-reader"))
    parser.add_argument("--work", type=Path)
    parser.add_argument("--gates", type=Path)
    parser.add_argument("--product", type=Path)
    args = parser.parse_args()
    if args.mode == "pipe-reader":
        print(json.dumps({"read_hex": sys.stdin.buffer.read(1).hex()}))
    else:
        try:
            raise SystemExit(
                index() if args.mode == "index" else run(args.work, args.gates, args.product)
            )
        except Exception as error:
            print(
                json.dumps(
                    {
                        "scope": "owned_windows_ps5_sntp_host_component_diagnostic",
                        "failed": True,
                        "failure_type": type(error).__name__,
                        "failure_phase": PROBE_PHASE,
                        "failure_source": PROBE_SOURCE,
                        "beta_qualified": False,
                    }
                )
            )
            raise SystemExit(1) from None
