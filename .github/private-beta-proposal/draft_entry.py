"""Explicitly consented temporary private-draft transport wrappers.

The owner approved this one private transfer on 2026-11-29. Runtime opt-in and
the exact pre-existing draft are still required. No release is created or published.
It reuses the owned native builder and native gate functions without changing
product code, acceptance assertions, time guards or proof admission.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from zipfile import ZipFile

from draft_transport import DraftWorkspace
from draft_namespace import NamespacedWorkspace

REPOSITORY = "mkurtgerald/K5-Vision"
PINS = {
    "source-and-inputs-r7-20261212.zip": (
        450921879,
        "e8c4c104d27278a6519bc0e82752df9c3ba89fcf20144ec7d28830b40b49f28b",
        "inputs",
    ),
    "controller-r7-20261212.zip": (
        6850,
        "ff20d3c1ee69bf734b5e472ca0697c9705e1b52ce21a149c08c169bdae6b1f28",
        "controller",
    ),
    "gates-r7-20261212.zip": (
        147215,
        "5cdfbd0868e8ecb2d4124acbaee3b50e663035e21ea9582d90da26dd2b07000b",
        "gates",
    ),
    "validation-tools-r7-20261212.zip": (
        154672264,
        "d5a50e63e2757290e36f98669c7bbdc1c137d83473b7456fbec468ce2deea90c",
        "validation",
    ),
    "baseline-aux-r7-20261212.zip": (
        30729877,
        "788e8adaafa0cc856718d707f95c245f76de38def97d80066893e7367a16f0f9",
        "baseline-aux",
    ),
}
SECRET_NAMES = {
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_RESULTS_URL",
}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_consent(flag):
    require(
        flag and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes",
        "Private draft staging is NOT authorized; explicit user consent and CLI opt-in are required",
    )
    require(
        os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "Repository scope differs"
    )


def sanitized_environment(environment=None):
    original = os.environ if environment is None else environment
    return {
        key: value for key, value in original.items() if key.upper() not in SECRET_NAMES
    }


def mark_wrapper(path, config):
    """Annotate only our orchestration wrapper, never strict native evidence."""
    if path.name not in {"build-receipt.json", "gate-receipt.json"}:
        return
    value = json.loads(path.read_bytes())
    value.update(
        builds_uploaded_to_github=True,
        temporary_private_draft_staging=True,
        public_release=False,
        draft_repository=REPOSITORY,
        draft_release_id=config["release_id"],
        draft_tag=config["tag"],
        transport_kind="temporary-private-github-draft",
    )
    path.write_text(json.dumps(value, indent=2) + "\n")


def install_boundary(pb, gate, workspace, config):
    """Change transport/metadata and scrub child environments only."""
    pb.Workspace = lambda _base, _audience: workspace
    original_checked = pb.checked

    def checked(argv, cwd, label, steps, *, timeout=900, env=None):
        return original_checked(
            argv, cwd, label, steps, timeout=timeout, env=sanitized_environment(env)
        )

    pb.checked = checked
    original_zip = pb.write_zip

    def write_zip(destination, files):
        for source in files.values():
            mark_wrapper(Path(source), config)
        return original_zip(destination, files)

    pb.write_zip = write_zip
    if gate is not None:
        original_command = gate.command

        def command(argv, product, work, label, steps, *, environment, timeout=900):
            return original_command(
                argv,
                product,
                work,
                label,
                steps,
                environment=sanitized_environment(environment),
                timeout=timeout,
            )

        gate.command = command


def safe_extract(archive, destination):
    require(not destination.exists(), "Extraction output already exists")
    with ZipFile(archive) as zipped:
        entries = zipped.infolist()
        require(
            len({e.filename for e in entries}) == len(entries),
            "Duplicate archive member",
        )
        require(
            sum(e.file_size for e in entries) <= 3 * 1024**3, "Archive exceeds bound"
        )
        for entry in entries:
            path = PurePosixPath(entry.filename)
            require(
                entry.filename
                and not path.is_absolute()
                and ".." not in path.parts
                and "\\" not in entry.filename
                and ":" not in entry.filename
                and entry.external_attr >> 16 & 0o170000 != 0o120000,
                "Archive path refused",
            )
        destination.mkdir(parents=True)
        zipped.extractall(destination)


def prepare(options, workspace):
    options.work.mkdir(parents=True, exist_ok=True)
    names = [
        "source-and-inputs-r7-20261212.zip",
        "controller-r7-20261212.zip",
        "gates-r7-20261212.zip",
        "validation-tools-r7-20261212.zip",
    ]
    if options.lane == "upgrade":
        names.append("baseline-aux-r7-20261212.zip")
    for name in names:
        size, expected, directory = PINS[name]
        archive = options.work / name
        workspace.download(name, archive, expected_bytes=size, expected_sha=expected)
        safe_extract(archive, options.work / directory)
    pin = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
    archive = options.work / "inputs/dependencies/sha256" / pin
    require(digest(archive) == pin, "Seed Python differs")
    safe_extract(archive, options.work / "seed-python")
    paths = [
        "python312.zip",
        ".",
        str(Path(__file__).resolve().parent),
        str(options.work / "controller"),
        str(options.work / "gates"),
        "import site",
    ]
    require(
        all("\n" not in p and "\r" not in p for p in paths), "Interpreter path differs"
    )
    (options.work / "seed-python/python312._pth").write_text(
        "\r\n".join(paths) + "\r\n", encoding="utf-8", newline=""
    )


def native(options, workspace, config):
    import private_beta as pb

    require(
        sys.platform == "win32" and sys.version_info[:3] == (3, 12, 10),
        "Pinned native Windows Python is required",
    )
    require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Disposable Windows compute is required",
    )
    install_boundary(pb, None, workspace, config)
    steps = []
    receipt = {
        "schema_version": 1,
        "source_head": pb.PRODUCT_HEAD,
        "controller_sha": os.environ["GITHUB_SHA"],
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "native_build_passed": False,
        "primary_gui_passed": False,
        "beta_qualified": False,
        "full_native_gate_set_passed": False,
        "scope": "native build, primary graphical acceptance and separate rollback fault fixture",
        "builds_uploaded_to_github": True,
        "temporary_private_draft_staging": True,
        "public_release": False,
        "steps": steps,
    }
    failure = None
    try:
        pb.native_build(SimpleNamespace(work=options.work), workspace, steps, receipt)
        # The primary journey keeps its original native deadline and bytes.
        # Only after it completes do we build a separately labelled failed-
        # startup fixture from a clone of the untouched canonical payload.
        import gate_runner as gate

        gate.load_extension("rollback/fault_fixture.py").build(
            options.work, pb, workspace, steps, receipt
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        TypeError,
        pb.subprocess.SubprocessError,
    ) as error:
        failure = type(error).__name__
        receipt["failure_kind"] = failure
    finally:
        status = options.work / "build-receipt.json"
        status.write_text(json.dumps(receipt, indent=2) + "\n")
        proof = options.work / "primary-proof.zip"
        files = {status.name: status}
        for name in ("desktop-windows.xml", "desktop-windows-receipt.json"):
            path = options.work / name
            if path.is_file():
                files[name] = path
        pb.write_zip(proof, files)
        workspace.upload("build-receipt.json", status)
        workspace.upload("primary-proof.zip", proof)
    require(
        failure is None,
        "Native build/GUI failed; private draft contains finite evidence",
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--mode", choices=("prepare", "native", "gate"), required=True)
    parser.add_argument("--lane")
    options = parser.parse_args(argv)
    require_consent(options.allow_private_draft_staging)
    config = json.loads(options.config.read_bytes())
    require(config["repository"] == REPOSITORY, "Repository scope differs")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Short-lived repository token is required")
    workspace = DraftWorkspace(
        config,
        token,
        allow_private_draft_staging=options.allow_private_draft_staging,
    )
    workspace = NamespacedWorkspace(workspace)
    options.work = options.work.resolve()
    if options.mode == "prepare":
        prepare(options, workspace)
        return 0
    if options.mode == "native":
        return native(options, workspace, config)
    require(options.lane is not None, "Native gate lane is required")
    import gate_runner as gate
    import private_beta as pb

    install_boundary(pb, gate, workspace, config)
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
        os.environ["GITHUB_RUN_ID"],
        "--producer-attempt",
        os.environ["GITHUB_RUN_ATTEMPT"],
    ]
    try:
        return gate.main()
    finally:
        sys.argv = original


if __name__ == "__main__":
    raise SystemExit(main())
