"""Native Windows computation with authenticated workspace-only file delivery.

This controller never creates a GitHub release, Actions artifact or cache. Its
input archives are supplied by the owner; it has no package/download fallback.
It is not a product installer or a beta tester command.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
from zipfile import ZipFile

PRODUCT_HEAD = "83b8c056348896114a0d7aeb98b457a62142c89a"
INPUT_BYTES = 450897659
INPUT_SHA256 = "d0fab7f48cac7f7e4cd5af685bf7cc6fc08196eae5e822be6f65a76b95782b4c"
CHUNK_BYTES = 64 * 1024**2


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def extract(archive, destination):
    """Reject ambiguous or aliased archive paths before extracting any member."""
    require(not destination.exists(), "Extraction destination exists")
    with ZipFile(archive) as zipped:
        entries = zipped.infolist()
        require(
            len({x.filename for x in entries}) == len(entries), "Duplicate ZIP members"
        )
        require(
            sum(x.file_size for x in entries) <= 3 * 1024**3, "ZIP size exceeds bound"
        )
        for entry in entries:
            name = PurePosixPath(entry.filename)
            require(
                entry.filename
                and not name.is_absolute()
                and ".." not in name.parts
                and "\\" not in entry.filename
                and ":" not in entry.filename
                and entry.external_attr >> 16 & 0o170000 != 0o120000,
                "ZIP path is not admitted",
            )
        destination.mkdir(parents=True)
        zipped.extractall(destination)


class Workspace:
    def __init__(self, base, audience):
        parsed = urlsplit(base)
        require(
            parsed.scheme == "https"
            and parsed.hostname
            and not parsed.username
            and not parsed.password
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment,
            "Workspace endpoint is invalid",
        )
        require(
            isinstance(audience, str) and 8 <= len(audience) <= 256,
            "Audience is invalid",
        )
        self.base, self.audience = base.rstrip("/"), audience

    def token(self):
        endpoint = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        parsed = urlsplit(endpoint)
        require(
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.hostname.endswith(".actions.githubusercontent.com"),
            "OIDC request endpoint differs",
        )
        token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
        request = Request(
            endpoint
            + ("&" if parsed.query else "?")
            + "audience="
            + quote(self.audience, safe=""),
            headers={"Authorization": "Bearer " + token},
        )
        with urlopen(request, timeout=30) as response:
            raw = response.read(32769)
        require(len(raw) <= 32768, "OIDC response exceeds bound")
        value = json.loads(raw).get("value")
        require(
            isinstance(value, str) and 100 <= len(value) <= 16384, "OIDC token absent"
        )
        return value

    def request(
        self, path, data=None, *, sha256=None, content_type="application/octet-stream"
    ):
        require(
            re.fullmatch(
                r"/(?:inputs|outputs|chunks)/[A-Za-z0-9_.-]+(?:/[0-9]+)?", path
            ),
            "Transfer path differs",
        )
        headers = {"Authorization": "Bearer " + self.token()}
        if data is not None:
            headers.update(
                {"Content-Type": content_type, "Content-Length": str(len(data))}
            )
            if sha256:
                headers["X-K5-SHA256"] = sha256
        return urlopen(
            Request(self.base + path, data=data, headers=headers), timeout=300
        )

    def download(self, name, output, *, expected_bytes=None, expected_sha=None):
        require(not output.exists(), "Transfer output exists")
        temporary = output.with_name(output.name + ".partial")
        for attempt in range(12):
            try:
                with (
                    self.request("/outputs/" + name) as response,
                    temporary.open("xb") as stream,
                ):
                    copied = 0
                    while block := response.read(1024 * 1024):
                        copied += len(block)
                        require(
                            copied <= (expected_bytes or 512 * 1024**2),
                            "Transfer exceeds bound",
                        )
                        stream.write(block)
                break
            except HTTPError as error:
                temporary.unlink(missing_ok=True)
                if error.code != 503 or attempt == 11:
                    raise RuntimeError("Workspace download refused") from None
                time.sleep(5)
        if expected_bytes is not None:
            require(temporary.stat().st_size == expected_bytes, "Transfer size differs")
        if expected_sha is not None:
            require(digest(temporary) == expected_sha, "Transfer digest differs")
        temporary.rename(output)

    def upload(self, name, source):
        size, full_digest = source.stat().st_size, digest(source)
        if size <= CHUNK_BYTES:
            with self.request(
                "/outputs/" + name, source.read_bytes(), sha256=full_digest
            ) as response:
                require(response.status == 201, "Workspace upload not committed")
                response.read(65536)
            return
        chunks = []
        with source.open("rb") as stream:
            while block := stream.read(CHUNK_BYTES):
                index, sha = len(chunks), hashlib.sha256(block).hexdigest()
                require(index < 16, "Output exceeds chunk count")
                with self.request(
                    f"/chunks/{name}/{index}", block, sha256=sha
                ) as response:
                    require(response.status == 201, "Workspace chunk not committed")
                    response.read(65536)
                chunks.append({"index": index, "bytes": len(block), "sha256": sha})
        manifest = json.dumps(
            {"bytes": size, "sha256": full_digest, "chunks": chunks}
        ).encode()
        with self.request(
            "/outputs/" + name,
            manifest,
            sha256=full_digest,
            content_type="application/json",
        ) as response:
            require(response.status == 201, "Workspace output not committed")
            response.read(65536)


def checked(argv, cwd, label, steps, *, timeout=900, env=None):
    started = time.monotonic()
    result = subprocess.run(
        argv,
        check=False,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    require(len(result.stdout) <= 16 * 1024**2, "Command output exceeds bound")
    steps.append(
        {
            "name": label,
            "exit_code": result.returncode,
            "seconds": round(time.monotonic() - started, 3),
        }
    )
    print(f"{label}: exit {result.returncode}", flush=True)
    if result.returncode:
        # Generated test inputs only; no credentials or transfer tokens are argv.
        print(result.stdout.decode("utf-8", errors="replace")[-6000:], flush=True)
        raise RuntimeError("Native phase failed: " + label)
    return result.stdout


def verify_inputs(root):
    manifest = json.loads((root / "offline-input-manifest.json").read_bytes())
    require(
        manifest["source"]["commit"] == PRODUCT_HEAD, "Owned source revision differs"
    )
    rows = manifest["source"]["files"]
    require(len(rows) == 822, "Owned source inventory differs")
    for row in rows:
        path = root / row["path"]
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == row["bytes"]
            and digest(path) == row["sha256"],
            "Owned source changed",
        )
    require(len(manifest["inputs"]) == 45, "Build input inventory differs")
    return root / "source", root / "dependencies"


def write_zip(destination, files):
    require(not destination.exists(), "Proof archive exists")
    with ZipFile(destination, "w") as zipped:
        for name, source in files.items():
            require(source.is_file() and not source.is_symlink(), "Proof input absent")
            zipped.write(source, name)


def clean_pip_environment():
    environment = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    environment.update(
        PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1"
    )
    return environment


def prepare_validation(root, product, tools, payload, work, steps):
    """Admit retained qualification tools without online provisioning."""
    manifest_path = root / "validation-tool-manifest.json"
    require(manifest_path.is_file(), "Retained validation-tool input is required")
    manifest = json.loads(manifest_path.read_bytes())
    require(manifest.get("schema_version") == 1, "Validation input schema differs")
    for row in manifest["files"]:
        relative = PurePosixPath(row["path"])
        require(
            not relative.is_absolute()
            and ".." not in relative.parts
            and "\\" not in row["path"]
            and ":" not in row["path"],
            "Validation path differs",
        )
        path = root / row["path"]
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == row["bytes"]
            and digest(path) == row["sha256"],
            "Validation input changed",
        )
    # Separate development interpreter; never change the sealed product runtime.
    site = tools / "python/Lib/site-packages"
    shutil.copytree(payload / "runtime/Lib/site-packages", site, dirs_exist_ok=True)
    wheels = sorted((root / "wheels").glob("*.whl"))
    require(wheels, "Retained development wheels absent")
    python = tools / "python/python.exe"
    checked(
        [
            str(python),
            "-I",
            "-B",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            *map(str, wheels),
        ],
        product,
        "local_validation_wheels",
        steps,
        env=clean_pip_environment(),
        timeout=300,
    )
    ffmpeg_archive = root / manifest["ffmpeg_archive"]
    expected = json.loads(
        (product / "src/k5vision/data/mediamtx-donor-test-tools.json").read_bytes()
    )
    require(
        digest(ffmpeg_archive) == expected["sha256"], "Development media tool differs"
    )
    ffmpeg_root = work / "ffmpeg-validation"
    extract(ffmpeg_archive, ffmpeg_root)
    executables = {}
    for name in ("ffmpeg.exe", "ffprobe.exe"):
        matches = list(ffmpeg_root.rglob(name))
        require(len(matches) == 1, "Development executable inventory differs")
        version = checked(
            [str(matches[0]), "-version"], work, name + "_version", steps, timeout=30
        )
        require(
            re.search(rb"^ff(?:mpeg|probe) version n?9\.0\.2(?:[-\s]|$)", version)
            is not None,
            "Development media version differs",
        )
        executables[name] = matches[0]
    buildconf = checked(
        [str(executables["ffmpeg.exe"]), "-buildconf"],
        work,
        "ffmpeg_buildconf",
        steps,
        timeout=30,
    )
    require(
        all(
            x in buildconf
            for x in (b"--enable-libx264", b"--enable-gpl", b"--enable-version3")
        )
        and b"--enable-nonfree" not in buildconf,
        "Development media provenance differs",
    )
    fixture = root / manifest["person_fixture"]
    require(
        fixture.stat().st_size == 553577
        and digest(fixture)
        == "2be4dfa4d874e5f7929bebd1baf401e2ee630c4bf36cead7a2f8d5421d583959",
        "Public person fixture differs",
    )
    model_root = work / "person-models-validation"
    person = json.loads(
        (product / "src/k5vision/data/operator-person-model-manifest.json").read_bytes()
    )
    for row in person["artifacts"]:
        source = work / "inputs/dependencies/sha384" / row["sha384"]
        destination = model_root / row["relative_path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    environment = dict(os.environ)
    environment.update(
        K5_DONOR_TOOL_ROOT=str(tools),
        K5_MEDIAMTX_DONOR_EXE=str(tools / "workers/mediamtx.exe"),
        K5_CADDY_DONOR_EXE=str(tools / "workers/caddy.exe"),
        K5_DONOR_FFMPEG=str(executables["ffmpeg.exe"]),
        K5_DONOR_FFPROBE=str(executables["ffprobe.exe"]),
        K5_OPERATOR_PERSON_ARTIFACT_ROOT=str(model_root),
        K5_OPERATOR_PERSON_FIXTURE=str(fixture),
        K5_OPERATOR_BROWSER_ACCEPTANCE="1",
        K5_OPERATOR_BROWSER_CHANNEL="msedge",
        K5_BETA_HEAD_SHA=PRODUCT_HEAD,
        K5_DESKTOP_HEAD_SHA=PRODUCT_HEAD,
    )
    return python, environment


def native_build(options, workspace, steps, receipt):
    work = options.work
    product, store = verify_inputs(work / "inputs")
    tools, build = work / "tools", work / "build"
    checked(
        [
            sys.executable,
            "-I",
            "-B",
            str(product / "scripts/bootstrap_offline_builder.py"),
            "--dependency-root",
            str(store),
            "--output",
            str(tools),
            "--install-compiler",
        ],
        work,
        "local_native_tool_bootstrap",
        steps,
        timeout=300,
    )
    python = tools / "python/python.exe"
    stdout = checked(
        [
            str(python),
            "-I",
            "-B",
            str(product / "scripts/build_desktop_payload.py"),
            "--output",
            str(build),
            "--head-sha",
            PRODUCT_HEAD,
            "--dependency-root",
            str(store),
            "--media-exe",
            str(tools / "workers/mediamtx.exe"),
            "--gateway-exe",
            str(tools / "workers/caddy.exe"),
        ],
        work,
        "offline_payload_build",
        steps,
    )
    require(
        all(
            x in stdout
            for x in (
                b"embedded smoke: person_inference",
                b"embedded smoke: native_detector_child",
            )
        ),
        "Actual native model smoke absent",
    )
    checked(
        [
            str(python),
            "-I",
            "-B",
            str(product / "scripts/compile_desktop_launcher.py"),
            "--build",
            str(build),
        ],
        work,
        "native_launcher_compile",
        steps,
        timeout=180,
    )
    payload = build / "payload"
    installer = work / "installer"
    installer.mkdir()
    compiler = checked(
        [
            str(tools / "compiler/ISCC.exe"),
            "/DPayloadRoot=" + str(payload),
            "/DOutputRoot=" + str(installer),
            "/DLauncherSha=" + digest(payload / "K5Vision.exe"),
            str(product / "windows/desktop/K5Vision.iss"),
        ],
        work,
        "native_installer_compile",
        steps,
        timeout=600,
    )
    require(
        len(
            re.findall(
                rb"^Compiler engine version: Inno Setup 6\.4\.3(?:\s|$)",
                compiler,
                re.MULTILINE,
            )
        )
        == 1,
        "Pinned compiler engine differs",
    )
    setup = installer / "K5VisionSetup.exe"
    with setup.open("rb") as stream:
        require(stream.read(2) == b"MZ", "Native installer absent")
    manifest = json.loads((payload / "payload-manifest.json").read_bytes())
    inventory = json.loads((payload / "dependency-inventory.json").read_bytes())
    require(
        manifest["head_sha"] == PRODUCT_HEAD
        and inventory["head_sha"] == PRODUCT_HEAD
        and inventory["build_network_required"] is False
        and inventory["offline_dependency_store"] is True,
        "Native payload source or offline identity differs",
    )
    metadata = {
        "schema_version": 1,
        "qualification_status": "unqualified",
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "head_sha": PRODUCT_HEAD,
        "setup_sha256": digest(setup),
        "setup_bytes": setup.stat().st_size,
        "launcher_sha256": digest(payload / "K5Vision.exe"),
        "payload_manifest_sha256": digest(payload / "payload-manifest.json"),
    }
    metadata_path = work / "desktop-package.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n")
    metadata_zip = work / "candidate-metadata.zip"
    write_zip(
        metadata_zip,
        {
            "desktop-package.json": metadata_path,
            "payload-manifest.json": payload / "payload-manifest.json",
            "dependency-inventory.json": payload / "dependency-inventory.json",
        },
    )
    workspace.upload("candidate-setup.exe", setup)
    workspace.upload("candidate-metadata.zip", metadata_zip)
    receipt.update(
        native_build_passed=True,
        setup_sha256=metadata["setup_sha256"],
        setup_bytes=metadata["setup_bytes"],
        launcher_sha256=metadata["launcher_sha256"],
        payload_manifest_sha256=metadata["payload_manifest_sha256"],
    )
    # GUI validation is an explicit independent phase, never implied by build.
    validation = work / "validation"
    python, environment = prepare_validation(
        validation, product, tools, payload, work, steps
    )
    environment.update(
        K5_DESKTOP_SETUP=str(setup),
        K5_DESKTOP_SETUP_SHA256=metadata["setup_sha256"],
        K5_DESKTOP_PAYLOAD=str(payload),
    )
    browser = "$p='HKCU:\\Software\\Policies\\Microsoft\\Edge'; New-Item -Path $p -Force | Out-Null; New-ItemProperty -Path $p -Name HideFirstRunExperience -PropertyType DWord -Value 1 -Force | Out-Null; if ((Get-ItemPropertyValue -Path $p -Name HideFirstRunExperience) -ne 1) { throw 'Disposable browser prerequisite failed' }"
    checked(
        ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", browser],
        work,
        "disposable_browser_prepare",
        steps,
        timeout=30,
    )
    xml, verified = work / "desktop-windows.xml", work / "desktop-windows-receipt.json"
    checked(
        [
            str(python),
            "-m",
            "pytest",
            "tests/integration/test_windows_desktop_app.py",
            "-o",
            "addopts=",
            "--no-cov",
            "-s",
            "-o",
            "faulthandler_timeout=400",
            "--junitxml=" + str(xml),
        ],
        product,
        "actual_primary_graphical_acceptance",
        steps,
        timeout=720,
        env=environment,
    )
    checked(
        [
            str(python),
            str(product / "scripts/verify_desktop_receipt.py"),
            str(xml),
            str(verified),
        ],
        product,
        "strict_primary_receipt",
        steps,
        timeout=30,
        env=environment,
    )
    receipt["primary_gui_passed"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--audience", required=True)
    options = parser.parse_args()
    require(
        sys.platform == "win32" and sys.version_info[:3] == (3, 12, 10),
        "Native pinned Windows Python is required",
    )
    require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
        "Disposable Windows compute is required",
    )
    options.work = options.work.resolve()
    steps, failure = [], None
    receipt = {
        "schema_version": 1,
        "source_head": PRODUCT_HEAD,
        "controller_sha": os.environ["GITHUB_SHA"],
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "native_build_passed": False,
        "primary_gui_passed": False,
        "beta_qualified": False,
        "full_native_gate_set_passed": False,
        "scope": "native build and primary graphical acceptance only",
        "builds_uploaded_to_github": False,
        "steps": steps,
    }
    workspace = Workspace(options.base_url, options.audience)
    try:
        native_build(options, workspace, steps, receipt)
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        failure = type(error).__name__
        receipt["failure_kind"] = failure
    finally:
        status = options.work / "build-receipt.json"
        status.write_text(json.dumps(receipt, indent=2) + "\n")
        proof = options.work / "primary-proof.zip"
        files = {"build-receipt.json": status}
        for name in ("desktop-windows.xml", "desktop-windows-receipt.json"):
            path = options.work / name
            if path.is_file():
                files[name] = path
        write_zip(proof, files)
        workspace.upload("build-receipt.json", status)
        workspace.upload("primary-proof.zip", proof)
    require(
        failure is None,
        "Private native computation did not pass; inspect locally returned finite proof",
    )


if __name__ == "__main__":
    main()
