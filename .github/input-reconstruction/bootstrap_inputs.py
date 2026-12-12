"""Reconstruct exact owned inputs on disposable Windows; never product setup.

Initial acquisition uses declared official sources. The custom worker is built
afresh and must match its existing executable hash. Historical plaintext records
are retained solely to reconstruct the already pinned archive, while this run's
fresh build/test evidence is kept separately. No binary traverses release metadata.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from draft_transport import DraftWorkspace
from https_inputs import install as install_https_inputs
from https_inputs import validate_url

install_https_inputs()

HERE = Path(__file__).resolve().parent
REPOSITORY = "mkurtgerald/K5-Vision"
RELEASE_ID = 462633257
TAG = "k5-private-beta-transfer-20261129-f0f75069"
ARCHIVE_SHA = "17031b0a8caaa71b10213c2729809cc322604791d1b3de3d4e0725ad40ca70c1"
ARCHIVE_BYTES = 14659527
BINARY_SHA = "4bb1384c6805d298eac4f6104840b1b141bdfd3a07082acf8df1c48a6418c136"
BINARY_BYTES = 39951872
HISTORICAL_HEAD = "bdc40ef129b7341dcfb7d11293feaef43d07ef79"
TEXT_BYTES = 16506
TEXT_SHA = "b2df80e00e66f69be29d1ef38e63fc88b6def95bdf4bae7ca9add5bea142e015"
TEXT_BEGIN = "<!-- K5-HISTORICAL-TEXT-V1 -->\n"
TEXT_END = "<!-- END-K5-HISTORICAL-TEXT-V1 -->"
HISTORICAL_PATHS = {
    "provenance/build-provenance.json",
    "provenance/linux-native-smoke.json",
    "provenance/gortsplib-original-native-regression.jsonl",
    "provenance/gortsplib-native-regression.jsonl",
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


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def owned_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "Owned source unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def child_environment():
    return {k: v for k, v in os.environ.items() if k.upper() not in SECRET_NAMES}


def run(arguments, *, cwd=None, timeout=900):
    result = subprocess.run(
        list(map(str, arguments)),
        cwd=cwd,
        env=child_environment(),
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    require(
        len(result.stdout) + len(result.stderr) <= 32 * 1024**2,
        "Owned command output exceeds bound",
    )
    if result.returncode:
        # Native donor tools receive a credential-free environment. This is
        # bounded public-source compiler/test output, never private HTTP bodies.
        print(
            (result.stdout + result.stderr).decode("utf-8", errors="replace")[-6000:],
            flush=True,
        )
        raise RuntimeError("Owned command failed: " + Path(arguments[0]).name)
    return result.stdout


def admit_file(path, size, checksum):
    require(
        type(size) is int
        and size > 0
        and path.is_file()
        and not path.is_symlink()
        and path.stat().st_size == size
        and sha(path) == checksum,
        "Owned content identity differs",
    )


def safe_extract(archive, destination):
    require(not destination.exists(), "Extraction output exists")
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        require(
            len({x.filename for x in entries}) == len(entries), "Duplicate ZIP entry"
        )
        require(sum(x.file_size for x in entries) <= 3 * 1024**3, "ZIP exceeds bound")
        for row in entries:
            p = PurePosixPath(row.filename)
            require(
                not p.is_absolute()
                and ".." not in p.parts
                and "\\" not in row.filename
                and ":" not in row.filename
                and row.external_attr >> 16 & 0o170000 != 0o120000,
                "ZIP entry refused",
            )
        destination.mkdir(parents=True)
        source.extractall(destination)


def fetch_pin(url, target, size, checksum, algorithm="sha256"):
    """Public declared inputs only; no credentials or version resolution."""
    validate_url(url)
    require(not target.exists() and not target.is_symlink(), "Input output exists")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".partial")
    identity, total = hashlib.new(algorithm), 0
    try:
        with (
            urllib.request.urlopen(url, timeout=180) as source,
            temporary.open("xb") as output,
        ):
            validate_url(source.url)
            while block := source.read(min(1024**2, size + 1 - total)):
                total += len(block)
                require(total <= size, "Input exceeds fixed size")
                identity.update(block)
                output.write(block)
        require(
            total == size and identity.hexdigest() == checksum, "Input hash differs"
        )
        if os.name == "nt":
            os.rename(temporary, target)
        else:
            os.link(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def extract_historical(body):
    require(
        isinstance(body, str)
        and body.count(TEXT_BEGIN) == 1
        and body.count(TEXT_END) == 1,
        "Exact historical text block absent",
    )
    text = body.split(TEXT_BEGIN, 1)[1].split(TEXT_END, 1)[0]
    raw = text.encode("utf-8")
    require(
        len(raw) == TEXT_BYTES and hashlib.sha256(raw).hexdigest() == TEXT_SHA,
        "Private historical text package differs",
    )
    value = json.loads(raw)
    require(
        value["schema_version"] == 1
        and value["repository"] == REPOSITORY
        and type(value["release_id"]) is int
        and value["release_id"] == RELEASE_ID
        and value["tag"] == TAG
        and value["historical_source_head"] == HISTORICAL_HEAD
        and value["archive_sha256"] == ARCHIVE_SHA
        and value["total_record_bytes"] == 13548,
        "Historical text scope differs",
    )
    records = value["records"]
    require(
        isinstance(records, list)
        and len(records) == 4
        and {r["path"] for r in records} == HISTORICAL_PATHS,
        "Historical text record inventory differs",
    )
    result = {}
    for row in records:
        data = row["historical_utf8_text"].encode("utf-8")
        require(
            len(data) == row["bytes"]
            and hashlib.sha256(data).hexdigest() == row["sha256"],
            "Historical text bytes differ",
        )
        result[row["path"]] = data
    return result


def catalog(product):
    declared = json.loads(
        (product / "src/k5vision/data/mediamtx-donor-manifest.json").read_bytes()
    )
    artifact = [a for a in declared["artifacts"] if a["platform"] == "windows_amd64"]
    require(len(artifact) == 1, "Derivative platform differs")
    artifact = artifact[0]
    require(
        artifact["sha256"] == ARCHIVE_SHA
        and artifact["archive_bytes"] == ARCHIVE_BYTES
        and artifact["executable_sha256"] == BINARY_SHA
        and artifact["executable_bytes"] == BINARY_BYTES,
        "Derivative pins differ",
    )
    value = json.loads((HERE / "mediamtx-member-catalog.json").read_bytes())
    require(
        value["archive_sha256"] == ARCHIVE_SHA
        and value["archive_bytes"] == ARCHIVE_BYTES,
        "Reconstruction catalog differs",
    )
    rows = {x["path"]: x for x in value["members"]}
    expected = {x["path"]: x for x in artifact["retained_files"]}
    expected["LICENSE"] = {
        "path": "LICENSE",
        "bytes": 1062,
        "sha256": declared["license_sha256"],
    }
    expected["mediamtx.exe"] = {
        "path": "mediamtx.exe",
        "bytes": BINARY_BYTES,
        "sha256": BINARY_SHA,
    }
    require(
        len(rows) == 130 and rows == expected, "Existing retained member pins differ"
    )
    return rows


def admit_fresh_proof(product, fresh):
    proof = json.loads((fresh / "build-provenance.json").read_bytes())
    manifest = json.loads(
        (product / "third_party/builds/mediamtx-clock-derivative.json").read_bytes()
    )
    require(
        proof["status"] == "passed"
        and proof["reproducible_binary"] is True
        and proof["product_qualification"] is False
        and proof["source_head"]
        == run(["git", "rev-parse", "HEAD"], cwd=product).decode().strip()
        and proof["executable_sha256"] == BINARY_SHA
        and proof["executable_bytes"] == BINARY_BYTES
        and len(proof["builds"]) == 2
        and all(
            x["sha256"] == BINARY_SHA and x["bytes"] == BINARY_BYTES
            for x in proof["builds"]
        )
        and set(manifest["regression"]["baseline_required_failures"])
        <= set(proof["original_native_regression_failures"])
        and set(manifest["regression"]["required_tests"])
        <= set(proof["native_regression_tests"]),
        "Fresh independent native proof differs",
    )
    admit_file(fresh / "mediamtx.exe", BINARY_BYTES, BINARY_SHA)
    return proof


def reconstruction_members(product, fresh, historical):
    """Do not modify or replace any fresh proof with historical records."""
    fresh_proof = admit_fresh_proof(product, fresh)
    historical_proof = json.loads(historical["provenance/build-provenance.json"])
    historical_smoke = json.loads(historical["provenance/linux-native-smoke.json"])
    require(
        historical_smoke["status"] == "passed"
        and historical_smoke["native_linux"] is True
        and historical_smoke["cleanup_complete"] is True
        and historical_smoke["source_head"]
        == historical_proof["source_head"]
        == HISTORICAL_HEAD
        and fresh_proof["linux_cross_build"]["sha256"]
        == historical_proof["linux_cross_build"]["sha256"]
        == historical_smoke["executable_sha256"],
        "Fresh Linux cross-build differs from historically smoke-tested bytes",
    )
    admit_file(
        fresh / "mediamtx",
        historical_smoke["executable_bytes"],
        historical_smoke["executable_sha256"],
    )
    package = owned_module(
        product / "scripts/package_mediamtx_derivative.py", "_k5_owned_donor_packager"
    )
    inventory = json.loads((fresh / "notice-inventory.json").read_bytes())
    files = {}
    for row in inventory:
        name = row["notice"]
        require(
            Path(name).name == name and "\\" not in name and ":" not in name,
            "Retained notice path refused",
        )
        p = fresh / "licenses" / name
        data = p.read_bytes()
        require(
            not p.is_symlink() and hashlib.sha256(data).hexdigest() == row["sha256"],
            "Fresh retained notice differs",
        )
        files["licenses/" + name] = data
    supplement, source_record = package.supplement_openpgp()
    notice_name = "github.com__benburkert__openpgp__SOURCE-NOTICES.txt"
    files["licenses/" + notice_name] = supplement
    inventory.append(
        {
            "module": package.OPENPGP["module"],
            "version": package.OPENPGP["version"],
            "notice": notice_name,
            "sha256": hashlib.sha256(supplement).hexdigest(),
            "terms": "Go-LICENSE plus exact per-file BSD notices",
        }
    )
    dependencies = {}
    for name in ("build-info-first.txt", "build-info-linux-amd64.txt"):
        for line in (fresh / name).read_text().splitlines():
            fields = line.strip().split("\t")
            if len(fields) >= 3 and fields[0] == "dep":
                pin = {
                    "version": fields[2],
                    "sum": fields[3] if len(fields) > 3 else None,
                }
                require(
                    fields[1] not in dependencies or dependencies[fields[1]] == pin,
                    "Target binaries embed conflicting module identities",
                )
                dependencies[fields[1]] = pin
    require(
        dependencies.get(package.OPENPGP["module"])
        == {"version": package.OPENPGP["version"], "sum": package.OPENPGP["sum"]}
        and not (set(dependencies) - {row["module"] for row in inventory}),
        "Compiled dependency lacks its exact retained notice",
    )
    files["LICENSE"] = (fresh / "licenses/MediaMTX-MIT.txt").read_bytes()
    files["notice-inventory.json"] = package.document(inventory)
    files["provenance/openpgp-source-notices.json"] = package.document(source_record)
    for name in (
        "build-info-first.txt",
        "build-info-linux-amd64.txt",
        "gortsplib-5.6.7-monotonic-tcp-watchdog.patch",
        "gortsplib-5.6.7-monotonic-tcp-watchdog.json",
        "mediamtx-clock-derivative.json",
    ):
        files["provenance/" + name] = (fresh / name).read_bytes()
    old_notice = run(
        ["git", "show", HISTORICAL_HEAD + ":THIRD_PARTY_NOTICES.md"], cwd=product
    )
    files["provenance/THIRD_PARTY_NOTICES.md"] = old_notice.replace(
        b"\r\n", b"\n"
    ).replace(b"\n", b"\r\n")
    files.update(historical)
    files["mediamtx.exe"] = (fresh / "mediamtx.exe").read_bytes()
    expected = catalog(product)
    require(set(files) == set(expected), "Reconstructed member inventory differs")
    for name, data in files.items():
        require(
            len(data) == expected[name]["bytes"]
            and hashlib.sha256(data).hexdigest() == expected[name]["sha256"],
            "Reconstructed member differs: " + name,
        )
    return files


def reconstruct_archive(product, fresh, historical, output):
    require(
        not output.exists() and not output.is_symlink(), "Reconstructed output exists"
    )
    files = reconstruction_members(product, fresh, historical)
    try:
        with zipfile.ZipFile(
            output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for name, data in sorted(files.items()):
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, data, compresslevel=9)
        admit_file(output, ARCHIVE_BYTES, ARCHIVE_SHA)
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def clone_pinned(pin, destination):
    require(not destination.exists(), "Donor checkout exists")
    run(["git", "init", destination])
    run(["git", "remote", "add", "origin", pin["repository"]], cwd=destination)
    run(
        [
            "git",
            "-c",
            "credential.helper=",
            "-c",
            "core.autocrlf=false",
            "fetch",
            "--depth=1",
            "origin",
            pin["revision"],
        ],
        cwd=destination,
        timeout=300,
    )
    run(
        ["git", "-c", "core.autocrlf=false", "checkout", "--detach", "FETCH_HEAD"],
        cwd=destination,
    )
    require(
        run(["git", "rev-parse", "HEAD"], cwd=destination).decode().strip()
        == pin["revision"],
        "Donor checkout revision differs",
    )


def build_worker(product, work, historical):
    manifest = json.loads(
        (product / "third_party/builds/mediamtx-clock-derivative.json").read_bytes()
    )
    go_archive = work / "go-toolchain.zip"
    fetch_pin(
        manifest["go"]["url"],
        go_archive,
        manifest["go"]["archive_bytes"],
        manifest["go"]["archive_sha256"],
    )
    go_root = work / "toolchain"
    safe_extract(go_archive, go_root)
    media, rtsp = work / "mediamtx-source", work / "gortsplib-source"
    clone_pinned(manifest["mediamtx"], media)
    clone_pinned(manifest["gortsplib"], rtsp)
    # go version -m embeds only its invoked binary path prefix in its text output.
    # Preserve the original conventional hosted-workspace prefix, then verify the
    # existing member hashes. No prefix normalization or receipt editing occurs.
    fresh = Path(os.environ["GITHUB_WORKSPACE"]) / "derivative-proof"
    require(
        str(fresh).casefold()
        == r"D:\a\K5-Vision\K5-Vision\derivative-proof".casefold(),
        "Original build-info output prefix is unavailable",
    )
    run(
        [
            sys.executable,
            "-I",
            "-B",
            HERE / "https_inputs.py",
            product / "scripts/build_mediamtx_clock_derivative.py",
            "--mediamtx-source",
            media,
            "--gortsplib-source",
            rtsp,
            "--go-root",
            go_root / "go",
            "--go-archive",
            go_archive,
            "--output",
            fresh,
        ],
        cwd=product,
        timeout=2400,
    )
    output = work / "reconstructed-mediamtx.zip"
    reconstruct_archive(product, fresh, historical, output)
    return output, fresh


def prepare_store(product, work, historical):
    inputs = owned_module(
        product / "scripts/prepare_offline_build_inputs.py", "_k5_reconstruction_inputs"
    )
    stage = owned_module(
        product / "scripts/stage_ci_offline_inputs.py", "_k5_reconstruction_acquire"
    )
    rows = inputs.required_inputs()
    require(
        len(rows) == 45 and sum(x["bytes"] for x in rows) == 447697909,
        "Existing 45-object declaration differs",
    )
    donor = [x for x in rows if x["digest"] == ARCHIVE_SHA]
    require(len(donor) == 1, "Existing derivative input absent")
    store = work / "dependencies"
    store.mkdir()
    donors = json.loads((product / "windows/desktop/donors.json").read_bytes())
    for index, row in enumerate(x for x in rows if x["digest"] != ARCHIVE_SHA):
        stage.acquire(row, store, donors)
        print("Verified official input " + str(index + 1) + "/44", flush=True)
    worker, fresh = build_worker(product, work, historical)
    result = inputs.import_inputs(store, [worker.parent], donor)
    require(
        result["complete"] is True and result["verified_objects"] == 1,
        "Reconstructed derivative import differs",
    )
    inventory = inputs.inventory(store, rows)
    require(
        inventory["complete"] is True and inventory["verified_objects"] == 45,
        "Reconstructed 45-object store incomplete",
    )
    return inputs, rows, store, fresh, inventory


def donor_stage(options, workspace):
    product, work = options.product.resolve(), options.work.resolve()
    require(not work.exists(), "Reconstruction work directory exists")
    work.mkdir(parents=True)
    require(
        run(["git", "rev-parse", "HEAD"], cwd=product).decode().strip()
        == options.expected_product_head,
        "Product source checkout differs",
    )
    release = workspace._assert_release()
    require(
        release.get("published_at") is None,
        "Existing private draft was previously published",
    )
    historical = extract_historical(release.get("body"))
    inputs, rows, store, fresh, inventory = prepare_store(product, work, historical)
    store_archive = work / "reconstructed-input-store.zip"
    exported = inputs.export_bundle(store, store_archive, rows, with_source=False)
    from auxiliary_inputs import acquire_auxiliary

    auxiliary = acquire_auxiliary(product, store, work / "auxiliary")
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    suffix = run_id + "-attempt-" + attempt
    require(
        re.fullmatch(r"[1-9][0-9]*-attempt-[1-9][0-9]*", suffix),
        "Producer identity differs",
    )
    workspace.upload("reconstructed-input-store-" + suffix + ".zip", store_archive)
    store_descriptor = workspace.uploaded[-1]
    auxiliary_descriptors = {}
    for name, path in auxiliary.items():
        selected_name = (
            "reconstructed-" + name.removesuffix(".zip") + "-" + suffix + ".zip"
        )
        workspace.upload(selected_name, path)
        auxiliary_descriptors[name] = workspace.uploaded[-1]
    proof = {
        "schema_version": 1,
        "scope": "exact owned input reconstruction only",
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "run_id": run_id,
        "run_attempt": attempt,
        "source_head": options.expected_product_head,
        "official_objects_reacquired": 44,
        "verified_objects": 45,
        "verified_bytes": 447697909,
        "custom_archive_sha256": ARCHIVE_SHA,
        "custom_archive_bytes": ARCHIVE_BYTES,
        "binary_sha256": BINARY_SHA,
        "original_historical_record_bytes": 13548,
        "fresh_proof_kept_separate": True,
        "fresh_linux_native_execution_claimed": False,
        "beta_qualified": False,
        "public_release": False,
        "reconstructed_store": store_descriptor,
        "auxiliary_inputs": auxiliary_descriptors,
        "export": exported,
    }
    proof_file = work / "input-reconstruction-receipt.json"
    proof_file.write_text(json.dumps(proof, indent=2) + "\n")
    inventory_file = work / "input-reconstruction-inventory.json"
    inventory_file.write_text(json.dumps(inventory, indent=2) + "\n")
    proof_zip = work / "input-reconstruction-proof.zip"
    with zipfile.ZipFile(proof_zip, "x", compression=zipfile.ZIP_DEFLATED) as output:
        for path in (proof_file, inventory_file):
            output.write(path, path.name)
        for name in (
            "build-provenance.json",
            "gortsplib-original-native-regression.jsonl",
            "gortsplib-native-regression.jsonl",
            "build-info-first.txt",
            "build-info-linux-amd64.txt",
        ):
            output.write(fresh / name, "fresh-native/" + name)
    workspace.upload("input-reconstruction-proof-" + suffix + ".zip", proof_zip)
    workspace.upload("input-reconstruction-receipt-" + suffix + ".json", proof_file)
    print(
        "K5_RECONSTRUCTED_INPUT_STORE=" + json.dumps(proof, sort_keys=True), flush=True
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-private-draft-staging", action="store_true")
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--expected-product-head", required=True)
    parser.add_argument("--work", type=Path, required=True)
    options = parser.parse_args(argv)
    require(
        options.allow_private_draft_staging
        and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.name == "nt",
        "Approved disposable Windows reconstruction scope required",
    )
    require(
        re.fullmatch(r"[a-f0-9]{40}", options.expected_product_head),
        "Immutable product source required",
    )
    token = os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Short-lived private draft identity required")
    workspace = DraftWorkspace(
        {"repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG},
        token,
        allow_private_draft_staging=True,
    )
    # The transport keeps its short-lived identity in memory. Source/tool
    # subprocesses and imported source-export helpers need no credential env.
    for name in list(os.environ):
        if name.upper() in SECRET_NAMES:
            del os.environ[name]
    donor_stage(options, workspace)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        print("Owned input reconstruction failed: " + type(error).__name__, flush=True)
        raise SystemExit(1) from None
