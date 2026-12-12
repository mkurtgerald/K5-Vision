"""Dedicated native clock orchestration with exact current private custody.

This maintainer-only adapter admits the producer's independently verified full
GUI companion before the unchanged dedicated test can install or change UTC.
It never manufactures Actions metadata or substitutes release IDs for artifacts.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path
from zipfile import ZipFile

PRODUCT_HEAD = "001a96c7c232bcae4bbefb5c8ba5dfb5d45b58b2"
REPOSITORY = "mkurtgerald/K5-Vision"
RELEASE_ID = 462633257
RELEASE_TAG = "k5-private-beta-transfer-20261129-f0f75069"
API = "https://api.github.com/repos/" + REPOSITORY
SOURCE_PINS = {
    "tests/integration/test_windows_desktop_app.py": "d4d516fa50900c132bdd9c47726456c5c5ebf5848779aa513605eae203dad4d9",
    "tests/integration/test_windows_vm_clock_qualification.py": "8144860ae84d1519e7bfc49b72192154b18fe52b0d0137311734b00313be2e5e",
    "tests/integration/windows_vm_clock.py": "a43fb41cc3ad80ea84040c22691d20703906f884d6b586b6ccd3c86110ea10a5",
    "scripts/verify_windows_vm_clock_receipt.py": "6b10fe930dc0de0e5c234a9215936e2b2a6b07bb4f40de8c012b966f99faa7de",
    "scripts/verify_desktop_receipt.py": "68eb434fd5281d3b7bc7d9b33566a4858930903c7c71730dd2f3a16cf8ab8bb1",
    "scripts/verify_operator_beta_receipt.py": "1b98560af1c7e4bf08d18064337a0fb3531ea1946795571bc4a804ea6cc4eaab",
}
INPUT_NAMES = (
    "K5_MEDIAMTX_DONOR_EXE", "K5_CADDY_DONOR_EXE", "K5_DONOR_FFMPEG",
    "K5_DONOR_FFPROBE", "K5_OPERATOR_PERSON_FIXTURE",
)
ARTIFACT_NAMES = {"K5_VM_CLOCK_PRIMARY_ARTIFACT_ID", "K5_VM_CLOCK_SETUP_ARTIFACT_ID"}
MEMBERS = {"build-receipt.json", "desktop-windows.xml", "desktop-windows-receipt.json"}
MAX_MEMBER = 1024**2
MAX_PROOF = 4 * 1024**2


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def positive(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def regular(path, *, maximum=None):
    path = Path(path)
    require(path.is_file() and not any(p.is_symlink() for p in (path, *path.parents)),
            "Clock input path is absent or aliased")
    require(maximum is None or 0 < path.stat().st_size <= maximum,
            "Clock input exceeds bound")
    return path


def fresh(path):
    path = Path(path)
    require(not path.exists() and not path.is_symlink()
            and path.parent.is_dir()
            and not any(p.is_symlink() for p in path.parents),
            "Fresh clock output path differs")
    return path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Clock JSON key is repeated")
        result[key] = value
    return result


def finite_json(raw):
    def invalid(_value):
        raise RuntimeError("Clock JSON is not finite")
    value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid)
    # Native build step durations are finite floats; reject overflowing exponents.
    import math
    def finite(item):
        if isinstance(item, float):
            require(math.isfinite(item), "Clock JSON is not finite")
        elif isinstance(item, dict):
            for child in item.values(): finite(child)
        elif isinstance(item, list):
            for child in item: finite(child)
    finite(value)
    return value


def source_admission(product, expected_head):
    require(expected_head == PRODUCT_HEAD, "Clock source identity differs")
    product = Path(product)
    require(product.is_dir() and not any(p.is_symlink() for p in (product, *product.parents)),
            "Clock product path differs")
    for name, expected in SOURCE_PINS.items():
        path = regular(product / name)
        require(digest(path) == expected, "Clock qualification source changed")


def require_host(environment):
    require(os.name == "nt" and sys.platform == "win32" and sys.maxsize > 2**32
            and sys.version_info[:3] == (3, 12, 10),
            "Clock qualification requires native pinned Windows x64 Python")
    require(all(environment.get(key) == value for key, value in {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Windows", "GITHUB_REPOSITORY": REPOSITORY,
    }.items()), "Clock qualification requires the disposable Windows runner")


def artifact_refusal(environment):
    require(not any(key.upper() in ARTIFACT_NAMES for key in environment),
            "Actions artifact IDs cannot enter private clock transport")


def asset_descriptor(index, name):
    row = index.get(name)
    require(type(row) is dict and row.get("name") == name
            and positive(row.get("id")) and row.get("state") == "uploaded"
            and type(row.get("size")) is int and 0 < row["size"] <= 350 * 1024**2
            and type(row.get("digest")) is str
            and re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"]) is not None
            and row.get("url") == API + "/releases/assets/" + str(row["id"]),
            "Current private asset metadata differs")
    return {"name": name, "id": row["id"], "sha256": row["digest"][7:], "bytes": row["size"]}


def write_exclusive(path, raw):
    path = fresh(path)
    with path.open("xb") as stream:
        require(stream.write(raw) == len(raw), "Clock material write differs")
    require(path.read_bytes() == raw
            and digest(path) == hashlib.sha256(raw).hexdigest(),
            "Clock material staging readback differs")


def primary_verifier(product):
    path = Path(product) / "scripts/verify_windows_vm_clock_receipt.py"
    spec = importlib.util.spec_from_file_location("_private_clock_primary_admission", path)
    require(spec is not None and spec.loader is not None, "Clock primary verifier absent")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def admit_primary_material(*, workspace, work, setup, package, product, expected_head,
                           setup_sha256, producer_run_id, producer_attempt, environment):
    """Admit only this producer attempt's actual Setup and complete GUI proof."""
    artifact_refusal(environment)
    source_admission(product, expected_head)
    require(positive(producer_run_id) and positive(producer_attempt), "Producer identity differs")
    for key, expected in (("GITHUB_RUN_ID", producer_run_id), ("GITHUB_RUN_ATTEMPT", producer_attempt)):
        value = environment.get(key)
        require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value) is not None
                and int(value) == expected, "Actual Actions producer context differs")
    prefix = "run-" + str(producer_run_id) + "-attempt-" + str(producer_attempt) + "-"
    require(getattr(workspace, "prefix", None) == prefix
            and getattr(workspace, "workspace", None) is not None,
            "Current producer namespace differs")
    work, setup = Path(work), regular(setup)
    require(setup.name == "K5VisionSetup.exe" and setup.parent.resolve() == work.resolve(),
            "Admitted Setup path differs")
    require(type(package) is dict and type(package.get("run_id")) is int
            and package["run_id"] == producer_run_id
            and type(package.get("run_attempt")) is int and package["run_attempt"] == producer_attempt
            and package.get("head_sha") == expected_head
            and package.get("setup_sha256") == setup_sha256
            and type(package.get("setup_bytes")) is int and package["setup_bytes"] == setup.stat().st_size
            and digest(setup) == setup_sha256,
            "Admitted package producer or Setup differs")
    with setup.open("rb") as stream:
        require(stream.read(2) == b"MZ", "Setup is not a native executable")
    package_path = regular(setup.parent / "desktop-package.json", maximum=MAX_MEMBER)
    require(finite_json(package_path.read_bytes()) == package, "Admitted package staging differs")
    for name in ("payload-manifest.json", "dependency-inventory.json"):
        regular(setup.parent / name, maximum=MAX_MEMBER)
    release = workspace._assert_release()
    require(type(release) is dict and type(release.get("id")) is int
            and release["id"] == RELEASE_ID and release.get("tag_name") == RELEASE_TAG
            and release.get("draft") is True
            and release.get("url") == API + "/releases/" + str(RELEASE_ID)
            and getattr(workspace, "release_id", None) == RELEASE_ID
            and getattr(workspace, "tag", None) == RELEASE_TAG,
            "Approved exact private draft differs")
    index = workspace._asset_index()
    require(type(index) is dict, "Private asset index differs")
    setup_asset = asset_descriptor(index, prefix + "candidate-setup.exe")
    primary_asset = asset_descriptor(index, prefix + "primary-proof.zip")
    require(setup_asset["id"] != primary_asset["id"]
            and setup_asset["bytes"] == package["setup_bytes"]
            and setup_asset["sha256"] == setup_sha256 and primary_asset["bytes"] <= MAX_PROOF,
            "Private Setup or primary asset identity differs")
    material_root = work / "primary-material"
    require(not material_root.exists() and not material_root.is_symlink(), "Primary staging exists")
    fresh(material_root)
    material_root.mkdir()
    archive = material_root / "primary-proof.zip"
    workspace.download("primary-proof.zip", archive,
                       expected_bytes=primary_asset["bytes"], expected_sha=primary_asset["sha256"])
    regular(archive, maximum=MAX_PROOF)
    require(archive.stat().st_size == primary_asset["bytes"]
            and digest(archive) == primary_asset["sha256"], "Downloaded primary proof changed")
    raws = {}
    with ZipFile(archive) as zipped:
        rows = zipped.infolist()
        require(len(rows) == 3 and {row.filename for row in rows} == MEMBERS,
                "Primary proof exact inventory differs")
        for row in rows:
            mode = row.external_attr >> 16
            require(not row.is_dir() and row.filename in MEMBERS
                    and not row.flag_bits & 1
                    and (stat.S_IFMT(mode) in (0, stat.S_IFREG))
                    and 0 < row.file_size <= MAX_MEMBER and 0 < row.compress_size <= MAX_PROOF,
                    "Primary proof member is aliased or exceeds bound")
            raw = zipped.read(row)
            require(len(raw) == row.file_size, "Primary proof member size differs")
            raws[row.filename] = raw
    build = finite_json(raws["build-receipt.json"])
    require(type(build) is dict and type(build.get("schema_version")) is int
            and build["schema_version"] == 1
            and type(build.get("run_id")) is int and build["run_id"] == producer_run_id
            and type(build.get("run_attempt")) is int and build["run_attempt"] == producer_attempt
            and build.get("source_head") == expected_head
            and build.get("setup_sha256") == setup_sha256
            and type(build.get("setup_bytes")) is int and build["setup_bytes"] == package["setup_bytes"]
            and build.get("native_build_passed") is True and build.get("primary_gui_passed") is True
            and "failure_kind" not in build
            and re.fullmatch(r"[0-9a-f]{40}", str(build.get("controller_sha", ""))) is not None
            and build["controller_sha"] == environment.get("GITHUB_SHA"),
            "Fresh native build and full GUI companion did not pass")
    report = material_root / "desktop-windows.xml"
    receipt = setup.parent / "desktop-windows-receipt.json"
    write_exclusive(material_root / "build-receipt.json", raws["build-receipt.json"])
    write_exclusive(report, raws["desktop-windows.xml"])
    write_exclusive(receipt, raws["desktop-windows-receipt.json"])
    binding = primary_verifier(product).admit_primary(
        primary_report=report, primary_receipt=receipt, package=package_path,
        expected_head=expected_head, installer_sha256=setup_sha256,
        expected_run_id=producer_run_id, expected_run_attempt=producer_attempt,
        transport_kind="private_release_asset", expected_release_id=RELEASE_ID,
        expected_primary_asset_id=primary_asset["id"], expected_setup_asset_id=setup_asset["id"],
    )
    files = {}
    for path in (material_root / "build-receipt.json", report, receipt, package_path,
                 setup.parent / "payload-manifest.json", setup.parent / "dependency-inventory.json"):
        files[path.relative_to(work).as_posix()] = {"sha256": digest(path), "bytes": path.stat().st_size}
    material = {
        "schema_version": 1, "repository": REPOSITORY, "release_id": RELEASE_ID,
        "release_tag": RELEASE_TAG, "transport_kind": "private_release_asset",
        "producer_run_id": producer_run_id, "producer_run_attempt": producer_attempt,
        "consumer_run_id": int(environment["GITHUB_RUN_ID"]),
        "consumer_run_attempt": int(environment["GITHUB_RUN_ATTEMPT"]),
        "controller_sha": environment.get("GITHUB_SHA"),
        "producer_controller_sha": build["controller_sha"], "source_head": expected_head,
        "setup_sha256": setup_sha256, "setup_bytes": package["setup_bytes"],
        "setup_asset": setup_asset, "primary_asset": primary_asset,
        "files": files, "primary_binding": binding,
    }
    material_path = work / "primary-material.json"
    write_exclusive(material_path, (json.dumps(material, indent=2, sort_keys=True, allow_nan=False) + "\n").encode())
    return {**material, "report": report, "receipt": receipt, "package": package_path,
            "material_path": material_path, "primary_asset_id": primary_asset["id"],
            "setup_asset_id": setup_asset["id"], "producer_attempt": producer_attempt}


def plan(*, python, product, work, environment, setup, expected_head, setup_sha256, lane, primary):
    """Form the unchanged dedicated commands after admitting exact GUI custody."""
    require(lane in {"dedicated-clock-1", "dedicated-clock-2"}, "Clock lane differs")
    artifact_refusal(environment)
    source_admission(product, expected_head)
    python, product, work, setup = map(Path, (python, product, work, setup))
    regular(python)
    regular(setup)
    require(setup.name == "K5VisionSetup.exe" and setup.parent.resolve() == work.resolve()
            and re.fullmatch(r"[0-9a-f]{64}", setup_sha256) is not None
            and digest(setup) == setup_sha256, "Admitted Setup changed")
    require(primary.get("transport_kind") == "private_release_asset"
            and primary.get("release_id") == RELEASE_ID
            and positive(primary.get("producer_run_id")) and positive(primary.get("producer_attempt"))
            and positive(primary.get("primary_asset_id")) and positive(primary.get("setup_asset_id"))
            and primary["primary_asset_id"] != primary["setup_asset_id"]
            and primary.get("source_head") == expected_head
            and primary.get("setup_sha256") == setup_sha256,
            "Private primary binding differs")
    for key, relative in (("report", "primary-material/desktop-windows.xml"),
                          ("receipt", "desktop-windows-receipt.json"),
                          ("package", "desktop-package.json")):
        require(Path(primary[key]) == work / relative, "Primary companion path differs")
    for relative, descriptor in primary["files"].items():
        require(relative in {"primary-material/build-receipt.json", "primary-material/desktop-windows.xml",
                            "desktop-windows-receipt.json", "desktop-package.json", "payload-manifest.json",
                            "dependency-inventory.json"}, "Primary material path differs")
        path = regular(work / relative, maximum=MAX_MEMBER)
        require(path.stat().st_size == descriptor["bytes"] and digest(path) == descriptor["sha256"],
                "Admitted primary material changed")
    require(len(primary["files"]) == 6, "Primary material inventory differs")
    require(Path(primary["material_path"]) == work / "primary-material.json", "Primary material record path differs")
    document = finite_json(regular(primary["material_path"], maximum=MAX_MEMBER).read_bytes())
    require(type(document) is dict and all(primary.get(key) == value for key, value in document.items())
            and set(document) == {
                "schema_version", "repository", "release_id", "release_tag", "transport_kind",
                "producer_run_id", "producer_run_attempt", "consumer_run_id", "consumer_run_attempt",
                "controller_sha", "producer_controller_sha", "source_head", "setup_sha256", "setup_bytes",
                "setup_asset", "primary_asset", "files", "primary_binding",
            }, "Primary material record changed")
    for name in INPUT_NAMES:
        require(bool(environment.get(name)), "Clock prerequisite absent: " + name)
        regular(environment[name])
    xml, receipt = fresh(work / (lane + ".xml")), fresh(work / (lane + ".json"))
    env = dict(environment)
    for key in tuple(env):
        if key.upper().startswith("K5_VM_CLOCK_PRIMARY_") or key.upper().startswith("K5_VM_CLOCK_SETUP_"):
            env.pop(key)
    env.update(
        K5_VM_CLOCK_ACCEPTANCE="1", K5_OPERATOR_BROWSER_ACCEPTANCE="1",
        K5_OPERATOR_BROWSER_CHANNEL="msedge", K5_BETA_HEAD_SHA=expected_head,
        K5_DESKTOP_HEAD_SHA=expected_head, K5_DESKTOP_SETUP=str(setup.resolve()),
        K5_DESKTOP_SETUP_SHA256=setup_sha256,
        K5_VM_CLOCK_PRIMARY_TRANSPORT_KIND="private_release_asset",
        K5_VM_CLOCK_PRIMARY_RELEASE_ID=str(RELEASE_ID),
        K5_VM_CLOCK_PRIMARY_ASSET_ID=str(primary["primary_asset_id"]),
        K5_VM_CLOCK_SETUP_ASSET_ID=str(primary["setup_asset_id"]),
        K5_VM_CLOCK_PRIMARY_XML=str(primary["report"]),
        K5_VM_CLOCK_PRIMARY_RECEIPT=str(primary["receipt"]),
        K5_VM_CLOCK_PRIMARY_RUN_ID=str(primary["producer_run_id"]),
        K5_VM_CLOCK_PRIMARY_RUN_ATTEMPT=str(primary["producer_attempt"]),
    )
    companions = ["--primary-report", str(primary["report"]), "--primary-receipt", str(primary["receipt"]),
                  "--package", str(primary["package"]), "--expected-run-id", str(primary["producer_run_id"]),
                  "--expected-run-attempt", str(primary["producer_attempt"]),
                  "--transport-kind", "private_release_asset", "--expected-release-id", str(RELEASE_ID),
                  "--expected-primary-asset-id", str(primary["primary_asset_id"]),
                  "--expected-setup-asset-id", str(primary["setup_asset_id"])]
    commands = [
        {"label": lane + "_actual_dedicated_clock", "argv": [str(python), "-m", "pytest",
            "tests/integration/test_windows_vm_clock_qualification.py", "-o", "addopts=", "--no-cov",
            "-s", "--tb=short", "-o", "faulthandler_timeout=400", "--junitxml=" + str(xml)], "timeout": 720},
        {"label": lane + "_strict_dedicated_clock_receipt", "argv": [str(python),
            str(product / "scripts/verify_windows_vm_clock_receipt.py"), str(xml), str(receipt),
            "--scope", "vm-clock-dedicated", "--expected-head", expected_head,
            "--installer-sha256", setup_sha256, *companions], "timeout": 30},
    ]
    return {"commands": commands, "environment": env, "xml": xml, "receipt": receipt}


def run(*, checked, steps, python, product, work, environment, setup, expected_head,
        setup_sha256, lane, workspace, package, producer_run_id, producer_attempt):
    require_host(environment)
    primary = admit_primary_material(workspace=workspace, work=work, setup=setup, package=package,
        product=product, expected_head=expected_head, setup_sha256=setup_sha256,
        producer_run_id=producer_run_id, producer_attempt=producer_attempt, environment=environment)
    selected = plan(python=python, product=product, work=work, environment=environment, setup=setup,
                    expected_head=expected_head, setup_sha256=setup_sha256, lane=lane, primary=primary)
    for command in selected["commands"]:
        checked(command["argv"], Path(product), command["label"], steps,
                timeout=command["timeout"], env=selected["environment"])
    require(digest(setup) == setup_sha256, "Setup changed during clock qualification")
    wrapper = finite_json(regular(selected["receipt"], maximum=MAX_MEMBER).read_bytes())
    require(type(wrapper) is dict and set(wrapper) == {"schema_version", "lane", "head_sha", "installer_sha256", "receipt"}
            and wrapper["schema_version"] == "2" and wrapper["lane"] == "desktop-vm-clock-scoped"
            and wrapper["head_sha"] == expected_head and wrapper["installer_sha256"] == setup_sha256
            and type(wrapper["receipt"]) is dict and wrapper["receipt"].get("scope") == "vm-clock-dedicated"
            and wrapper["receipt"].get("primary_binding") == primary["primary_binding"],
            "Dedicated clock verifier output identity differs")
    return {"lane": lane, "scope": "vm-clock-dedicated", "source_head": expected_head,
        "setup_sha256": setup_sha256, "passed": True, "dedicated_clock_scope": True,
        "full_beta_qualified": False, "junit_path": str(selected["xml"]),
        "verified_receipt_path": str(selected["receipt"]), "primary_material_path": str(primary["material_path"]),
        "primary_report_path": str(primary["report"]), "primary_receipt_path": str(primary["receipt"]),
        "primary_package_path": str(primary["package"]), "transport_kind": "private_release_asset",
        "release_id": RELEASE_ID, "primary_asset_id": primary["primary_asset_id"],
        "setup_asset_id": primary["setup_asset_id"], "producer_run_id": producer_run_id,
        "producer_run_attempt": producer_attempt}
