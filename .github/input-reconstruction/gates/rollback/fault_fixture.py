"""Build/admit a separate failed-startup installer without changing the candidate."""

from __future__ import annotations

import ast
import json
import re

HASH = re.compile(r"[0-9a-f]{64}\Z")
SERVICE_SOURCE = "runtime/Lib/site-packages/k5vision/service_setup.py"
SERVICE_BYTECODE = "runtime/Lib/site-packages/k5vision/__pycache__/service_setup.cpython-312.pyc"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def native_source_paths(product):
    tree = ast.parse((product / "scripts/compile_desktop_launcher.py").read_text())
    values = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "SOURCES" for target in node.targets)
    ]
    require(len(values) == 1, "Native compiler source inventory differs")
    names = ast.literal_eval(values[0])
    require(
        type(names) is tuple
        and len(names) == len(set(names))
        and all(type(name) is str and re.fullmatch(r"K5[A-Za-z]+\.cs", name) for name in names),
        "Native compiler source paths differ",
    )
    return ["windows/desktop/" + name for name in (*names, "K5Vision.iss")]


def fixture_changed_members(value):
    members = [SERVICE_SOURCE, "K5Vision.exe", "payload-manifest.json"]
    if "service_bytecode" in value:
        bytecode = value["service_bytecode"]
        require(
            type(bytecode) is dict
            and set(bytecode)
            == {
                "compiler",
                "cache_tag",
                "invalidation",
                "optimization",
                "path",
                "source_filename",
                "sha256_before",
                "sha256_after",
            },
            "Fault fixture service bytecode metadata differs",
        )
        require(
            bytecode["compiler"] == "CPython 3.12.10"
            and bytecode["cache_tag"] == "cpython-312"
            and bytecode["invalidation"] == "checked-hash"
            and type(bytecode["optimization"]) is int
            and bytecode["optimization"] == 0
            and bytecode["path"] == SERVICE_BYTECODE
            and bytecode["source_filename"] == "k5vision/service_setup.py"
            and all(
                type(bytecode[key]) is str and HASH.fullmatch(bytecode[key])
                for key in ("sha256_before", "sha256_after")
            )
            and bytecode["sha256_before"] != bytecode["sha256_after"],
            "Fault fixture service bytecode identity differs",
        )
        members.append(SERVICE_BYTECODE)
    return sorted(members)


def admit_metadata(value, package, product, digest):
    require(type(value) is dict, "Fault fixture metadata absent")
    require(
        type(value.get("schema_version")) is int
        and value["schema_version"] == 1
        and value.get("qualification_fault_fixture") is True
        and value.get("beta_qualified") is False
        and value.get("canonical_payload_preserved") is True
        and value.get("fixture_kind") == "sealed_service_bridge_main_startup_failure"
        and value.get("fixture_transformation")
        == "insert_runtimeerror_after_service_setup_main_docstring"
        and value.get("head_sha") == package["head_sha"]
        and value.get("base_source_head_sha") == package["head_sha"]
        and value.get("canonical_setup_sha256") == package["setup_sha256"]
        and value.get("canonical_launcher_sha256") == package["launcher_sha256"]
        and value.get("canonical_payload_manifest_sha256") == package["payload_manifest_sha256"],
        "Fault fixture does not identify the actual canonical candidate",
    )
    for field in (
        "fixture_setup_sha256",
        "fixture_launcher_sha256",
        "fixture_payload_manifest_sha256",
        "source_sha256_before",
        "source_sha256_after",
    ):
        require(
            type(value.get(field)) is str and HASH.fullmatch(value[field]),
            "Fault hash absent",
        )
    require(
        value["fixture_setup_sha256"] != package["setup_sha256"]
        and value["fixture_launcher_sha256"] != package["launcher_sha256"]
        and value["fixture_payload_manifest_sha256"] != package["payload_manifest_sha256"]
        and type(value.get("fixture_setup_bytes")) is int
        and 0 < value["fixture_setup_bytes"] <= 350 * 1024**2
        and value.get("intentionally_changed_source")
        == "runtime/Lib/site-packages/k5vision/service_setup.py"
        and value["source_sha256_before"] == digest(product / "src/k5vision/service_setup.py")
        and value["source_sha256_before"] != value["source_sha256_after"],
        "Fault fixture source transform or separate Setup identity differs",
    )
    require(
        value.get("changed_payload_members") == fixture_changed_members(value),
        "Fault fixture changed members outside the declared startup transform",
    )
    require(
        value.get("native_source_sha256")
        == {name: digest(product / name) for name in native_source_paths(product)},
        "Fault fixture native rollback implementation differs from the candidate",
    )
    return value


def build(work, pb, workspace, steps, receipt):
    product = work / "inputs/source"
    package = json.loads((work / "desktop-package.json").read_bytes())
    pb.require(package["head_sha"] == pb.PRODUCT_HEAD, "Producer source changed")
    output = work / "rollback-fault"
    pb.checked(
        [
            str(work / "tools/python/python.exe"),
            "-I",
            "-B",
            str(product / "scripts/build_windows_rollback_fault_fixture.py"),
            "--canonical-build",
            str(work / "build"),
            "--output",
            str(output),
            "--head-sha",
            pb.PRODUCT_HEAD,
            "--canonical-launcher-sha256",
            package["launcher_sha256"],
            "--canonical-setup-sha256",
            package["setup_sha256"],
            "--iscc",
            str(work / "tools/compiler/ISCC.exe"),
        ],
        work,
        "native_qualification_fault_fixture_build",
        steps,
        timeout=900,
    )
    metadata_path = output / "rollback-fault-package.json"
    value = admit_metadata(json.loads(metadata_path.read_bytes()), package, product, pb.digest)
    setup = output / "installer/K5VisionSetup.exe"
    pb.require(
        setup.stat().st_size == value["fixture_setup_bytes"]
        and pb.digest(setup) == value["fixture_setup_sha256"],
        "Built fault fixture bytes differ",
    )
    workspace.upload("rollback-fault-setup.exe", setup)
    workspace.upload("rollback-fault-package.json", metadata_path)
    receipt.update(
        rollback_fault_fixture_built=True,
        rollback_fault_setup_sha256=value["fixture_setup_sha256"],
        rollback_fault_metadata_sha256=pb.digest(metadata_path),
    )


def download(workspace, result_dir, package, product, pb, environment):
    metadata_path = result_dir / "rollback-fault-package.json"
    workspace.download("rollback-fault-package.json", metadata_path)
    pb.require(metadata_path.stat().st_size <= 65536, "Fault fixture metadata exceeds bound")
    value = admit_metadata(json.loads(metadata_path.read_bytes()), package, product, pb.digest)
    setup = result_dir / "rollback-fault-setup.exe"
    workspace.download(
        "rollback-fault-setup.exe",
        setup,
        expected_bytes=value["fixture_setup_bytes"],
        expected_sha=value["fixture_setup_sha256"],
    )
    environment.update(
        K5_DESKTOP_ROLLBACK_FAULT_SETUP=str(setup),
        K5_DESKTOP_ROLLBACK_FAULT_METADATA=str(metadata_path),
    )
    return value
