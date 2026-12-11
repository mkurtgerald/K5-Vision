"""Admit actual failed-upgrade and killed-Setup native recovery evidence.

The unhealthy Setup is a separately identified engineering fixture. Its result
does not replace normal acceptance of the canonical installer, prove a reboot,
or qualify a production release.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST = "test_native_windows_failed_upgrade_and_interrupted_setup_recovery"
PROPERTY = "update_rollback_windows_receipt"
HASH = re.compile(r"[0-9a-f]{64}\Z")
SERVICE_SOURCE = "runtime/Lib/site-packages/k5vision/service_setup.py"
SERVICE_BYTECODE = "runtime/Lib/site-packages/k5vision/__pycache__/service_setup.cpython-312.pyc"
TRUE = {
    "actual_gui_installer",
    "generated_media_only",
    "mfa_required_after_each_recovery",
    "retained_playback_decoded",
    "retained_export_decoded",
    "old_recordings_preserved",
    "old_exports_preserved",
    "service_removed_on_uninstall",
    "owned_cleanup",
    "no_console_windows",
}
FALSE = {
    "product_fault_switches_used",
    "setup_retry_used_for_recovery",
    "actual_reboot",
    "physical_camera_acceptance",
    "beta_qualified",
}
PHASE_TRUE = {
    "durable_journal_observed",
    "prior_directory_observed",
    "replacement_launcher_observed",
    "system_recovery_actor_observed",
    "system_recovery_actor_exited_successfully",
    "pending_journal_removed",
    "recovery_task_retired",
    "backend_healthy",
    "mfa_login_succeeded",
    "recording_growth_observed",
    "recovery_task_configuration_verified",
    "recovery_task_acl_verified",
    "recovery_guard_acl_verified",
    "actor_command_verified",
    "actor_no_console_windows",
    "replacement_directory_identity_changed",
}
STATE_HASHES = {
    "site_hash",
    "source_hash",
    "users_hash",
    "storage_hash",
    "mfa_cipher_hash",
    "mfa_generation_hash",
    "uninstall_registry_hash",
}


def require(value):
    if not value:
        raise ValueError("Native Windows upgrade rollback evidence refused")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def content_hash(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def native_hashes():
    script = ROOT / "scripts/compile_desktop_launcher.py"
    spec = importlib.util.spec_from_file_location("k5_rollback_receipt_sources", script)
    require(spec is not None and spec.loader is not None)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return {
        "windows/desktop/" + name: digest(ROOT / "windows/desktop" / name)
        for name in (*helper.SOURCES, "K5Vision.iss")
    }


def hash_value(value):
    require(type(value) is str and HASH.fullmatch(value) is not None)
    return value


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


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
            }
        )
        require(
            bytecode["compiler"] == "CPython 3.12.10"
            and bytecode["cache_tag"] == "cpython-312"
            and bytecode["invalidation"] == "checked-hash"
            and type(bytecode["optimization"]) is int
            and bytecode["optimization"] == 0
            and bytecode["path"] == SERVICE_BYTECODE
            and bytecode["source_filename"] == "k5vision/service_setup.py"
        )
        require(hash_value(bytecode["sha256_before"]) != hash_value(bytecode["sha256_after"]))
        members.append(SERVICE_BYTECODE)
    return sorted(members)


def fixture_metadata(value, *, expected_head, installer_sha256, manifest_sha256):
    require(type(value) is dict)
    require(value.get("schema_version") == 1 and type(value["schema_version"]) is int)
    require(
        value.get("qualification_fault_fixture") is True and value.get("beta_qualified") is False
    )
    require(value.get("head_sha") == value.get("base_source_head_sha") == expected_head)
    require(value.get("canonical_setup_sha256") == installer_sha256)
    require(value.get("canonical_payload_manifest_sha256") == manifest_sha256)
    require(value.get("canonical_payload_preserved") is True)
    require(value.get("native_source_sha256") == native_hashes())
    require(value.get("intentionally_changed_source") == SERVICE_SOURCE)
    require(value.get("fixture_kind") == "sealed_service_bridge_main_startup_failure")
    require(
        value.get("fixture_transformation")
        == "insert_runtimeerror_after_service_setup_main_docstring"
    )
    require(value.get("changed_payload_members") == fixture_changed_members(value))
    require(value.get("source_sha256_before") == digest(ROOT / "src/k5vision/service_setup.py"))
    require(hash_value(value.get("source_sha256_after")) != value["source_sha256_before"])
    integer(value.get("fixture_setup_bytes"), 100_000_001, 350 * 1024**2)
    for canonical, fixture in (
        ("canonical_setup_sha256", "fixture_setup_sha256"),
        ("canonical_launcher_sha256", "fixture_launcher_sha256"),
        ("canonical_payload_manifest_sha256", "fixture_payload_manifest_sha256"),
    ):
        require(hash_value(value.get(canonical)) != hash_value(value.get(fixture)))
    return value


def validate(
    value,
    *,
    expected_head,
    installer_sha256,
    manifest_sha256,
    fault_metadata,
    fault_metadata_sha256,
):
    require(re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None)
    hash_value(installer_sha256)
    hash_value(manifest_sha256)
    metadata = fixture_metadata(
        fault_metadata,
        expected_head=expected_head,
        installer_sha256=installer_sha256,
        manifest_sha256=manifest_sha256,
    )
    require(type(value) is dict)
    require(
        set(value)
        == TRUE
        | FALSE
        | {
            "schema_version",
            "head_sha",
            "platform",
            "duration_seconds",
            "canonical_setup_sha256",
            "canonical_payload_manifest_sha256",
            "canonical_launcher_sha256",
            "fixture_setup_sha256",
            "fixture_payload_manifest_sha256",
            "fixture_launcher_sha256",
            "fixture_metadata_sha256",
            "native_source_sha256",
            "before_state",
            "before_scm",
            "before_app_inventory_sha256",
            "before_uninstaller_sha256",
            "before_launcher_sha256",
            "before_manifest_sha256",
            "retained_recording_hashes",
            "retained_export_hashes",
            "failure_recovery",
            "interruption_recovery",
            "playback_decoded_frames",
            "export_decoded_frames",
            "export_bytes",
            "export_sha256",
            "accepted_write",
        }
    )
    require(type(value["schema_version"]) is int and value["schema_version"] == 1)
    require(value["head_sha"] == expected_head and value["platform"] == "Windows")
    require(all(value[key] is True for key in TRUE) and all(value[key] is False for key in FALSE))
    seconds = value["duration_seconds"]
    require(type(seconds) in (int, float) and math.isfinite(seconds) and 0 < seconds < 600)
    for key in (
        "canonical_setup_sha256",
        "canonical_payload_manifest_sha256",
        "canonical_launcher_sha256",
        "fixture_setup_sha256",
        "fixture_payload_manifest_sha256",
        "fixture_launcher_sha256",
        "native_source_sha256",
    ):
        require(value[key] == metadata[key])
    require(value["fixture_metadata_sha256"] == hash_value(fault_metadata_sha256))
    state = value["before_state"]
    require(type(state) is dict and set(state) == STATE_HASHES | {"user_count", "camera_count"})
    for key in STATE_HASHES:
        hash_value(state[key])
    integer(state["user_count"], 2, 10)
    integer(state["camera_count"], 1, 4)
    scm = value["before_scm"]
    require(
        type(scm) is dict and set(scm) == {"configuration", "security_sha256", "extended_sha256"}
    )
    hash_value(scm["security_sha256"])
    hash_value(scm["extended_sha256"])
    configuration = scm["configuration"]
    require(
        type(configuration) is dict
        and set(configuration)
        == {
            "service_type",
            "start_type",
            "account",
            "reset_seconds",
            "failure_actions",
            "installed_executable_verified",
        }
    )
    require(configuration.get("service_type") == 16 and configuration.get("start_type") == 2)
    require(
        type(configuration.get("account")) is str
        and configuration["account"].casefold() == "nt service\\k5visionrecorder"
    )
    require(configuration.get("installed_executable_verified") is True)
    require(
        configuration["reset_seconds"] == 3600
        and configuration["failure_actions"]
        == [{"type": 1, "delay_ms": delay} for delay in (5000, 15000, 60000)]
    )
    for key in ("before_app_inventory_sha256", "before_uninstaller_sha256"):
        hash_value(value[key])
    require(value["before_launcher_sha256"] == metadata["canonical_launcher_sha256"])
    require(value["before_manifest_sha256"] == manifest_sha256)
    for key in ("retained_recording_hashes", "retained_export_hashes"):
        hashes = value[key]
        require(type(hashes) is list and 1 <= len(hashes) <= 128 and hashes == sorted(hashes))
        for item in hashes:
            hash_value(item)
    accepted = value["accepted_write"]
    require(
        type(accepted) is dict
        and set(accepted)
        == {
            "new_user_id_sha256",
            "users_hash_before",
            "users_hash_accepted",
            "user_count_before",
            "user_count_accepted",
            "mfa_factor_consumed_while_pending",
        }
    )
    hash_value(accepted["new_user_id_sha256"])
    require(accepted["users_hash_before"] == state["users_hash"])
    require(hash_value(accepted["users_hash_accepted"]) != state["users_hash"])
    require(accepted["user_count_before"] == state["user_count"])
    integer(accepted["user_count_accepted"], state["user_count"] + 1, state["user_count"] + 1)
    require(accepted["mfa_factor_consumed_while_pending"] is True)
    for name in ("failure_recovery", "interruption_recovery"):
        phase = value[name]
        require(
            type(phase) is dict
            and set(phase)
            == PHASE_TRUE
            | {
                "setup_pid",
                "setup_created_100ns",
                "actor_pid",
                "actor_created_100ns",
                "actor_guard_sha256",
                "phase",
                "setup_exit_code",
                "setup_terminated_by_test",
                "failed_start_stage_observed",
                "after_state",
                "after_scm",
                "app_inventory_sha256",
                "uninstaller_sha256",
                "launcher_sha256",
                "manifest_sha256",
                "recording_bytes_before",
                "recording_bytes_after",
                "recovery_seconds",
                "recovery_task_xml_sha256",
                "recovery_guard_acl_sha256",
                "upgrade_setup_sha256",
                "prior_directory_file_id",
                "replacement_directory_file_id",
                "restored_directory_file_id",
                "setup_paused_before_commit",
                "accepted_write_before_setup_termination",
                "consumed_mfa_factor_still_rejected",
            }
        )
        require(all(phase[key] is True for key in PHASE_TRUE))
        for role in ("setup", "actor"):
            integer(phase[role + "_pid"], 1, 2**32 - 1)
            integer(phase[role + "_created_100ns"], 1, 2**64 - 1)
        require(phase["setup_pid"] != phase["actor_pid"])
        interrupted = name == "interruption_recovery"
        require(
            phase["actor_guard_sha256"]
            == metadata["canonical_launcher_sha256" if interrupted else "fixture_launcher_sha256"]
        )
        require(
            phase["upgrade_setup_sha256"]
            == metadata["canonical_setup_sha256" if interrupted else "fixture_setup_sha256"]
        )
        integer(phase["prior_directory_file_id"], 1, 2**128 - 1)
        integer(phase["replacement_directory_file_id"], 1, 2**128 - 1)
        require(phase["replacement_directory_file_id"] != phase["prior_directory_file_id"])
        require(
            type(phase["restored_directory_file_id"]) is int
            and phase["restored_directory_file_id"] == phase["prior_directory_file_id"]
        )
        hash_value(phase["recovery_task_xml_sha256"])
        hash_value(phase["recovery_guard_acl_sha256"])
        require(phase["phase"] == "replacing")
        integer(phase["setup_exit_code"], 1, 2**32 - 1)
        require(phase["setup_terminated_by_test"] is (name == "interruption_recovery"))
        require(phase["failed_start_stage_observed"] is (name == "failure_recovery"))
        for key in (
            "setup_paused_before_commit",
            "accepted_write_before_setup_termination",
            "consumed_mfa_factor_still_rejected",
        ):
            require(phase[key] is interrupted)
        expected_state = (
            state
            | {
                "users_hash": accepted["users_hash_accepted"],
                "user_count": accepted["user_count_accepted"],
            }
            if interrupted
            else state
        )
        require(phase["after_state"] == expected_state and phase["after_scm"] == scm)
        require(phase["app_inventory_sha256"] == value["before_app_inventory_sha256"])
        require(phase["uninstaller_sha256"] == value["before_uninstaller_sha256"])
        require(phase["launcher_sha256"] == value["before_launcher_sha256"])
        require(phase["manifest_sha256"] == value["before_manifest_sha256"])
        integer(phase["recording_bytes_before"], 0, 2**63 - 1)
        integer(phase["recording_bytes_after"], phase["recording_bytes_before"] + 1, 2**63 - 1)
        duration = phase["recovery_seconds"]
        require(type(duration) in (int, float) and math.isfinite(duration) and 0 < duration <= 90)
    for role in ("setup", "actor"):
        require(
            tuple(value["failure_recovery"][role + suffix] for suffix in ("_pid", "_created_100ns"))
            != tuple(
                value["interruption_recovery"][role + suffix]
                for suffix in ("_pid", "_created_100ns")
            )
        )
    integer(value["playback_decoded_frames"], 4, 100000)
    integer(value["export_decoded_frames"], 4, 100000)
    integer(value["export_bytes"], 1, 256 * 1024**2)
    hash_value(value["export_sha256"])
    return value


def verify(report, *, expected_head, installer_sha256, manifest_sha256, fault_metadata_path):
    require(report.is_file() and report.stat().st_size <= 4 * 1024**2)
    require(fault_metadata_path.is_file() and fault_metadata_path.stat().st_size <= 65536)
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    require(bool(suites) and sum(int(suite.get("tests", "0")) for suite in suites) == 1)
    require(
        all(
            int(suite.get(key, "0")) == 0
            for suite in suites
            for key in ("failures", "errors", "skipped")
        )
    )
    cases = root.findall(".//testcase")
    require(len(cases) == 1 and cases[0].get("name") == TEST)
    require(not any(cases[0].find(key) is not None for key in ("failure", "error", "skipped")))
    properties = root.findall(".//property[@name='" + PROPERTY + "']")
    require(len(properties) == 1)
    return validate(
        json.loads(properties[0].attrib["value"]),
        expected_head=expected_head,
        installer_sha256=installer_sha256,
        manifest_sha256=manifest_sha256,
        fault_metadata=json.loads(fault_metadata_path.read_bytes()),
        fault_metadata_sha256=digest(fault_metadata_path),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--installer-sha256", required=True)
    parser.add_argument("--payload-manifest-sha256", required=True)
    parser.add_argument("--fault-metadata", type=Path, required=True)
    options = parser.parse_args()
    receipt = verify(
        options.report,
        expected_head=options.expected_head,
        installer_sha256=options.installer_sha256,
        manifest_sha256=options.payload_manifest_sha256,
        fault_metadata_path=options.fault_metadata,
    )
    options.output.write_text(
        json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
