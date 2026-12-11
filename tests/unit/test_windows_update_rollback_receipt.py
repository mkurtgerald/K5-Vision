"""Reject stale, partial and configuration-only automatic recovery claims."""

from __future__ import annotations

import copy
import importlib.util
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

HEAD, SETUP, MANIFEST = "a" * 40, "b" * 64, "c" * 64
NATIVE = {
    "windows/desktop/K5UpgradeTransaction.cs": "1" * 64,
    "windows/desktop/K5Vision.iss": "2" * 64,
}


@pytest.fixture
def verifier(monkeypatch):
    path = Path(__file__).parents[2] / "scripts/verify_windows_update_rollback_receipt.py"
    spec = importlib.util.spec_from_file_location("rollback_receipt_unit_helper", path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    monkeypatch.setattr(helper, "native_hashes", lambda: NATIVE.copy())
    return helper


def metadata(helper):
    return {
        "schema_version": 1,
        "qualification_fault_fixture": True,
        "fixture_kind": "sealed_service_bridge_main_startup_failure",
        "fixture_transformation": "insert_runtimeerror_after_service_setup_main_docstring",
        "beta_qualified": False,
        "head_sha": HEAD,
        "base_source_head_sha": HEAD,
        "canonical_setup_sha256": SETUP,
        "canonical_launcher_sha256": "d" * 64,
        "canonical_payload_manifest_sha256": MANIFEST,
        "canonical_payload_preserved": True,
        "native_source_sha256": NATIVE.copy(),
        "intentionally_changed_source": helper.SERVICE_SOURCE,
        "source_sha256_before": helper.digest(helper.ROOT / "src/k5vision/service_setup.py"),
        "source_sha256_after": "2" * 64,
        "changed_payload_members": sorted(
            [helper.SERVICE_SOURCE, "K5Vision.exe", "payload-manifest.json"]
        ),
        "fixture_launcher_sha256": "f" * 64,
        "fixture_payload_manifest_sha256": "1" * 64,
        "fixture_setup_sha256": "e" * 64,
        "fixture_setup_bytes": 200_000_000,
    }


def receipt(helper, package, package_hash):
    state = {**dict.fromkeys(helper.STATE_HASHES, "5" * 64), "user_count": 2, "camera_count": 1}
    scm = {
        "configuration": {
            "service_type": 16,
            "start_type": 2,
            "account": "NT SERVICE\\K5VisionRecorder",
            "reset_seconds": 3600,
            "failure_actions": [{"type": 1, "delay_ms": delay} for delay in (5000, 15000, 60000)],
            "installed_executable_verified": True,
        },
        "security_sha256": "6" * 64,
        "extended_sha256": "7" * 64,
    }
    value = {
        **dict.fromkeys(helper.TRUE, True),
        **dict.fromkeys(helper.FALSE, False),
        "schema_version": 1,
        "head_sha": HEAD,
        "platform": "Windows",
        "duration_seconds": 320.5,
        **{
            key: package[key]
            for key in (
                "canonical_setup_sha256",
                "canonical_payload_manifest_sha256",
                "canonical_launcher_sha256",
                "fixture_setup_sha256",
                "fixture_payload_manifest_sha256",
                "fixture_launcher_sha256",
                "native_source_sha256",
            )
        },
        "fixture_metadata_sha256": package_hash,
        "before_state": state,
        "before_scm": scm,
        "before_app_inventory_sha256": "8" * 64,
        "before_uninstaller_sha256": "9" * 64,
        "before_launcher_sha256": package["canonical_launcher_sha256"],
        "before_manifest_sha256": MANIFEST,
        "retained_recording_hashes": ["3" * 64],
        "retained_export_hashes": ["4" * 64],
        "playback_decoded_frames": 8,
        "export_decoded_frames": 30,
        "export_bytes": 32768,
        "export_sha256": "a" * 64,
        "accepted_write": {
            "new_user_id_sha256": "d" * 64,
            "users_hash_before": state["users_hash"],
            "users_hash_accepted": "e" * 64,
            "user_count_before": 2,
            "user_count_accepted": 3,
            "mfa_factor_consumed_while_pending": True,
        },
    }
    for index, name in enumerate(("failure_recovery", "interruption_recovery")):
        value[name] = {
            **dict.fromkeys(helper.PHASE_TRUE, True),
            "setup_pid": 100 + index,
            "setup_created_100ns": 133_000_000_000_000_007 + index,
            "actor_pid": 200 + index,
            "actor_created_100ns": 133_000_000_000_000_017 + index,
            "actor_guard_sha256": package[
                "canonical_launcher_sha256" if index else "fixture_launcher_sha256"
            ],
            "upgrade_setup_sha256": package[
                "canonical_setup_sha256" if index else "fixture_setup_sha256"
            ],
            "prior_directory_file_id": 12345678901234567,
            "replacement_directory_file_id": 23456789012345678 + index,
            "restored_directory_file_id": 12345678901234567,
            "setup_paused_before_commit": index == 1,
            "accepted_write_before_setup_termination": index == 1,
            "consumed_mfa_factor_still_rejected": index == 1,
            "phase": "replacing",
            "setup_exit_code": 1,
            "setup_terminated_by_test": index == 1,
            "failed_start_stage_observed": index == 0,
            "after_state": copy.deepcopy(state),
            "after_scm": copy.deepcopy(scm),
            "app_inventory_sha256": value["before_app_inventory_sha256"],
            "uninstaller_sha256": value["before_uninstaller_sha256"],
            "launcher_sha256": value["before_launcher_sha256"],
            "manifest_sha256": MANIFEST,
            "recording_bytes_before": 1000,
            "recording_bytes_after": 5000,
            "recovery_seconds": 20.5,
            "recovery_task_xml_sha256": "b" * 64,
            "recovery_guard_acl_sha256": "c" * 64,
        }
        if index:
            value[name]["after_state"].update(
                users_hash=value["accepted_write"]["users_hash_accepted"], user_count=3
            )
    return value


def artifacts(tmp_path, helper):
    package = metadata(helper)
    path = tmp_path / "fault-package.json"
    path.write_text(json.dumps(package, sort_keys=True) + "\n")
    value = receipt(helper, package, helper.digest(path))
    return package, path, value


def validate(helper, package, path, value):
    return helper.validate(
        value,
        expected_head=HEAD,
        installer_sha256=SETUP,
        manifest_sha256=MANIFEST,
        fault_metadata=package,
        fault_metadata_sha256=helper.digest(path),
    )


def test_accepts_two_distinct_native_recoveries_and_full_width_filetimes(tmp_path, verifier):
    package, path, value = artifacts(tmp_path, verifier)
    assert validate(verifier, package, path, value) == value
    assert value["failure_recovery"]["setup_created_100ns"] > 2**53


@pytest.mark.parametrize("key", sorted(set(NATIVE) | {"extra.cs"}))
def test_rejects_changed_or_unbound_native_rollback_implementation(tmp_path, verifier, key):
    package, path, value = artifacts(tmp_path, verifier)
    package["native_source_sha256"][key] = "f" * 64
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "key",
    [
        "head_sha",
        "base_source_head_sha",
        "canonical_setup_sha256",
        "canonical_payload_manifest_sha256",
        "source_sha256_before",
        "source_sha256_after",
        "fixture_transformation",
        "fixture_kind",
        "changed_payload_members",
        "intentionally_changed_source",
    ],
)
def test_rejects_stale_source_or_unreviewed_fixture_transformation(tmp_path, verifier, key):
    package, path, value = artifacts(tmp_path, verifier)
    package[key] = [] if key == "changed_payload_members" else "wrong"
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "canonical,fixture",
    [
        ("canonical_setup_sha256", "fixture_setup_sha256"),
        ("canonical_launcher_sha256", "fixture_launcher_sha256"),
        ("canonical_payload_manifest_sha256", "fixture_payload_manifest_sha256"),
    ],
)
def test_rejects_claim_that_fault_artifact_is_unchanged_candidate(
    tmp_path, verifier, canonical, fixture
):
    package, path, value = artifacts(tmp_path, verifier)
    package[fixture] = package[canonical]
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "key", sorted({"qualification_fault_fixture", "beta_qualified", "canonical_payload_preserved"})
)
def test_requires_truthful_fault_fixture_scope(tmp_path, verifier, key):
    package, path, value = artifacts(tmp_path, verifier)
    package[key] = not package[key]
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "key",
    [
        "actual_gui_installer",
        "mfa_required_after_each_recovery",
        "retained_playback_decoded",
        "retained_export_decoded",
        "old_recordings_preserved",
        "old_exports_preserved",
        "owned_cleanup",
        "no_console_windows",
    ],
)
def test_requires_installed_product_data_and_media_witnesses(tmp_path, verifier, key):
    package, path, value = artifacts(tmp_path, verifier)
    value[key] = False
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize("name", ["failure_recovery", "interruption_recovery"])
@pytest.mark.parametrize(
    "key",
    [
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
    ],
)
def test_requires_actual_recovery_actor_and_each_recovery_outcome(tmp_path, verifier, name, key):
    package, path, value = artifacts(tmp_path, verifier)
    value[name][key] = False
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize("name", ["failure_recovery", "interruption_recovery"])
@pytest.mark.parametrize(
    "key",
    [
        "app_inventory_sha256",
        "uninstaller_sha256",
        "launcher_sha256",
        "manifest_sha256",
        "actor_guard_sha256",
    ],
)
def test_requires_exact_restored_application_and_admitted_guard(tmp_path, verifier, name, key):
    package, path, value = artifacts(tmp_path, verifier)
    value[name][key] = "0" * 64
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "field",
    [
        "site_hash",
        "source_hash",
        "users_hash",
        "storage_hash",
        "mfa_cipher_hash",
        "mfa_generation_hash",
        "uninstall_registry_hash",
    ],
)
def test_requires_retained_private_authority_after_each_recovery(tmp_path, verifier, field):
    package, path, value = artifacts(tmp_path, verifier)
    value["interruption_recovery"]["after_state"][field] = "0" * 64
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize("field", ["configuration", "security_sha256", "extended_sha256"])
def test_requires_full_scm_configuration_and_dacl_restoration(tmp_path, verifier, field):
    package, path, value = artifacts(tmp_path, verifier)
    value["failure_recovery"]["after_scm"][field] = {} if field == "configuration" else "0" * 64
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.mark.parametrize(
    "change",
    [
        "zero_exit",
        "no_growth",
        "not_replaced",
        "pid_bool",
        "birth_float",
        "reused_actor",
        "missed_start",
        "no_kill",
        "manual_retry",
        "deadline",
        "nan",
    ],
)
def test_rejects_incomplete_faults_replayed_identity_or_budget_waiver(tmp_path, verifier, change):
    package, path, value = artifacts(tmp_path, verifier)
    phase = value["interruption_recovery"]
    if change == "zero_exit":
        phase["setup_exit_code"] = 0
    elif change == "no_growth":
        phase["recording_bytes_after"] = phase["recording_bytes_before"]
    elif change == "not_replaced":
        phase["phase"] = "intent"
    elif change == "pid_bool":
        phase["setup_pid"] = True
    elif change == "birth_float":
        phase["actor_created_100ns"] = float(phase["actor_created_100ns"])
    elif change == "reused_actor":
        for key in ("actor_pid", "actor_created_100ns"):
            phase[key] = value["failure_recovery"][key]
    elif change == "missed_start":
        value["failure_recovery"]["failed_start_stage_observed"] = False
    elif change == "no_kill":
        phase["setup_terminated_by_test"] = False
    elif change == "manual_retry":
        value["setup_retry_used_for_recovery"] = True
    elif change == "deadline":
        value["duration_seconds"] = 600
    else:
        phase["recovery_seconds"] = float("nan")
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


def test_junit_admission_rejects_skip_failure_duplicate_and_metadata_mismatch(tmp_path, verifier):
    package, path, value = artifacts(tmp_path, verifier)
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", tests="1", failures="0", errors="0", skipped="0")
    case = ET.SubElement(suite, "testcase", name=verifier.TEST)
    properties = ET.SubElement(suite, "properties")
    prop = ET.SubElement(properties, "property", name=verifier.PROPERTY, value=json.dumps(value))
    report = tmp_path / "rollback.xml"

    def verify():
        ET.ElementTree(root).write(report, encoding="utf-8")
        return verifier.verify(
            report,
            expected_head=HEAD,
            installer_sha256=SETUP,
            manifest_sha256=MANIFEST,
            fault_metadata_path=path,
        )

    assert verify() == value
    skipped = ET.SubElement(case, "skipped")
    with pytest.raises(ValueError):
        verify()
    case.remove(skipped)
    duplicate = ET.SubElement(properties, "property", **prop.attrib)
    with pytest.raises(ValueError):
        verify()
    properties.remove(duplicate)
    path.write_text(json.dumps(package))
    with pytest.raises(ValueError):
        verify()


@pytest.mark.parametrize(
    "change",
    [
        "lost_user",
        "same_users_hash",
        "not_consumed",
        "factor_resurrected",
        "not_paused",
        "fixture_used_for_canonical_kill",
        "same_directory",
        "float_file_id",
        "not_restored_directory",
    ],
)
def test_requires_accepted_live_authority_and_consumed_factor_to_survive_canonical_kill(
    tmp_path, verifier, change
):
    package, path, value = artifacts(tmp_path, verifier)
    accepted, phase = value["accepted_write"], value["interruption_recovery"]
    if change == "lost_user":
        phase["after_state"]["users_hash"] = value["before_state"]["users_hash"]
        phase["after_state"]["user_count"] = value["before_state"]["user_count"]
    elif change == "same_users_hash":
        accepted["users_hash_accepted"] = accepted["users_hash_before"]
    elif change == "not_consumed":
        accepted["mfa_factor_consumed_while_pending"] = False
    elif change == "factor_resurrected":
        phase["consumed_mfa_factor_still_rejected"] = False
    elif change == "not_paused":
        phase["setup_paused_before_commit"] = False
    elif change == "fixture_used_for_canonical_kill":
        phase["upgrade_setup_sha256"] = package["fixture_setup_sha256"]
    elif change == "same_directory":
        phase["replacement_directory_file_id"] = phase["prior_directory_file_id"]
    elif change == "float_file_id":
        phase["replacement_directory_file_id"] = float(phase["replacement_directory_file_id"])
    else:
        phase["restored_directory_file_id"] = phase["replacement_directory_file_id"]
    with pytest.raises(ValueError):
        validate(verifier, package, path, value)


@pytest.fixture
def native_helpers(monkeypatch):
    path = Path(__file__).parents[1] / "integration/test_windows_update_rollback.py"
    spec = importlib.util.spec_from_file_location("rollback_native_journal_unit_helper", path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    monkeypatch.setattr(helper, "_shared_bytes", lambda path, maximum: path.read_bytes())
    return helper


@pytest.mark.parametrize("change", [None, "checksum", "early_phase", "guard", "missing_snapshot"])
def test_native_observer_requires_checksummed_replacing_phase_before_fault(
    tmp_path, verifier, native_helpers, change
):
    package = metadata(verifier)
    payload = {
        "schema_version": 1,
        "profile_format": 1,
        "prior": True,
        "site_snapshot": True,
        "phase": "replacing",
        "guard_sha256": package["fixture_launcher_sha256"],
        "setup_pid": "100",
        "setup_created": "133000000000000007",
    }
    if change == "early_phase":
        payload.update(phase="intent", site_snapshot=False)
    elif change == "guard":
        payload["guard_sha256"] = "0" * 64
    elif change == "missing_snapshot":
        payload["site_snapshot"] = False
    raw = json.dumps(payload, sort_keys=True)
    envelope = {
        "schema_version": 1,
        "payload_json": raw,
        "sha256": native_helpers.hashlib.sha256(raw.encode()).hexdigest()
        if change != "checksum"
        else "0" * 64,
    }
    (tmp_path / "pending.json").write_text(json.dumps(envelope))
    if change in {"checksum", "guard", "missing_snapshot"}:
        with pytest.raises(AssertionError):
            native_helpers._journal(tmp_path, package)
    elif change == "early_phase":
        assert native_helpers._journal(tmp_path, package) is None
    else:
        assert native_helpers._journal(tmp_path, package) == payload


def service_bytecode(helper):
    return {
        "compiler": "CPython 3.12.10",
        "cache_tag": "cpython-312",
        "invalidation": "checked-hash",
        "optimization": 0,
        "path": helper.SERVICE_BYTECODE,
        "source_filename": "k5vision/service_setup.py",
        "sha256_before": "3" * 64,
        "sha256_after": "4" * 64,
    }


def with_service_bytecode(package, helper):
    package["service_bytecode"] = service_bytecode(helper)
    package["changed_payload_members"] = sorted(
        package["changed_payload_members"] + [helper.SERVICE_BYTECODE]
    )
    return package


def test_exact_checked_hash_cache_metadata_keeps_complete_recovery_admission(tmp_path, verifier):
    package, path, value = artifacts(tmp_path, verifier)
    with_service_bytecode(package, verifier)
    path.write_text(json.dumps(package, sort_keys=True) + "\n")
    value["fixture_metadata_sha256"] = verifier.digest(path)
    assert validate(verifier, package, path, value) == value


BYTECODE_INVALID = [
    ("compiler", "CPython 3.12.14"),
    ("cache_tag", "cpython-313"),
    ("invalidation", "timestamp"),
    ("invalidation", "unchecked-hash"),
    ("optimization", 1),
    ("optimization", False),
    ("optimization", 0.0),
    ("path", "runtime/Lib/site-packages/k5vision/__pycache__/service_setup.cpython-312.opt-1.pyc"),
    ("path", "runtime/Lib/site-packages/k5vision/__pycache__/SERVICE_SETUP.cpython-312.pyc"),
    ("source_filename", "C:/private/service_setup.py"),
    ("sha256_before", "invalid"),
    ("sha256_after", "invalid"),
    ("sha256_after", "3" * 64),
]


@pytest.mark.parametrize(("key", "value"), BYTECODE_INVALID)
def test_fault_bytecode_metadata_rejects_other_compilers_paths_modes_or_hashes(
    verifier, key, value
):
    package = with_service_bytecode(metadata(verifier), verifier)
    package["service_bytecode"][key] = value
    with pytest.raises(ValueError):
        verifier.fixture_metadata(
            package, expected_head=HEAD, installer_sha256=SETUP, manifest_sha256=MANIFEST
        )


@pytest.mark.parametrize("change", ["missing", "extra", "null", "undeclared", "unlisted", "alias"])
def test_fault_bytecode_requires_exact_metadata_and_changed_member_set(verifier, change):
    package = with_service_bytecode(metadata(verifier), verifier)
    if change == "missing":
        del package["service_bytecode"]["sha256_before"]
    elif change == "extra":
        package["service_bytecode"]["extra"] = True
    elif change == "null":
        package["service_bytecode"] = None
    elif change == "undeclared":
        del package["service_bytecode"]
    elif change == "unlisted":
        package["changed_payload_members"].remove(verifier.SERVICE_BYTECODE)
    else:
        package["changed_payload_members"].append(verifier.SERVICE_BYTECODE + ".bak")
    with pytest.raises(ValueError):
        verifier.fixture_metadata(
            package, expected_head=HEAD, installer_sha256=SETUP, manifest_sha256=MANIFEST
        )
