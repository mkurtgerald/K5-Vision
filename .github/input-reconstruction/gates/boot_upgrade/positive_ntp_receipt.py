"""Strict additional admission for actual backend/OS NTP acceptance in a guest."""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import UTC, datetime


def require(value, message="Positive native NTP proof refused"):
    if not value:
        raise RuntimeError(message)


def verify(value, *, package, boot_id, vm_id, transfer_id):
    require(
        type(value) is dict
        and type(value.get("schema_version")) is int
        and value["schema_version"] == 1
    )
    require(value.get("scope") == "owned_hyperv_backend_os_ntp_acceptance")
    require(value.get("head_sha") == package["head_sha"])
    require(value.get("setup_sha256") == package["setup_sha256"])
    require(value.get("launcher_sha256") == package["launcher_sha256"])
    require(value.get("payload_manifest_sha256") == package["payload_manifest_sha256"])
    require(value.get("guest_boot_id") == boot_id and value.get("owned_vm_id") == vm_id)
    require(value.get("nonce") == transfer_id.replace("-", ""))
    require(value.get("ui_elevation_exercised") is False)
    require(value.get("absolute_accuracy_certified") is False)
    require(value.get("host_derived_synthetic_reference") is True)
    for key in (
        "passed",
        "actual_native_configure_completed",
        "actual_native_resync_completed",
        "private_source_verified",
        "last_successful_sync_fresh",
        "reference_measured",
        "guest_sources_restored",
        "guest_services_restored",
        "host_time_sources_restored",
        "host_time_services_restored",
        "host_utc_restored",
        "owned_socket_closed",
        "owned_server_thread_joined",
        "owned_host_process_exited",
        "owned_firewall_removed",
        "separate_kernel_peer",
    ):
        require(value.get(key) is True, "Positive native NTP requirement failed: " + key)
    require(
        type(value.get("native_client_source_port")) is int
        and value["native_client_source_port"] == 123
    )
    require(type(value.get("leap_indicator")) is int and value["leap_indicator"] == 0)
    require(type(value.get("stratum")) is int and 1 <= value["stratum"] <= 15)
    require(type(value.get("native_exchanges")) is int and 1 <= value["native_exchanges"] <= 128)
    require(value.get("upstream_unavailable") is False and value.get("resync_timeout") is False)
    require(value.get("authenticated") is False)
    require(type(value.get("resync_attempts")) is int and 1 <= value["resync_attempts"] <= 2)
    for key in ("offset_seconds", "uncertainty_seconds", "duration_seconds"):
        number = value.get(key)
        require(type(number) in (int, float) and math.isfinite(number))
    require(0 <= value["uncertainty_seconds"] <= 1)
    require(abs(value["offset_seconds"]) + value["uncertainty_seconds"] <= 1)
    require(0 < value["duration_seconds"] <= 180)
    stamps = []
    for key in ("first_resync_requested_utc", "last_successful_sync_utc", "completed_utc"):
        raw = value.get(key)
        require(
            type(raw) is str
            and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00", raw)
        )
        try:
            stamp = datetime.fromisoformat(raw)
        except ValueError:
            raise RuntimeError("Positive native NTP timestamp refused") from None
        require(stamp.tzinfo == UTC)
        stamps.append(stamp)
    require(stamps[0] < stamps[1] <= stamps[2])
    require(0 < (stamps[2] - stamps[0]).total_seconds() <= 150)
    try:
        peer = ipaddress.IPv4Address(value.get("peer"))
        guest = ipaddress.IPv4Address(value.get("native_guest_address"))
    except (ValueError, TypeError):
        raise RuntimeError("Positive native NTP peer refused") from None
    require(peer.packed[:2] == bytes((172, 29)) and peer.packed[-1] == 1 and guest == peer + 1)
    require(value.get("reference_host_address") == str(peer))
    return {
        "positive_native_ntp_accepted": True,
        "ui_elevation_exercised": False,
        "absolute_accuracy_certified": False,
    }
