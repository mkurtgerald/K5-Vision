"""Offline time policy permits explicit local references without public DNS/UDP."""

from __future__ import annotations

import pytest
from test_operator_time_admin import private_profile as private_profile  # noqa: F401

from k5vision import operator_time_admin as admin
from k5vision import operator_time_probe as probe


@pytest.mark.parametrize(
    "server, expected",
    [
        ("10.0.0.1", "10.0.0.1"),
        ("100.64.0.1", "100.64.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("169.254.1.1", "169.254.1.1"),
        ("172.16.0.1", "172.16.0.1"),
        ("172.31.255.254", "172.31.255.254"),
        ("192.168.1.1", "192.168.1.1"),
        ("::1", "::1"),
        ("FD12:0000::0001", "fd12::1"),
        ("fe80::1", "fe80::1"),
        ("::ffff:192.168.1.1", "192.168.1.1"),
    ],
)
def test_explicit_local_reference_is_normalized_without_dns(monkeypatch, server, expected):
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *a, **k: pytest.fail("DNS queried"))
    assert probe.local_reference_server(server) == expected


@pytest.mark.parametrize(
    "server",
    [
        "8.8.8.8",
        "100.63.255.254",
        "100.128.0.1",
        "172.15.0.1",
        "172.32.0.1",
        "192.0.2.1",
        "0.0.0.0",
        "224.0.0.1",
        "::",
        "2001:db8::1",
        "ff02::1",
        "::ffff:8.8.8.8",
        "fe80::1%4",
        "time.windows.com",
        "ntp.lan",
        "localhost",
    ],
)
def test_disallowed_reference_never_reaches_dns_socket_or_child(monkeypatch, server):
    def forbidden(*args, **kwargs):
        pytest.fail("A refused time reference reached network or child creation")

    monkeypatch.setattr(probe.socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(probe.socket, "socket", forbidden)
    monkeypatch.setattr(admin.subprocess, "Popen", forbidden)
    with pytest.raises(ValueError, match="local numeric"):
        probe.measure(server)
    assert admin.measure_reference(server) == admin.unavailable_reference()


def test_mapped_and_unmapped_duplicate_peers_are_refused():
    with pytest.raises(ValueError, match="Duplicate"):
        admin.local_time_servers(["192.168.1.1", "::ffff:192.168.1.1"])


@pytest.mark.parametrize("peer", ["time.windows.com", "8.8.8.8", "ntp.lan"])
def test_inherited_nonlocal_setting_is_visible_but_never_probed_or_resynchronized(tmp_path, peer):
    original = {"mode": "manual", "ntp_servers": [peer], "service_running": True}
    called = []
    value = admin.WindowsTimeAdministrator(
        tmp_path,
        read_configuration=lambda: original.copy(),
        measure=lambda server: pytest.fail("Public reference was probed"),
        invoke=lambda *args: called.append(args),
    )
    status = value.status()["host"]
    assert status["ntp_servers"] == [peer]
    assert status["reference_requirement"] == "local_reference_required"
    assert status["reference"]["sync_verified"] is False
    with pytest.raises(admin.TimeAdministrationError, match="^time_local_reference_required$"):
        value.operate("resync")
    assert called == [] and original["ntp_servers"] == [peer]


def test_domain_mode_does_not_probe_dormant_public_manual_peer(tmp_path):
    value = admin.WindowsTimeAdministrator(
        tmp_path,
        read_configuration=lambda: {"mode": "domain", "ntp_servers": ["time.windows.com"]},
        measure=lambda server: pytest.fail("Dormant manual peer was contacted"),
    )
    status = value.status()["host"]
    assert status["reference_requirement"] == "domain_reference_not_measured"
    assert status["reference"]["sync_verified"] is False


def test_explicit_public_configuration_is_refused_before_elevation_or_clock_write(tmp_path):
    called = []
    value = admin.WindowsTimeAdministrator(tmp_path, invoke=lambda *args: called.append(args))
    with pytest.raises(admin.TimeAdministrationError, match="^time_local_reference_required$"):
        value.operate("configure", ntp_servers=["8.8.8.8"])
    assert called == [] and list(tmp_path.iterdir()) == []


def test_numeric_probe_sets_numeric_host_resolver_flag(monkeypatch):
    from test_operator_time_admin import _ntp_wire

    _ntp_wire(monkeypatch)
    original = probe.socket.getaddrinfo
    calls = []

    def resolve(server, port, **options):
        calls.append((server, options["flags"]))
        return original(server, port, **options)

    monkeypatch.setattr(probe.socket, "getaddrinfo", resolve)
    assert probe.measure("127.0.0.1")["sync_verified"] is True
    assert calls == [("127.0.0.1", probe.socket.AI_NUMERICHOST)]


@pytest.mark.parametrize(
    "native_code, expected",
    [
        ("local_reference_required", "time_local_reference_required"),
        ("configuration_restore_failed", "time_configuration_restore_failed"),
        ("policy_managed", "time_policy_managed"),
    ],
)
def test_native_local_source_or_partial_restore_failure_remains_explicit(
    private_profile, native_code, expected
):
    import json

    from test_operator_time_admin import _native_administrator

    value, calls, _ = _native_administrator(private_profile)
    original = value._invoke

    def refused(executable, request, response):
        original(executable, request, response)
        result = json.loads(response.read_bytes())
        result.update(succeeded=False, code=native_code)
        response.write_text(json.dumps(result))

    value._invoke = refused
    with pytest.raises(admin.TimeAdministrationError, match="^" + expected + "$"):
        value.operate("resync")
    assert len(calls) == 1 and not list((private_profile / "time-admin").iterdir())


@pytest.mark.parametrize(
    "policy, expected",
    [
        ({}, ("NTP", "192.168.1.10,0x9", False)),
        ({"Type": "NT5DS"}, ("NT5DS", "192.168.1.10,0x9", True)),
        ({"NtpServer": "time.windows.com,0x9"}, ("NTP", "time.windows.com,0x9", True)),
        (
            {"Type": "NTP", "NtpServer": "10.0.0.10,0x9"},
            ("NTP", "10.0.0.10,0x9", True),
        ),
    ],
)
def test_windows_policy_overrides_each_source_value_without_any_write(policy, expected):
    from contextlib import contextmanager

    class Registry:
        HKEY_LOCAL_MACHINE = object()

        @staticmethod
        @contextmanager
        def OpenKey(machine, path):
            assert machine is Registry.HKEY_LOCAL_MACHINE
            if path == r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters":
                yield {"Type": "NTP", "NtpServer": "192.168.1.10,0x9"}
            else:
                assert path == r"SOFTWARE\Policies\Microsoft\W32Time\Parameters"
                if not policy:
                    raise FileNotFoundError
                yield policy

        @staticmethod
        def QueryValueEx(key, name):
            if name not in key:
                raise FileNotFoundError
            return key[name], 1

    assert admin._windows_time_sources(Registry) == expected


def test_windows_policy_managed_source_is_never_overwritten_by_configuration(tmp_path):
    original = {"mode": "manual", "ntp_servers": ["10.0.0.10"], "policy_managed": True}
    calls = []
    value = admin.WindowsTimeAdministrator(
        tmp_path,
        read_configuration=lambda: original.copy(),
        invoke=lambda *args: calls.append(args),
    )
    with pytest.raises(admin.TimeAdministrationError, match="^time_policy_managed$"):
        value.operate("configure", ntp_servers=["192.168.1.20"])
    assert calls == [] and original["ntp_servers"] == ["10.0.0.10"]
    assert list(tmp_path.iterdir()) == []
