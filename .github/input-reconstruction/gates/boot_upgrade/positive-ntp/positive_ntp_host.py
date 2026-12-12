"""Owned host-only SNTP fixture for the existing private Hyper-V network.

The reference is host-derived synthetic UTC. It can prove that Windows accepted
the native protocol and source, never independent or authenticated UTC accuracy.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from pathlib import Path

_GUARD_SHA = "5674175dca9a9e1de8b9870f3546097529a9fc44cc913fb902f471ddaef83d15"
_CLOCK_SHA = "a43fb41cc3ad80ea84040c22691d20703906f884d6b586b6ccd3c86110ea10a5"
_LIMIT = 150


def require(value, message="Owned positive NTP fixture refused"):
    if not value:
        raise RuntimeError(message)


def pair(host, guest):
    host, guest = ipaddress.IPv4Address(host), ipaddress.IPv4Address(guest)
    network = ipaddress.IPv4Network((host, 30), strict=False)
    require(
        host.packed[:2] == bytes((172, 29))
        and host.packed[-1] == 1
        and host == network.network_address + 1
        and guest == network.network_address + 2
    )
    return str(host), str(guest)


def stamp(value):
    seconds, fraction = divmod(value + 2_208_988_800, 1)
    return struct.pack("!II", int(seconds) % 2**32, int(fraction * 2**32))


def response(request, received, transmitted):
    require(
        type(request) is bytes
        and len(request) == 48
        and request[0] & 7 == 3
        and (request[0] >> 3) & 7 in {3, 4}
        and request[40:48] != bytes(8)
    )
    value = bytearray(48)
    value[0], value[1], value[2], value[3] = (((request[0] >> 3) & 7) << 3) | 4, 2, 6, 0xEC
    value[8:12] = struct.pack("!I", 66)  # one millisecond root dispersion
    value[12:16] = b"K5QA"
    value[16:24] = stamp(received)
    value[24:32] = request[40:48]
    value[32:40], value[40:48] = stamp(received), stamp(transmitted)
    return bytes(value)


class OwnedReference:
    def __init__(self, host, guest):
        self.host, self.guest = pair(host, guest)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        self.socket.bind((self.host, 123))
        self.socket.settimeout(0.2)
        self.stop = threading.Event()
        self.thread = None
        self.requests = self.responses = self.native_exchanges = 0
        self.invalid = 0
        self.failed = False

    def run(self):
        while not self.stop.is_set():
            try:
                raw, peer = self.socket.recvfrom(513)
                received = time.time()
            except TimeoutError:
                continue
            except OSError:
                if not self.stop.is_set():
                    self.failed = True
                return
            if peer[0] != self.guest or not 1 <= peer[1] <= 65535:
                self.invalid += 1
                continue
            try:
                packet = response(raw, received, time.time())
            except RuntimeError:
                self.invalid += 1
                continue
            self.requests += 1
            if self.requests > 128:
                self.failed = True
                return
            try:
                require(self.socket.sendto(packet, peer) == len(packet))
            except (OSError, RuntimeError):
                if not self.stop.is_set():
                    self.failed = True
                return
            self.responses += 1
            if peer[1] == 123:
                self.native_exchanges += 1

    def __enter__(self):
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.socket.close()
        self.thread.join(2)
        require(not self.thread.is_alive())
        return False

    def evidence(self):
        return {
            "host_address": self.host,
            "guest_address": self.guest,
            "host_derived_synthetic_reference": True,
            "authenticated": False,
            "independent_absolute_accuracy": False,
            "separate_kernel_peer": True,
            "native_client_source_port": 123,
            "requests": self.requests,
            "responses": self.responses,
            "native_exchanges": self.native_exchanges,
            "invalid_requests": self.invalid,
            "server_failed": self.failed,
            "socket_closed": self.socket.fileno() == -1,
            "thread_joined": self.thread is not None and not self.thread.is_alive(),
        }


def load_guard(path):
    path = path.resolve(strict=True)
    clock = path.with_name("windows_vm_clock.py")
    for candidate, checksum in ((path, _GUARD_SHA), (clock, _CLOCK_SHA)):
        require(candidate.is_file() and not candidate.is_symlink())
        require(hashlib.sha256(candidate.read_bytes()).hexdigest() == checksum)
    spec = importlib.util.spec_from_file_location("k5_owned_positive_host_guard", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.WindowsTimeConfigurationGuard


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--guest", required=True)
    parser.add_argument("--guard", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    require(
        os.name == "nt"
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == "mkurtgerald/K5-Vision"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("K5_VM_CLOCK_ACCEPTANCE") == "1"
        and os.environ.get("K5_NATIVE_TIME_ACCEPTANCE") == "1"
    )
    pair(args.host, args.guest)
    require(args.profile.is_dir() and not args.profile.is_symlink())
    require(not args.receipt.exists() and not args.receipt.is_symlink())
    guard = load_guard(args.guard)(
        args.profile, args.profile / "host-time-restoration.json", seconds=180
    )
    commands = queue.Queue(maxsize=1)

    def read():
        raw = sys.stdin.buffer.read(5)
        commands.put(raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw)

    server = None
    with guard:
        with OwnedReference(args.host, args.guest) as server:
            print(json.dumps({"server_ready": True}), flush=True)
            threading.Thread(target=read, daemon=True).start()
            try:
                command = commands.get(timeout=_LIMIT)
            except queue.Empty:
                raise RuntimeError("Owned positive NTP control deadline") from None
            require(command == b"x", "Owned positive NTP completion refused")
    receipt = {"schema_version": 1, "server": server.evidence(), "restoration": guard.result}
    require(not receipt["server"]["server_failed"])
    require(
        all(
            guard.result.get(k) is True
            for k in ("clock_restored", "services_restored", "time_configuration_restored")
        )
    )
    encoded = json.dumps(receipt, sort_keys=True).encode()
    require(len(encoded) <= 16384)
    with args.receipt.open("xb") as stream:
        stream.write(encoded)
    print(json.dumps({"host_fixture_cleaned": True}), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(
            json.dumps({"host_fixture_failed": True, "failure_kind": type(error).__name__}),
            flush=True,
        )
        raise SystemExit(1) from None
