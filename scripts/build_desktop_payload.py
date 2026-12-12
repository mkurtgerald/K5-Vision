"""Build the offline, operator-only Windows desktop payload from pinned donors.

This is a development/CI tool, never an end-user installation step. It retains
upstream runtime notices, admits only the exact binary wheels in donors.json,
and emits the manifest identity compiled into the graphical supervisor.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from email.parser import Parser
from importlib import import_module, metadata
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
DONORS = ROOT / "windows" / "desktop" / "donors.json"
ONVIF_NOTICE = "third_party/licenses/go2rtc-MIT.txt"
ONVIF_NOTICE_SHA256 = "b0dcf4855af5a72b4dfbd9117c207b330f4cc35658576a0b5351d6e2becac546"
ONVIF_MODULE_PATH = "runtime/Lib/site-packages/k5vision/operator_onvif.py"
ONVIF_NOTICE_PATH = "licenses/go2rtc-MIT.txt"
PERSON_MANIFEST = ROOT / "src/k5vision/data/operator-person-model-manifest.json"
PERSON_MANIFEST_SHA256 = "b15ac68ec04b1fa9b1c95b320e2694469b8e764049fac544d6986a940f1fd794"
PERSON_MODEL_ROOT = "runtime/Lib/site-packages/k5vision/data/person-models"
_BUILD_PHASE = "initialization"
_DEPENDENCY_ROOT: Path | None = None
OPERATOR_WEB_ASSETS = (
    "index.html",
    "app.css",
    "app.js",
    "wall.css",
    "wall.js",
    "timeline.css",
    "timeline.js",
    "admin.css",
    "admin.js",
    "analytics.css",
    "analytics.js",
    "settings.css",
    "settings.js",
    "recording-settings.css",
    "recording-settings.js",
)
_BUILD_PHASES = frozenset(
    {
        "initialization",
        "embedded_runtime",
        "dependency_download",
        "dependency_admission",
        "dependency_install",
        "product_wheel_build",
        "product_wheel_install",
        "runtime_development_prune",
        "operator_web_assets",
        "cpp_runtime",
        "person_model_manifest",
        "person_model_xml",
        "person_model_weights",
        "native_workers",
        "recorder_service",
        "required_notices",
        "decoder_binary",
        "decoder_source_ffmpeg",
        "decoder_source_build",
        "decoder_source_wrapper",
        "decoder_source_libvpx",
        "decoder_source_openh264",
        "decoder_source_libaom",
        "onvif_notice",
        "identity_crypto_material",
        "dependency_inventory",
        "sealed_bytecode",
        "embedded_runtime_execution",
        "payload_manifest",
    }
)
_SOURCE_PHASES = {
    "FFmpeg/FFmpeg": "decoder_source_ffmpeg",
    "opencv/opencv_3rdparty": "decoder_source_build",
    "opencv/opencv": "decoder_source_wrapper",
    "webmproject/libvpx": "decoder_source_libvpx",
    "cisco/openh264": "decoder_source_openh264",
    "aomedia/aom": "decoder_source_libaom",
}


NATIVE_DECODER_CHILD_SMOKE = (
    "from pathlib import Path\n"
    "from k5vision.operator_events import _RecordedNativeWorker\n"
    "from k5vision.operator_analytics_person import load_installed_person_configuration\n"
    "person = load_installed_person_configuration({})\n"
    "assert person is not None\n"
    "worker = _RecordedNativeWorker(person)\n"
    "try:\n"
    "    assert worker.request(None) is None\n"
    "    assert worker._person_ready\n"
    "    assert worker.request(Path.cwd() / '__k5_missing_native_probe__.mp4') is None\n"
    "finally:\n"
    "    worker.close()\n"
    "print('embedded smoke: native_detector_child', flush=True)\n"
)

IDENTITY_CRYPTO_SMOKE = (
    "import jwt,cffi,cryptography,base64; "
    "from cryptography.hazmat.primitives.asymmetric import rsa; "
    "from cryptography.hazmat.backends.openssl.backend import backend; "
    "assert jwt.__version__=='2.15.1' and cryptography.__version__=='50.0.2'; "
    "assert cffi.__version__=='2.1.1'; "
    "assert backend.openssl_version_text().startswith('OpenSSL 4.0.3 '); "
    "key=rsa.generate_private_key(public_exponent=65537,key_size=2048); "
    "signed=jwt.encode({'sub':'embedded-smoke','aud':'k5-native'},key,algorithm='RS256'); "
    "jwk=jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()); "
    "public=jwt.algorithms.RSAAlgorithm.from_jwk(jwk); "
    "assert jwt.decode(signed,public,algorithms=['RS256'],audience='k5-native')"
    "['sub']=='embedded-smoke'; "
    "from k5vision.operator_identity_security import totp; "
    "assert totp(base64.b32decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),1)=='287082'; "
)


def phase(value: str) -> None:
    """Emit only a fixed, source-free build phase; never supplied paths/URLs."""
    global _BUILD_PHASE
    if value not in _BUILD_PHASES:
        raise ValueError("Unknown payload phase")
    _BUILD_PHASE = value
    print(json.dumps({"desktop_payload_stage": value}), flush=True)


def onvif_source_adaptation(payload: Path) -> dict[str, object]:
    """Require the installed connector and unchanged upstream permission notice.

    Git may check out a text license with LF or CRLF on Windows. Admit only
    those exact complete representations of the pinned upstream text; retain
    the actual installed bytes and hash in the sealed payload inventory.
    """
    module, notice = payload / ONVIF_MODULE_PATH, payload / ONVIF_NOTICE_PATH
    for path in (module, notice):
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError("Required ONVIF package material missing")
    raw_notice = notice.read_bytes()
    canonical = raw_notice.replace(b"\r\n", b"\n")
    if hashlib.sha256(canonical).hexdigest() != ONVIF_NOTICE_SHA256 or raw_notice not in (
        canonical,
        canonical.replace(b"\n", b"\r\n"),
    ):
        raise ValueError("ONVIF upstream notice identity mismatch")
    return {
        "component": "go2rtc ONVIF selected-source adaptation",
        "version": "v1.9.14",
        "source": "https://github.com/AlexxIT/go2rtc",
        "source_commit": "b5948cfb25404cc5cb37b166ecaa2dca20b11d4b",
        "license": "MIT",
        "integration": "Python stdlib camera-onboarding connector; no Go runtime",
        "module": ONVIF_MODULE_PATH,
        "retained_notice": {"path": ONVIF_NOTICE_PATH, "sha256": digest(notice)},
    }


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def admit_operator_web_assets(site_packages: Path) -> list[dict[str, object]]:
    """Require the actual built wheel to retain every served operator asset.

    Source and installed bytes stay exact; newline adaptation is not part of
    native payload admission. The final payload manifest seals these files too.
    """
    source = ROOT / "src/k5vision/operator_web"
    installed = site_packages / "k5vision/operator_web"
    expected = set(OPERATOR_WEB_ASSETS)
    if {
        item.name for item in source.iterdir() if item.suffix in {".js", ".css", ".html"}
    } != expected:
        raise ValueError("Operator asset source inventory differs")
    result = []
    for name in OPERATOR_WEB_ASSETS:
        original, bundled = source / name, installed / name
        if any(path.is_symlink() or not path.is_file() for path in (original, bundled)):
            raise ValueError("Required operator asset is not bundled")
        if not 0 < original.stat().st_size <= 2 * 1024**2:
            raise ValueError("Operator source asset is empty or oversized")
        expected_bytes = original.read_bytes()
        if bundled.stat().st_size != len(expected_bytes) or bundled.read_bytes() != expected_bytes:
            raise ValueError("Bundled operator asset bytes differ")
        result.append(
            {
                "path": "k5vision/operator_web/" + name,
                "bytes": len(expected_bytes),
                "sha256": hashlib.sha256(expected_bytes).hexdigest(),
            }
        )
    return result


def admit(path: Path, identity: dict[str, object]) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Donor file is not an ordinary file")
    if path.stat().st_size != identity["bytes"] or digest(path) != identity["sha256"]:
        raise ValueError("Donor content identity mismatch")


def dependency_root() -> Path:
    """Use an explicit local input store; absence never authorizes a download."""
    value = _DEPENDENCY_ROOT or os.environ.get("K5_OFFLINE_DEPENDENCY_ROOT")
    if value is None:
        raise ValueError("Offline dependency store required")
    root = Path(value)
    if not root.is_dir():
        raise ValueError("Offline dependency store is unavailable")
    return root


def dependency_file(identity: dict[str, object], algorithm: str = "sha256") -> Path:
    """Admit exact bytes from the content-addressed store without opening URLs."""
    if algorithm not in {"sha256", "sha384"}:
        raise ValueError("Offline dependency digest algorithm invalid")
    expected, checksum = identity.get("bytes"), identity.get(algorithm)
    length = 64 if algorithm == "sha256" else 96
    if (
        type(expected) is not int
        or expected <= 0
        or not isinstance(checksum, str)
        or re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", checksum) is None
    ):
        raise ValueError("Offline dependency identity invalid")
    path = dependency_root() / algorithm / checksum
    if path.is_symlink() or not path.is_file():
        raise ValueError("Offline dependency file missing or not ordinary")
    if path.stat().st_size != expected:
        raise ValueError("Donor content identity mismatch")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, algorithm).hexdigest()
    if path.stat().st_size != expected or actual != checksum:
        raise ValueError("Donor content identity mismatch")
    return path


def copy_dependency(
    identity: dict[str, object], destination: Path, algorithm: str = "sha256"
) -> None:
    source = dependency_file(identity, algorithm)
    with source.open("rb") as existing, destination.open("xb") as target:
        copied = 0
        while block := existing.read(min(1024 * 1024, identity["bytes"] + 1 - copied)):
            copied += len(block)
            if copied > identity["bytes"]:
                raise ValueError("Donor content identity mismatch")
            target.write(block)
    with destination.open("rb") as stream:
        actual = hashlib.file_digest(stream, algorithm).hexdigest()
    if destination.stat().st_size != identity["bytes"] or actual != identity[algorithm]:
        raise ValueError("Donor content identity mismatch")


def download(identity: dict[str, object], destination: Path) -> None:
    """Compatibility name for verified local copying; this function never downloads."""
    copy_dependency(identity, destination)


def provision_recorder_service(payload: Path, identity: dict[str, object]) -> dict[str, object]:
    """Bundle the exact WinSW SCM wrapper and its unchanged MIT notice.

    The wrapper is never downloaded by an installed recorder. The build seal
    covers its bytes, immutable service XML and complete original license.
    """
    phase("recorder_service")
    executable = payload / "K5VisionRecorder.exe"
    download(identity, executable)
    notice = ROOT / str(identity["license_path"])
    if notice.is_symlink() or not notice.is_file() or digest(notice) != identity["license_sha256"]:
        raise ValueError("Recorder service donor license identity mismatch")
    destination = payload / "licenses" / "WinSW-MIT.txt"
    destination.parent.mkdir(exist_ok=True)
    shutil.copyfile(notice, destination)
    configuration = ROOT / "windows" / "desktop" / "K5VisionRecorder.xml"
    if configuration.is_symlink() or not configuration.is_file():
        raise ValueError("Recorder service configuration missing")
    shutil.copyfile(configuration, payload / "K5VisionRecorder.xml")
    return {
        **identity,
        "executable": "K5VisionRecorder.exe",
        "configuration": "K5VisionRecorder.xml",
        "configuration_sha256": digest(payload / "K5VisionRecorder.xml"),
        "retained_notice": "licenses/WinSW-MIT.txt",
        "runtime_downloads": False,
        "service_name": "K5VisionRecorder",
        "service_account": "NT SERVICE\\K5VisionRecorder",
        "automatic_start": True,
    }


def acquire_worker_archive(identity: dict[str, object], archive: Path, name: str) -> None:
    """Reuse the same hash-admitted CI donor without an unnecessary second download.

    The independent official archive remains mandatory for upstream license
    admission. A supplied cache with mismatched bytes fails closed; there is
    no fallback to a different binary, version or unverified source.
    """
    if name not in {"mediamtx", "caddy"}:
        raise ValueError("Worker cache component is not admitted")
    tool_root = os.environ.get("K5_DONOR_TOOL_ROOT")
    if tool_root:
        source = Path(tool_root) / f"{name}.zip"
        admit(source, identity)
        with source.open("rb") as existing, archive.open("xb") as target:
            shutil.copyfileobj(existing, target, length=1024 * 1024)
        admit(archive, identity)
    else:
        download(identity, archive)


def extract_python(archive: Path, runtime: Path) -> None:
    # The admitted official embeddable distribution contains only flat files.
    with ZipFile(archive) as zipped:
        for entry in zipped.infolist():
            if (
                not entry.filename
                or PurePosixPath(entry.filename).name != entry.filename
                or entry.is_dir()
                or entry.file_size > 25 * 1024 * 1024
                or entry.external_attr >> 16 & 0o170000 == 0o120000
            ):
                raise ValueError("Unexpected embedded Python archive layout")
        zipped.extractall(runtime)
    (runtime / "python312._pth").write_bytes(
        b"python312.zip\r\n.\r\nLib/site-packages\r\nimport site\r\n"
    )


def run(arguments: list[str]) -> None:
    options = {}
    if arguments[1:3] == ["-m", "pip"]:
        if "--no-index" not in arguments or "--no-deps" not in arguments:
            raise ValueError("Offline pip invocation requires no-index and no-deps")
        if arguments[3:4] == ["wheel"] and "--no-build-isolation" not in arguments:
            raise ValueError("Offline wheel build requires the local backend")
        environment = {
            key: value for key, value in os.environ.items() if not key.upper().startswith("PIP_")
        }
        # PIP_FIND_LINKS and global/user configuration can otherwise introduce
        # remote locations even with --no-index. Disable all pip configuration
        # and version checks in this child, without changing the caller's state.
        environment.update(
            {
                "PIP_CONFIG_FILE": os.devnull,
                "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                "PIP_NO_INDEX": "1",
            }
        )
        options["env"] = environment
    completed = subprocess.run(arguments, cwd=ROOT, check=False, **options)
    if completed.returncode:
        # Only the fixed build phase and integer native exit status are safe
        # to expose. Never emit command arguments, paths or donor URLs.
        print(
            json.dumps(
                {"desktop_payload_child_stage": _BUILD_PHASE, "exit_code": completed.returncode}
            ),
            file=sys.stderr,
            flush=True,
        )
        raise RuntimeError("Desktop payload subprocess failed") from None


def provision_identity_crypto_material(payload: Path, pin: dict) -> dict:
    """Retain complete reviewed native notices and upstream source material."""
    phase("identity_crypto_material")
    binaries = []
    for binary in pin["native_modules"]:
        admit(payload / binary["path"], binary)
        binaries.append(dict(binary))
    notices = []
    for notice in pin["notices"]:
        source = ROOT / notice["source_path"]
        raw = source.read_bytes()
        canonical = raw.replace(b"\r\n", b"\n")
        if (
            len(canonical) != notice["bytes"]
            or hashlib.sha256(canonical).hexdigest() != notice["sha256"]
            or raw not in (canonical, canonical.replace(b"\n", b"\r\n"))
        ):
            raise ValueError("Identity native notice identity mismatch")
        destination = payload / notice["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        notices.append({**notice, "bytes": len(raw), "sha256": digest(destination)})
    sources = []
    for source in pin["sources"]:
        filename = source["filename"]
        if (
            PurePosixPath(filename).name != filename
            or "\\" in filename
            or ":" in filename
            or not filename.endswith(".tar.gz")
        ):
            raise ValueError("Identity source filename refused")
        source_root = payload / "licenses" / "sources"
        source_root.mkdir(parents=True, exist_ok=True)
        if source.get("retain_text_sources"):
            downloaded = payload.parent / ("identity-upstream-" + filename)
            download(source, downloaded)
            destination = source_root / filename.replace(".tar.gz", "-sources.tar.gz")
            retained = retain_text_sources(downloaded, destination)
            inventory = retained["file_inventory"]
            inventory["path"] = (source_root / inventory["path"]).relative_to(payload).as_posix()
            sources.append(
                {
                    **source,
                    "upstream_archive_bytes": source["bytes"],
                    "upstream_archive_sha256": source["sha256"],
                    **retained,
                    "path": destination.relative_to(payload).as_posix(),
                }
            )
        else:
            destination = source_root / filename
            download(source, destination)
            sources.append({**source, "path": destination.relative_to(payload).as_posix()})
    return {**pin, "native_modules": binaries, "notices": notices, "sources": sources}


def inventory_wheels(wheels: Path, pins: list[dict[str, object]]) -> list[dict[str, object]]:
    expected = {str(pin["filename"]): pin for pin in pins}
    actual = {path.name: path for path in wheels.iterdir()}
    if set(actual) != set(expected):
        raise ValueError("Unexpected dependency wheel inventory")
    inventory: list[dict[str, object]] = []
    for filename, pin in sorted(expected.items()):
        wheel = actual[filename]
        admit(wheel, pin)
        with ZipFile(wheel) as zipped:
            metadata_names = [
                name for name in zipped.namelist() if name.endswith(".dist-info/METADATA")
            ]
            if len(metadata_names) != 1:
                raise ValueError("Dependency metadata missing")
            metadata = Parser().parsestr(zipped.read(metadata_names[0]).decode("utf-8"))
            if metadata["Name"] != pin["name"] or metadata["Version"] != pin["version"]:
                raise ValueError("Dependency metadata identity mismatch")
            license_names = [
                name
                for name in zipped.namelist()
                if any(marker in name.lower() for marker in ("license", "copying", "notice"))
                and not name.endswith("/")
            ]
            if not license_names:
                raise ValueError("Dependency wheel has no retained license")
            inventory.append(
                {
                    **pin,
                    "source": metadata.get_all("Project-URL", []),
                    "retained_notices": [
                        {
                            "path": "runtime/Lib/site-packages/" + name,
                            "sha256": hashlib.sha256(zipped.read(name)).hexdigest(),
                        }
                        for name in sorted(license_names)
                    ],
                }
            )
    return inventory


def worker_archive_identity(name: str) -> dict[str, object]:
    """Read the pinned worker archive identity without requiring acquired bytes."""
    if name not in {"mediamtx", "caddy"}:
        raise ValueError("Worker platform identity invalid")
    manifest = json.loads(
        (ROOT / "src/k5vision/data" / f"{name}-donor-manifest.json").read_text(encoding="utf-8")
    )
    artifacts = [item for item in manifest["artifacts"] if item["platform"] == "windows_amd64"]
    if len(artifacts) != 1:
        raise ValueError("Worker platform identity invalid")
    artifact = artifacts[0]
    archive_bytes = artifact.get("archive_bytes")
    if archive_bytes is None:
        if name == "mediamtx" and manifest["version"] == "v1.21.2-k5-monotonic1":
            raise ValueError("Derivative worker archive size pin missing")
        archive_bytes = {"mediamtx": 28583662, "caddy": 18479498}[name]
    if type(archive_bytes) is not int or not 0 < archive_bytes <= 1_073_741_824:
        raise ValueError("Worker archive size pin invalid")
    return {
        "component": manifest["component"],
        "version": manifest["version"],
        "url": artifact["url"],
        "sha256": artifact["sha256"],
        "bytes": archive_bytes,
        "executable": artifact["executable"],
        "executable_sha256": artifact["executable_sha256"],
        "executable_bytes": artifact["executable_bytes"],
        "license_sha256": manifest["license_sha256"],
        "retained_files": artifact.get("retained_files", []),
    }


def worker_download(source: Path, name: str) -> dict[str, object]:
    identity = worker_archive_identity(name)
    admit(source, {"bytes": identity["executable_bytes"], "sha256": identity["executable_sha256"]})
    return identity


def bundle_worker(payload: Path, source: Path, name: str) -> dict[str, object]:
    """Seal exact admitted worker bytes and their original notices at build time.

    Network access belongs solely to CI; installed users never fetch workers.
    Both the supplied CI executable and the independently admitted archive must
    match the existing fixed executable identity before packaging.
    """
    identity = worker_download(source, name)
    executable = name + ".exe"
    if identity["executable"] != executable or identity["component"] not in {"MediaMTX", "Caddy"}:
        raise ValueError("Worker platform identity invalid")
    pin = {"bytes": identity["executable_bytes"], "sha256": identity["executable_sha256"]}
    admit(source, pin)
    archive = payload.parent / ("worker-" + name + "-official.zip")
    acquire_worker_archive(identity, archive, name)
    root = payload / "workers"
    root.mkdir(exist_ok=True)

    with ZipFile(archive) as zipped:

        def copy_member(member: str, destination: Path, maximum: int, sha: str) -> dict:
            matches = [entry for entry in zipped.infolist() if entry.filename == member]
            if len(matches) != 1:
                raise ValueError("Worker archive member is missing or ambiguous")
            info = matches[0]
            if (
                info.is_dir()
                or info.file_size <= 0
                or info.file_size > maximum
                or info.external_attr >> 16 & 0o170000 == 0o120000
            ):
                raise ValueError("Worker archive member layout refused")
            copied = 0
            identity_hash = hashlib.sha256()
            with zipped.open(info) as stream, destination.open("xb") as output:
                while chunk := stream.read(min(1024 * 1024, maximum + 1 - copied)):
                    copied += len(chunk)
                    if copied > maximum or copied > info.file_size:
                        raise ValueError("Worker archive member size exceeded")
                    output.write(chunk)
                    identity_hash.update(chunk)
            if copied != info.file_size or identity_hash.hexdigest() != sha:
                raise ValueError("Worker archive member identity mismatch")
            return {"bytes": copied, "sha256": sha}

        binary = root / executable
        details = copy_member(
            executable, binary, int(identity["executable_bytes"]), identity["executable_sha256"]
        )
        if details["bytes"] != identity["executable_bytes"]:
            raise ValueError("Worker executable size mismatch")
        license_path = root / (name + "-LICENSE")
        license_entries = [entry for entry in zipped.infolist() if entry.filename == "LICENSE"]
        if len(license_entries) != 1:
            raise ValueError("Worker upstream license missing")
        license_info = copy_member("LICENSE", license_path, 65536, identity["license_sha256"])
        retained = []
        seen = set()
        retained_files = identity.get("retained_files", [])
        if not isinstance(retained_files, list) or len(retained_files) > 512:
            raise ValueError("Worker retained notice inventory invalid")
        for entry in retained_files:
            member = entry.get("path")
            relative = PurePosixPath(member) if isinstance(member, str) else None
            if (
                relative is None
                or relative.is_absolute()
                or ".." in relative.parts
                or "\\" in member
                or ":" in member
                or relative.as_posix() != member
                or member in seen
                or not (
                    member.startswith(("licenses/", "provenance/"))
                    or member == "notice-inventory.json"
                )
                or type(entry.get("bytes")) is not int
                or not 0 < entry["bytes"] <= 2_000_000
                or not isinstance(entry.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            ):
                raise ValueError("Worker retained notice identity invalid")
            seen.add(member)
            destination = payload / "licenses" / name / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            info = copy_member(member, destination, entry["bytes"], entry["sha256"])
            if info["bytes"] != entry["bytes"]:
                raise ValueError("Worker retained notice size mismatch")
            retained.append({"path": destination.relative_to(payload).as_posix(), **info})
        if identity["version"] == "v1.21.2-k5-monotonic1" and not retained:
            raise ValueError("Derivative worker retained notices missing")
    admit(binary, pin)
    return {
        **identity,
        "payload_executable": binary.relative_to(payload).as_posix(),
        "payload_license": license_path.relative_to(payload).as_posix(),
        "payload_license_bytes": license_info["bytes"],
        "payload_retained_files": retained,
    }


def person_model_manifest() -> tuple[bytes, dict]:
    """Admit the checked-in model manifest independently of input-store contents."""
    raw = PERSON_MANIFEST.read_bytes()
    canonical = raw.replace(b"\r\n", b"\n")
    if hashlib.sha256(canonical).hexdigest() != PERSON_MANIFEST_SHA256 or raw not in (
        canonical,
        canonical.replace(b"\n", b"\r\n"),
    ):
        raise ValueError("Person model manifest identity mismatch")
    manifest = json.loads(raw)
    if len(manifest["artifacts"]) != 2:
        raise ValueError("Person model inventory mismatch")
    return raw, manifest


def provision_person_model(payload: Path) -> dict[str, object]:
    """Ship only locally supplied, reviewed model bytes; never fetch a model."""
    phase("person_model_manifest")
    raw, manifest = person_model_manifest()
    root = payload / PERSON_MODEL_ROOT
    entries = []
    for artifact in manifest["artifacts"]:
        relative = PurePosixPath(artifact["relative_path"])
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or relative.parts[:2] != ("person-detection-retail-0013", "FP16")
            or relative.suffix not in {".xml", ".bin"}
            or not str(artifact["source_url"]).startswith(
                "https://storage.openvinotoolkit.org/repositories/open_model_zoo/"
            )
        ):
            raise ValueError("Person model artifact path refused")
        phase("person_model_xml" if relative.suffix == ".xml" else "person_model_weights")
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        expected = artifact["bytes"]
        if type(expected) is not int or not 0 < expected < 4 * 1024**2:
            raise ValueError("Person model artifact size refused")
        try:
            copy_dependency(artifact, destination, "sha384")
        except ValueError:
            raise ValueError("Person model artifact identity mismatch") from None
        copied = destination.stat().st_size
        with destination.open("rb") as stream:
            identity = hashlib.file_digest(stream, "sha384").hexdigest()
        if copied != expected or identity != artifact["sha384"]:
            raise ValueError("Person model artifact identity mismatch")
        entries.append(
            {
                "path": destination.relative_to(payload).as_posix(),
                "bytes": copied,
                "sha384": identity,
                "sha256": digest(destination),
                "source_url": artifact["source_url"],
            }
        )
    return {
        "model": manifest["model"],
        "source_repository": manifest["source_repository"],
        "source_revision": manifest["source_revision"],
        "license": manifest["license_id"],
        "copyright": manifest["copyright"],
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "artifact_root": PERSON_MODEL_ROOT,
        "artifacts": entries,
    }


def provision_cpp_runtime(payload: Path, pin: dict) -> dict:
    """Make the admitted NumPy-supplied C++ runtime available to OpenVINO.

    NumPy's repair tool renames this DLL for its own package. OpenVINO imports
    the original Microsoft name, which need not be installed on a clean PC.
    Preserve the exact admitted bytes under that original app-local name.
    """
    phase("cpp_runtime")
    source, destination = payload / pin["source_path"], payload / pin["path"]
    admit(source, pin)
    if destination.exists() or destination.is_symlink():
        raise ValueError("C++ runtime destination already exists")
    shutil.copyfile(source, destination)
    admit(destination, pin)
    return pin


def retain_text_sources(archive: Path, destination: Path) -> dict:
    """Keep every text source/build file, omitting duplicate prebuilt binaries.

    Each retained file keeps its complete original bytes and executable mode.
    The receipt binds every retained file to the admitted original archive.
    """
    retained = []
    with (
        tarfile.open(archive, "r:gz") as source,
        destination.open("xb") as output,
        gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as target,
    ):
        for member in source:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or "\\" in member.name:
                raise ValueError("Decoder source archive layout refused")
            if not member.isfile():
                continue
            if not 0 <= member.size <= 32 * 1024**2:
                continue
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError("Decoder source archive member missing")
            raw = stream.read(member.size + 1)
            if len(raw) != member.size:
                raise ValueError("Decoder source archive member size mismatch")
            if b"\0" in raw:
                continue
            info = tarfile.TarInfo(member.name)
            info.size = len(raw)
            info.mode = member.mode & 0o777
            target.addfile(info, io.BytesIO(raw))
            retained.append(
                {"path": member.name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            )
    if not retained:
        raise ValueError("Decoder corresponding source files missing")
    receipt = destination.with_suffix(".files.json")
    receipt.write_text(json.dumps(retained, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {
        "bytes": destination.stat().st_size,
        "sha256": digest(destination),
        "retained_files": len(retained),
        "file_inventory": {
            "path": receipt.name,
            "bytes": receipt.stat().st_size,
            "sha256": digest(receipt),
        },
    }


def provision_decoder_sources(payload: Path, decoder: dict) -> dict:
    """Bind the runtime-loaded LGPL library, notices, and corresponding sources.

    Complete source archives accompany the binary in the installation; users
    need no network access or written source offer to obtain these sources.
    """
    phase("decoder_binary")
    binary, notice = decoder["binary"], decoder["retained_notice"]
    for item in (binary, notice):
        admit(payload / item["path"], item)
    source_root = payload / "licenses/sources"
    source_root.mkdir(parents=True)
    sources = []
    for source in decoder["sources"]:
        phase(_SOURCE_PHASES.get(source.get("component"), ""))
        name = str(source["filename"])
        if (
            PurePosixPath(name).name != name
            or "\\" in name
            or ":" in name
            or not name.endswith(".tar.gz")
        ):
            raise ValueError("Decoder source archive path refused")
        if source.get("retain_text_sources"):
            downloaded = payload.parent / ("upstream-" + name)
            download(source, downloaded)
            destination = source_root / name.replace(".tar.gz", "-sources.tar.gz")
            retained = retain_text_sources(downloaded, destination)
            inventory = retained["file_inventory"]
            inventory["path"] = (source_root / inventory["path"]).relative_to(payload).as_posix()
            sources.append(
                {
                    **source,
                    "upstream_archive_bytes": source["bytes"],
                    "upstream_archive_sha256": source["sha256"],
                    **retained,
                    "path": destination.relative_to(payload).as_posix(),
                }
            )
        else:
            destination = source_root / name
            download(source, destination)
            sources.append({**source, "path": destination.relative_to(payload).as_posix()})
    return {**decoder, "sources": sources}


def write_manifest(payload: Path, head_sha: str, generated: Path) -> str:
    files = []
    for path in sorted(payload.rglob("*")):
        if path.is_symlink():
            raise ValueError("Symbolic payload entry refused")
        if not path.is_file():
            continue
        relative = path.relative_to(payload).as_posix()
        if relative in ("payload-manifest.json", "K5Vision.exe"):
            continue
        files.append({"path": relative, "sha256": digest(path), "bytes": path.stat().st_size})
    manifest = payload / "payload-manifest.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "head_sha": head_sha, "files": files}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    identity = digest(manifest)
    generated.write_text(
        "namespace K5VisionDesktop { internal static class PayloadIdentity {\n"
        f'  internal const string ManifestSha256 = "{identity}";\n'
        f'  internal const string HeadSha = "{head_sha}";\n'
        "} }\n",
        encoding="utf-8",
    )
    return identity


def local_build_backend() -> dict[str, str]:
    """Require the existing local wheel backend; build isolation cannot fetch it."""
    try:
        from packaging.specifiers import SpecifierSet

        versions = {name: metadata.version(name) for name in ("pip", "hatchling")}
        if not SpecifierSet(">=1.25").contains(versions["hatchling"]):
            raise ValueError
        import_module("hatchling.build")
    except (ImportError, ValueError):
        raise ValueError("Local offline build backend is unavailable") from None
    return versions


def required_store_inputs() -> list[dict[str, object]]:
    """Describe the complete portable supply using only checked-in identities.

    Provenance labels are retained metadata, never network locations to open.
    An explicitly supplied local Python/worker archive may substitute for its
    store object at build time; the portable bundle includes every default.
    """
    donors = json.loads(DONORS.read_text(encoding="utf-8"))
    _, person = person_model_manifest()
    sha256_inputs = [
        donors["python"],
        *donors["wheels"],
        *donors["decoder"]["sources"],
        *donors["identity_crypto"]["sources"],
        donors["winsw"],
        worker_archive_identity("mediamtx"),
        worker_archive_identity("caddy"),
    ]
    result = []
    for algorithm, identities in (("sha256", sha256_inputs), ("sha384", person["artifacts"])):
        for identity in identities:
            checksum, size = identity.get(algorithm), identity.get("bytes")
            length = 64 if algorithm == "sha256" else 96
            if (
                not isinstance(checksum, str)
                or re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", checksum) is None
                or type(size) is not int
                or size <= 0
            ):
                raise ValueError("Offline dependency declaration invalid")
            provenance = str(
                identity.get("url", identity.get("source_url", "windows/desktop/donors.json"))
            )
            filename = identity.get("filename")
            if filename is None:
                filename = PurePosixPath(
                    str(identity.get("relative_path", provenance.split("?", 1)[0]))
                ).name
            if (
                not isinstance(filename, str)
                or PurePosixPath(filename).name != filename
                or "\\" in filename
                or ":" in filename
            ):
                raise ValueError("Offline dependency filename invalid")
            result.append(
                {
                    "algorithm": algorithm,
                    "digest": checksum,
                    "bytes": size,
                    "filename": filename,
                    "provenance": provenance,
                }
            )
    return result


def admit_runtime_requirements(path: Path, wheels: list[dict]) -> None:
    """Reject pip URL/include/index directives even when --no-index is supplied."""
    expected = {
        (re.sub(r"[-_.]+", "-", item["name"].lower()), item["version"], item["sha256"])
        for item in wheels
    }
    observed = set()
    pattern = re.compile(
        r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9][A-Za-z0-9_.+!-]*)"
        r"\s+--hash=sha256:([0-9a-f]{64})"
    )
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError("Offline runtime requirements contain an unadmitted directive")
        name, version, checksum = match.groups()
        row = (re.sub(r"[-_.]+", "-", name.lower()), version, checksum)
        if row in observed:
            raise ValueError("Offline runtime requirements contain duplicates")
        observed.add(row)
    if observed != expected or len(expected) != len(wheels):
        raise ValueError("Offline runtime requirements differ from admitted local wheels")


def preflight_inputs(args: argparse.Namespace, donors: dict) -> dict[str, str]:
    """Reject incomplete local material before creating any payload output."""
    dependency_root()
    backend = local_build_backend()
    if args.python_archive is None:
        dependency_file(donors["python"])
    else:
        admit(args.python_archive, donors["python"])
    admit_runtime_requirements(ROOT / "windows/desktop/runtime-requirements.txt", donors["wheels"])
    for identity in [
        *donors["wheels"],
        *donors["decoder"]["sources"],
        *donors["identity_crypto"]["sources"],
        donors["winsw"],
    ]:
        dependency_file(identity)
    _, person = person_model_manifest()
    for identity in person["artifacts"]:
        dependency_file(identity, "sha384")
    tool_root = os.environ.get("K5_DONOR_TOOL_ROOT")
    for name, source in (("mediamtx", args.media_exe), ("caddy", args.gateway_exe)):
        identity = worker_download(source, name)
        if tool_root:
            admit(Path(tool_root) / (name + ".zip"), identity)
        else:
            dependency_file(identity)
    return backend


_OPENVINO_DEVELOPMENT_ROOTS = ("openvino/include", "openvino/cmake", "openvino/lib")
_OPENVINO_DEVELOPMENT_WHEEL = {
    "bytes": 75818370,
    "sha256": "b686302a47abf7c87b48cb265b3a894f787a1b6380f4ab9f5a511de838ba3c64",
}
_OPENVINO_DEVELOPMENT_CATALOG_SHA256 = (
    "c1fc216377aeda401572dca83f7eaa6131e879a651b82e967689d57155c8bfb9"
)


def _openvino_development_catalog(wheel: Path) -> list[dict]:
    """Admit the audited C/C++ headers and build metadata in one exact wheel."""
    admit(wheel, _OPENVINO_DEVELOPMENT_WHEEL)
    rows = []
    extensions = {
        "openvino/include": {".h", ".hpp"},
        "openvino/cmake": {".cmake"},
        "openvino/lib": {".cmake", ".pc"},
    }
    with ZipFile(wheel) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            scope = next(
                (
                    root
                    for root in _OPENVINO_DEVELOPMENT_ROOTS
                    if item.filename.startswith(root + "/")
                ),
                None,
            )
            if scope is None:
                continue
            path = PurePosixPath(item.filename)
            if (
                path.suffix not in extensions[scope]
                or any(part in {"", ".", ".."} for part in item.filename.split("/"))
                or "\\" in item.filename
            ):
                raise ValueError("OpenVINO development scope differs")
            raw = archive.read(item)
            rows.append(
                {
                    "path": item.filename,
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
    rows.sort(key=lambda row: row["path"])
    encoded = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if (
        len(rows) != 653
        or sum(row["bytes"] for row in rows) != 3278678
        or hashlib.sha256(encoded).hexdigest() != _OPENVINO_DEVELOPMENT_CATALOG_SHA256
    ):
        raise ValueError("OpenVINO development catalog differs")
    return rows


def _remove_checked_development_files(site_packages: Path, rows: list[dict]) -> None:
    """Verify the complete selected subtrees before removing any owned file."""
    import stat

    root = site_packages.absolute()
    expected = {row["path"]: row for row in rows}
    if (
        not expected
        or len(expected) != len(rows)
        or len({path.casefold() for path in expected}) != len(expected)
    ):
        raise ValueError("Development file inventory differs")
    directories = set(_OPENVINO_DEVELOPMENT_ROOTS)
    for relative in expected:
        parts = relative.split("/")
        if (
            any(part in {"", ".", ".."} for part in parts)
            or "\\" in relative
            or not any(relative.startswith(scope + "/") for scope in _OPENVINO_DEVELOPMENT_ROOTS)
        ):
            raise ValueError("Development file path refused")
        directories.update(
            str(parent)
            for parent in PurePosixPath(relative).parents
            if str(parent) not in {".", "openvino"}
        )

    def ordinary(path, directory):
        info = path.lstat()
        if (
            path.is_symlink()
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not (
                stat.S_ISDIR(info.st_mode)
                if directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            )
        ):
            raise ValueError("Aliased development file refused")
        return info

    ordinary(root, True)
    ordinary(root / "openvino", True)
    observed, observed_directories = set(), set()
    for scope in _OPENVINO_DEVELOPMENT_ROOTS:
        ordinary(root / scope, True)
        for directory, names, files in os.walk(root / scope, followlinks=False):
            relative = Path(directory).relative_to(root).as_posix()
            ordinary(Path(directory), True)
            if relative not in directories:
                raise ValueError("Unlisted development directory refused")
            observed_directories.add(relative)
            for name in names:
                ordinary(Path(directory) / name, True)
            for name in files:
                path = Path(directory) / name
                relative = path.relative_to(root).as_posix()
                info = ordinary(path, False)
                row = expected.get(relative)
                if row is None or info.st_size != row["bytes"] or digest(path) != row["sha256"]:
                    raise ValueError("Development file content differs")
                observed.add(relative)
    if observed != set(expected):
        raise ValueError("Development file inventory differs")
    for relative in sorted(expected):
        (root / relative).unlink()
    for relative in sorted(observed_directories, key=lambda path: (-len(path.split("/")), path)):
        (root / relative).rmdir()


def prune_openvino_development_files(site_packages: Path, wheel: Path) -> dict:
    rows = _openvino_development_catalog(wheel)
    _remove_checked_development_files(site_packages, rows)
    return {
        "component": "OpenVINO 2026.3.1",
        "scope": "C/C++ development headers and build metadata only",
        "source_wheel_sha256": _OPENVINO_DEVELOPMENT_WHEEL["sha256"],
        "removed_files": len(rows),
        "removed_bytes": sum(row["bytes"] for row in rows),
        "removed_inventory_sha256": _OPENVINO_DEVELOPMENT_CATALOG_SHA256,
    }


_NUMPY_TEST_WHEEL_SHA256 = "c1f9540be57940698ed329904db803cf7a402f3fc200bfe599334c9bd84a40b2"
_NUMPY_TEST_WHEEL_BYTES = 12614190
_NUMPY_TEST_SOURCE_COUNT = 233
_NUMPY_TEST_SOURCE_BYTES = 4635312
_NUMPY_TEST_SOURCE_CATALOG_SHA256 = (
    "e2760073c2d26e7fa702259313fd1185966130c7e17f950b59d804c9a59443fc"
)


def _numpy_test_precompile_exclusions(root: Path, sources: list[Path], wheel: Path) -> set[Path]:
    """Omit only audited generated caches; retain every upstream source file."""
    import stat

    info = wheel.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or wheel.is_symlink()
        or getattr(info, "st_file_attributes", 0) & 0x400
        or info.st_size != _NUMPY_TEST_WHEEL_BYTES
        or digest(wheel) != _NUMPY_TEST_WHEEL_SHA256
    ):
        raise ValueError("Pinned NumPy cache source wheel differs")
    rows = []
    with ZipFile(wheel) as archive:
        entries = archive.infolist()
        if len({entry.filename for entry in entries}) != len(entries):
            raise ValueError("Duplicate NumPy wheel member refused")
        for entry in entries:
            name = entry.filename
            relative = PurePosixPath(name)
            if (
                name.startswith("numpy/")
                and any(part in {"tests", "test"} for part in relative.parts)
                and name.endswith(".py")
                and not entry.is_dir()
            ):
                if (
                    relative.is_absolute()
                    or str(relative) != name
                    or ".." in relative.parts
                    or "\\" in name
                    or ":" in name
                    or entry.file_size > 2 * 1024**2
                ):
                    raise ValueError("NumPy test source path differs")
                raw = archive.read(entry)
                rows.append(
                    {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                )
    rows.sort(key=lambda row: row["path"])
    catalog = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if (
        len(rows) != _NUMPY_TEST_SOURCE_COUNT
        or sum(row["bytes"] for row in rows) != _NUMPY_TEST_SOURCE_BYTES
        or hashlib.sha256(catalog).hexdigest() != _NUMPY_TEST_SOURCE_CATALOG_SHA256
    ):
        raise ValueError("Audited NumPy test source catalog differs")
    admitted = {path.relative_to(root).as_posix(): path for path in sources}
    omitted = set()
    for row in rows:
        path = admitted.get(row["path"])
        if path is None or path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]:
            raise ValueError("Installed NumPy test source differs")
        omitted.add(path)
    return omitted


def compile_sealed_bytecode(site_packages: Path, *, numpy_wheel: Path | None = None) -> dict:
    """Ship checked-source bytecode, never a native model or inference cache."""
    import importlib.util
    import py_compile
    import stat

    if sys.pycache_prefix is not None:
        raise ValueError("Bytecode cache prefix must remain unset")
    root = site_packages.absolute()
    root_info = root.lstat()
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root.is_symlink()
        or getattr(root_info, "st_file_attributes", 0) & 0x400
    ):
        raise ValueError("Ordinary bytecode source root required")
    sources = []
    total = 0
    for directory, names, files in os.walk(root, followlinks=False):
        names.sort()
        for name in [*names, *sorted(files)]:
            path = Path(directory) / name
            info = path.lstat()
            if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Aliased bytecode source refused")
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ValueError("Ordinary bytecode source required")
            if path.suffix.lower() in {".pyc", ".pyo"}:
                raise ValueError("Preexisting bytecode refused")
            if path.suffix == ".py" and stat.S_ISREG(info.st_mode):
                total += info.st_size
                if info.st_size > 2 * 1024**2 or total > 64 * 1024**2:
                    raise ValueError("Bytecode source size exceeds bound")
                sources.append(path)
    if not sources or len(sources) > 10000:
        raise ValueError("Bytecode source inventory exceeds bound")
    # The complete tree above is admitted even for sources whose optional cache
    # is omitted. No alias, preexisting bytecode, or size check is bypassed.
    omitted = (
        _numpy_test_precompile_exclusions(root, sources, numpy_wheel)
        if numpy_wheel is not None
        else set()
    )
    for source in sorted(set(sources) - omitted):
        target = Path(importlib.util.cache_from_source(str(source), optimization=""))
        target.parent.mkdir(exist_ok=True)
        if target.exists() or target.is_symlink():
            raise ValueError("Bytecode target must be new")
        py_compile.compile(
            str(source),
            cfile=str(target),
            dfile=source.relative_to(root).as_posix(),
            doraise=True,
            optimize=0,
            invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
        )
        raw = target.read_bytes()
        if (
            raw[:4] != importlib.util.MAGIC_NUMBER
            or int.from_bytes(raw[4:8], "little") != 3
            or raw[8:16] != importlib.util.source_hash(source.read_bytes())
        ):
            raise ValueError("Checked-source bytecode header differs")
    return {
        "compiler": "CPython " + ".".join(map(str, sys.version_info[:3])),
        "cache_tag": sys.implementation.cache_tag,
        "invalidation": "checked-hash",
        "optimization": 0,
        "source_files": len(sources),
        "source_bytes": total,
        "compiled_source_files": len(sources) - len(omitted),
        "omitted_test_caches": len(omitted),
        "omitted_test_source_catalog_sha256": (
            _NUMPY_TEST_SOURCE_CATALOG_SHA256 if omitted else None
        ),
    }


def build(args: argparse.Namespace) -> None:
    global _DEPENDENCY_ROOT
    phase("initialization")
    if (
        sys.platform != "win32"
        or sys.version_info[:3] != (3, 12, 10)
        or sys.implementation.name != "cpython"
    ):
        raise ValueError(
            "Payload compilation requires the pinned native Windows CPython 3.12.10 builder"
        )
    if not re.fullmatch(r"[0-9a-f]{40}", args.head_sha):
        raise ValueError("Exact source revision required")
    output = args.output.absolute()
    if output.exists():
        raise ValueError("Build output must be new; existing contents are never removed")
    _DEPENDENCY_ROOT = getattr(args, "dependency_root", None)
    donors = json.loads(DONORS.read_text(encoding="utf-8"))
    build_backend = preflight_inputs(args, donors)
    output.mkdir(parents=True)
    payload, wheels = output / "payload", output / "wheels"
    runtime = payload / "runtime"
    runtime.mkdir(parents=True)
    wheels.mkdir()
    phase("embedded_runtime")
    archive = args.python_archive
    if archive is None:
        archive = output / "python-3.12.10-embed-amd64.zip"
        download(donors["python"], archive)
    else:
        admit(archive, donors["python"])
    extract_python(archive, runtime)
    requirements = ROOT / "windows/desktop/runtime-requirements.txt"
    phase("dependency_download")
    for pin in donors["wheels"]:
        filename = pin["filename"]
        if (
            not isinstance(filename, str)
            or PurePosixPath(filename).name != filename
            or "\\" in filename
            or ":" in filename
        ):
            raise ValueError("Offline dependency wheel filename invalid")
        download(pin, wheels / filename)
    phase("dependency_admission")
    wheel_inventory = inventory_wheels(wheels, donors["wheels"])
    site_packages = runtime / "Lib/site-packages"
    phase("dependency_install")
    run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-compile",
            "--require-hashes",
            "--find-links",
            str(wheels),
            "--target",
            str(site_packages),
            "-r",
            str(requirements),
        ]
    )
    product_wheels = output / "product-wheel"
    phase("product_wheel_build")
    run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "--no-index",
            "--no-build-isolation",
            "--no-deps",
            "--wheel-dir",
            str(product_wheels),
        ]
    )
    project = list(product_wheels.glob("*.whl"))
    if len(project) != 1:
        raise ValueError("Expected exactly one project wheel")
    phase("product_wheel_install")
    run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-compile",
            "--target",
            str(site_packages),
            str(project[0]),
        ]
    )
    # Console script entrypoints are outside this graphical operator runtime.
    for name in ("bin", "Scripts"):
        scripts = site_packages / name
        if scripts.exists():
            shutil.rmtree(scripts)
    phase("runtime_development_prune")
    openvino_wheel = next(pin for pin in donors["wheels"] if pin["name"] == "openvino")
    runtime_exclusions = prune_openvino_development_files(
        site_packages, wheels / openvino_wheel["filename"]
    )
    phase("operator_web_assets")
    admit_operator_web_assets(site_packages)
    cpp_runtime = provision_cpp_runtime(payload, donors["cpp_runtime"])
    person_model = provision_person_model(payload)
    phase("native_workers")
    workers = [
        bundle_worker(payload, args.media_exe, "mediamtx"),
        bundle_worker(payload, args.gateway_exe, "caddy"),
    ]
    (payload / "workers/donor-downloads.json").write_text(
        json.dumps({"schema_version": 1, "artifacts": workers}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    licenses = payload / "licenses"
    licenses.mkdir(exist_ok=True)
    phase("required_notices")
    for source in (
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "docs/WINDOWS_DESKTOP_DEPENDENCIES.md",
        "third_party/licenses/MediaMTX-MIT.txt",
        "third_party/licenses/Caddy-Apache-2.0.txt",
        "third_party/licenses/InnoSetup-6.4.3.txt",
        "docs/WINDOWS_PERSON_ANALYTICS_DEPENDENCIES.md",
        "docs/WINDOWS_IDENTITY_DEPENDENCIES.md",
        ONVIF_NOTICE,
    ):
        shutil.copyfile(ROOT / source, licenses / Path(source).name)
    shutil.copyfile(runtime / "LICENSE.txt", licenses / "CPython-3.12.10-LICENSE.txt")
    shutil.copyfile(
        ROOT / "src/k5vision/data/analytics-runtime-Apache-2.0.txt",
        licenses / "OpenModelZoo-person-Apache-2.0.txt",
    )
    decoder = provision_decoder_sources(payload, donors["decoder"])
    identity_crypto = provision_identity_crypto_material(payload, donors["identity_crypto"])
    phase("onvif_notice")
    onvif_adaptation = onvif_source_adaptation(payload)
    recorder_service = provision_recorder_service(payload, donors["winsw"])
    # The official Windows interpreter explicitly requires external end users
    # to agree to terms protecting its Microsoft Distributable Code. Present
    # these terms in the normal installer license page, with upstream text
    # retained unchanged rather than silently treating every component as MIT.
    (licenses / "INSTALLATION-LICENSE.txt").write_bytes(
        b"K5 Vision installation terms\r\n\r\n"
        b"By accepting, you agree to the included licenses and, for Microsoft "
        b"Distributable Code only, to preserve copyright, trademark and patent notices; "
        b"use it only on Microsoft platforms; avoid implying Microsoft endorsement; "
        b"and avoid incorporating it into malicious, deceptive or unlawful programs. "
        b"These conditions apply to Microsoft's code and do not replace K5's or "
        b"Python's separate licenses.\r\n\r\n"
        + (ROOT / "LICENSE").read_bytes()
        + b"\r\n\r\nComplete included Python and Windows binary-component terms:\r\n\r\n"
        + (runtime / "LICENSE.txt").read_bytes()
    )
    phase("sealed_bytecode")
    numpy_wheel = next(pin for pin in donors["wheels"] if pin["name"] == "numpy")
    bytecode = compile_sealed_bytecode(site_packages, numpy_wheel=wheels / numpy_wheel["filename"])
    phase("dependency_inventory")
    (payload / "dependency-inventory.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "head_sha": args.head_sha,
                "scope": "Native Windows surveillance, administration and person analytics",
                "build_network_required": False,
                "offline_dependency_store": True,
                "sealed_python_bytecode": bytecode,
                "runtime_development_files_excluded": runtime_exclusions,
                "build_backend": build_backend,
                "onvif_camera_onboarding": True,
                "direct_rtsp_enrollment": True,
                "admin_user_management": True,
                "role_permissions": True,
                "camera_access_controls": True,
                "camera_video_settings": True,
                "automatic_wall_layout": True,
                "motion_recording": True,
                "camera_trigger_zones": True,
                "writable_video_codecs": ["H264"],
                "person_analytics_bundled": True,
                "background_person_events": True,
                "storage_settings": True,
                "windows_time_administration": True,
                "camera_time_administration": True,
                "operational_audit": True,
                "custom_roles": True,
                "mfa": True,
                "oidc_sso": True,
                "neural_adapter_v2": True,
                "analytics_event_adapter": True,
                "shared_neural_host": False,
                "unattended_recording_service": recorder_service,
                "windows_service": True,
                "interactive_client_owns_recording": False,
                "manual_stream_uri_required": False,
                "python": donors["python"],
                "worker_downloads": workers,
                "workers_bundled": True,
                "worker_runtime_downloads": False,
                "worker_redistribution_review": "internal-testing-only",
                "wheels": wheel_inventory,
                "source_adaptations": [onvif_adaptation],
                "person_model": person_model,
                "native_decoder": decoder,
                "cpp_runtime": cpp_runtime,
                "identity_crypto": identity_crypto,
                "identity_crypto_bundled": True,
                "project_wheel_sha256": digest(project[0]),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    # Exercise the isolated embedded import path before it is admitted. Actual
    # GUI account creation/serving/recording is a separate mandatory native gate.
    phase("embedded_runtime_execution")
    run(
        [
            str(runtime / "python.exe"),
            "-I",
            "-B",
            "-c",
            "print('embedded smoke: python_started', flush=True); "
            "import fastapi,pydantic,psutil,uvicorn; "
            "print('embedded smoke: core_imports', flush=True); "
            "import k5vision.desktop_setup; "
            "import k5vision.operator_product; import k5vision.operator_product_api; "
            "import k5vision.operator_onvif; import k5vision.operator_time; "
            "import k5vision.operator_rtsp; import k5vision.operator_rtsp_api; "
            "import k5vision.operator_admin_api; "
            + IDENTITY_CRYPTO_SMOKE
            + "print('embedded smoke: identity_imports', flush=True); "
            "import cv2,numpy; print('embedded smoke: cv2_numpy', flush=True); "
            "from k5vision.operator_analytics_person import "
            "load_installed_person_configuration,_PersonDetector; "
            "person=load_installed_person_configuration({}); assert person is not None; "
            "print('embedded smoke: person_configuration', flush=True); "
            "from k5vision.operator_person_telemetry import configure_local_person_telemetry; "
            "configure_local_person_telemetry(); "
            "import openvino,re; print('embedded smoke: openvino', flush=True); "
            "detector=_PersonDetector(person, inference_threads=1, fixed_view_input=True); "
            "print('embedded smoke: person_detector', flush=True); "
            "assert detector.infer(bytes(544*320*4),544,320,544*4,0)==(); "
            "assert detector.infer(bytes(544*306*4),544,306,544*4,0)==(); "
            "print('embedded smoke: person_inference', flush=True); "
            r"assert re.search(r'FFMPEG:\s+YES',cv2.getBuildInformation()); "
            "import importlib.util; "
            "assert importlib.util.find_spec('onvif') is None; "
            "assert importlib.util.find_spec('zeep') is None; "
            "assert importlib.util.find_spec('lxml') is None; "
            "assert importlib.util.find_spec('pip') is None",
        ]
    )
    # Package admission must exercise the sealed model and a subsequent decode
    # through the real child and Windows Job Object, not just the parent import.
    # The child primes on synthetic zero pixels; the only path it reads for
    # decoding is intentionally nonexistent. No camera media is involved.
    phase("embedded_runtime_execution")
    run([str(runtime / "python.exe"), "-I", "-B", "-c", NATIVE_DECODER_CHILD_SMOKE])
    generated = output / "PayloadIdentity.generated.cs"
    phase("payload_manifest")
    manifest_sha = write_manifest(payload, args.head_sha, generated)
    if (payload / "payload-manifest.json").stat().st_size > 4 * 1024**2:
        raise ValueError("Payload manifest exceeds native seal bound")
    print(
        json.dumps(
            {
                "head_sha": args.head_sha,
                "manifest_sha256": manifest_sha,
                "dependency_wheels": len(wheel_inventory),
                "payload_files": len(
                    json.loads((payload / "payload-manifest.json").read_text(encoding="utf-8"))[
                        "files"
                    ]
                ),
            }
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--media-exe", type=Path, required=True)
    parser.add_argument("--gateway-exe", type=Path, required=True)
    parser.add_argument("--python-archive", type=Path)
    parser.add_argument(
        "--dependency-root",
        type=Path,
        help="Local SHA-256/SHA-384 input store; defaults to K5_OFFLINE_DEPENDENCY_ROOT",
    )
    args = parser.parse_args()
    try:
        build(args)
    except Exception as error:
        # Do not expose remote redirect query strings or local private values.
        print(
            json.dumps(
                {
                    "desktop_payload_refused": True,
                    "stage": _BUILD_PHASE,
                    "error_type": type(error).__name__,
                }
            ),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
