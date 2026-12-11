"""Explicit input acquisition for disposable hosted validation, never product setup.

Installed K5 and its local build/bootstrap/preparation tools never call this
controller. A hosted Actions runner deliberately acquires the exact declared
inputs once before the local-only candidate build. No input version is resolved
or substituted when its fixed hash is unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_OBJECTS = 45
EXPECTED_BYTES = 447697909


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def owned_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "Owned module unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def artifact_url(row, donors):
    provenance = row["provenance"]
    if provenance.startswith("https://"):
        return provenance
    wheels = {item["filename"]: item for item in donors["wheels"]}
    require(row["filename"] in wheels, "Acquisition source not declared")
    wheel = wheels[row["filename"]]
    url = "https://pypi.org/pypi/{}/{}/json".format(
        urllib.parse.quote(wheel["name"], safe=""),
        urllib.parse.quote(wheel["version"], safe=""),
    )
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    require(len(raw) <= 2 * 1024 * 1024, "Wheel metadata exceeds bound")
    matches = [
        item
        for item in json.loads(raw).get("urls", [])
        if item.get("filename") == row["filename"]
        and item.get("size") == row["bytes"]
        and item.get("digests", {}).get("sha256") == row["digest"]
    ]
    require(len(matches) == 1, "Pinned wheel absent from version metadata")
    url = matches[0]["url"]
    require(
        urllib.parse.urlsplit(url).scheme == "https"
        and urllib.parse.urlsplit(url).hostname == "files.pythonhosted.org",
        "Unexpected wheel distribution endpoint",
    )
    return url


def acquire(row, root, donors):
    target = root / row["algorithm"] / row["digest"]
    target.parent.mkdir(exist_ok=True)
    require(not target.exists(), "Acquisition output already exists")
    url = artifact_url(row, donors)
    require(urllib.parse.urlsplit(url).scheme == "https", "Input source is not HTTPS")
    temporary = target.with_name(target.name + ".partial")
    for attempt in range(3):
        try:
            checksum, copied = hashlib.new(row["algorithm"]), 0
            with urllib.request.urlopen(url, timeout=180) as source, temporary.open("xb") as output:
                while block := source.read(min(1024 * 1024, row["bytes"] + 1 - copied)):
                    copied += len(block)
                    require(copied <= row["bytes"], "Acquired input exceeds size")
                    checksum.update(block)
                    output.write(block)
            require(
                copied == row["bytes"] and checksum.hexdigest() == row["digest"],
                "Acquired input differs from pinned content",
            )
            os.rename(temporary, target)
            return
        except urllib.error.HTTPError as error:
            if error.code not in {408, 429, 500, 502, 503, 504} or attempt == 2:
                raise RuntimeError("Pinned input transport unavailable") from None
        except (TimeoutError, urllib.error.URLError):
            if attempt == 2:
                raise RuntimeError("Pinned input transport unavailable") from None
        finally:
            temporary.unlink(missing_ok=True)
        time.sleep(2 * (attempt + 1))


def install_local_backend(store: Path, work: Path) -> None:
    """Populate the disposable host backend using exact local wheels only."""
    tools = json.loads((ROOT / "windows/desktop/build-tools.json").read_bytes())
    wheels = work / "backend-wheels"
    wheels.mkdir()
    local = []
    for item in tools["wheels"]:
        source = store / "sha256" / item["sha256"]
        require(
            source.stat().st_size == item["bytes"] and digest(source) == item["sha256"],
            "Local backend wheel differs",
        )
        target = wheels / item["filename"]
        shutil.copyfile(source, target)
        local.append(str(target))
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PIP_")}
    environment.update(
        PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1"
    )
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            "--disable-pip-version-check",
            *local,
        ],
        check=True,
        timeout=180,
        env=environment,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    require(os.environ.get("GITHUB_ACTIONS") == "true", "Hosted validation only")
    require(bool(os.environ.get("GITHUB_ENV")), "Actions environment file unavailable")
    work = options.output.absolute()
    require(not work.exists() and not work.is_symlink(), "Staging output must be new")
    work.mkdir(parents=True)
    store = work / "dependencies"
    store.mkdir()
    inputs = owned_module(ROOT / "scripts/prepare_offline_build_inputs.py", "_k5_ci_inputs")
    donors = json.loads((ROOT / "windows/desktop/donors.json").read_bytes())
    rows = inputs.required_inputs()
    require(
        len(rows) == EXPECTED_OBJECTS and sum(row["bytes"] for row in rows) == EXPECTED_BYTES,
        "Declared offline supply differs",
    )
    for row in rows:
        acquire(row, store, donors)
    report = inputs.inventory(store, rows)
    require(
        report["complete"] is True and report["verified_objects"] == EXPECTED_OBJECTS,
        "Hosted input staging is incomplete",
    )
    install_local_backend(store, work)
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as output:
        output.write("K5_OFFLINE_DEPENDENCY_ROOT=" + str(store) + "\n")
    print(
        json.dumps(
            {
                "scope": "explicit hosted validation input acquisition",
                "network_used_for_initial_acquisition": True,
                "product_runtime_network_acquisition": False,
                "verified_objects": EXPECTED_OBJECTS,
                "verified_bytes": EXPECTED_BYTES,
            }
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
