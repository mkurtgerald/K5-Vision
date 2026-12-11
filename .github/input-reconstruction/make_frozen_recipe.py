"""Record exact local source-only ZIP recipes after the final source freeze.

No network operation or GitHub mutation is available. Controller/gate text must
match each admitted ZIP member. Compression levels are inferred from original
compressed bytes, then the assembly writer independently reproduces each ZIP.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path

from assemble_inputs import source_archive, validate_recipe
from auxiliary_inputs import (
    BASELINE_BYTES,
    BASELINE_SHA,
    VALIDATION_BYTES,
    VALIDATION_SHA,
)
from bootstrap_inputs import RELEASE_ID, REPOSITORY, TAG, require, run, sha


def member_compression(archive, info, data):
    if info.compress_type == zipfile.ZIP_STORED:
        return None
    require(
        info.compress_type == zipfile.ZIP_DEFLATED, "Source ZIP compression differs"
    )
    with archive.open("rb") as source:
        source.seek(info.header_offset)
        header = source.read(30)
        require(header[:4] == b"PK\x03\x04", "Source ZIP local header differs")
        name_bytes, extra_bytes = struct.unpack_from("<HH", header, 26)
        source.seek(name_bytes + extra_bytes, 1)
        compressed = source.read(info.compress_size)
    for level in (None, 9, 6, 1, 0):
        encoder = zlib.compressobj(
            zlib.Z_DEFAULT_COMPRESSION if level is None else level, zlib.DEFLATED, -15
        )
        if encoder.compress(data) + encoder.flush() == compressed:
            return level
    raise RuntimeError("Source ZIP compression recipe could not be reproduced")


def text_recipe(archive, source_root, prefix):
    entries = []
    with zipfile.ZipFile(archive) as source:
        infos = source.infolist()
        require(
            len({i.filename for i in infos}) == len(infos),
            "Source ZIP duplicates differ",
        )
        for info in infos:
            require(
                not info.is_dir()
                and not info.extra
                and not info.comment
                and info.create_version == 20
                and info.extract_version == 20,
                "Source ZIP metadata needs explicit review",
            )
            name = info.filename
            require(
                not Path(name).is_absolute()
                and ".." not in Path(name).parts
                and "\\" not in name
                and ":" not in name,
                "Source ZIP path refused",
            )
            path = source_root / name
            raw = source.read(info)
            require(
                path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
                "Source ZIP text differs from owned source",
            )
            raw.decode("utf-8", errors="strict")
            require(b"\0" not in raw, "Source ZIP is not text")
            entries.append(
                {
                    "filename": name,
                    "source": prefix + "/" + name,
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "date_time": list(info.date_time),
                    "compress_type": info.compress_type,
                    "external_attr": info.external_attr,
                    "create_system": info.create_system,
                    "internal_attr": info.internal_attr,
                    "compresslevel": member_compression(archive, info, raw),
                }
            )
    return {"bytes": archive.stat().st_size, "sha256": sha(archive), "entries": entries}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--source-and-inputs", type=Path, required=True)
    parser.add_argument("--controller-source", type=Path, required=True)
    parser.add_argument("--controller-zip", type=Path, required=True)
    parser.add_argument("--gates-source", type=Path, required=True)
    parser.add_argument("--gates-zip", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(argv)
    require(not options.output.exists(), "Frozen input recipe exists")
    product_head = (
        run(["git", "rev-parse", "HEAD"], cwd=options.product).decode().strip()
    )
    with zipfile.ZipFile(options.source_and_inputs) as archive:
        manifest = json.loads(archive.read("offline-input-manifest.json"))
    require(
        manifest["source"]["commit"] == product_head and len(manifest["inputs"]) == 45,
        "Local source kit does not match current frozen product",
    )
    controller = text_recipe(
        options.controller_zip, options.controller_source, "controller"
    )
    gates = text_recipe(options.gates_zip, options.gates_source, "gates")
    value = {
        "schema_version": 1,
        "repository": REPOSITORY,
        "release_id": RELEASE_ID,
        "tag": TAG,
        "product_head": product_head,
        "source_file_count": len(manifest["source"]["files"]),
        "files": {
            "source-and-inputs-r4-20261211.zip": {
                "bytes": options.source_and_inputs.stat().st_size,
                "sha256": sha(options.source_and_inputs),
            },
            "controller-r4-20261211.zip": controller,
            "gates-r4-20261211.zip": gates,
            "validation-tools-r4-20261211.zip": {
                "bytes": VALIDATION_BYTES,
                "sha256": VALIDATION_SHA,
            },
            "baseline-aux-r4-20261211.zip": {"bytes": BASELINE_BYTES, "sha256": BASELINE_SHA},
        },
    }
    validate_recipe(value)
    # Rebuild both source-only archives independently using the production
    # assembly writer before publishing any recipe metadata.
    with tempfile.TemporaryDirectory(prefix="k5-frozen-recipe-") as temporary:
        root = Path(temporary)
        for prefix, source_root, row in (
            ("controller", options.controller_source, controller),
            ("gates", options.gates_source, gates),
        ):
            (root / prefix).symlink_to(source_root.resolve(), target_is_directory=True)
            source_archive(row, root, root / (prefix + ".zip"))
    options.output.write_text(json.dumps(value, indent=2) + "\n")
    print(
        json.dumps(
            {
                "recipe": str(options.output),
                "product_head": product_head,
                "source_files": value["source_file_count"],
                "all_files_pinned": 5,
                "network_used": False,
                "external_mutations": False,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
