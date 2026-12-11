"""Fetch only this preparation job's actual ID and hash bound input manifest."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

from draft_transport import DraftWorkspace, digest, require


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asset-id", type=int, required=True)
    parser.add_argument("--bytes", type=int, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(argv)
    require(
        options.asset_id > 0
        and 0 < options.bytes <= 1024**2
        and re.fullmatch(r"[a-f0-9]{64}", options.sha256)
        and not options.output.exists()
        and not options.output.is_symlink(),
        "Current producer input-manifest descriptor required",
    )
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    workspace = DraftWorkspace(
        {
            "repository": "mkurtgerald/K5-Vision",
            "release_id": 462633257,
            "tag": "k5-private-beta-transfer-20261129-f0f75069",
        },
        token,
        allow_private_draft_staging=True,
    )
    with options.output.open("xb") as output:
        workspace._get_asset(
            {
                "name": "input-manifest-r3-20261211.json",
                "asset_id": options.asset_id,
                "bytes": options.bytes,
                "sha256": options.sha256,
            },
            output,
        )
    require(digest(options.output) == options.sha256, "Manifest readback differs")
    value = json.loads(options.output.read_bytes())
    require(
        set(value["files"])
        == {
            "source-and-inputs-r3-20261211.zip",
            "controller-r3-20261211.zip",
            "gates-r3-20261211.zip",
            "validation-tools-r3-20261211.zip",
            "baseline-aux-r3-20261211.zip",
        },
        "Five frozen inputs required",
    )
    print("Current preparation input manifest admitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
