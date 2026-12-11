"""Explicitly consented, temporary PRIVATE draft staging.

No release creation, modification, publication or deletion API exists here.
Every asset operation rechecks the exact existing release remains a draft.
The owner approved one temporary private transfer on 2026-11-29; each operation
still requires the runtime opt-in and the same exact unpublished draft.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPOSITORY = "mkurtgerald/K5-Vision"
API = "https://api.github.com/repos/" + REPOSITORY
PART_BYTES = 12 * 1024**2
SHA = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
CDNS = {
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
}
_RATE_LOCK = threading.Lock()
_RATE_NEXT = 0.0


def rate_api():
    """Bound each job's API burst; CDN body streams do not consume API points."""
    global _RATE_NEXT
    with _RATE_LOCK:
        delay = max(0.0, _RATE_NEXT - time.monotonic())
        if delay:
            time.sleep(delay)
        _RATE_NEXT = time.monotonic() + 0.8


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def consent(allow):
    require(
        allow is True and os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes",
        "Private draft staging is NOT authorized; explicit user exception and CLI opt-in required",
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def secure_open(url, *, token, data=None, headers=None):
    """Permit official HTTPS release redirects; never forward cross-host auth."""
    opener = urllib.request.build_opener(NoRedirect())
    for _ in range(6):
        parsed = urllib.parse.urlsplit(url)
        require(
            parsed.scheme == "https"
            and not parsed.username
            and not parsed.password
            and parsed.port in {None, 443}
            and not parsed.fragment,
            "Release transport URL refused",
        )
        host = parsed.hostname
        require(
            host in {"api.github.com", "uploads.github.com"} | CDNS,
            "Release transport host refused",
        )
        selected = {
            key: value
            for key, value in (headers or {}).items()
            if key.lower() != "authorization"
        }
        if host in {"api.github.com", "uploads.github.com"}:
            selected["Authorization"] = "Bearer " + token
        request = urllib.request.Request(url, data=data, headers=selected)
        try:
            if host in {"api.github.com", "uploads.github.com"}:
                rate_api()
            return opener.open(request, timeout=300)
        except urllib.error.HTTPError as error:
            if error.code == 304:
                return error
            if error.code in {301, 302, 303, 307, 308} and data is None:
                location = error.headers.get("Location")
                require(bool(location), "Release redirect refused")
                url = urllib.parse.urljoin(url, location)
                continue
            raise RuntimeError(
                "Private draft request refused (HTTP " + str(error.code) + ")"
            ) from None
        except (OSError, urllib.error.URLError):
            raise RuntimeError("Private draft transport unavailable") from None
    raise RuntimeError("Release redirect count exceeded")


class GitHubDraftWorkspace:
    def __init__(self, config, token, *, allow_private_draft_staging=False):
        consent(allow_private_draft_staging)
        require(config.get("repository") == REPOSITORY, "Repository differs")
        require(
            type(config.get("release_id")) is int and config["release_id"] > 0,
            "Existing draft release ID required",
        )
        require(
            isinstance(config.get("tag"), str)
            and re.fullmatch(
                r"k5-private-beta-transfer-[a-z0-9-]{8,80}", config["tag"]
            ),
            "Exact private transfer tag required",
        )
        require(
            isinstance(token, str)
            and len(token) >= 16
            and not any(c.isspace() for c in token),
            "Transport identity required",
        )
        self.config, self.token = dict(config), token
        self.release_id, self.tag = config["release_id"], config["tag"]
        self.etag, self.release = None, None
        self.assets = None
        self.manifest = None
        self.uploaded = []

    def _json(self, endpoint, *, headers=None):
        require(endpoint.startswith(API + "/"), "Repository API path differs")
        selected = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "K5-private-draft-transfer",
            "Cache-Control": "no-cache",
        }
        selected.update(headers or {})
        with secure_open(endpoint, token=self.token, headers=selected) as response:
            if response.status == 304:
                return None, response.headers
            raw = response.read(2 * 1024**2 + 1)
            require(len(raw) <= 2 * 1024**2, "Repository response exceeds bound")
            return json.loads(raw), response.headers

    def _assert_release(self):
        headers = {"If-None-Match": self.etag} if self.etag else {}
        value, response_headers = self._json(
            API + "/releases/" + str(self.release_id), headers=headers
        )
        if value is not None:
            self.release = value
            self.etag = response_headers.get("ETag")
        value = self.release
        require(
            isinstance(value, dict)
            and type(value.get("id")) is int
            and value["id"] == self.release_id
            and value.get("tag_name") == self.tag
            and value.get("draft") is True
            and value.get("url") == API + "/releases/" + str(self.release_id),
            "Existing exact release is not a private draft",
        )
        require(
            value.get("upload_url", "").split("{", 1)[0]
            == "https://uploads.github.com/repos/"
            + REPOSITORY
            + "/releases/"
            + str(self.release_id)
            + "/assets",
            "Private draft upload endpoint differs",
        )
        if self.config.get("draft_target_commitish"):
            require(
                value.get("target_commitish") == self.config["draft_target_commitish"],
                "Draft target differs",
            )
        return value

    def _asset_index(self):
        if self.assets is None:
            result = {}
            for page in range(1, 11):
                rows, _ = self._json(
                    API
                    + "/releases/"
                    + str(self.release_id)
                    + "/assets?per_page=100&page="
                    + str(page)
                )
                require(isinstance(rows, list), "Draft asset index differs")
                for row in rows:
                    require(
                        type(row.get("id")) is int
                        and row["id"] > 0
                        and NAME.fullmatch(row.get("name", ""))
                        and row["name"] not in result,
                        "Draft asset identity is ambiguous",
                    )
                    require(
                        row.get("url") == API + "/releases/assets/" + str(row["id"]),
                        "Draft asset belongs to another repository",
                    )
                    result[row["name"]] = row
                if len(rows) < 100:
                    self.assets = result
                    break
            require(self.assets is not None, "Draft asset count exceeds bound")
        return self.assets

    def _input_manifest(self):
        if self.manifest is None:
            path = Path(self.config["manifestfile"])
            require(
                path.is_file()
                and not path.is_symlink()
                and path.stat().st_size <= 1024**2,
                "Future staged input manifest required",
            )
            value = json.loads(path.read_bytes())
            require(
                value.get("schema_version") == 1
                and value.get("repository") == REPOSITORY
                and value.get("release_id") == self.release_id
                and value.get("tag") == self.tag
                and isinstance(value.get("files"), dict),
                "Input manifest belongs to another draft",
            )
            part_bytes = value.get("part_bytes", PART_BYTES)
            require(
                type(part_bytes) is int and 8 * 1024**2 <= part_bytes <= 16 * 1024**2,
                "Input part bound differs",
            )
            self.part_bytes = part_bytes
            self.manifest = value["files"]
        return self.manifest

    def _get_asset(self, descriptor, destination):
        self._assert_release()
        require(
            NAME.fullmatch(descriptor["name"])
            and type(descriptor["asset_id"]) is int
            and descriptor["asset_id"] > 0
            and type(descriptor["bytes"]) is int
            and descriptor["bytes"] > 0
            and SHA.fullmatch(descriptor["sha256"]),
            "Pinned asset descriptor differs",
        )
        actual = self._asset_index().get(descriptor["name"])
        require(
            actual is not None
            and actual["id"] == descriptor["asset_id"]
            and actual.get("size") == descriptor["bytes"]
            and actual.get("state") == "uploaded",
            "Asset not present in the exact private draft",
        )
        if actual.get("digest"):
            require(
                actual["digest"] == "sha256:" + descriptor["sha256"],
                "GitHub asset digest differs",
            )
        copied, checksum = 0, hashlib.sha256()
        with secure_open(
            API + "/releases/assets/" + str(descriptor["asset_id"]),
            token=self.token,
            headers={
                "Accept": "application/octet-stream",
                "User-Agent": "K5-private-draft-transfer",
            },
        ) as response:
            while block := response.read(
                min(1024**2, descriptor["bytes"] + 1 - copied)
            ):
                copied += len(block)
                require(copied <= descriptor["bytes"], "Asset exceeds pinned bound")
                checksum.update(block)
                destination.write(block)
        require(
            copied == descriptor["bytes"]
            and checksum.hexdigest() == descriptor["sha256"],
            "Private asset content differs",
        )

    def download(self, name, output, *, expected_bytes=None, expected_sha=None):
        require(
            NAME.fullmatch(name) and ".." not in name and not output.exists(),
            "Private transfer output differs",
        )
        self._assert_release()
        temporary = output.with_name(output.name + ".partial")
        require(not temporary.exists(), "Partial transfer already exists")
        inputs = self._input_manifest()
        if name in inputs:
            row = inputs[name]
            require(
                type(row["bytes"]) is int
                and 0 < row["bytes"] <= 1024**3
                and SHA.fullmatch(row["sha256"])
                and isinstance(row["parts"], list)
                and 0 < len(row["parts"]) <= 128,
                "Input identity differs",
            )
            parts = row["parts"]
            require(
                sum(p["bytes"] for p in parts) == row["bytes"],
                "Input part total differs",
            )
            for index, part in enumerate(parts):
                require(
                    part["name"] == name + ".part-" + f"{index:05d}"
                    and 0 < part["bytes"] <= self.part_bytes,
                    "Bounded input part identity differs",
                )
        else:
            actual = self._asset_index().get(name)
            require(
                actual is not None
                and type(actual.get("size")) is int
                and actual["size"] <= 1024**3,
                "Private output asset absent",
            )
            available_sha = expected_sha or (
                actual.get("digest", "").removeprefix("sha256:")
                if actual.get("digest")
                else None
            )
            require(
                isinstance(available_sha, str) and SHA.fullmatch(available_sha),
                "Private output digest is required",
            )
            row = {"bytes": actual["size"], "sha256": available_sha}
            parts = [{"name": name, "asset_id": actual["id"], **row}]
        try:
            with temporary.open("xb") as stream:
                for part in parts:
                    self._get_asset(part, stream)
            require(
                temporary.stat().st_size == row["bytes"]
                and digest(temporary) == row["sha256"],
                "Assembled private input differs",
            )
            if expected_bytes is not None:
                require(
                    row["bytes"] == expected_bytes, "Expected transfer size differs"
                )
            if expected_sha is not None:
                require(row["sha256"] == expected_sha, "Expected transfer hash differs")
            self._assert_release()
            temporary.rename(output)
        finally:
            temporary.unlink(missing_ok=True)

    def upload(self, name, source):
        require(
            NAME.fullmatch(name)
            and ".." not in name
            and source.is_file()
            and not source.is_symlink(),
            "Private upload source differs",
        )
        size = source.stat().st_size
        require(0 < size <= 1024**3, "Private output exceeds bound")
        checksum = digest(source)
        self._assert_release()
        require(name not in self._asset_index(), "Private draft output already exists")
        url = (
            "https://uploads.github.com/repos/"
            + REPOSITORY
            + "/releases/"
            + str(self.release_id)
            + "/assets?name="
            + urllib.parse.quote(name, safe="")
        )
        with (
            source.open("rb") as stream,
            secure_open(
                url,
                token=self.token,
                data=stream,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(size),
                    "User-Agent": "K5-private-draft-transfer",
                },
            ) as response,
        ):
            raw = response.read(1024**2 + 1)
            require(len(raw) <= 1024**2, "Asset upload receipt exceeds bound")
            actual = json.loads(raw)
        require(
            actual.get("name") == name
            and actual.get("size") == size
            and actual.get("state") == "uploaded"
            and type(actual.get("id")) is int
            and actual["id"] > 0
            and actual.get("url") == API + "/releases/assets/" + str(actual["id"]),
            "Private asset upload identity differs",
        )
        if actual.get("digest"):
            require(
                actual["digest"] == "sha256:" + checksum,
                "Private output stored digest differs",
            )
        self._assert_release()
        self._asset_index()[name] = actual
        self.uploaded.append(
            {
                "asset_id": actual["id"],
                "name": name,
                "bytes": size,
                "sha256": checksum,
                "release_id": self.release_id,
                "draft": True,
                "public_release": False,
            }
        )


DraftWorkspace = GitHubDraftWorkspace
