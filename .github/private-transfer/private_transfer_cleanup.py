"""Temporary private draft transfer; never publish releases or Actions artifacts.

The collector writes only short-lived download capabilities to the existing
owner-approved private draft body. URLs and credentials must never enter logs.
The retriever needs no GitHub credential and verifies every byte locally.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPOSITORY = "mkurtgerald/K5-Vision"
RELEASE_ID = 462633257
TAG = "k5-private-beta-transfer-20261129-f0f75069"
OBSERVED_TAG = "untagged-5beddb3133a599d6646f"
API = "https://api.github.com/repos/" + REPOSITORY
RELEASE_URL = API + "/releases/" + str(RELEASE_ID)
CDN = "release-assets.githubusercontent.com"
BEGIN = "<!-- K5-PRIVATE-TRANSFER-INDEX-V1 -->\n"
END = "<!-- END-K5-PRIVATE-TRANSFER-INDEX-V1 -->"
SHA = re.compile(r"[a-f0-9]{64}\Z")
HEAD = re.compile(r"[a-f0-9]{40}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}\Z")
MAX_ASSET = 1024**3
MAX_JSON = 2 * 1024**2
TTL = 300


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def timestamp(value):
    return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def parsed_time(value):
    require(isinstance(value, str) and len(value) <= 64, "Timestamp differs")
    result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "Timestamp timezone absent")
    return result.astimezone(dt.timezone.utc)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def no_links(path):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), "Path alias refused")
    return path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class GitHub:
    def __init__(self, token):
        require(isinstance(token, str) and len(token) >= 16 and not any(c.isspace() for c in token), "GitHub identity unavailable")
        self.token = token
        self._last_delete_started = None
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(self, url, *, method="GET", data=None, accept="application/vnd.github+json"):
        require(url.startswith(API + "/"), "Repository request scope differs")
        require(method in {"GET", "PATCH", "DELETE"}, "Repository method refused")
        if method == "DELETE":
            if self._last_delete_started is not None:
                delay = self._last_delete_started + 1.05 - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
            self._last_delete_started = time.monotonic()
        body = canonical(data) if data is not None else None
        request = urllib.request.Request(url, data=body, method=method, headers={"Authorization": "Bearer " + self.token, "Accept": accept, "User-Agent": "K5-private-draft-transfer", "X-GitHub-Api-Version": "2022-11-28", "Cache-Control": "no-cache", "Content-Type": "application/json"})
        try:
            return self.opener.open(request, timeout=90)
        except urllib.error.HTTPError as error:
            if error.code == 302 and method == "GET" and accept == "application/octet-stream":
                return error
            error.close()
            raise RuntimeError("Private GitHub request refused (HTTP " + str(error.code) + ")") from None
        except (OSError, urllib.error.URLError):
            raise RuntimeError("Private GitHub transport unavailable") from None

    def json(self, url, *, method="GET", data=None):
        with self.request(url, method=method, data=data) as response:
            require(response.status in {200, 204}, "Private metadata status differs")
            if response.status == 204:
                return None
            raw = response.read(MAX_JSON + 1)
            require(len(raw) <= MAX_JSON, "Private metadata exceeds bound")
            return json.loads(raw)

    def release(self, *, tag=TAG):
        value = self.json(RELEASE_URL)
        guard_release(value, tag=tag)
        return value

    def assets(self):
        result = []
        for page in range(1, 21):
            value = self.json(RELEASE_URL + "/assets?per_page=100&page=" + str(page))
            require(isinstance(value, list) and len(value) <= 100, "Asset page differs")
            result.extend(value)
            if len(value) < 100:
                return result
        raise RuntimeError("Private asset inventory exceeds bound")


def guard_release(value, *, tag=TAG):
    require(isinstance(value, dict) and type(value.get("id")) is int and value["id"] == RELEASE_ID and value.get("draft") is True and value.get("published_at") is None and value.get("tag_name") == tag and value.get("url") == RELEASE_URL, "Exact approved private draft guard failed")


def namespace(run_id, attempt):
    require(type(run_id) is int and run_id > 0 and type(attempt) is int and 0 < attempt <= 1000, "Run identity differs")
    return f"run-{run_id}-attempt-{attempt}-"


def inventory_names(value):
    require(isinstance(value, list) and 0 < len(value) <= 80, "Output inventory differs")
    require(all(isinstance(name, str) and NAME.fullmatch(name) and ".." not in name for name in value), "Output name refused")
    require(len({name.casefold() for name in value}) == len(value), "Duplicate output alias refused")
    return sorted(value)


def signed_url(url, now):
    require(isinstance(url, str) and 0 < len(url) <= 8192, "Signed transfer URL differs")
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname == CDN and parsed.port in {None, 443} and not parsed.username and not parsed.password and not parsed.fragment and parsed.path.startswith("/github-production-release-asset/"), "Signed transfer destination refused")
    query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
    require(any(key in query for key in ("sig", "jwt")), "Signed transfer capability absent")
    expiry = now + dt.timedelta(seconds=TTL)
    if "se" in query:
        require(len(query["se"]) == 1, "Signed transfer expiry differs")
        expiry = min(expiry, parsed_time(query["se"][0]))
    require(expiry > now + dt.timedelta(seconds=30), "Signed transfer URL expires too soon")
    return expiry


def supplemental_names(run_id, attempt):
    namespace(run_id, attempt)
    return [f"input-staging-reuse-proof-{run_id}-attempt-{attempt}.zip", f"input-staging-reuse-receipt-{run_id}-attempt-{attempt}.json"]


def asset_descriptor(asset, prefix, allowed, supplemental=()):
    name = asset.get("name")
    require(isinstance(name, str) and NAME.fullmatch(name) and ((name.startswith(prefix) and name[len(prefix):] in allowed) or name in supplemental), "Current run asset name differs")
    require(type(asset.get("id")) is int and asset["id"] > 0 and type(asset.get("size")) is int and 0 < asset["size"] <= MAX_ASSET and asset.get("state") == "uploaded", "Current run asset metadata differs")
    checksum = asset.get("digest", "")
    require(isinstance(checksum, str) and checksum.startswith("sha256:") and SHA.fullmatch(checksum[7:]), "Stored SHA256 digest required")
    require(asset.get("url") == API + "/releases/assets/" + str(asset["id"]), "Asset repository differs")
    logical = name if name in supplemental else name[len(prefix):]
    return {"asset_id": asset["id"], "name": name, "logical_name": logical, "bytes": asset["size"], "sha256": checksum[7:]}


def replace_index(body, envelope):
    require(isinstance(body, str), "Private draft description differs")
    require(body.count(BEGIN) == body.count(END) and body.count(BEGIN) <= 1, "Existing transfer marker differs")
    if BEGIN in body:
        start = body.index(BEGIN)
        finish = body.index(END) + len(END)
        require(start < finish, "Existing transfer marker order differs")
        body = body[:start] + body[finish:]
    text = body + "\n\n" + BEGIN + canonical(envelope).decode("utf-8") + "\n" + END
    require(len(text.encode("utf-8")) <= 120000, "Private transfer index exceeds description bound")
    return text


def extract_index(body):
    require(isinstance(body, str) and body.count(BEGIN) == body.count(END) == 1, "Private transfer index absent")
    start, finish = body.index(BEGIN) + len(BEGIN), body.index(END)
    require(start < finish, "Private transfer index order differs")
    envelope = json.loads(body[start:finish])
    require(isinstance(envelope, dict) and set(envelope) == {"index", "index_sha256"} and SHA.fullmatch(envelope.get("index_sha256", "")) and hashlib.sha256(canonical(envelope["index"])).hexdigest() == envelope["index_sha256"], "Private transfer index integrity differs")
    return envelope


def collect(api, *, source_head, controller_head, run_id, attempt, names, collector_attempt=None, now=None):
    now = utcnow() if now is None else now
    require(HEAD.fullmatch(source_head) and HEAD.fullmatch(controller_head), "Source identity differs")
    collector_attempt = attempt if collector_attempt is None else collector_attempt
    require(type(collector_attempt) is int and attempt <= collector_attempt <= 1000, "Collector attempt precedes the producer")
    allowed = inventory_names(names)
    supplemental = supplemental_names(run_id, attempt)
    prefix = namespace(run_id, attempt)
    api.release()
    assets = [a for a in api.assets() if isinstance(a.get("name"), str) and (a["name"].startswith(prefix) or a["name"] in supplemental)]
    require(len({a["name"].casefold() for a in assets}) == len(assets) and len({a["id"] for a in assets}) == len(assets), "Duplicate private output refused")
    require(any(a.get("name") == prefix + "build-receipt.json" for a in assets), "Current build receipt is absent")
    rows, expires = [], now + dt.timedelta(seconds=TTL)
    for asset in sorted(assets, key=lambda item: item["name"]):
        row = asset_descriptor(asset, prefix, allowed, supplemental)
        api.release()
        # ResponseHeadersRead equivalent: do not read the body on either status.
        with api.request(asset["url"], accept="application/octet-stream") as response:
            require(response.status == 302, "Asset endpoint did not issue a private redirect")
            url = response.headers.get("Location")
        expires = min(expires, signed_url(url, utcnow() if now is None else now))
        row["url"] = url
        rows.append(row)
    require(expires > utcnow() + dt.timedelta(seconds=30), "Transfer collection expired before completion")
    index = {"schema_version": 1, "repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG, "source_head": source_head, "controller_head": controller_head, "run_id": run_id, "run_attempt": attempt, "collector_run_attempt": collector_attempt, "namespace": prefix, "created_at": timestamp(now), "expires_at": timestamp(expires), "beta_qualified": False, "public_release": False, "expected_names": allowed, "supplemental_names": supplemental, "missing_names": sorted(set(allowed) - {r["logical_name"] for r in rows}), "assets": rows}
    envelope = {"index": index, "index_sha256": hashlib.sha256(canonical(index)).hexdigest()}
    release = api.release()
    updated = api.json(RELEASE_URL, method="PATCH", data={"tag_name": TAG, "draft": True, "body": replace_index(release.get("body", ""), envelope)})
    guard_release(updated)
    require(extract_index(updated.get("body", "")) == envelope, "Private transfer index readback differs")
    require(extract_index(api.release().get("body", "")) == envelope, "Private transfer index final readback differs")
    return {"private_index_updated": True, "asset_count": len(rows), "missing_output_count": len(index["missing_names"]), "index_sha256": envelope["index_sha256"], "expires_at": index["expires_at"], "beta_qualified": False}


def validate_index(release, *, source_head, run_id, attempt, now=None, require_fresh=True):
    guard_release(release)
    envelope = extract_index(release.get("body", ""))
    index = envelope["index"]
    now = utcnow() if now is None else now
    require(index.get("schema_version") == 1 and index.get("repository") == REPOSITORY and index.get("release_id") == RELEASE_ID and index.get("tag") == TAG and index.get("source_head") == source_head and HEAD.fullmatch(index.get("controller_head", "")) and index.get("run_id") == run_id and index.get("run_attempt") == attempt and index.get("namespace") == namespace(run_id, attempt) and index.get("beta_qualified") is False and index.get("public_release") is False, "Private transfer execution identity differs")
    created, expiry = parsed_time(index["created_at"]), parsed_time(index["expires_at"])
    require(created <= now + dt.timedelta(seconds=30) and created < expiry <= created + dt.timedelta(seconds=TTL) and (now < expiry or not require_fresh), "Private transfer index expired")
    allowed = inventory_names(index["expected_names"])
    supplemental = supplemental_names(run_id, attempt)
    require(index.get("supplemental_names") == supplemental and type(index.get("collector_run_attempt")) is int and attempt <= index["collector_run_attempt"] <= 1000, "Collector or supplemental identity differs")
    rows = index.get("assets")
    require(isinstance(rows, list) and 0 < len(rows) <= len(allowed) + len(supplemental), "Private output inventory differs")
    require(len({r.get("name", "").casefold() for r in rows}) == len(rows) and len({r.get("asset_id") for r in rows}) == len(rows), "Duplicate private output alias refused")
    live = {a["id"]: a for a in release.get("assets", [])}
    for row in rows:
        require(type(row.get("asset_id")) is int and row["asset_id"] in live, "Indexed asset is absent from current draft metadata")
        descriptor = asset_descriptor(live[row["asset_id"]], index["namespace"], allowed, supplemental)
        require(all(row.get(k) == v for k, v in descriptor.items()), "Current draft and transfer identity differ")
        signed_url(row["url"], now if require_fresh else created)
    require(index.get("missing_names") == sorted(set(allowed) - {r["logical_name"] for r in rows}) and any(r["logical_name"] == "build-receipt.json" for r in rows), "Private output coverage differs")
    return envelope


def download_row(row, output, opener, expiry):
    require(utcnow() < expiry, "Private transfer index expired before download")
    signed_url(row["url"], utcnow())
    temporary = output / (row["name"] + ".partial")
    target = output / row["name"]
    checksum, copied = hashlib.sha256(), 0
    request = urllib.request.Request(row["url"], headers={"User-Agent": "K5-private-local-retention"})
    try:
        with opener.open(request, timeout=300) as response, temporary.open("xb") as stream:
            require(response.status == 200 and response.url == row["url"], "Private download redirect refused")
            length = response.headers.get("Content-Length")
            require(length is None or length == str(row["bytes"]), "Private download size header differs")
            while block := response.read(min(1024**2, row["bytes"] + 1 - copied)):
                copied += len(block)
                require(copied <= row["bytes"], "Private download exceeds pinned size")
                checksum.update(block)
                stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        require(copied == row["bytes"] and checksum.hexdigest() == row["sha256"] and digest(temporary) == row["sha256"], "Private download readback differs")
        # Exclusive link prevents accidental overwrite even if another process races.
        os.link(temporary, target)
        return {k: row[k] for k in ("asset_id", "name", "logical_name", "bytes", "sha256")}
    except (OSError, urllib.error.URLError):
        raise RuntimeError("Private download unavailable; no credential or URL logged") from None
    finally:
        temporary.unlink(missing_ok=True)


def retrieve(release, *, source_head, run_id, attempt, output):
    envelope = validate_index(release, source_head=source_head, run_id=run_id, attempt=attempt)
    output = no_links(output)
    require(not output.exists(), "Retention directory already exists")
    output.mkdir(mode=0o700)
    opener = urllib.request.build_opener(NoRedirect())
    rows = envelope["index"]["assets"]
    expiry = parsed_time(envelope["index"]["expires_at"])
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(download_row, row, output, opener, expiry) for row in rows]
        retained = [future.result() for future in futures]
    receipt = {"schema_version": 1, "repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG, "source_head": source_head, "run_id": run_id, "run_attempt": attempt, "index_sha256": envelope["index_sha256"], "all_indexed_assets_retained": True, "expected_output_count": len(envelope["index"]["expected_names"]), "missing_names": envelope["index"]["missing_names"], "assets": retained, "retained_at": timestamp(utcnow()), "beta_qualified": False}
    path = output / "retention-receipt.json"
    with path.open("xb") as stream:
        stream.write(canonical(receipt) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    require(json.loads(path.read_bytes()) == receipt, "Retention receipt readback differs")
    return {"retained_assets": len(retained), "retention_receipt_sha256": digest(path), "beta_qualified": False}


def restore_tag(api):
    # Already-correct metadata is a read-only no-op; only the exact observed
    # empty untagged state can authorize the narrowly scoped PATCH below.
    current = api.json(RELEASE_URL)
    if current.get("tag_name") == TAG:
        guard_release(current)
        return {"approved_private_tag_restored": False, "already_correct": True, "release_id": RELEASE_ID, "published": False}
    release = api.release(tag=OBSERVED_TAG)
    require(api.assets() == [] and release.get("assets") == [], "Draft tag restoration requires the observed empty private draft")
    updated = api.json(RELEASE_URL, method="PATCH", data={"tag_name": TAG, "draft": True})
    guard_release(updated)
    require(updated.get("body") == release.get("body"), "Draft description changed during tag restoration")
    api.release()
    return {"approved_private_tag_restored": True, "release_id": RELEASE_ID, "published": False}


def cleanup(api, *, receipt, retained_directory, allow_delete_draft=False):
    """Delete only byte-retained indexed outputs; preserve any remaining inputs.

    Deleting the whole draft is refused until every remaining asset has a local
    retention row. This avoids treating output retention as input retention.
    """
    directory = no_links(retained_directory)
    require(receipt.get("all_indexed_assets_retained") is True and receipt.get("repository") == REPOSITORY and receipt.get("release_id") == RELEASE_ID and receipt.get("tag") == TAG, "Verified private retention receipt required")
    release = api.release()
    envelope = extract_index(release.get("body", ""))
    require(receipt.get("index_sha256") == envelope["index_sha256"] and receipt.get("source_head") == envelope["index"]["source_head"] and receipt.get("run_id") == envelope["index"]["run_id"] and receipt.get("run_attempt") == envelope["index"]["run_attempt"], "Retention and private index identity differ")
    rows = receipt.get("assets")
    require(isinstance(rows, list) and len(rows) == len(envelope["index"]["assets"]), "Retention asset coverage differs")
    expected = {r["asset_id"]: r for r in envelope["index"]["assets"]}
    require({r["asset_id"] for r in rows} == set(expected), "Retention asset set differs")
    for row in rows:
        require(all(row.get(k) == expected[row["asset_id"]].get(k) for k in ("name", "logical_name", "bytes", "sha256")), "Retained asset identity differs")
        path = no_links(directory / row["name"])
        require(path.is_file() and path.stat().st_size == row["bytes"] and digest(path) == row["sha256"], "Retained bytes changed; deletion refused")
    live = api.assets()
    present = {a["id"]: a for a in live}
    require(set(expected) <= set(present), "Private outputs changed before cleanup")
    for row in rows:
        asset_descriptor(present[row["asset_id"]], envelope["index"]["namespace"], envelope["index"]["expected_names"], envelope["index"]["supplemental_names"])
    require(not allow_delete_draft or set(present) == set(expected), "Unretained private inputs remain; whole-draft deletion refused")
    for row in rows:
        api.release()
        api.json(API + "/releases/assets/" + str(row["asset_id"]), method="DELETE")
    api.release()
    remaining = api.assets()
    if allow_delete_draft:
        require(remaining == [], "Draft is not empty after retained output cleanup")
        api.json(RELEASE_URL, method="DELETE")
    return {"retained_outputs_deleted": len(rows), "remaining_asset_count": len(remaining), "draft_deleted": allow_delete_draft}


def region_digest(path, offset, length):
    require(type(offset) is int and offset >= 0 and type(length) is int and 0 < length <= MAX_ASSET, "Retained input extent differs")
    path = no_links(path)
    require(path.is_file() and offset + length <= path.stat().st_size, "Retained input extent absent")
    checksum, remaining = hashlib.sha256(), length
    with path.open("rb") as stream:
        stream.seek(offset)
        while remaining:
            block = stream.read(min(1024**2, remaining))
            require(bool(block), "Retained input extent truncated")
            checksum.update(block)
            remaining -= len(block)
    return checksum.hexdigest()


def authorize_cleanup(release, *, receipt, retained_directory, additional_inputs, source_head, run_id, attempt):
    """Run locally before authorizing the remote deletion job.

    Input rows reference exact local files or pinned byte ranges of whole local
    archives, so a pre-existing 12MiB input part need not be downloaded again.
    Only the returned authorization SHA is pinned in the later cleanup source.
    """
    envelope = validate_index(release, source_head=source_head, run_id=run_id, attempt=attempt, require_fresh=False)
    require(receipt.get("all_indexed_assets_retained") is True and receipt.get("repository") == REPOSITORY and receipt.get("release_id") == RELEASE_ID and receipt.get("tag") == TAG and receipt.get("source_head") == source_head and receipt.get("run_id") == run_id and receipt.get("run_attempt") == attempt and receipt.get("index_sha256") == envelope["index_sha256"], "Exact local retention receipt required")
    expected = {row["asset_id"]: row for row in envelope["index"]["assets"]}
    rows = receipt.get("assets")
    require(isinstance(rows, list) and len(rows) == len(expected) and {r["asset_id"] for r in rows} == set(expected), "Local output retention coverage differs")
    output = no_links(retained_directory)
    retained = []
    for row in rows:
        require(all(row.get(k) == expected[row["asset_id"]].get(k) for k in ("name", "logical_name", "bytes", "sha256")), "Local output retention identity differs")
        path = no_links(output / row["name"])
        require(path.is_file() and path.stat().st_size == row["bytes"] and digest(path) == row["sha256"], "Local retained output changed")
        retained.append({k: row[k] for k in ("asset_id", "name", "bytes", "sha256")})
    require(isinstance(additional_inputs, list) and len(additional_inputs) + len(retained) <= 600, "Additional input retention inventory differs")
    for row in additional_inputs:
        require(isinstance(row.get("name"), str) and NAME.fullmatch(row["name"]) and ".." not in row["name"] and type(row.get("asset_id")) is int and row["asset_id"] > 0 and SHA.fullmatch(row.get("sha256", "")), "Retained input identity differs")
        require(region_digest(row["local_path"], row.get("offset", 0), row["bytes"]) == row["sha256"], "Local retained input bytes differ")
        retained.append({k: row[k] for k in ("asset_id", "name", "bytes", "sha256")})
    require(len({r["asset_id"] for r in retained}) == len(retained) and len({r["name"].casefold() for r in retained}) == len(retained), "Duplicate local retention row refused")
    live = release.get("assets")
    require(isinstance(live, list) and {r["asset_id"] for r in retained} == {a["id"] for a in live}, "Every current private asset must have retained bytes before draft deletion")
    by_id = {a["id"]: a for a in live}
    for row in retained:
        asset = by_id[row["asset_id"]]
        require(asset.get("name") == row["name"] and asset.get("size") == row["bytes"] and asset.get("digest") == "sha256:" + row["sha256"] and asset.get("state") == "uploaded" and asset.get("url") == API + "/releases/assets/" + str(row["asset_id"]), "Current private asset and local retention differ")
    return {"schema_version": 1, "operation": "delete_exact_private_draft_after_local_retention", "repository": REPOSITORY, "release_id": RELEASE_ID, "tag": TAG, "source_head": source_head, "run_id": run_id, "run_attempt": attempt, "index_sha256": envelope["index_sha256"], "local_retention_verified": True, "verified_at": timestamp(utcnow()), "assets": sorted(retained, key=lambda row: row["asset_id"])}


def cleanup_authorized(api, *, authorization, expected_sha256):
    """Runner execution requires root's explicit locally verified SHA binding."""
    require(SHA.fullmatch(expected_sha256) and hashlib.sha256(canonical(authorization)).hexdigest() == expected_sha256, "Explicit local cleanup authorization SHA differs")
    require(authorization.get("schema_version") == 1 and authorization.get("operation") == "delete_exact_private_draft_after_local_retention" and authorization.get("repository") == REPOSITORY and authorization.get("release_id") == RELEASE_ID and authorization.get("tag") == TAG and authorization.get("local_retention_verified") is True, "Local cleanup authorization scope differs")
    release = api.release()
    envelope = extract_index(release.get("body", ""))
    require(authorization.get("index_sha256") == envelope["index_sha256"] and authorization.get("source_head") == envelope["index"]["source_head"] and authorization.get("run_id") == envelope["index"]["run_id"] and authorization.get("run_attempt") == envelope["index"]["run_attempt"], "Cleanup authorization and private index differ")
    rows = authorization.get("assets")
    require(isinstance(rows, list) and 0 < len(rows) <= 600 and len({r["asset_id"] for r in rows}) == len(rows), "Cleanup authorization inventory differs")
    live = api.assets()
    require(len({a["id"] for a in live}) == len(live) and {a["id"] for a in live} <= {r["asset_id"] for r in rows}, "Unretained or duplicate private asset appeared after local retention")
    by_id = {a["id"]: a for a in live}
    remaining = [row for row in rows if row["asset_id"] in by_id]
    for row in remaining:
        asset = by_id[row["asset_id"]]
        require(asset.get("name") == row["name"] and asset.get("size") == row["bytes"] and asset.get("digest") == "sha256:" + row["sha256"] and asset.get("state") == "uploaded" and asset.get("url") == API + "/releases/assets/" + str(row["asset_id"]), "Private asset changed after local retention")
    for row in remaining:
        api.json(API + "/releases/assets/" + str(row["asset_id"]), method="DELETE")
    api.release()
    require(api.assets() == [], "Unretained private assets appeared during cleanup")
    api.json(RELEASE_URL, method="DELETE")
    return {"deleted_this_run": len(remaining), "already_absent": len(rows) - len(remaining), "retained_scope_absent": len(rows), "draft_deleted": True, "local_authorization_sha256": expected_sha256}


def runner_guard():
    require(os.environ.get("K5_PRIVATE_DRAFT_USER_APPROVED") == "yes" and os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Approved native private transfer runner required")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    restore = sub.add_parser("restore-tag")
    restore.add_argument("--allow-approved-private-draft-write", action="store_true")
    collector = sub.add_parser("collect")
    collector.add_argument("--source-head", required=True)
    collector.add_argument("--expected-output-names", type=Path, required=True)
    collector.add_argument("--run-id", type=int, required=True)
    collector.add_argument("--attempt", type=int, required=True)
    collector.add_argument("--allow-approved-private-draft-write", action="store_true")
    downloader = sub.add_parser("retrieve")
    downloader.add_argument("--release-json", type=Path, required=True)
    downloader.add_argument("--source-head", required=True)
    downloader.add_argument("--run-id", type=int, required=True)
    downloader.add_argument("--attempt", type=int, required=True)
    downloader.add_argument("--output", type=Path, required=True)
    remover = sub.add_parser("cleanup-retained-outputs")
    remover.add_argument("--retention-receipt", type=Path, required=True)
    remover.add_argument("--retained-directory", type=Path, required=True)
    remover.add_argument("--allow-approved-private-draft-write", action="store_true")
    remover.add_argument("--delete-empty-draft", action="store_true")
    authorizer = sub.add_parser("authorize-cleanup")
    authorizer.add_argument("--release-json", type=Path, required=True)
    authorizer.add_argument("--retention-receipt", type=Path, required=True)
    authorizer.add_argument("--retained-directory", type=Path, required=True)
    authorizer.add_argument("--additional-input-retention", type=Path, required=True)
    authorizer.add_argument("--source-head", required=True)
    authorizer.add_argument("--run-id", type=int, required=True)
    authorizer.add_argument("--attempt", type=int, required=True)
    authorizer.add_argument("--output", type=Path, required=True)
    authorized_remover = sub.add_parser("cleanup-authorized-draft")
    authorized_remover.add_argument("--authorization", type=Path, required=True)
    authorized_remover.add_argument("--authorization-sha256", required=True)
    authorized_remover.add_argument("--allow-approved-private-draft-write", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "retrieve":
            result = retrieve(json.loads(args.release_json.read_bytes()), source_head=args.source_head, run_id=args.run_id, attempt=args.attempt, output=args.output)
        elif args.command == "authorize-cleanup":
            authorization = authorize_cleanup(json.loads(args.release_json.read_bytes()), receipt=json.loads(args.retention_receipt.read_bytes()), retained_directory=args.retained_directory, additional_inputs=json.loads(args.additional_input_retention.read_bytes()), source_head=args.source_head, run_id=args.run_id, attempt=args.attempt)
            target = no_links(args.output)
            with target.open("xb") as stream:
                stream.write(canonical(authorization))
                stream.flush()
                os.fsync(stream.fileno())
            require(json.loads(target.read_bytes()) == authorization, "Cleanup authorization readback differs")
            result = {"local_retention_verified": True, "retained_assets": len(authorization["assets"]), "cleanup_authorization_sha256": digest(target)}
        else:
            require(args.allow_approved_private_draft_write, "Explicit private draft write opt-in required")
            runner_guard()
            api = GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
            if args.command == "restore-tag":
                result = restore_tag(api)
            elif args.command == "collect":
                require(args.run_id == int(os.environ["GITHUB_RUN_ID"]), "Producer and collector run differ")
                result = collect(api, source_head=args.source_head, controller_head=os.environ.get("GITHUB_SHA", ""), run_id=args.run_id, attempt=args.attempt, collector_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), names=json.loads(args.expected_output_names.read_bytes()))
            elif args.command == "cleanup-authorized-draft":
                result = cleanup_authorized(api, authorization=json.loads(args.authorization.read_bytes()), expected_sha256=args.authorization_sha256)
            else:
                result = cleanup(api, receipt=json.loads(args.retention_receipt.read_bytes()), retained_directory=args.retained_directory, allow_delete_draft=args.delete_empty_draft)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        # Never expose exception messages containing an upstream signed URL/token.
        print(json.dumps({"private_transfer_failed": True, "failure_kind": type(error).__name__, "beta_qualified": False}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
