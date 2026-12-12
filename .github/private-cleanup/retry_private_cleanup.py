"""Bounded same-job retries of the unchanged, hash-admitted cleanup helper."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import stat
import sys
import time
import urllib.error
from pathlib import Path

HELPER_SHA = "9fb33404c3fc4660d8c36c50988ab163d1f9ed74c7ca8dbe7f7f203e8b1b92b1"
AUTH_SHA = "90ef42dc9b49868370d027e2829d7a4a0a3c550864187f4dff49456516c8cfe8"
BRANCH = "refs/heads/codex/private-beta-cleanup-20261212-r7-composite-v4"
MAX_ATTEMPTS = 65
MAX_SECONDS = 80 * 60


def require(value):
    if not value:
        raise RuntimeError("Private cleanup retry refused")


class DeadlineReached(RuntimeError):
    pass


class FiniteRateLimitOpener:
    """Observe no more than one finite rate-limit flag; forward original calls."""

    def __init__(self, original, deadline, clock):
        self.original, self.deadline, self.clock = original, deadline, clock

    def open(self, request, *, timeout):
        if self.clock.monotonic() >= self.deadline:
            raise DeadlineReached("Private cleanup deadline reached")
        try:
            return self.original.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            if error.code == 403:
                # The original helper closes this body without reading it.
                # Discard it after retaining one bool; never expose upstream text.
                known = False
                try:
                    raw = error.read(8193)
                    if len(raw) <= 8192:
                        value = json.loads(raw)
                        message = value.get("message") if type(value) is dict else None
                        if type(message) is str:
                            message = message.casefold()
                            known = message.startswith(
                                (
                                    "you have exceeded a secondary rate limit",
                                    "api rate limit exceeded",
                                )
                            )
                except (OSError, ValueError, TypeError):
                    known = False
                error._k5_rate_limited = known
            raise


def finite_integer(value):
    if type(value) is not str or re.fullmatch(r"[0-9]{1,16}", value) is None:
        return None
    return int(value)


def retry_delay(error, attempt, *, now):
    """Classify finite transport facts, never exception text or credential data."""
    fallback = min(600, 60 * 2 ** min(attempt - 1, 4))
    pending, seen = [error], set()
    while pending and len(seen) < 8:
        current = pending.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, DeadlineReached):
            return None
        if isinstance(current, urllib.error.HTTPError):
            code, headers = current.code, current.headers
            after = headers.get("Retry-After") if headers is not None else None
            remaining = (
                headers.get("x-ratelimit-remaining") if headers is not None else None
            )
            reset = headers.get("x-ratelimit-reset") if headers is not None else None
            seconds = finite_integer(after) if after is not None else None
            reset_at = finite_integer(reset) if reset is not None else None
            if after is not None and seconds is None:
                return None
            primary_limited = remaining == "0" and reset_at is not None
            if not (
                code == 429
                or type(code) is int
                and 500 <= code <= 599
                or code == 403
                and (
                    seconds is not None
                    or primary_limited
                    or getattr(current, "_k5_rate_limited", False) is True
                )
            ):
                return None
            delay = fallback if seconds is None and not primary_limited else 60
            if seconds is not None:
                delay = max(delay, seconds)
            if primary_limited:
                delay = max(delay, reset_at - now)
            return delay if math.isfinite(delay) else None
        if isinstance(current, (urllib.error.URLError, TimeoutError, ConnectionError)):
            return fallback
        # Only these exact fixed messages are emitted by the pinned helper's
        # transport wrapper. An unrelated security refusal must not inherit a
        # stale HTTP context and become retryable. Never format an exception.
        arguments = current.args
        if not (
            type(current) is RuntimeError
            and len(arguments) == 1
            and type(arguments[0]) is str
            and (
                arguments[0] == "Private GitHub transport unavailable"
                or re.fullmatch(
                    r"Private GitHub request refused \(HTTP [0-9]{3}\)", arguments[0]
                )
                is not None
            )
        ):
            return None
        for following in (current.__cause__, current.__context__):
            if following is not None and id(following) not in seen:
                pending.append(following)
    return None


def cleanup_with_retries(helper, api, authorization, *, clock=time):
    deadline = clock.monotonic() + MAX_SECONDS
    api.opener = FiniteRateLimitOpener(api.opener, deadline, clock)
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if clock.monotonic() >= deadline:
            raise DeadlineReached("Private cleanup deadline reached")
        try:
            result = helper.cleanup_authorized(
                api, authorization=authorization, expected_sha256=AUTH_SHA
            )
            require(
                result.get("draft_deleted") is True
                and result.get("retained_scope_absent") == 561
            )
            return result
        except Exception as error:  # noqa: BLE001 -- Only the finite transient classifier may retry.
            delay = retry_delay(error, attempt, now=clock.time())
            if (
                delay is None
                or attempt == MAX_ATTEMPTS
                or clock.monotonic() + delay >= deadline
            ):
                raise RuntimeError(
                    "Private cleanup stopped without a successful result"
                ) from None
            print(
                json.dumps(
                    {"cleanup_retry": True, "attempt": attempt, "wait_seconds": delay}
                )
            )
            clock.sleep(delay)
    raise RuntimeError("Private cleanup retry bound reached")


def admitted_file(path, expected):
    path = path.absolute()
    for item in (path, *path.parents):
        info = item.lstat()
        require(
            not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & 0x400
        )
    require(
        stat.S_ISREG(path.stat().st_mode) and 0 < path.stat().st_size <= 2 * 1024**2
    )
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--authorization", type=Path, required=True)
    args = parser.parse_args()
    require(os.name == "nt" and os.environ.get("GITHUB_REF") == BRANCH)
    require(os.environ.get("GITHUB_EVENT_NAME") == "push")
    admitted_file(args.helper, HELPER_SHA)
    authorization_raw = admitted_file(args.authorization, AUTH_SHA)
    spec = importlib.util.spec_from_file_location(
        "reviewed_original_cleanup", args.helper
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    helper.runner_guard()
    authorization = json.loads(authorization_raw)
    require(helper.canonical(authorization) == authorization_raw)
    api = helper.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    result = cleanup_with_retries(helper, api, authorization)
    print(
        json.dumps(
            {"draft_deleted": result["draft_deleted"], "retained_scope_absent": 561}
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 -- No upstream body, metadata, token or exception text.
        print('{"private_cleanup_completed":false}', file=sys.stderr)
        raise SystemExit(1) from None
