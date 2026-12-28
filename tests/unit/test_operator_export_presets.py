"""Assembled browser checks for fixed MP4 duration presets.

Intercepted APIs isolate control behavior; encoded media and installed Windows
qualification remain the responsibility of the native integration checks.
"""

from __future__ import annotations

import importlib.util
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.skipif(
    os.getenv("K5_OPERATOR_BROWSER_ACCEPTANCE") != "1",
    reason="UI behavior proof requires the explicit browser acceptance environment",
)

_SPEC = importlib.util.spec_from_file_location(
    "k5_export_presets_ui_helpers", Path(__file__).with_name("test_operator_web_ui.py")
)
assert _SPEC is not None and _SPEC.loader is not None
_UI = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_UI)

_CAMERA = "34773a56-57d8-4fe2-8818-169c60495612"
_OTHER_CAMERA = "5b8dcf5a-6363-48e1-b5a4-ce5dffb487b8"
_JOB = "b361beca-b036-465a-90ab-5795106a260c"
_SECONDS = (60, 300, 900, 1800, 3600)


@pytest.mark.parametrize("role", ["operator", "viewer"])
def test_duration_presets_keep_start_and_reject_gaps_without_preparing(role):
    browser_api = pytest.importorskip("playwright.sync_api")
    channel = os.getenv(
        "K5_OPERATOR_BROWSER_CHANNEL", "msedge" if os.name == "nt" else "chromium"
    )
    assets = Path(__file__).resolve().parents[2] / "src/k5vision/operator_web"
    account = {"username": "fixture-preset-user", "role": role}
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
    cameras = [
        {"device_id": identifier, "name": name, "status": "live", "recording": True}
        for identifier, name in (
            (_CAMERA, "Preset footage"),
            (_OTHER_CAMERA, "No footage"),
        )
    ]
    mode = {"value": "continuous"}
    prepared, downloads, errors = [], [], []

    def spans():
        if mode["value"] == "continuous":
            return [
                {
                    "recording_id": "generated-contiguous-hour",
                    "started_at": start.isoformat(),
                    "duration_seconds": 3600,
                }
            ]
        return [
            {
                "recording_id": "generated-before-gap",
                "started_at": start.isoformat(),
                "duration_seconds": 600,
            },
            {
                "recording_id": "generated-after-gap",
                "started_at": (start + timedelta(seconds=660)).isoformat(),
                "duration_seconds": 2940,
            },
        ]

    with browser_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel, headless=True)
        context = browser.new_context()
        try:
            context.add_init_script(
                """(() => {
                  window.Hls = {isSupported: () => false};
                  HTMLMediaElement.prototype.play = () => Promise.resolve();
                  HTMLMediaElement.prototype.pause = function () {};
                  HTMLMediaElement.prototype.load = function () {};
                })();"""
            )
            page = context.new_page()
            page.set_default_timeout(10_000)
            page.on(
                "download", lambda download: downloads.append(download.suggested_filename)
            )
            page.on(
                "pageerror", lambda _error: errors.append("uncaught_preset_script_error")
            )

            def intercept(route):
                if _UI._operator_asset(route, assets):
                    return
                path = urlsplit(route.request.url).path
                method = route.request.method
                status, data = 200, {}
                if path == "/api/v1/auth/login":
                    data = {
                        "session_token": (
                            "generated-export-preset-session-token-000000000000000"
                        ),
                        "account": account,
                        "expires_at": (
                            datetime.now(UTC) + timedelta(minutes=5)
                        ).isoformat(),
                        "expires_in_seconds": 300,
                    }
                elif path == "/api/v1/auth/me":
                    data = _UI._ui_core(account)
                elif path == "/api/v1/operator/status":
                    data = {
                        "worker_status": "ready",
                        "server_utc": datetime.now(UTC).isoformat(),
                        "clock": {"status": "observing", "sync_verified": False},
                    }
                elif path == "/api/v1/operator/cameras":
                    data = _UI._ui_inventory(account, cameras, worker_status="ready")
                elif path.endswith("/media-session") and method == "POST":
                    identifier = path.split("/")[-2]
                    data = {
                        "live_url": f"/media/live/{identifier}/index.m3u8",
                        "playback_url": f"/media/playback?path={identifier}",
                    }
                elif path.endswith("/history"):
                    data = {"spans": [] if _OTHER_CAMERA in path else spans()}
                elif path.endswith("/exports") and method == "POST":
                    prepared.append(route.request.post_data_json)
                    data = {
                        "id": _JOB,
                        "status": "queued",
                        "phase": "queued",
                        "bytes": 0,
                    }
                elif path.endswith(f"/exports/{_JOB}"):
                    data = {
                        "id": _JOB,
                        "status": "queued",
                        "phase": "queued",
                        "bytes": 0,
                    }
                elif path in {
                    "/api/v1/auth/logout",
                    "/api/v1/operator/media-session",
                    "/media/playback",
                }:
                    status = 204
                else:
                    status = 404
                route.fulfill(
                    status=status,
                    content_type="application/json",
                    body="" if status == 204 else json.dumps(data),
                )

            def export_response(response):
                return (
                    response.request.method == "POST"
                    and urlsplit(response.url).path.endswith("/exports")
                )

            page.route("**/*", intercept)
            page.goto("http://127.0.0.1:8000/operator/")
            page.locator("#username").fill(account["username"])
            page.locator("#password").fill("generated-human-account-password")
            page.locator("#sign-in-button").click()
            page.locator(
                f'[data-camera-id="{_CAMERA}"] [data-wall-action="recordings"]'
            ).click()
            expect = browser_api.expect
            expect(page.locator("#history-count")).to_have_text("1")
            buttons = [
                page.locator(f"#clip-duration-{seconds}") for seconds in _SECONDS
            ]
            for button in buttons:
                expect(button).to_be_disabled()
            page.locator(".history-item").first.click()
            clip_start = page.locator("#clip-start").input_value()
            link = page.locator("#download-recording")

            if role == "viewer":
                expect(page.locator("#export-panel")).to_be_hidden()
                for button in buttons:
                    expect(button).to_be_disabled()
                assert prepared == []
            else:
                group = page.get_by_role("group", name="Clip duration presets")
                expect(group).to_be_visible()
                for button in buttons:
                    expect(button).to_be_enabled()

                preset = group.get_by_role("button", name="15 min", exact=True)
                preset.focus()
                preset.press("Enter")
                expect(page.locator("#playback-duration")).to_have_value("900")
                expect(preset).to_have_attribute("aria-pressed", "true")
                assert page.locator("#clip-start").input_value() == clip_start
                with page.expect_response(export_response):
                    link.click()
                assert prepared[-1] == {
                    "start": start.isoformat().replace("+00:00", ".000Z"),
                    "duration": 900,
                }
                expect(link).to_have_text("Preparing MP4…")

                hour = group.get_by_role("button", name="1 hour", exact=True)
                hour.click()
                expect(page.locator("#playback-duration")).to_have_value("3600")
                expect(hour).to_have_attribute("aria-pressed", "true")
                expect(preset).to_have_attribute("aria-pressed", "false")
                expect(link).to_have_attribute("aria-disabled", "false")
                expect(link).to_have_text("Prepare MP4 clip")
                assert link.get_attribute("download") is None
                assert page.locator("#clip-start").input_value() == clip_start
                with page.expect_response(export_response):
                    link.click()
                assert prepared[-1]["duration"] == 3600
                assert prepared[-1]["start"] == prepared[0]["start"]

                page.locator("#playback-duration").fill("3601")
                expect(link).to_have_attribute("aria-disabled", "true")
                expect(page.locator("#export-message")).to_contain_text(
                    "1 to 3600 seconds"
                )
                link.click(force=True)
                assert len(prepared) == 2
                assert page.locator("#clip-start").input_value() == clip_start

                page.locator(".camera-item").filter(has_text="No footage").click()
                expect(page.locator("#history-count")).to_have_text("0")
                expect(page.locator("#history-message")).to_contain_text(
                    "No recorded video"
                )
                expect(page.locator("#clip-start")).to_have_value("")
                assert link.get_attribute("href") is None
                for button in buttons:
                    expect(button).to_be_disabled()

                mode["value"] = "gap"
                page.locator(".camera-item").filter(has_text="Preset footage").click()
                expect(page.locator("#history-count")).to_have_text("2")
                page.locator(".history-item").first.click()
                gap_start = page.locator("#clip-start").input_value()
                group.get_by_role("button", name="15 min", exact=True).click()
                expect(page.locator("#playback-duration")).to_have_value("900")
                assert page.locator("#clip-start").input_value() == gap_start
                expect(link).to_have_attribute("aria-disabled", "true")
                expect(page.locator("#export-message")).to_contain_text("recording gap")
                assert link.get_attribute("href") is None
                link.click(force=True)
                assert len(prepared) == 2

                track = page.get_by_role("slider", name="Recording time in UTC")
                track.focus()
                track.press("Home")
                expect(page.locator("#playback-message")).to_contain_text(
                    "No playable recording"
                )
                for button in buttons:
                    expect(button).to_be_disabled()

                page.locator(".history-item").first.click()
                group.get_by_role("button", name="1 min", exact=True).click()
                with page.expect_response(export_response):
                    link.click()
                assert len(prepared) == 3
                expect(link).to_have_text("Preparing MP4…")

            page.locator("#sign-out-button").click()
            expect(page.locator("#sign-in")).to_be_visible()
            expect(page.locator("#workspace")).to_be_hidden()
            expect(page.locator("#clip-start")).to_have_value("")
            expect(page.locator("#playback-duration")).to_have_value("60")
            assert link.get_attribute("href") is None
            assert link.get_attribute("download") is None
            for button in buttons:
                expect(button).to_be_disabled()
                expect(button).to_have_attribute("aria-pressed", "false")
            assert downloads == []
            assert errors == []
        finally:
            context.close()
            browser.close()
