/* K5 Vision local operator workspace. Human tokens remain in memory only.
 * Live-player event wiring adapts MediaMTX v1.21.2's HLS page (MIT).
 * Upstream copyright (c) 2019 aler9; see THIRD_PARTY_NOTICES.md.
 */
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const DAY = 86400000;
  const DURATION_PRESETS = Object.freeze([60, 300, 900, 1800, 3600]);
  const durationPresetButtons = DURATION_PRESETS.map((seconds) => ({ seconds, button: $(`clip-duration-${seconds}`) }));
  const TIME_SAMPLE_MAX_AGE = 30000;
  const RETRY_DELAYS = [1000, 2000, 4000, 8000, 10000];
  const PERSON_BUFFER_GRACE_MS = 5000;
  const CAMERA_PROFILE_REQUEST_MS = 20000;
  const ROLE_PERMISSIONS = Object.freeze({
    viewer: ["cameras.view_live", "cameras.playback"],
    operator: ["cameras.view_live", "cameras.playback", "cameras.export"],
    administrator: ["cameras.view_live", "cameras.playback", "cameras.export", "cameras.manage", "recording.manage", "analytics.manage", "users.manage", "roles.manage", "storage.manage", "time.manage", "integrations.manage", "audit.read"],
  });
  const ADMIN_PERMISSIONS = ["users.manage", "roles.manage", "storage.manage", "time.manage", "integrations.manage", "audit.read"];
  const CAMERA_ERROR_CODES = new Set([
    "discovery_unavailable", "camera_auth_failed", "camera_unreachable",
    "camera_unsupported", "camera_invalid_response", "camera_busy",
    "camera_probe_expired", "camera_profile_unsupported",
    "stream_invalid", "stream_auth_failed", "stream_unsupported", "stream_unreachable", "stream_invalid_response",
  ]);
  const ADMIN_ERROR_CODES = new Set([
    "admin_last_administrator", "admin_username_exists", "admin_capacity",
    "admin_invalid_request", "admin_user_not_found", "admin_unavailable",
  ]);
  const VIDEO_ERRORS = Object.freeze({
    video_unsupported: "This source does not provide supported ONVIF encoder controls.",
    video_auth_failed: "The camera management account was not accepted. Read with a management account below.",
    video_unreachable: "The camera did not respond. Read fresh settings when it is reachable.",
    video_invalid_response: "The camera did not return safe, supported encoder settings.",
    video_settings_expired: "This one-time authorization expired or was consumed. Read fresh settings before applying.",
    video_source_changed: "This camera connection changed. Read fresh settings before applying.",
    video_configuration_conflict: "Camera settings changed after this read. Refresh before applying again.",
    video_shared_configuration: "Acknowledge the shared encoder configuration, then read fresh settings before applying.",
    video_apply_in_progress: "Another encoder change is running. Wait, then read fresh settings.",
    video_busy: "Camera settings are busy. Wait, then read fresh settings.",
    video_outcome_unverified: "The camera may have changed, but the outcome could not be verified. Read fresh settings before another change.",
    video_readback_mismatch: "Camera readback did not match the requested settings. Read fresh values before trying again.",
    video_closed: "Camera settings are unavailable. Read again when the service is ready.",
    video_recorder_unavailable: "The recorder cannot reconcile this camera change. Check recorder health and read fresh settings before trying again.",
    video_codec_unsupported: "This codec cannot be safely changed by K5. Select a supported H.264 configuration.",
    video_options_unavailable: "The camera did not advertise safe encoder options. Its current values remain read-only.",
    video_profile_ambiguous: "K5 could not identify one encoder profile for this enrolled stream. Reconnect using an unambiguous ONVIF profile.",
    video_profile_unidentified: "The enrolled stream could not be matched to an ONVIF encoder profile.",
    video_unsafe_extension: "This encoder uses options K5 cannot safely preserve. Its settings remain read-only.",
    video_inspection_expired: "The camera inspection expired. Read fresh settings before applying.",
    video_invalid_request: "Choose values within the device-advertised options and read fresh settings before retrying.",
    video_apply_cancelled: "This change was cancelled. Read fresh settings to verify the camera before another change.",
  });
  const EXPORT_ERRORS = Object.freeze({
    export_too_large: "This clip exceeds 256 MiB. Select a shorter clip.",
    export_recording_gap: "The clip crosses a recording gap or unavailable footage. Adjust its start or duration.",
    export_busy: "Other clips are being prepared. Wait a moment, then prepare this clip again.",
    export_capacity: "The saved clip cache is full. Wait for older clips to expire, then try again.",
    export_invalid_selection: "Choose a valid recorded UTC start and a clip length from 1 to 3600 seconds.",
    export_file_unavailable: "The prepared MP4 is no longer available. Prepare the clip again.",
    export_cache_unavailable: "The MP4 export storage is unavailable. Check storage and restart K5 before trying again.",
    export_unavailable: "The recording service is unavailable. Check recorder status, then try again.",
    export_preparation_failed: "K5 could not verify a complete, playable MP4. Check available footage or try a shorter clip.",
  });
  const EXPORT_PHASES = Object.freeze({
    queued: "Waiting to prepare the clip…",
    downloading: "Preparing the MP4…",
    validating: "Checking MP4 playback…",
    persisting: "Saving the prepared MP4…",
  });
  const state = {
    token: "", account: null, cameras: [], workerStatus: "ready", selected: null, media: null,
    view: "wall", sessionEpoch: 0, selectionEpoch: 0, requests: new Set(),
    hls: null, nativeLive: false, hlsScript: null, retryTimer: null, retryCount: 0,
    mediaAuthRefreshUsed: false,
    pollTimer: null, cameraPollController: null, expiryTimer: null, selectionController: null,
    spans: [], selectedSpan: null, historyEpoch: 0, historyLoad: null, historyRolling: true, signingOut: false,
    eventSeekEpoch: 0,
    dialogMode: "add", cameraSetupEpoch: 0, diagnostics: null, statusUnavailable: false,
    cameraSetupBusy: false, cameraSetupController: null, cameraProbe: null, cameraProbeTimer: null,
    cameraSetupTarget: null,
    cameraConnectionNotice: null,
    recorderTime: null, sessionExpiresAt: null, sessionExpirySteady: null,
    removeTarget: null, removing: false,
    personEnabled: false, personEpoch: 0, personTimer: null, personController: null,
    personBufferTimer: null, personTransient503: 0,
    personFrameId: 0,
    recordingBusy: false, cameraListEpoch: 0, cameraInventoryFreshAt: 0, navigationEpoch: 0, historyRangeMs: DAY, historyFetchedSteady: 0,
    playbackStart: null, playbackEnd: null, playbackPosition: null, playbackEpoch: 0, selectedStatus: null,
    playbackPrefetch: null, playbackObjectUrl: null, playbackRate: 1,
    exportEpoch: 0, exportController: null, exportJob: null, exportDownloadAllowed: false,
    securityTransition: false, capabilitiesResolved: false,
  };
  let wall = null, timeline = null, administration = null, cameraAnalytics = null, settings = null, cameraVideoSettings = null, cameraRecordingSettings = null;
  const PLAYBACK_CHUNK_SECONDS = 120;
  const MAX_PREFETCH_BYTES = 32 * 1024 * 1024;
  let wallLayoutPending = false;

  function fitCameraWall() {
    if (wallLayoutPending) return;
    wallLayoutPending = true;
    requestAnimationFrame(() => {
      wallLayoutPending = false;
      const grid = $("wall-panel").querySelector(".camera-wall-grid");
      if (grid && state.view === "wall" && !$("workspace").hidden) {
        const top = grid.getBoundingClientRect().top + window.scrollY;
        grid.style.setProperty("--wall-height", `${Math.max(280, window.innerHeight - top - 24)}px`);
      }
    });
  }

  function cameraWall() {
    if (!wall) wall = window.K5CameraWall.create({
      container: $("wall-panel"), request, ensureHls, safeMediaUrl,
      getSession: () => state.signingOut || !allowed("cameras.view_live") ? null : ({ token: state.token, epoch: state.sessionEpoch }),
      onOpenCamera: (deviceId, view = "live") => {
        setView(view, false);
        void selectCamera(deviceId);
      },
    });
    return wall;
  }

  function recordingTimeline() {
    if (!timeline) timeline = window.K5RecordingTimeline.create({
      container: $("recording-timeline"), onSeek: seekRecording,
    });
    return timeline;
  }

  function analyticsWorkspace() {
    if (!cameraAnalytics && window.K5Analytics?.create) cameraAnalytics = window.K5Analytics.create({
      container: $("analytics-panel"), request,
      getSession: () => state.signingOut || !state.capabilitiesResolved ? null : ({ token: state.token, epoch: state.sessionEpoch, account: state.account }),
      onSeek: ({ cameraId, timestamp }) => void seekEventRecording(timestamp, cameraId),
    });
    return cameraAnalytics;
  }

  function adminWorkspace() {
    if (!administration) {
      if (!window.K5Admin?.create) throw new Error("Account administration did not load");
      administration = window.K5Admin.create({
        request,
        getSession: () => state.signingOut || !allowed("users.manage") ? null : ({ token: state.token, epoch: state.sessionEpoch, account: state.account }),
        getCameras: () => state.cameras,
        onSelfChanged: (account, permissionsChanged) => {
          if (!permissionsChanged) {
            state.account = { ...state.account, ...account };
            $("account-name").textContent = account.display_name || account.username;
            renderAccountControls();
            return;
          }
          const token = state.token;
          clearWorkspace("Your account permissions changed. Sign in again.");
          void clearMediaCookie(token);
        },
      });
    }
    return administration;
  }

  function settingsWorkspace() {
    if (!settings && window.K5Settings?.create) settings = window.K5Settings.create({
      request,
      getSession: () => state.signingOut ? null : ({ token: state.token, epoch: state.sessionEpoch, account: state.account }),
      getCameras: () => state.cameras,
      onSecurityTransition: (active) => {
        state.securityTransition = active;
        if (active) {
          clearTimeout(state.pollTimer); clearTimeout(state.expiryTimer);
          state.pollTimer = null; state.expiryTimer = null;
          for (const controller of state.requests) controller.abort();
        } else if (state.token) { scheduleSessionExpiry(); scheduleCameraPoll(); }
      },
      onReauthenticate: () => {
        const token = state.token;
        clearWorkspace("Account security changed. Sign in again.");
        void clearMediaCookie(token);
      },
    });
    return settings;
  }

  function allowed(permission) {
    return state.capabilitiesResolved && Array.isArray(state.account?.effective_permissions)
      && state.account.effective_permissions.includes(permission);
  }

  function resolveCapabilities(value) {
    const account = value?.account, current = state.account, permissions = value?.effective_permissions;
    const ceiling = ROLE_PERMISSIONS[current?.role];
    if (!current || !ceiling || typeof current.id !== "string" || !account
      || account.id !== current.id || account.username !== current.username || account.role !== current.role
      || account.enabled !== true || !Array.isArray(permissions) || permissions.length > ceiling.length
      || new Set(permissions).size !== permissions.length || !permissions.every((p) => ceiling.includes(p))
      || !Array.isArray(account.effective_permissions) || account.effective_permissions.length !== permissions.length
      || JSON.stringify([...account.effective_permissions].sort()) !== JSON.stringify([...permissions].sort())
      || ![null, undefined].includes(account.role_profile_id) && (typeof account.role_profile_id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(account.role_profile_id))
      || value.can_export !== permissions.includes("cameras.export")
      || value.can_manage_users !== permissions.includes("users.manage")
      || value.can_manage_cameras !== permissions.includes("cameras.manage")
      || value.can_view_history !== permissions.includes("cameras.playback")) throw new ApiError(503);
    const exported = canExport();
    state.account = { ...current, ...account, effective_permissions: [...permissions], authority_resolved: true };
    state.capabilitiesResolved = true;
    if (exported && !canExport()) { cancelExport(); disableDownload(); }
    renderAccountControls();
    administration?.refreshAuthority(); settings?.refreshAuthority();
  }

  function suspendCapabilities() {
    state.capabilitiesResolved = false;
    if (state.account) state.account = { ...state.account, effective_permissions: [], authority_resolved: false };
    renderAccountControls(); administration?.refreshAuthority(); settings?.refreshAuthority();
    wall?.hide(); stopLive(); stopPlayback(); cancelExport(); disableDownload();
    renderCameraHeading();
  }
  function canExport() {
    return allowed("cameras.export") && !state.signingOut;
  }

  function renderAccountControls() {
    const account = state.account;
    $("admin-tab").hidden = account?.role !== "administrator" || !ADMIN_PERMISSIONS.some(allowed);
    $("security-tab").hidden = !account || !state.capabilitiesResolved || !window.K5Settings?.create;
    $("add-camera-button").hidden = !allowed("cameras.manage");
    for (const node of $("camera-list").querySelectorAll(".camera-item")) node.disabled = !allowed("cameras.view_live") && !allowed("cameras.playback") && !allowed("cameras.manage") && !allowed("recording.manage");
    $("admin-tab").textContent = allowed("users.manage") ? "Administration" : "Recorder settings";
    $("admin-settings-tab").hidden = !ADMIN_PERMISSIONS.some(allowed);
    $("account-role").title = account?.role === "administrator" ? "Manage users, cameras and recordings"
      : account?.role === "operator" ? "View assigned cameras and export footage" : "Watch assigned live and recorded video";
    $("download-recording").hidden = !canExport();
    $("clip-mark-in").hidden = !canExport();
    $("clip-mark-out").hidden = !canExport();
    $("clip-selection-label").hidden = !canExport();
    $("export-panel").hidden = !canExport();
    updateDurationPresets();
    cameraVideoSettings?.authority();
    cameraRecordingSettings?.authority();
  }

  class ApiError extends Error {
    constructor(status, code = "", clock = null) { super("Request unavailable"); this.status = status; this.code = code; this.clock = clock; }
  }
  class SelectionError extends Error {}

  function message(id, value, error = false) {
    const element = $(id);
    element.textContent = value;
    element.classList.toggle("error", error);
  }

  function notice(value, error = false, owner = "") {
    if (owner !== "camera_connection") state.cameraConnectionNotice = null;
    message("workspace-message", value, error);
    $("workspace-message").hidden = !value;
  }

  function cameraConnectionStatus(camera, workerStatus) {
    if (workerStatus === "unavailable" || camera?.status === "unavailable") return {
      text: "Camera saved. The media service is unavailable. Live video and recording are not confirmed.",
      error: true,
    };
    if (camera?.status === "live") {
      if (workerStatus === "disk_full") return {
        text: "Camera stream is reaching K5. Recording is paused because storage needs attention.",
        error: true,
      };
      return { text: `Camera video is connected. ${recordingDetails(camera).detail}`, error: camera.recording_state === "stalled" || camera.recording_state === "error" };
    }
    if (camera?.status === "disconnected") return {
      text: "Camera saved, but its video stream is disconnected. Check its power, network and video permissions, then use Reconnect camera.",
      error: true,
    };
    return {
      text: "Camera saved. Waiting for its video stream. Live video and recording are not confirmed yet.",
      error: false,
    };
  }

  function renderCameraConnectionNotice(camera) {
    if (!camera || state.cameraConnectionNotice !== camera.device_id) return;
    const result = cameraConnectionStatus(camera, state.workerStatus);
    notice(result.text, result.error, "camera_connection");
  }

  function apiMessage(error, fallback) {
    if (error.status === 401) return "Your session has ended. Sign in again.";
    if (error.status === 403) return "Your account does not have permission for this action.";
    if (error.status === 429) return "Too many requests. Wait a moment and try again.";
    if (error.status === 503) return "The camera service is unavailable. Try again shortly.";
    return fallback;
  }

  async function request(path, options = {}) {
    if (state.signingOut) throw new DOMException("Sign out in progress", "AbortError");
    const controller = new AbortController();
    const timeout = Number.isInteger(options.timeout) && options.timeout >= 1000 && options.timeout <= 120000 ? options.timeout : 15000;
    const signals = [controller.signal, AbortSignal.timeout(timeout)];
    if (options.signal) signals.push(options.signal);
    const signal = AbortSignal.any(signals);
    const token = state.token;
    state.requests.add(controller);
    try {
      const headers = { Accept: "application/json" };
      if (token) headers.Authorization = `Bearer ${token}`;
      if (options.body !== undefined) headers["Content-Type"] = "application/json";
      if (options.rawBody !== undefined) headers["Content-Type"] = "application/octet-stream";
      const response = await fetch(path, {
        method: options.method || "GET", headers, signal,
        credentials: "same-origin", cache: "no-store",
        ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
        ...(options.rawBody !== undefined ? { body: options.rawBody } : {}),
      });
      if (!response.ok) {
        if (response.status === 401 && token && token === state.token && path !== "/api/v1/auth/login" && !state.signingOut && !state.securityTransition) {
          expireSession();
        }
        let code = "", clock = null;
        if (path.startsWith("/api/v1/operator/camera") || path.startsWith("/api/v1/operator/admin/") || path.startsWith("/api/v1/operator/security")) {
          try {
            const detail = (await response.json()).detail;
            const candidate = typeof detail === "string" ? detail : detail?.code;
            if (Object.hasOwn(VIDEO_ERRORS, candidate)) code = candidate;
            if (CAMERA_ERROR_CODES.has(candidate)) {
              code = candidate;
              clock = cameraClockReport(detail?.clock);
            }
            if (path.startsWith("/api/v1/operator/admin/") && ADMIN_ERROR_CODES.has(candidate)) code = candidate;
            if (path.includes("/exports") && Object.hasOwn(EXPORT_ERRORS, candidate)) code = candidate;
            if (window.K5Settings?.errorCodes?.includes(candidate)) code = candidate;
            if (window.K5RecordingSettings?.errorCodes?.includes(candidate)) code = candidate;
          } catch (_) { /* Unknown response text never becomes a user-facing error. */ }
        }
        throw new ApiError(response.status, code, clock);
      }
      if (response.status === 204) return null;
      if (options.responseType === "blob") return await response.blob();
      return await response.json();
    } finally {
      state.requests.delete(controller);
    }
  }

  function currentCamera() {
    return state.cameras.find((camera) => camera.device_id === state.selected) || null;
  }

  function statusDetails(camera) {
    const status = String(camera?.status || "unavailable").toLowerCase();
    if (["online", "live", "ready", "connected"].includes(status)) return { text: "Online", style: "online" };
    if (["connecting", "starting", "pending"].includes(status)) return { text: "Connecting", style: "connecting" };
    if (["offline", "disconnected"].includes(status)) return { text: "Disconnected", style: "offline" };
    return { text: "Unavailable", style: "offline" };
  }

  function recordingDetails(camera) {
    if (!camera) return { text: "No camera selected", detail: "Select a camera to view its recording state.", paused: false };
    const reason = camera.recording_status?.reason;
    if (camera.recording_enabled === false || reason === "operator_paused") return {
      text: "Recording paused", detail: "Recording is paused for this camera. Live video and retained recordings remain available.", paused: true,
    };
    if (state.workerStatus === "disk_full" || reason === "storage_paused") return {
      text: "Storage paused", detail: "Recording is paused because storage needs attention. Check the storage status above.", paused: true,
    };
    const motion = camera.motion_policy_state;
    if (motion === "armed") return {
      text: "Armed · Waiting for motion", detail: "The motion detector is active. New recording starts when an enabled region moves.", paused: false,
    };
    if (motion === "post_capture") return {
      text: "Finishing motion recording", detail: "The motion gate remains open for the saved hold time. Disk activity confirms recorded footage.", paused: false,
    };
    if (motion === "zones_need_review") return {
      text: "Zones need review", detail: "This camera view changed. Review its frozen frame and redraw motion zones before motion recording can resume.", paused: true,
    };
    if (motion === "unavailable") return {
      text: "Motion unavailable", detail: "Motion recording is not confirmed. Check the camera and recorder health.", paused: true,
    };
    if (camera.recording_state === "recording") return {
      text: "Recording", detail: "New recording data has been observed on disk.", paused: false,
    };
    if (camera.recording_state === "stalled" || camera.recording_state === "error") return {
      text: "Recording needs attention", detail: reason === "camera_unavailable"
        ? "No new footage is confirmed while the camera is disconnected. Check the camera connection."
        : "New recording data is not being confirmed. Check the camera and storage status, then reconnect the camera if needed.", paused: true,
    };
    if (camera.status !== "live") return {
      text: "Waiting for video", detail: "Recording will be checked after the camera starts sending video.", paused: false,
    };
    return { text: "Checking recording", detail: "Video is connected. Waiting to confirm new recording data on disk.", paused: false };
  }

  function renderOverview() {
    const cameras = state.cameras;
    $("summary-online").textContent = String(cameras.filter((camera) => camera.status === "live").length);
    $("summary-camera-total").textContent = `${cameras.length} ${cameras.length === 1 ? "camera" : "cameras"} configured`;
    $("summary-recording").textContent = String(cameras.filter((camera) => camera.recording_state === "recording").length);
    const paused = cameras.filter((camera) => camera.recording_enabled === false || camera.recording_state === "paused").length;
    const attention = cameras.filter((camera) => ["stalled", "error"].includes(camera.recording_state)).length;
    $("summary-recording-detail").textContent = attention ? `${attention} need attention${paused ? ` · ${paused} paused` : ""}`
      : paused ? `${paused} paused · Confirmed from disk activity` : "Confirmed from observed disk activity";
    $("summary-storage").textContent = state.statusUnavailable ? "Unavailable" : byteLabel(state.diagnostics?.storage?.recording_bytes) || "—";
    $("summary-storage-detail").textContent = byteLabel(state.diagnostics?.max_recording_bytes)
      ? `${byteLabel(state.diagnostics.max_recording_bytes)} recording limit` : "Checking recording storage";
    $("summary-free").textContent = state.statusUnavailable ? "Unavailable" : byteLabel(state.diagnostics?.storage?.free_bytes) || "—";
    fitCameraWall();
  }

  function resetVideo(video) {
    video.pause();
    video.removeAttribute("src");
    video.load();
  }

  function stopLive(resetRetries = true, preserveInFlightPerson = false) {
    const camera = currentCamera();
    // A same-camera HLS decoder restart cannot revoke an already authorized,
    // immutable sampled-frame POST. Preserve only an in-flight request during
    // a bounded automatic reconnect; deliberate teardown and loss of camera,
    // session, permission or worker authority still abort immediately.
    if (!(preserveInFlightPerson && state.personEnabled && state.personController
      && state.token && !state.signingOut && !state.securityTransition
      && state.capabilitiesResolved && allowed("cameras.view_live")
      && state.view === "live" && camera?.analytics_status === "configured"
      && statusDetails(camera).style === "online" && state.workerStatus !== "unavailable")) {
      stopPersonView();
    }
    clearTimeout(state.retryTimer);
    state.retryTimer = null;
    state.nativeLive = false;
    if (state.hls) { state.hls.destroy(); state.hls = null; }
    $("live-video").onplay = null;
    resetVideo($("live-video"));
    $("live-video-label").hidden = true;
    $("play-live").hidden = true;
    if (resetRetries) state.retryCount = 0;
  }

  function stopPlayback() {
    state.playbackEpoch += 1;
    clearPlaybackPrefetch();
    if (state.playbackObjectUrl) URL.revokeObjectURL(state.playbackObjectUrl);
    state.playbackObjectUrl = null;
    $("playback-video").onloadedmetadata = null;
    resetVideo($("playback-video"));
    state.playbackStart = null;
    state.playbackEnd = null;
    state.playbackPosition = null;
    delete $("playback-video").dataset.utcStart;
    delete $("playback-video").dataset.utcEnd;
    $("playback-clock").textContent = "Choose recorded footage";
    $("playback-clock").removeAttribute("datetime");
    $("playback-toggle").textContent = "Play";
    $("playback-placeholder").hidden = false;
  }

  function livePlaceholder(title, description, retry = false) {
    $("live-placeholder-title").textContent = title;
    $("live-placeholder-description").textContent = description;
    $("live-placeholder").hidden = false;
    $("retry-live").hidden = !retry;
    $("live-video-label").hidden = true;
  }

  function clearWorkspace(reason = "") {
    administration?.hide();
    settings?.hide();
    cameraVideoSettings?.close();
    cameraRecordingSettings?.close();
    state.securityTransition = false;
    cameraAnalytics?.clear();
    cancelExport();
    resetActivation();
    state.cameraInventoryFreshAt = 0;
    state.sessionEpoch += 1;
    state.selectionEpoch += 1;
    state.historyEpoch += 1;
    clearTimeout(state.pollTimer);
    clearTimeout(state.expiryTimer);
    state.pollTimer = null;
    state.expiryTimer = null;
    state.selectionController?.abort();
    wall?.hide();
    timeline?.clear();
    for (const controller of state.requests) controller.abort();
    state.requests.clear();
    stopLive();
    stopPlayback();
    state.token = "";
    state.account = null;
    state.capabilitiesResolved = false;
    state.cameras = [];
    state.workerStatus = "ready";
    state.diagnostics = null;
    state.recorderAlertSignature = "";
    $("recorder-alerts").hidden = true;
    $("recorder-alert-list").replaceChildren();
    $("recorder-alert-history-list").replaceChildren();
    state.statusUnavailable = false;
    state.cameraConnectionNotice = null;
    state.recorderTime = null;
    state.sessionExpiresAt = null;
    state.sessionExpirySteady = null;
    state.removeTarget = null;
    state.removing = false;
    state.selected = null;
    state.media = null;
    state.mediaAuthRefreshUsed = false;
    state.recordingBusy = false;
    state.selectedStatus = null;
    state.view = "wall";
    $("admin-panel").hidden = true;
    $("settings-panel").hidden = true;
    $("security-tab").hidden = true;
    $("security-tab").setAttribute("aria-pressed", "false");
    $("camera-workspace").hidden = false;
    $("admin-tab").hidden = true;
    $("admin-tab").setAttribute("aria-pressed", "false");
    state.historyRangeMs = DAY;
    state.spans = [];
    state.selectedSpan = null;
    $("workspace").hidden = true;
    $("sign-in").hidden = false;
    $("password").value = "";
    resetCameraSetup();
    if ($("add-camera-dialog").open) $("add-camera-dialog").close();
    for (const id of ["remove-camera-dialog", "connection-help-dialog"]) {
      if ($(id).open) $(id).close();
    }
    setRemovalBusy(false);
    $("camera-list").replaceChildren();
    resetHistory();
    $("camera-search").value = "";
    $("sign-in-button").disabled = false;
    $("sign-in-button").textContent = "Sign in →";
    message("sign-in-message", reason, Boolean(reason));
    notice("");
    $("worker-message").hidden = true;
    $("recorder-time-warning").hidden = true;
    $("recorder-time-status").textContent = "Checking recorder time…";
  }

  function clearMediaCookie(token) {
    return fetch("/api/v1/operator/media-session", {
      method: "DELETE", credentials: "same-origin", cache: "no-store",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal: AbortSignal.timeout(5000),
    }).catch(() => null);
  }

  function expireSession() {
    if (state.securityTransition) return;
    const token = state.token;
    if (!token) return;
    clearWorkspace("Your session has ended. Sign in again.");
    void clearMediaCookie(token);
  }

  async function signOut() {
    if (state.signingOut) return;
    state.signingOut = true;
    cancelExport(); disableDownload();
    cameraRecordingSettings?.close();
    administration?.hide();
    closeAddCamera();
    const token = state.token;
    state.sessionEpoch += 1;
    state.selectionEpoch += 1;
    state.historyEpoch += 1;
    clearTimeout(state.pollTimer);
    clearTimeout(state.expiryTimer);
    state.selectionController?.abort();
    wall?.hide();
    for (const controller of state.requests) controller.abort();
    state.requests.clear();
    stopLive();
    stopPlayback();
    $("sign-out-button").disabled = true;
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(5000),
      });
    } catch (_) { /* Local state still closes when the service is unavailable. */ }
    await clearMediaCookie(token);
    clearWorkspace();
    state.signingOut = false;
    $("sign-out-button").disabled = false;
    $("username").focus();
  }

  function renderCameras() {
    const query = $("camera-search").value.trim().toLowerCase();
    const visible = state.cameras.filter((camera) => String(camera.name).toLowerCase().includes(query));
    const fragment = document.createDocumentFragment();
    for (const camera of visible) {
      const status = statusDetails(camera);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "camera-item";
      button.disabled = !allowed("cameras.view_live") && !allowed("cameras.playback") && !allowed("cameras.manage") && !allowed("recording.manage");
      button.classList.toggle("selected", camera.device_id === state.selected);
      button.setAttribute("aria-pressed", String(camera.device_id === state.selected));
      const heading = document.createElement("span");
      heading.className = "camera-item-heading";
      const dot = document.createElement("span");
      dot.className = `small-dot ${status.style}`;
      dot.setAttribute("aria-hidden", "true");
      const name = document.createElement("span");
      name.className = "camera-item-name";
      name.textContent = camera.name;
      heading.append(dot, name);
      const details = document.createElement("span");
      details.className = "camera-item-details";
      details.textContent = `${status.text} · ${recordingDetails(camera).text}`;
      button.append(heading, details);
      button.addEventListener("click", () => void selectCamera(camera.device_id));
      fragment.append(button);
    }
    $("camera-list").replaceChildren(fragment);
    $("camera-count").textContent = String(state.cameras.length);
    if (!state.cameras.length) {
      $("camera-list-message").textContent = state.account?.role === "administrator"
        ? "Add your first camera to begin." : "No cameras are configured. Ask your administrator to add one.";
    } else {
      $("camera-list-message").textContent = visible.length ? "" : "No cameras match your search.";
    }
    renderCameraHeading();
    renderOverview();
    if (state.token && state.view === "wall") cameraWall().update(state.cameras);
  }

  function renderCameraHeading() {
    const camera = currentCamera();
    analyticsWorkspace()?.selectCamera(camera || null);
    const focused = Boolean(camera && state.view !== "wall");
    const recording = recordingDetails(camera);
    $("camera-title").textContent = state.view === "wall" ? "All cameras" : camera?.name || "Select a camera";
    $("camera-subtitle").textContent = state.view === "wall" ? "Live cameras, recording activity and one-click access to recordings."
      : camera ? String(camera.host || "Enrolled camera") : "Select a camera from the wall or camera list.";
    $("connection-badge").hidden = !focused;
    $("recording-badge").hidden = !focused;
    $("camera-video-button").hidden = !focused || !allowed("cameras.manage");
    $("camera-recording-settings-button").hidden = !focused || !allowed("recording.manage");
    $("update-source-button").hidden = !focused || !allowed("cameras.manage");
    $("remove-camera-button").hidden = !focused || !allowed("cameras.manage");
    $("toggle-recording").hidden = !focused || !allowed("recording.manage");
    $("toggle-recording").disabled = state.recordingBusy || state.workerStatus === "unavailable";
    const enabled = camera?.recording_enabled !== false;
    $("toggle-recording").textContent = state.recordingBusy ? "Applying…" : enabled ? "Pause recording" : "Resume recording";
    $("toggle-recording").setAttribute("aria-pressed", String(enabled));
    $("toggle-recording").dataset.enabled = String(enabled);
    $("recent-recordings").hidden = !focused;
    $("live-tab").disabled = !camera || !allowed("cameras.view_live");
    $("history-tab").disabled = !camera || !allowed("cameras.playback");
    $("recording-state-detail").hidden = !focused;
    $("recording-state-detail").textContent = recording.detail;
    $("person-view-panel").hidden = !focused || camera.analytics_status !== "configured";
    $("recording-badge").textContent = recording.text;
    $("recording-badge").classList.toggle("paused", recording.paused);
    $("recording-badge").classList.toggle("waiting", !recording.paused && camera?.recording_state !== "recording");
    if (camera) {
      const status = statusDetails(camera);
      $("connection-badge").textContent = status.text;
      $("connection-badge").className = `status-badge ${status.style}`;
      $("analytics-state").textContent = camera.analytics_status === "configured"
        ? "Person detection ready · Sampled view" : camera.analytics_status === "unavailable"
          ? "Person detection unavailable" : "Person detection not configured";
      if (status.style !== "online" || state.workerStatus === "unavailable") {
        stopPersonView("Sampled view stopped while the camera is unavailable. Start it again after live video returns.");
      }
      if (status.style === "offline" && state.view === "live" && state.media) {
        livePlaceholder("Camera disconnected", "Check the camera’s power and network, or use Reconnect camera to test its account and video stream. Recording history is still available.", true);
        message("live-state", "Camera disconnected");
      }
      if (["disconnected", "connecting", "unavailable"].includes(state.selectedStatus) && camera.status === "live" && state.view === "live" && state.media) {
        state.retryCount = 0;
        void startLive();
      }
      state.selectedStatus = camera.status;
      renderCameraConnectionNotice(camera);
    } else $("analytics-state").textContent = "";
    renderPersonControls();
  }

  function renderWorkerStatus() {
    const reason = state.diagnostics?.storage?.reason;
    const value = state.workerStatus === "disk_full"
      ? reason === "inspection"
        ? "Recording paused: storage could not be checked safely. Check the K5 startup message. Live view and retained recording history remain available."
        : reason === "free_space"
          ? "Recording paused: disk space is low. Free space on the recording drive. K5 checks storage automatically; live view and retained history remain available."
          : "Recording paused: storage limit reached. K5 retires eligible older recordings automatically. Live view and retained recording history remain available."
      : state.workerStatus === "unavailable" ? "Media service is restarting. Recording history will return when the service is ready." : "";
    $("worker-message").textContent = value;
    $("worker-message").hidden = !value;
  }

  function byteLabel(value) {
    if (!Number.isSafeInteger(value) || value < 0) return null;
    if (value < 1024) return `${value} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let size = value / 1024;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1; }
    return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unit]}`;
  }

  function renderRecorderAlerts() {
    const panel = $("recorder-alerts"), data = state.diagnostics?.recorder_alerts;
    const signature = JSON.stringify([state.statusUnavailable, data, state.cameras.map((camera) => [camera.device_id, camera.name])]);
    if (signature === state.recorderAlertSignature) return;
    state.recorderAlertSignature = signature;
    if (!state.token || data?.visible === false || (!data && !state.statusUnavailable)) {
      panel.hidden = true;
      $("recorder-alert-list").replaceChildren();
      $("recorder-alert-history-list").replaceChildren();
      return;
    }
    const labels = {
      recorder_unavailable: "Recorder engine unavailable",
      storage_blocked: "Storage is blocking recording",
      no_new_recording: "No new recording confirmed",
    };
    const recoveries = {
      worker_ready: "Recorder engine is available again",
      storage_ready: "Storage allows recording again",
      recording_observed: "New recording data confirmed",
      camera_removed: "Camera monitoring ended after removal",
    };
    const valid = (row) => row && Object.hasOwn(labels, row.code) && ["active", "resolved"].includes(row.state)
      && (row.camera_id === null || typeof row.camera_id === "string")
      && Number.isFinite(Date.parse(row.occurred_at));
    const malformed = !Array.isArray(data?.active) || !Array.isArray(data?.history)
      || data.active.length > 66 || data.history.length > 20
      || !data.active.every(valid) || !data.history.every(valid);
    const active = malformed || state.statusUnavailable ? [] : data.active;
    const history = malformed || state.statusUnavailable ? [] : data.history.slice(-5).reverse();
    const unavailable = state.statusUnavailable || malformed || data.available !== true;
    panel.hidden = !unavailable && active.length === 0 && history.length === 0;
    panel.classList.toggle("clear", !unavailable && active.length === 0);
    $("recorder-alert-heading").textContent = state.statusUnavailable ? "Recorder status unavailable"
      : unavailable ? "Recorder alert monitoring unavailable"
        : active.length ? `${active.length} recorder alert${active.length === 1 ? "" : "s"} need attention`
          : "No active recorder alerts";
    $("recorder-alert-message").textContent = state.statusUnavailable
      ? "New alerts cannot be checked. Refresh the connection; recording status is unverified."
      : unavailable ? "Alert monitoring or its saved history could not be confirmed. Check the recorder overview and storage."
        : active.length ? "Check camera connections and storage. Alerts remain saved while this workspace is closed."
          : "Recent recorder transitions remain in saved history.";
    const rowElement = (row, historical) => {
      const item = document.createElement("li");
      const camera = state.cameras.find((candidate) => candidate.device_id === row.camera_id);
      const name = row.camera_id ? `${camera?.name || "Camera no longer in this list"}: ` : "";
      const message = historical && row.state === "resolved" ? recoveries[row.resolution] || "Alert cleared" : labels[row.code];
      item.textContent = `${name}${message} · ${utcLabel(row.occurred_at)} UTC`;
      return item;
    };
    $("recorder-alert-list").replaceChildren(...active.map((row) => rowElement(row, false)));
    $("recorder-alert-history-list").replaceChildren(...history.map((row) => rowElement(row, true)));
    $("recorder-alert-history").hidden = history.length === 0;
  }

  function renderDiagnostics() {
    renderRecorderAlerts();
    const diagnostics = state.diagnostics;
    const service = state.statusUnavailable ? "Service status unavailable · Select refresh to retry"
      : state.workerStatus === "ready" ? "Media service ready"
        : state.workerStatus === "disk_full" ? "Recording paused · Storage needs attention"
          : "Media service restarting";
    $("service-status").textContent = service;
    $("service-status").closest(".system-status").classList.toggle("warning", state.statusUnavailable || state.workerStatus !== "ready");
    const storage = diagnostics?.storage;
    const used = byteLabel(storage?.recording_bytes);
    const free = byteLabel(storage?.free_bytes);
    const limit = byteLabel(diagnostics?.max_recording_bytes);
    $("storage-status").textContent = state.statusUnavailable ? "Recording storage status could not be checked."
      : storage?.reason === "inspection" ? `Storage could not be checked safely${limit ? ` · ${limit} recording limit` : ""}`
        : used && free && limit ? `${used} recorded · ${limit} recording limit · ${free} disk free`
          : limit ? `Recording limit ${limit} · Waiting for storage status`
            : "Checking recording storage…";
    const clock = diagnostics?.clock;
    const recorderUtc = recorderNow();
    $("recorder-time-status").textContent = recorderUtc === null
      ? "Recorder time could not be checked. Time synchronization is not verified."
      : `Recorder time: ${utcLabel(recorderUtc)} UTC · Time synchronization is not verified`;
    const changed = clock?.status === "changed";
    const unavailable = recorderUtc === null || clock?.status === "unavailable";
    const step = typeof clock?.last_step_seconds === "number" && Number.isFinite(clock.last_step_seconds)
      ? Math.abs(clock.last_step_seconds).toFixed(1) : null;
    const direction = clock?.last_step_seconds < 0 ? "backward" : "forward";
    $("recorder-time-warning").textContent = changed
      ? `The recorder clock changed${step ? ` by ${step} seconds (${direction})` : ""}. Check Windows Settings → Time & language → Date & time and the camera's NTP settings, then retest the camera connection. Earlier footage may use the previous clock. Age retention uses observed elapsed time to protect footage from clock corrections.`
      : unavailable ? "Recorder time is unavailable. Check Windows time synchronization before relying on recording timestamps." : "";
    $("recorder-time-warning").hidden = !changed && !unavailable;
    $("connection-help-status").textContent = state.workerStatus === "disk_full"
      ? diagnostics?.storage?.reason === "inspection"
        ? "Recording is paused because storage could not be checked safely. Check the K5 startup message for the recording-storage problem. Live view and retained history remain available."
        : "Recording is paused. Free disk space or increase the configured recording limit, then K5 will resume automatically when storage can be admitted. Live view and retained history remain available."
      : state.workerStatus === "unavailable" || state.statusUnavailable
        ? "K5 is checking or restarting its media service. If this persists, confirm K5 is running and check its startup message."
        : "The media service is ready. If a camera stays disconnected or connecting, check the camera settings below.";
    renderOverview();
  }

  async function refreshDiagnostics(signal = null) {
    if (!state.token || state.securityTransition) return;
    const epoch = state.sessionEpoch;
    try {
      const diagnostics = await request("/api/v1/operator/status", { signal });
      if (epoch !== state.sessionEpoch) return;
      if (!diagnostics || !["ready", "unavailable", "disk_full"].includes(diagnostics.worker_status)) throw new ApiError(503);
      state.diagnostics = diagnostics;
      const serverUtc = utcMilliseconds(diagnostics.server_utc);
      state.recorderTime = Number.isFinite(serverUtc) ? { utc: serverUtc, steady: performance.now() } : null;
      state.statusUnavailable = false;
      scheduleSessionExpiry();
      state.workerStatus = diagnostics.worker_status;
      renderWorkerStatus(); renderCameraHeading(); renderDiagnostics();
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.sessionEpoch) return;
      state.statusUnavailable = true;
      state.recorderTime = null;
      renderDiagnostics();
    }
  }

  function clearCameraSelection(title = "Choose a camera to begin", description = "Your live feed will appear here.") {
    cameraRecordingSettings?.close();
    state.selectionEpoch += 1;
    state.selectionController?.abort();
    stopLive(); stopPlayback();
    state.selected = null; state.media = null;
    state.cameraConnectionNotice = null;
    notice("");
    resetHistory(); renderCameras();
    livePlaceholder(title, description);
    message("live-state", "No camera selected");
    if (state.token) setView("wall", false);
  }

  async function refreshCameras(selectFirst = false, signal = null) {
    if (!state.token || state.securityTransition) return;
    const epoch = state.sessionEpoch;
    const navigationEpoch = state.navigationEpoch;
    const cameraListEpoch = ++state.cameraListEpoch;
    try {
      let data;
      try {
        data = await request("/api/v1/operator/cameras", { signal });
      } catch (error) {
        // A stalled inventory query is not proof of revoked account authority.
        // Only preserve an existing session when independently reauthorized;
        // explicit denials, changed grants and malformed data still fail closed.
        const temporary = [429, 502, 503, 504].includes(error.status)
          || error.name === "TimeoutError" || error instanceof TypeError;
        const inventoryAge = performance.now() - state.cameraInventoryFreshAt;
        if (!temporary || !state.capabilitiesResolved || !state.account
          || state.cameraInventoryFreshAt <= 0 || inventoryAge > 30000
          || state.signingOut || state.securityTransition) throw error;
        try {
          const verified = await request("/api/v1/operator/capabilities", { timeout: 4000, signal });
          if (epoch !== state.sessionEpoch || cameraListEpoch !== state.cameraListEpoch
            || !state.token || state.signingOut || state.securityTransition) return;
          const previous = state.account;
          const sameCameraGrant = JSON.stringify(verified?.account?.camera_access ?? null)
            === JSON.stringify(previous.camera_access ?? null);
          const sameRolePolicy = (verified?.account?.role_profile_id ?? null)
            === (previous.role_profile_id ?? null);
          const samePermissions = Array.isArray(verified?.effective_permissions)
            && JSON.stringify([...verified.effective_permissions].sort())
              === JSON.stringify([...(previous.effective_permissions || [])].sort());
          if (!sameCameraGrant || !sameRolePolicy || !samePermissions) throw new ApiError(403);
          resolveCapabilities(verified);
          $("camera-list-message").textContent =
            "Camera list unavailable. Account access reverified; retrying inventory.";
          return false;
        } catch (_) {
          // Do not use stale grants if independent account proof fails.
          throw error;
        }
      }
      if (epoch !== state.sessionEpoch || cameraListEpoch !== state.cameraListEpoch) return;
      if (!Array.isArray(data.cameras)) throw new ApiError(503);
      const restoreWall = !state.capabilitiesResolved;
      resolveCapabilities(data.capabilities);
      state.workerStatus = ["ready", "unavailable", "disk_full"].includes(data.worker_status) ? data.worker_status : "ready";
      renderWorkerStatus();
      state.cameras = data.cameras.filter((camera) => camera && typeof camera.device_id === "string" && typeof camera.name === "string");
      state.cameraInventoryFreshAt = performance.now();
      administration?.refreshCameras();
      settings?.refreshCameras();
      cameraVideoSettings?.inventory();
      cameraRecordingSettings?.inventory(state.cameras);
      renderCameras();
      if (restoreWall && state.view === "wall" && allowed("cameras.view_live")) cameraWall().show(state.cameras);
      if (state.selected && !currentCamera() && !["admin", "settings"].includes(state.view)) {
        clearCameraSelection("Camera unavailable", "Select another camera or refresh the camera list.");
      }
      if (selectFirst && !state.selected && state.cameras.length &&
        navigationEpoch === state.navigationEpoch && ["live", "history"].includes(state.view)) await selectCamera(state.cameras[0].device_id);
      return true;
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.sessionEpoch || cameraListEpoch !== state.cameraListEpoch) return;
      suspendCapabilities();
      $("camera-list-message").textContent = apiMessage(error, "Camera list unavailable. Select refresh to try again.");
      return false;
    }
  }

  function scheduleCameraPoll() {
    clearTimeout(state.pollTimer);
    if (!state.token || state.securityTransition) return;
    state.pollTimer = setTimeout(async () => {
      // Native cold-start inference competes with four live decoders on
      // Windows. Do not let an unrelated inventory timeout revoke an
      // in-flight immutable, server-reauthorized person frame. This skips
      // only background polling until the bounded request completes; login,
      // session expiry, explicit security changes and media authorization
      // continue to revoke immediately.
      if (state.personController) {
        scheduleCameraPoll();
        return;
      }
      const controller = new AbortController();
      state.cameraPollController = controller;
      try {
        await Promise.all([
          refreshCameras(false, controller.signal),
          refreshDiagnostics(controller.signal),
        ]);
      } finally {
        if (state.cameraPollController === controller) state.cameraPollController = null;
      }
      scheduleCameraPoll();
    }, 3000);
  }

  function safeMediaUrl(value, expectedPrefix) {
    if (typeof value !== "string" || !value.startsWith("/")) throw new ApiError(503);
    const url = new URL(value, location.origin);
    if (url.origin !== location.origin || !url.pathname.startsWith(expectedPrefix) || url.username || url.password || url.hash) throw new ApiError(503);
    return url.pathname + url.search;
  }

  async function selectCamera(deviceId) {
    if (!state.token || state.signingOut) return;
    if (!allowed("cameras.view_live") && !allowed("cameras.playback")) {
      const camera = state.cameras.find((item) => item.device_id === deviceId);
      if (camera && (canManageCameras() || allowed("recording.manage"))) {
        cameraVideoSettings?.selection(deviceId); cameraRecordingSettings?.selection(deviceId); state.selected = deviceId;
        if (state.view === "wall") setView("live", false); renderCameras();
        if (canManageCameras()) cameraVideoWorkspace().open(camera); else recordingSettingsWorkspace().open(camera);
      }
      return;
    }
    cameraVideoSettings?.selection(deviceId);
    cameraRecordingSettings?.selection(deviceId);
    state.navigationEpoch += 1;
    if (["wall", "admin"].includes(state.view)) setView(allowed("cameras.view_live") ? "live" : "history", false);
    state.selectionController?.abort();
    state.selectionController = new AbortController();
    const epoch = ++state.selectionEpoch;
    state.historyEpoch += 1;
    state.selected = deviceId;
    state.media = null;
    state.mediaAuthRefreshUsed = false;
    state.selectedStatus = null;
    stopLive(); stopPlayback(); resetHistory();
    if (state.cameraConnectionNotice !== deviceId) {
      state.cameraConnectionNotice = null;
      notice("");
    }
    renderCameras();
    livePlaceholder("Connecting to camera", "Opening your live view…");
    message("live-state", "Connecting…");
    try {
      const media = await request(`/api/v1/operator/cameras/${encodeURIComponent(deviceId)}/media-session`, {
        method: "POST", signal: state.selectionController.signal,
      });
      if (epoch !== state.selectionEpoch) return;
      state.media = {
        live_url: safeMediaUrl(media.live_url, "/media/live/"),
        playback_url: safeMediaUrl(media.playback_url, "/media/playback"),
      };
      if (state.view === "live") await startLive(epoch);
      else if (state.view === "history") await loadHistory();
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.selectionEpoch || !state.token) return;
      const value = apiMessage(error, "Camera media is unavailable. Try reconnecting.");
      livePlaceholder("Camera unavailable", value, true);
      message("live-state", "Live view unavailable");
      if (state.view === "history") message("history-message", value, true);
    }
  }

  function ensureHls() {
    if (window.Hls) return Promise.resolve();
    if (state.hlsScript) return state.hlsScript;
    state.hlsScript = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "/media/hls.js";
      script.onload = () => {
        if (window.Hls) resolve();
        else { state.hlsScript = null; script.remove(); reject(new ApiError(503)); }
      };
      script.onerror = () => { state.hlsScript = null; script.remove(); reject(new ApiError(503)); };
      document.head.append(script);
    });
    return state.hlsScript;
  }

  function scheduleLiveRetry(epoch, reason) {
    if (epoch !== state.selectionEpoch || !state.token || state.view !== "live") return;
    if (state.retryCount >= RETRY_DELAYS.length) {
      // Exhausted retries are a real stop, not transient buffering. Revoke the
      // frozen frame, clear its overlay and refuse another in-flight request.
      stopLive(false);
      livePlaceholder("Live view disconnected", "The connection could not be restored. Recording history may still be available.", true);
      message("live-state", "Disconnected · Select reconnect to try again");
      return;
    }
    stopLive(false, true);
    const delay = RETRY_DELAYS[state.retryCount++];
    livePlaceholder("Reconnecting", reason);
    message("live-state", `Reconnecting · Attempt ${state.retryCount} of ${RETRY_DELAYS.length}`);
    state.retryTimer = setTimeout(() => void startLive(epoch, true), delay);
  }

  async function recoverMediaAccess(epoch) {
    const session = state.sessionEpoch, token = state.token, deviceId = state.selected;
    if (!token || !deviceId || epoch !== state.selectionEpoch || state.view !== "live" || state.signingOut) return;
    const current = () => session === state.sessionEpoch && token === state.token
      && epoch === state.selectionEpoch && deviceId === state.selected
      && state.view === "live" && !state.signingOut;
    stopLive(false);
    if (state.mediaAuthRefreshUsed) {
      livePlaceholder("Media access unavailable", "Media access could not be restored. Select reconnect to try again.", true);
      message("live-state", "Live view unavailable · Select reconnect to try again");
      return;
    }
    state.mediaAuthRefreshUsed = true;
    livePlaceholder("Restoring media access", "Checking your existing camera access…");
    message("live-state", "Restoring media access…");
    try {
      const media = await request(`/api/v1/operator/cameras/${encodeURIComponent(deviceId)}/media-session`, {
        method: "POST", signal: state.selectionController?.signal,
      });
      if (!current()) return;
      state.media = {
        live_url: safeMediaUrl(media.live_url, "/media/live/"),
        playback_url: safeMediaUrl(media.playback_url, "/media/playback"),
      };
      await startLive(epoch);
    } catch (error) {
      if (error.name === "AbortError" || !current()) return;
      livePlaceholder("Media access unavailable", apiMessage(error, "Media access could not be restored. Select reconnect to try again."), true);
      message("live-state", "Live view unavailable · Select reconnect to try again");
    }
  }

  function canSamplePerson() {
    const video = $("live-video");
    const camera = currentCamera();
    return Boolean(state.token && !state.signingOut && state.view === "live"
      && camera?.analytics_status === "configured" && statusDetails(camera).style === "online"
      && state.workerStatus !== "unavailable" && video.readyState >= 2 && !video.paused
      && video.videoWidth > 0 && video.videoHeight > 0);
  }

  function renderPersonControls() {
    $("toggle-person-view").textContent = state.personEnabled ? "Stop sampled view" : "Start sampled view";
    $("toggle-person-view").setAttribute("aria-pressed", String(state.personEnabled));
    $("toggle-person-view").disabled = !state.personEnabled && !canSamplePerson();
  }

  function stopPersonView(reason = "Select Start sampled view while live video is playing. Samples are processed locally and are not saved.") {
    state.personEnabled = false;
    state.personTransient503 = 0;
    state.personEpoch += 1;
    clearTimeout(state.personTimer);
    state.personTimer = null;
    clearTimeout(state.personBufferTimer);
    state.personBufferTimer = null;
    state.personController?.abort();
    state.personController = null;
    const canvas = $("person-view-canvas");
    canvas.width = 0; canvas.height = 0; canvas.hidden = true;
    message("person-view-message", reason);
    renderPersonControls();
  }

  function validPersonBox(box) {
    return box && box.category === "person"
      && [box.confidence, box.x_min, box.y_min, box.x_max, box.y_max].every((value) => Number.isFinite(value) && value >= 0 && value <= 1)
      && box.x_min < box.x_max && box.y_min < box.y_max;
  }

  async function samplePerson(epoch) {
    if (!state.personEnabled || epoch !== state.personEpoch) return;
    if (!canSamplePerson()) {
      const camera = currentCamera();
      // A retry after HTTP 429 can land while HLS is briefly rebuffering.
      // Honor the existing five-second stalled-video guard instead of ending
      // the authenticated sampling session before that guard can decide.
      // Do not capture pixels or submit a request without decoded live video.
      if (state.personBufferTimer !== null && state.token && !state.signingOut
        && state.view === "live" && camera?.analytics_status === "configured"
        && statusDetails(camera).style === "online" && state.workerStatus !== "unavailable") {
        state.personTimer = setTimeout(() => void samplePerson(epoch), 250);
        return;
      }
      stopPersonView("Sampled view stopped while live video is unavailable. Start it again when video returns.");
      return;
    }
    const began = performance.now();
    const cameraId = state.selected;
    const video = $("live-video");
    const scale = Math.min(1, 544 / video.videoWidth, 320 / video.videoHeight);
    const width = Math.max(1, Math.floor(video.videoWidth * scale));
    const height = Math.max(1, Math.floor(video.videoHeight * scale));
    const capture = document.createElement("canvas");
    capture.width = width; capture.height = height;
    let snapshot = null;
    let pixels = null;
    const controller = new AbortController();
    let busyRetryDelayMs = null;
    state.personController = controller;
    try {
      const context = capture.getContext("2d", { willReadFrequently: true });
      context.drawImage(video, 0, 0, width, height);
      snapshot = context.getImageData(0, 0, width, height);
      capture.width = 0; capture.height = 0;
      pixels = new Uint8Array(snapshot.data.length);
      for (let offset = 0; offset < pixels.length; offset += 4) {
        pixels[offset] = snapshot.data[offset + 2];
        pixels[offset + 1] = snapshot.data[offset + 1];
        pixels[offset + 2] = snapshot.data[offset];
        pixels[offset + 3] = 255;
      }
      const frameId = state.personFrameId = (state.personFrameId + 1) % 2147483648;
      const query = new URLSearchParams({ width: String(width), height: String(height), frame_id: String(frameId) });
      const result = await request(`/api/v1/operator/cameras/${encodeURIComponent(cameraId)}/person-view?${query}`, {
        method: "POST", rawBody: pixels, signal: controller.signal, timeout: 24000,
      });
      // This immutable frame may finish during a transient HLS rebuffer.
      // Preserve the selected camera, analytics and session validity checks;
      // stream teardown and sign-out still abort the pending request.
      const selectedCamera = currentCamera();
      if (epoch !== state.personEpoch || !state.personEnabled || cameraId !== state.selected
        || !state.token || state.signingOut || state.view !== "live"
        || selectedCamera?.analytics_status !== "configured"
        || statusDetails(selectedCamera).style !== "online"
        || state.workerStatus === "unavailable") return;
      if (!result || result.frame_id !== frameId || !["active", "busy", "unavailable"].includes(result.status)
        || !Array.isArray(result.boxes) || result.boxes.length > 32 || !result.boxes.every(validPersonBox)) throw new ApiError(503, "person_contract_invalid");
      if (result.status === "unavailable") {
        stopPersonView("Person detection is unavailable. Live video and recording continue. Start sampled view to retry.");
        return;
      }
      if (result.status === "busy") {
        // A compiling native worker should not be flooded with raw frame uploads.
        busyRetryDelayMs = 1500;
        // Busy has no boxes. Never erase the last valid frozen-frame overlay
        // while another native worker owns inference capacity.
        if ($("person-view-canvas").hidden) message("person-view-message", "Person detection is busy. Waiting for the next sample…");
      } else {
        // Only a genuine active response resets the bounded transient-error
        // budget. Alternating HTTP 429/503 cannot retry without limit.
        state.personTransient503 = 0;
        // The response belongs to this exact frozen sample, never the moving
        // live player. Publish frame and boxes together in one canvas update.
        const canvas = $("person-view-canvas");
        canvas.width = width; canvas.height = height;
        const output = canvas.getContext("2d");
        output.putImageData(snapshot, 0, 0);
        output.strokeStyle = "#68d2a4"; output.fillStyle = "#68d2a4";
        output.lineWidth = 2; output.font = "12px Segoe UI, sans-serif";
        for (const box of result.boxes) {
          const x = box.x_min * width; const y = box.y_min * height;
          output.strokeRect(x, y, (box.x_max - box.x_min) * width, (box.y_max - box.y_min) * height);
          output.fillText(`Person ${Math.round(box.confidence * 100)}%`, x + 3, Math.max(14, y - 4));
        }
        canvas.hidden = false;
        message("person-view-message", `${result.boxes.length} ${result.boxes.length === 1 ? "person" : "people"} in this sample · Samples are not saved or recorded as events.`);
      }
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.personEpoch || !state.token) return;
      if (error.status === 429) {
        // Preserve finite polling, but give cold native compilation CPU room.
        busyRetryDelayMs = 1500;
        if ($("person-view-canvas").hidden) message("person-view-message", "Person detection is busy. Waiting for the next sample…");
      } else if (error.status === 503 && error.code !== "person_contract_invalid"
        && state.personTransient503 < 2 && canSamplePerson()) {
        // A transient local service fault must not permanently disable an
        // otherwise healthy installed view after one request. Retry at most
        // twice; malformed successful responses still fail closed immediately.
        // Each request owns a fresh frame and is reauthorized server-side.
        state.personTransient503 += 1;
        if ($("person-view-canvas").hidden) message("person-view-message", "Person detection is temporarily unavailable. Retrying…");
      } else {
        stopPersonView(apiMessage(error, "Person detection is unavailable. Live video and recording continue. Start sampled view to retry."));
      }
    } finally {
      pixels?.fill(0);
      snapshot?.data.fill(0);
      capture.width = 0; capture.height = 0;
      if (state.personController === controller) state.personController = null;
      if (state.personEnabled && epoch === state.personEpoch) {
        state.personTimer = setTimeout(() => void samplePerson(epoch),
          busyRetryDelayMs ?? Math.max(0, 500 - (performance.now() - began)));
      }
    }
  }

  async function startLive(epoch = state.selectionEpoch, preserveInFlightPerson = false) {
    if (!state.media || state.view !== "live" || !state.token) return;
    const url = state.media.live_url;
    try {
      await ensureHls();
      if (epoch !== state.selectionEpoch || state.view !== "live" || !state.token || state.signingOut) return;
      stopLive(false, preserveInFlightPerson);
      livePlaceholder("Opening live view", "Waiting for camera video…");
      const video = $("live-video");
      video.muted = true;
      if (window.Hls.isSupported()) {
        const hls = new window.Hls({ maxLiveSyncPlaybackRate: 1.5, manifestLoadingMaxRetry: 1, levelLoadingMaxRetry: 1, fragLoadingMaxRetry: 1 });
        state.hls = hls;
        hls.on(window.Hls.Events.ERROR, (_event, data) => {
          if (!data.fatal || hls !== state.hls || epoch !== state.selectionEpoch) return;
          if (data.response?.code === 401 || data.response?.code === 403) { void recoverMediaAccess(epoch); return; }
          if (data.details === "manifestIncompatibleCodecsError") {
            stopLive();
            livePlaceholder("Video format unavailable", "Select an H.264 stream in your camera settings, then reconnect.", true);
            message("live-state", "Unsupported video format");
            return;
          }
          scheduleLiveRetry(epoch, "The camera may be offline. Waiting for the connection to return…");
        });
        hls.on(window.Hls.Events.MEDIA_ATTACHED, () => hls.loadSource(url));
        hls.on(window.Hls.Events.MANIFEST_PARSED, () => {
          if (hls !== state.hls || epoch !== state.selectionEpoch) return;
          void video.play().catch(() => {
            $("live-placeholder").hidden = true;
            $("play-live").hidden = false;
            message("live-state", "Ready · Select play to begin");
          });
        });
        video.onplay = () => {
          if (Number.isFinite(hls.liveSyncPosition)) video.currentTime = hls.liveSyncPosition;
        };
        hls.attachMedia(video);
      } else if (video.canPlayType("application/vnd.apple.mpegurl")) {
        state.nativeLive = true;
        video.src = url;
        await video.play().catch(() => { $("live-placeholder").hidden = true; $("play-live").hidden = false; });
      } else {
        livePlaceholder("Video playback unavailable", "Use a current version of Microsoft Edge or Chrome.");
        message("live-state", "Browser playback unavailable");
      }
    } catch (error) {
      if (epoch !== state.selectionEpoch || !state.token || state.view !== "live") return;
      scheduleLiveRetry(epoch, "The live player is unavailable. Trying again…");
    }
  }

  function setView(view, load = true) {
    if (state.signingOut || state.securityTransition) return;
    if (!["wall", "live", "history", "admin", "settings"].includes(view)) return;
    if (view === "admin" && !allowed("users.manage")) return;
    if (view === "live" && !allowed("cameras.view_live") || view === "history" && !allowed("cameras.playback")) return;
    const previous = state.view;
    state.navigationEpoch += 1;
    state.view = view;
    $("camera-workspace").hidden = ["admin", "settings"].includes(view);
    $("admin-panel").hidden = view !== "admin";
    $("settings-panel").hidden = view !== "settings";
    $("security-tab").setAttribute("aria-pressed", String(view === "settings"));
    $("admin-tab").setAttribute("aria-pressed", String(view === "admin"));
    if (previous === "admin" && view !== "admin") administration?.hide();
    if (previous === "settings" && view !== "settings") settings?.hide();
    $("recorder-overview").open = view !== "wall";
    $("wall-panel").hidden = view !== "wall";
    $("live-panel").hidden = view !== "live";
    $("history-panel").hidden = view !== "history";
    analyticsWorkspace()?.setVisible(view === "history");
    if (view !== "history") { cancelExport(); disableDownload(); }
    for (const value of ["wall", "live", "history"]) {
      $(`${value}-tab`).classList.toggle("active", view === value);
      if (view === value) $(`${value}-tab`).setAttribute("aria-current", "page");
      else $(`${value}-tab`).removeAttribute("aria-current");
    }
    if (view === "admin") {
      state.selectionEpoch += 1;
      state.historyEpoch += 1;
      state.selectionController?.abort();
      wall?.hide(); stopLive(); stopPlayback();
      try { adminWorkspace().show(); }
      catch (_) { message("admin-message", "Administration could not load. Refresh the workspace to try again.", true); }
    } else if (view === "settings") {
      state.selectionEpoch += 1;
      state.historyEpoch += 1;
      state.selectionController?.abort();
      wall?.hide(); stopLive(); stopPlayback();
      settingsWorkspace()?.show(state.settingsSection || null);
      state.settingsSection = null;
    } else if (view === "wall") {
      if (state.cameraConnectionNotice) notice("");
      state.selectionEpoch += 1;
      state.selectionController?.abort();
      stopLive(); stopPlayback();
      if (state.token) cameraWall().show(state.cameras);
      fitCameraWall();
    } else {
      wall?.hide();
      if (view === "history") {
        stopLive();
        if (load && state.selected) {
          if (state.media && !state.selectionController?.signal.aborted) void loadHistory();
          else void selectCamera(state.selected);
        }
      } else {
        stopPlayback();
        if (load && state.selected) {
          if (state.media && !state.selectionController?.signal.aborted) void startLive();
          else void selectCamera(state.selected);
        }
      }
    }
    renderCameraHeading();
  }

  function utcInput(date, seconds = false) { return date.toISOString().slice(0, seconds ? 23 : 16); }
  function parseUtc(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?$/.test(value)) return new Date(NaN);
    return new Date(`${value.length === 16 ? value + ":00" : value}Z`);
  }
  function utcMilliseconds(value) {
    return typeof value === "string" && value.length <= 32 &&
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value) ? Date.parse(value) : NaN;
  }
  function spanStartMilliseconds(value) {
    const milliseconds = Date.parse(value);
    const fraction = typeof value === "string" ? value.match(/\.([0-9]+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] : null;
    // JavaScript truncates finer timestamps. Move forward, never before the recording.
    return milliseconds + (fraction && /[1-9]/.test(fraction.slice(3)) ? 1 : 0);
  }
  function utcLabel(value, includeDate = true) {
    const date = new Date(value);
    if (!Number.isFinite(date.getTime())) return "Unavailable";
    return date.toISOString().replace("T", " ").slice(includeDate ? 0 : 11, 19);
  }
  function durationLabel(milliseconds) {
    if (milliseconds < 1000) return "Less than 1 sec";
    const seconds = Math.max(1, Math.round(milliseconds / 1000));
    if (seconds < 60) return `${seconds} sec`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60 ? `${seconds % 60} sec` : ""}`.trim();
    return `${Math.floor(seconds / 3600)} hr ${Math.floor((seconds % 3600) / 60)} min`;
  }

  function setLastDay() {
    const current = recorderNow();
    if (current === null) return false;
    // Keep recorder-anchored subsecond UTC so freshly recorded events remain in range.
    const end = new Date(current);
    $("history-start").value = utcInput(new Date(end.getTime() - state.historyRangeMs), true);
    $("history-end").value = utcInput(end, true);
    $("history-day").value = "";
    // Retained recording dates can be ahead of corrected recorder UTC.
    // The recording inventory, rather than the clock, determines availability.
    state.historyRolling = true;
    return true;
  }

  function recorderNow() {
    const sample = state.recorderTime;
    if (!sample || state.statusUnavailable) return null;
    const elapsed = performance.now() - sample.steady;
    return Number.isFinite(elapsed) && elapsed >= 0 && elapsed <= TIME_SAMPLE_MAX_AGE ? sample.utc + elapsed : null;
  }

  function scheduleSessionExpiry() {
    if (state.securityTransition) return;
    clearTimeout(state.expiryTimer);
    state.expiryTimer = null;
    const current = recorderNow();
    if (state.sessionExpirySteady === null && current !== null && Number.isFinite(state.sessionExpiresAt)) {
      state.sessionExpirySteady = performance.now() + Math.max(0, Math.min(state.sessionExpiresAt - current, DAY));
    }
    if (Number.isFinite(state.sessionExpirySteady)) {
      state.expiryTimer = setTimeout(expireSession, Math.max(0, Math.min(state.sessionExpirySteady - performance.now(), DAY)));
    }
  }

  function resetHistory() {
    cancelExport();
    state.spans = []; state.selectedSpan = null;
    cameraAnalytics?.setRange(null);
    timeline?.clear();
    $("history-list").replaceChildren();
    $("history-count").textContent = "0";
    $("load-history").disabled = false;
    $("selected-recording").textContent = "No interval selected";
    $("playback-start").value = "";
    $("clip-start").value = "";
    $("playback-duration").value = "60";
    for (const id of ["playback-start", "clip-start", "playback-duration", "play-recording"]) $(id).disabled = true;
    $("clip-mark-in").disabled = true;
    $("clip-mark-out").disabled = true;
    $("clip-selection-label").textContent = "Select contiguous recorded footage · Up to 1 hour / 256 MiB per clip.";
    playbackControls();
    disableDownload();
    message("history-message", state.selected ? "Select a date or interval to see recorded video." : "Select a camera to view its history.");
    message("playback-message", "Choose recorded footage. Playback continues through adjacent recordings and stops at gaps.");
  }

  function updateDurationPresets() {
    const unavailable = !canExport() || !state.token || !state.selected || !state.media
      || state.view !== "history" || $("clip-start").disabled || $("playback-duration").disabled;
    const duration = Number($("playback-duration").value);
    for (const { seconds, button } of durationPresetButtons) {
      button.disabled = unavailable;
      button.setAttribute("aria-pressed", String(!unavailable && duration === seconds));
    }
  }

  function disableDownload() {
    updateDurationPresets();
    const link = $("download-recording");
    link.removeAttribute("href"); link.removeAttribute("download");
    link.classList.add("disabled"); link.setAttribute("aria-disabled", "true"); link.tabIndex = -1;
    link.textContent = "Prepare MP4 clip";
  }

  function loadHistory() {
    if (!state.selected || !state.token) {
      message("history-message", "Select a camera to view its history.");
      return Promise.resolve(false);
    }
    // Reserve this intent before recorder-time I/O so an older refresh cannot reset a newer one.
    const load = { deviceId: state.selected, session: state.sessionEpoch, epoch: ++state.historyEpoch, task: null };
    state.historyLoad = load;
    load.task = performHistoryLoad(load).finally(() => {
      if (state.historyLoad === load) state.historyLoad = null;
    });
    return load.task;
  }

  async function performHistoryLoad({ deviceId, session, epoch }) {
    const active = () => epoch === state.historyEpoch && session === state.sessionEpoch
      && deviceId === state.selected && state.token && state.view === "history";
    if (state.historyRolling) {
      await refreshDiagnostics();
      if (!active()) return false;
      if (!state.historyRolling) return;
      if (!setLastDay()) {
        message("history-message", "Recorder time is unavailable. Refresh service status or choose an explicit UTC interval.", true);
        return;
      }
    }
    const start = parseUtc($("history-start").value);
    const end = parseUtc($("history-end").value);
    if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || end <= start || end - start > DAY) {
      message("history-message", "Choose a valid interval of 24 hours or less.", true); return;
    }
    if (!active()) return false;
    stopPlayback(); resetHistory();
    $("load-history").disabled = true;
    message("history-message", "Loading recording history…");
    try {
      const query = new URLSearchParams({ start: start.toISOString(), end: end.toISOString() });
      const data = await request(`/api/v1/operator/cameras/${encodeURIComponent(deviceId)}/history?${query}`, { signal: state.selectionController?.signal });
      if (!active()) return false;
      if (!Array.isArray(data.spans)) throw new ApiError(503);
      state.spans = data.spans.map((span) => {
        const originalStart = spanStartMilliseconds(span.started_at);
        const originalEnd = Date.parse(span.started_at) + span.duration_seconds * 1000;
        return { ...span, start: Math.max(originalStart, start.getTime()), end: Math.min(originalEnd, end.getTime()) };
      }).filter((span) => Number.isFinite(span.start) && Number.isFinite(span.end) && span.end > span.start).sort((a, b) => a.start - b.start);
      renderHistory(start.getTime(), end.getTime());
      recordingTimeline().setData({ start: start.getTime(), end: end.getTime(), spans: state.spans });
      const latest = state.spans[state.spans.length - 1];
      if (latest) recordingTimeline().setPlayhead(Math.max(latest.start, latest.end - 1000));
      analyticsWorkspace()?.setRange({ start: start.toISOString(), end: end.toISOString() });
      for (const id of ["playback-start", "play-recording"]) $(id).disabled = !state.spans.length;
      playbackControls();
      state.historyFetchedSteady = performance.now();
      message("history-message", state.spans.length
        ? `${state.spans.length} available ${state.spans.length === 1 ? "interval" : "intervals"}. Gaps contain no recorded video.`
        : "No recorded video is available in this interval.");
      return true;
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.historyEpoch || !state.token) return;
      message("history-message", apiMessage(error, "Recording history is unavailable. Try again."), true);
    } finally {
      if (epoch === state.historyEpoch) $("load-history").disabled = false;
    }
  }

  function renderHistory(start, end) {
    const fragment = document.createDocumentFragment();
    let cursor = start;
    function addGap(from, to) {
      if (to - from < 1000) return;
      const gap = document.createElement("div"); gap.className = "history-gap";
      const title = document.createElement("strong"); title.textContent = "No recording";
      const time = document.createElement("span"); time.textContent = `${utcLabel(from)} → ${utcLabel(to)}`;
      gap.append(title, time); fragment.append(gap);
    }
    for (const [index, span] of state.spans.entries()) {
      addGap(cursor, span.start);
      const button = document.createElement("button"); button.type = "button"; button.className = "history-item";
      button.dataset.recordingIndex = String(index);
      button.setAttribute("aria-pressed", "false");
      const time = document.createElement("span"); time.className = "history-item-time";
      time.textContent = `${utcLabel(span.start)} → ${utcLabel(span.end, false)}`;
      const duration = document.createElement("span"); duration.className = "history-item-duration";
      duration.textContent = `${durationLabel(span.end - span.start)} · Available`;
      button.append(time, duration);
      button.addEventListener("click", () => selectSpan(span, button));
      fragment.append(button);
      cursor = Math.max(cursor, span.end);
    }
    addGap(cursor, end);
    $("history-list").replaceChildren(fragment);
    $("history-count").textContent = String(state.spans.length);
  }

  function coverageEnd(start) {
    const first = state.spans.find((span) => span.start <= start && start < span.end);
    if (!first) return null;
    let end = first.end;
    for (const span of state.spans) {
      // A one-millisecond tolerance accounts only for JS timestamp rounding.
      if (span.start > end + 1) break;
      if (span.end > end) end = span.end;
    }
    return end;
  }

  function chunkAt(start) {
    if (!state.media || !Number.isFinite(start)) throw new SelectionError("Choose an available recording first.");
    const requestedStart = start;
    const span = state.spans.find((item) => item.start <= start && start < item.end);
    if (!span) throw new SelectionError("No playable recording at this time.");
    // The recorder already joins files that share compatible stream metadata.
    // Adjacent list entries can require a fresh decoder (for example after a
    // camera reconnect); never ask the donor to mux across that boundary.
    const availableEnd = span.end;
    if (availableEnd - start < 1000) {
      start = Math.max(span.start, availableEnd - 1000);
      if (availableEnd - start < 1000) throw new SelectionError("This recording is shorter than one second and cannot be played.");
    }
    const end = Math.min(availableEnd, start + PLAYBACK_CHUNK_SECONDS * 1000);
    const url = new URL(state.media.playback_url, location.origin);
    url.searchParams.set("start", new Date(start).toISOString());
    url.searchParams.set("duration", String((end - start) / 1000));
    // Fragmented MP4 is authorized for every viewing role. Exports have their own API.
    url.searchParams.set("format", "fmp4");
    return { start, end, seekOffset: (requestedStart - start) / 1000, url: url.pathname + url.search };
  }

  function nextChunkStart(end) {
    if (!Number.isFinite(end)) return null;
    if (coverageEnd(end) !== null) return end;
    const next = state.spans.find((span) => span.start >= end && span.end - span.start >= 1000);
    return next && next.start - end <= 1 ? next.start : null;
  }

  function clearPlaybackPrefetch() {
    const pending = state.playbackPrefetch;
    state.playbackPrefetch = null;
    pending?.controller.abort();
    if (pending?.objectUrl) URL.revokeObjectURL(pending.objectUrl);
  }

  function prefetchPlayback(epoch) {
    if (state.playbackPrefetch || epoch !== state.playbackEpoch || !state.token) return;
    const next = nextChunkStart(state.playbackEnd);
    if (next === null) return;
    let chunk;
    try { chunk = chunkAt(next); } catch (_) { return; }
    const controller = new AbortController();
    const pending = { chunk, controller, objectUrl: null, task: null };
    state.playbackPrefetch = pending;
    pending.task = (async () => {
      let reader = null;
      try {
        const response = await fetch(chunk.url, {
          credentials: "same-origin", cache: "no-store",
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(30000)]),
        });
        if (!response.ok || !response.body) return null;
        const length = Number(response.headers.get("Content-Length"));
        if (Number.isFinite(length) && length > MAX_PREFETCH_BYTES) return null;
        reader = response.body.getReader();
        const buffers = []; let bytes = 0;
        while (true) {
          const item = await reader.read();
          if (item.done) break;
          bytes += item.value.byteLength;
          if (bytes > MAX_PREFETCH_BYTES) return null;
          buffers.push(item.value);
        }
        if (!bytes || epoch !== state.playbackEpoch || controller.signal.aborted || state.playbackPrefetch !== pending) return null;
        pending.objectUrl = URL.createObjectURL(new Blob(buffers, { type: "video/mp4" }));
        return pending.objectUrl;
      } catch (_) { return null; }
      finally {
        if (reader) void reader.cancel().catch(() => {});
        if (!pending.objectUrl) controller.abort();
      }
    })();
  }

  function playbackControls() {
    const enabled = Boolean(state.token && state.spans.length && state.media && state.view === "history");
    for (const id of ["playback-previous", "playback-next", "playback-back", "playback-forward"]) $(id).disabled = !enabled;
    $("playback-toggle").disabled = !enabled || !state.selectedSpan;
    const at = playbackUtc();
    if (Number.isFinite(at)) {
      $("playback-clock").dateTime = new Date(at).toISOString();
      $("playback-clock").textContent = `${utcLabel(at)} UTC`;
    }
    $("playback-toggle").textContent = $("playback-video").paused ? "Play" : "Pause";
  }

  function markSelectedSpan(span) {
    state.selectedSpan = span;
    for (const [index, item] of [...$("history-list").querySelectorAll("button")].entries()) {
      const selected = state.spans[index] === span;
      item.classList.toggle("selected", selected);
      item.setAttribute("aria-pressed", String(selected));
    }
    $("selected-recording").textContent = span
      ? `${utcLabel(span.start)} — ${utcLabel(coverageEnd(span.start))} UTC` : "No interval selected";
  }

  async function loadPlaybackChunk(chunk, { prepared = null, autoplay = true } = {}) {
    const epoch = ++state.playbackEpoch;
    clearPlaybackPrefetch();
    const video = $("playback-video");
    video.pause();
    if (state.playbackObjectUrl) URL.revokeObjectURL(state.playbackObjectUrl);
    state.playbackObjectUrl = prepared;
    state.playbackStart = chunk.start;
    state.playbackEnd = chunk.end;
    state.playbackPosition = chunk.start;
    video.dataset.utcStart = new Date(chunk.start).toISOString();
    video.dataset.utcEnd = new Date(chunk.end).toISOString();
    video.onloadedmetadata = chunk.seekOffset > 0 ? () => {
      if (epoch !== state.playbackEpoch || !state.token || state.view !== "history") return;
      video.onloadedmetadata = null;
      video.currentTime = chunk.seekOffset;
      timeline?.setPlayhead(playbackUtc());
      playbackControls();
    } : null;
    video.src = prepared || chunk.url;
    video.load();
    video.playbackRate = state.playbackRate;
    $("playback-placeholder").hidden = true;
    markSelectedSpan(state.spans.find((span) => span.start <= chunk.start && chunk.start < span.end) || state.selectedSpan);
    recordingTimeline().setPlayhead(chunk.start + chunk.seekOffset * 1000);
    playbackControls();
    message("playback-message", "Loading recorded video…");
    if (!autoplay) return;
    try { await video.play(); }
    catch (error) {
      if (epoch !== state.playbackEpoch || error.name === "AbortError") return;
      message("playback-message", error.name === "NotAllowedError"
        ? "Select Play to begin recorded video."
        : "Playback is unavailable. Refresh history or select another interval.", true);
    }
  }

  async function advancePlayback() {
    if (!state.token || state.view !== "history" || state.playbackEnd === null) return;
    const epoch = state.playbackEpoch;
    const next = nextChunkStart(state.playbackEnd);
    if (next === null) {
      const later = state.spans.find((span) => span.start > state.playbackEnd && span.end - span.start >= 1000);
      message("playback-message", later
        ? `Recording gap. Next footage starts at ${utcLabel(later.start)} UTC. Select Next footage to continue.`
        : "End of available footage. Refresh history to see newer recordings.");
      playbackControls();
      return;
    }
    const pending = state.playbackPrefetch;
    let prepared = null;
    if (pending?.chunk.start === next) {
      message("playback-message", "Continuing recorded video…");
      prepared = await pending.task;
      if (epoch !== state.playbackEpoch || state.view !== "history" || !state.token) return;
      pending.objectUrl = null; // Transfer this bounded buffer to the active player.
      state.playbackPrefetch = null;
    }
    try { await loadPlaybackChunk(chunkAt(next), { prepared }); }
    catch (_) { message("playback-message", "Next recorded footage is unavailable. Refresh history and try again.", true); }
  }

  function selectSpan(span, button, start = span.start, autoPlay = true) {
    state.eventSeekEpoch += 1;
    stopPlayback();
    markSelectedSpan(span);
    $("playback-start").value = utcInput(new Date(start), true);
    $("playback-start").removeAttribute("min");
    $("playback-start").removeAttribute("max");
    for (const id of ["playback-start", "clip-start", "playback-duration", "play-recording", "clip-mark-in", "clip-mark-out"]) $(id).disabled = false;
    if (!$("clip-start").value) {
      $("clip-start").value = utcInput(new Date(start), true);
      $("playback-duration").value = String(Math.max(1, Math.min(60, Math.floor((coverageEnd(start) - start) / 1000))));
    }
    updateDownload();
    recordingTimeline().setPlayhead(start);
    playbackControls();
    if (autoPlay) {
      try { void loadPlaybackChunk(chunkAt(start)); }
      catch (error) { message("playback-message", error instanceof SelectionError ? error.message : "Playback is unavailable.", true); }
    }
  }

  function seekRecording(milliseconds) {
    if (!Number.isFinite(milliseconds) || state.view !== "history" || !state.token) return;
    state.eventSeekEpoch += 1;
    const index = state.spans.findIndex((span) => span.start <= milliseconds && milliseconds < span.end);
    if (index < 0) {
      stopPlayback();
      state.playbackPosition = milliseconds;
      markSelectedSpan(null);
      $("playback-start").value = "";
      for (const id of ["playback-start", "play-recording"]) $(id).disabled = !state.spans.length;
      for (const id of ["clip-start", "playback-duration", "clip-mark-in", "clip-mark-out"]) $(id).disabled = true;
      cancelExport(); disableDownload();
      recordingTimeline().setPlayhead(milliseconds);
      $("playback-clock").dateTime = new Date(milliseconds).toISOString();
      $("playback-clock").textContent = `${utcLabel(milliseconds)} UTC · No recording`;
      message("playback-message", `No playable recording at ${utcLabel(milliseconds)} UTC. Choose a recorded interval or select Next footage.`, true);
      playbackControls();
      return;
    }
    selectSpan(state.spans[index], $("history-list").querySelector(`[data-recording-index="${index}"]`), milliseconds);
  }

  async function seekEventRecording(timestamp, cameraId = state.selected) {
    const at = typeof timestamp === "number" ? timestamp
      : typeof timestamp === "string" && timestamp.length <= 40 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(timestamp) ? Date.parse(timestamp) : NaN;
    if (!Number.isFinite(at) || !state.token || !state.cameras.some((camera) => camera.device_id === cameraId)) return;
    const session = state.sessionEpoch, seek = ++state.eventSeekEpoch;
    setView("history", false);
    const selection = cameraId !== state.selected || !state.media || state.selectionController?.signal.aborted
      ? selectCamera(cameraId) : null;
    const navigation = state.navigationEpoch;
    const active = () => seek === state.eventSeekEpoch && navigation === state.navigationEpoch
      && session === state.sessionEpoch && state.selected === cameraId && state.view === "history" && state.token;
    if (selection) await selection;
    if (!active()) return;
    const pending = state.historyLoad;
    if (pending && pending.deviceId === cameraId && pending.session === session && pending.epoch === state.historyEpoch) {
      if (!await pending.task || !active()) return;
    }
    const first = parseUtc($("history-start").value).getTime(), last = parseUtc($("history-end").value).getTime();
    const outsideRange = !Number.isFinite(first) || at < first || at >= last;
    if (outsideRange) {
      const dayStart = new Date(at); dayStart.setUTCHours(0, 0, 0, 0);
      $("history-start").value = utcInput(dayStart, true);
      $("history-end").value = utcInput(new Date(dayStart.getTime() + DAY), true);
    }
    if (outsideRange || !state.spans.some((span) => span.start <= at && at < span.end)) {
      // An event can arrive before a new recording appears in the cached history.
      // Keep this UTC interval stable while checking current recorder coverage.
      state.historyRolling = false;
      if (!await loadHistory() || !active()) return;
    }
    if (active()) seekRecording(at);
  }

  function moveFootage(direction) {
    const at = playbackUtc();
    const fallback = Number.isFinite(at) ? at : parseUtc($("history-start").value).getTime();
    const list = direction > 0 ? state.spans : [...state.spans].reverse();
    const target = list.find((span) => span.end - span.start >= 1000 && (direction > 0 ? span.start > fallback : span.start < fallback - 1));
    if (target) seekRecording(target.start);
    else message("playback-message", direction > 0 ? "No later footage is available in this history window." : "No earlier footage is available in this history window.");
  }

  function playLatestSpan() {
    const span = [...state.spans].reverse().find((item) => item.end - item.start >= 1000);
    if (!span) {
      message("playback-message", "No playable recording is available yet. Check the recording state and refresh history after video has been recorded.", true);
      return;
    }
    const index = state.spans.indexOf(span);
    const start = Math.max(span.start, span.end - 60000);
    selectSpan(span, $("history-list").querySelector(`[data-recording-index="${index}"]`), start);
  }

  async function showLatestRecording() {
    if (!state.selected || !state.token) return;
    const deviceId = state.selected, session = state.sessionEpoch;
    setView("history", false);
    if (state.media && !state.selectionController?.signal.aborted) await loadHistory();
    else await selectCamera(deviceId);
    if (deviceId === state.selected && session === state.sessionEpoch && state.view === "history") playLatestSpan();
  }

  async function toggleRecording() {
    const camera = currentCamera();
    if (!camera || !allowed("recording.manage") || state.recordingBusy || state.signingOut) return;
    const deviceId = camera.device_id, session = state.sessionEpoch;
    const enabled = camera.recording_enabled === false;
    state.recordingBusy = true;
    state.cameraListEpoch += 1;
    renderCameraHeading();
    try {
      await request(`/api/v1/operator/cameras/${encodeURIComponent(deviceId)}/recording`, { method: "PUT", body: { enabled } });
      if (session !== state.sessionEpoch) return;
      await refreshCameras();
      if (deviceId === state.selected) notice(enabled
        ? "Recording resumed. K5 will confirm new recording data on disk."
        : "Recording paused for this camera. Live video and retained recordings remain available.");
    } catch (error) {
      if (error.name !== "AbortError" && session === state.sessionEpoch && deviceId === state.selected) {
        notice(apiMessage(error, "The recording change could not be confirmed. Refresh and check its state before trying again."), true);
      }
    } finally {
      if (session === state.sessionEpoch) { state.recordingBusy = false; renderCameraHeading(); }
    }
  }

  function rollingHistory(milliseconds) {
    state.historyRangeMs = milliseconds;
    state.historyRolling = true;
    void loadHistory();
  }

  function playbackUtc() {
    const elapsed = $("playback-video").currentTime;
    return Number.isFinite(state.playbackStart) && Number.isFinite(elapsed)
      ? Math.min(state.playbackEnd, state.playbackStart + elapsed * 1000)
      : Number.isFinite(state.playbackPosition) ? state.playbackPosition : parseUtc($("playback-start").value).getTime();
  }

  function playbackSelection() {
    if (!state.media || !state.selected) throw new SelectionError("Choose an available recording first.");
    const start = parseUtc($("clip-start").value).getTime();
    const duration = Number($("playback-duration").value);
    if (!Number.isFinite(start) || coverageEnd(start) === null) throw new SelectionError("Choose a clip start inside recorded footage.");
    if (!Number.isInteger(duration) || duration < 1 || duration > 3600) throw new SelectionError("Choose a clip length from 1 to 3600 seconds.");
    if (start + duration * 1000 > coverageEnd(start)) throw new SelectionError("The selected clip crosses a recording gap or ends after available footage.");
    return { start, duration, signature: `${state.selected}:${start}:${duration}` };
  }

  function cancelExport() {
    state.exportEpoch += 1;
    state.exportController?.abort();
    state.exportController = null;
    state.exportJob = null;
    state.exportDownloadAllowed = false;
  }

  function validateReadyExport(job, selection, cameraId) {
    if (!job || job.status !== "ready" || !Number.isSafeInteger(job.bytes) || job.bytes <= 0
      || typeof job.filename !== "string" || !/^[A-Za-z0-9._-]+\.mp4$/.test(job.filename)
      || Date.parse(job.start) !== selection.start || job.duration !== selection.duration
      || job.download_url !== `/media/exports/${cameraId}/${job.id}.mp4`) throw new ApiError(409, "export_file_unavailable");
    safeMediaUrl(job.download_url, "/media/exports/");
  }

  async function downloadReadyExport() {
    if (state.exportController || !state.exportJob || state.exportJob.status !== "ready") return;
    const job = state.exportJob, cameraId = state.selected, session = state.sessionEpoch, epoch = state.exportEpoch;
    const controller = new AbortController();
    state.exportController = controller;
    const active = () => epoch === state.exportEpoch && session === state.sessionEpoch && cameraId === state.selected && state.token && !controller.signal.aborted;
    try {
      const selection = playbackSelection();
      const current = await request(`/api/v1/operator/cameras/${encodeURIComponent(cameraId)}/exports/${encodeURIComponent(job.id)}`, { signal: controller.signal });
      if (!active()) return;
      if (current?.id !== job.id) throw new ApiError(409, "export_file_unavailable");
      validateReadyExport(current, selection, cameraId);
      state.exportJob = { ...current, signature: selection.signature };
      state.exportController = null;
      updateDownload();
      state.exportDownloadAllowed = true;
      $("download-recording").click();
    } catch (error) {
      if (!active() || error.name === "AbortError") return;
      cancelExport(); updateDownload();
      message("export-message", EXPORT_ERRORS[error.code] || apiMessage(error, "The prepared MP4 is no longer available. Prepare the clip again."), true);
    }
  }

  function updateDownload() {
    updateDurationPresets();
    if (!canExport()) { disableDownload(); return; }
    try {
      const selection = playbackSelection();
      const link = $("download-recording");
      if (state.exportJob?.signature !== selection.signature) cancelExport();
      const ready = state.exportJob?.status === "ready";
      link.href = ready ? safeMediaUrl(state.exportJob.download_url, "/media/exports/") : "#";
      if (ready) link.download = state.exportJob.filename;
      else link.removeAttribute("download");
      link.textContent = ready ? "Save MP4 clip" : state.exportJob ? "Preparing MP4…" : "Prepare MP4 clip";
      link.classList.toggle("disabled", Boolean(state.exportJob && !ready));
      link.setAttribute("aria-disabled", String(Boolean(state.exportJob && !ready)));
      link.tabIndex = state.exportJob && !ready ? -1 : 0;
      $("clip-selection-label").textContent = `${utcLabel(selection.start)} → ${utcLabel(selection.start + selection.duration * 1000, false)} UTC · ${durationLabel(selection.duration * 1000)} · Up to 1 hour / 256 MiB per clip`;
      if (!state.exportJob) message("export-message", "Choose Prepare MP4 clip. K5 checks and prepares the selected footage before downloading.");
    } catch (error) {
      cancelExport(); disableDownload();
      message("export-message", error instanceof SelectionError ? error.message : "The selected clip is unavailable.", true);
    }
  }

  async function prepareExport(event) {
    if (!canExport()) { event.preventDefault(); return; }
    if (state.exportJob?.status === "ready" && state.exportDownloadAllowed) {
      state.exportDownloadAllowed = false;
      message("export-message", "MP4 ready. Your browser handles the download; open Downloads to check the saved file.");
      return;
    }
    event.preventDefault();
    if (state.exportJob?.status === "ready") { void downloadReadyExport(); return; }
    if (state.exportController) return;
    let selection;
    try { selection = playbackSelection(); }
    catch (error) { message("export-message", error.message, true); return; }
    cancelExport();
    const epoch = state.exportEpoch, session = state.sessionEpoch, cameraId = state.selected;
    const controller = new AbortController();
    state.exportController = controller;
    state.exportJob = { signature: selection.signature, status: "queued" };
    updateDownload();
    message("export-message", "Preparing MP4… Recording and playback continue.");
    const active = () => epoch === state.exportEpoch && session === state.sessionEpoch && cameraId === state.selected && state.token && !controller.signal.aborted;
    const base = `/api/v1/operator/cameras/${encodeURIComponent(cameraId)}/exports`;
    try {
      let job = await request(base, { method: "POST", body: { start: new Date(selection.start).toISOString(), duration: selection.duration }, signal: controller.signal });
      const deadline = performance.now() + 120000;
      while (active()) {
        if (!job || typeof job.id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(job.id) || !["queued", "preparing", "ready", "failed"].includes(job.status)) throw new Error("Invalid export status");
        if (job.status === "failed") throw new ApiError(409, Object.hasOwn(EXPORT_ERRORS, job.error) ? job.error : "export_preparation_failed");
        state.exportJob = { ...job, signature: selection.signature };
        if (job.status === "ready") {
          validateReadyExport(job, selection, cameraId);
          state.exportController = null;
          updateDownload();
          message("export-message", "MP4 ready. Your browser handles the download; open Downloads to check the saved file.");
          state.exportDownloadAllowed = true;
          $("download-recording").click();
          return;
        }
        const phase = EXPORT_PHASES[job.phase] || "Preparing the MP4…";
        const progress = Number.isSafeInteger(job.bytes) && job.bytes > 0 && job.bytes <= 256 * 1024 * 1024
          ? ` ${(job.bytes / (1024 * 1024)).toFixed(1)} MiB processed.` : "";
        message("export-message", `${phase}${progress} Recording and playback continue.`);
        if (performance.now() >= deadline) throw new Error("Export preparation timed out");
        await new Promise((resolve) => {
          const timer = setTimeout(done, 500);
          function done() { clearTimeout(timer); controller.signal.removeEventListener("abort", done); resolve(); }
          controller.signal.addEventListener("abort", done, { once: true });
        });
        if (!active()) return;
        job = await request(`${base}/${encodeURIComponent(job.id)}`, { signal: controller.signal });
      }
    } catch (error) {
      if (!active() || error.name === "AbortError") return;
      cancelExport();
      updateDownload();
      message("export-message", EXPORT_ERRORS[error.code] || apiMessage(error, "The MP4 could not be prepared. Check that the selected footage is available, then try again."), true);
    }
  }

  async function playRecording(event) {
    event.preventDefault();
    const at = parseUtc($("playback-start").value).getTime();
    if (!Number.isFinite(at)) { message("playback-message", "Choose a valid recorded UTC time.", true); return; }
    seekRecording(at);
  }

  let activationEpoch = 0, activationController = null;
  let mfaChallenge = "", mfaChallengeExpires = 0;

  function resetMfaSignIn() {
    mfaChallenge = ""; mfaChallengeExpires = 0;
    $("mfa-sign-in-form").hidden = true; $("mfa-sign-in-code").value = "";
    $("mfa-sign-in-submit").disabled = false;
    message("mfa-sign-in-message");
  }

  function resetActivation() {
    resetMfaSignIn();
    activationEpoch += 1;
    activationController?.abort(); activationController = null;
    $("activate-account-form").reset();
    $("activate-account-form").hidden = true;
    $("sign-in-form").hidden = false;
    $("activate-account-button").hidden = false;
    $("activate-account-submit").disabled = false;
    $("activate-account-submit").textContent = "Set password";
    message("activation-message", "");
  }

  $("activate-account-button").addEventListener("click", () => {
    if (state.token) return;
    resetActivation();
    $("activation-username").value = $("username").value.trim();
    $("sign-in-form").hidden = true;
    $("activate-account-button").hidden = true;
    $("activate-account-form").hidden = false;
    message("sign-in-message", "");
    $("activation-username").focus();
  });
  $("activation-cancel").addEventListener("click", resetActivation);
  $("activate-account-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.token || $("activate-account-submit").disabled) return;
    if ($("activation-password").value !== $("activation-confirm").value) {
      message("activation-message", "The new passwords do not match.", true); return;
    }
    const body = {
      username: $("activation-username").value.trim(),
      temporary_credential: $("activation-credential").value,
      new_password: $("activation-password").value,
    };
    $("activation-credential").value = "";
    $("activation-password").value = "";
    $("activation-confirm").value = "";
    const version = ++activationEpoch;
    activationController?.abort(); activationController = new AbortController();
    $("activate-account-submit").disabled = true;
    $("activate-account-submit").textContent = "Setting password…";
    message("activation-message", "");
    try {
      await request("/api/v1/auth/bootstrap-password", { method: "POST", body, signal: activationController.signal });
      if (version !== activationEpoch) return;
      const username = body.username;
      resetActivation();
      $("username").value = username;
      message("sign-in-message", "Password set. Sign in with your new password.");
      $("password").focus();
    } catch (error) {
      if (error.name === "AbortError" || version !== activationEpoch) return;
      message("activation-message", error.status === 401
        ? "The temporary code is invalid or expired. Ask your administrator for a new code."
        : error.status === 422 ? "Use a new password of 12–256 characters, different from your temporary code. Enter the code and password again."
          : apiMessage(error, "Password setup is unavailable. Enter your code again and retry."), true);
    } finally {
      body.temporary_credential = ""; body.new_password = "";
      if (version === activationEpoch) {
        $("activate-account-submit").disabled = false;
        $("activate-account-submit").textContent = "Set password";
      }
    }
  });

  $("sign-in-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const epoch = ++state.sessionEpoch;
    $("sign-in-button").disabled = true;
    $("sign-in-button").textContent = "Signing in…";
    message("sign-in-message", "");
    const credentials = { username: $("username").value.trim(), password: $("password").value };
    $("password").value = "";
    try {
      const result = await request("/api/v1/auth/login", { method: "POST", body: credentials });
      credentials.password = "";
      if (epoch !== state.sessionEpoch) return;
      await acceptSignInResult(result, epoch);
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.sessionEpoch) return;
      state.token = "";
      message("sign-in-message", error.status === 401
        ? "Username or password is incorrect."
        : apiMessage(error, "Sign-in is unavailable. Confirm K5 is running on this PC and check its startup message."), true);
    } finally {
      credentials.password = "";
      if (epoch === state.sessionEpoch) {
        $("sign-in-button").disabled = false;
        $("sign-in-button").textContent = "Sign in →";
      }
    }
  });

  async function acceptSignInResult(result, epoch) {
      if (result?.mfa_required === true) {
        if (typeof result.challenge_token !== "string" || result.challenge_token.length > 512 || !Number.isInteger(result.expires_in_seconds) || result.expires_in_seconds < 1 || result.expires_in_seconds > 300) throw new ApiError(503);
        mfaChallenge = result.challenge_token; mfaChallengeExpires = performance.now() + result.expires_in_seconds * 1000;
        $("sign-in-form").hidden = true; $("activate-account-button").hidden = true;
        $("mfa-sign-in-form").hidden = false; $("mfa-sign-in-code").focus();
        return;
      }
      await acceptIssuedSession(result, epoch);
  }

  async function acceptIssuedSession(result, epoch) {
      if (typeof result.session_token !== "string" || !result.account) throw new ApiError(503);
      state.token = result.session_token;
      const account = await request("/api/v1/auth/me");
      if (epoch !== state.sessionEpoch) return;
      state.account = { ...account, effective_permissions: [], authority_resolved: false };
      state.capabilitiesResolved = false;
      $("account-name").textContent = account.display_name || account.username;
      $("account-role").textContent = account.role;
      renderAccountControls();
      state.historyRolling = true;
      resetHistory();
      setView("wall", false);
      const navigationEpoch = state.navigationEpoch;
      $("sign-in").hidden = true;
      $("workspace").hidden = false;
      state.sessionExpiresAt = Date.parse(result.expires_at);
      state.sessionExpirySteady = Number.isInteger(result.expires_in_seconds) && result.expires_in_seconds > 0 && result.expires_in_seconds <= 86400
        ? performance.now() + result.expires_in_seconds * 1000 : null;
      scheduleSessionExpiry();
      await Promise.all([refreshCameras(true), refreshDiagnostics()]);
      if (epoch !== state.sessionEpoch) return;
      if (navigationEpoch === state.navigationEpoch) setLastDay();
      scheduleCameraPoll();
  }

  $("mfa-sign-in-cancel").addEventListener("click", () => {
    state.sessionEpoch += 1; resetActivation(); $("password").focus();
  });
  $("mfa-sign-in-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!mfaChallenge || $("mfa-sign-in-submit").disabled) return;
    if (performance.now() >= mfaChallengeExpires) { resetActivation(); message("sign-in-message", "The verification request expired. Sign in again.", true); return; }
    const epoch = state.sessionEpoch;
    const body = { challenge_token: mfaChallenge, code: $("mfa-sign-in-code").value.trim() };
    $("mfa-sign-in-code").value = ""; $("mfa-sign-in-submit").disabled = true;
    message("mfa-sign-in-message", "Verifying…");
    try {
      const result = await request("/api/v1/auth/mfa", { method: "POST", body });
      if (epoch !== state.sessionEpoch) return;
      resetMfaSignIn(); await acceptIssuedSession(result, epoch);
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.sessionEpoch) return;
      state.token = "";
      message("mfa-sign-in-message", error.status === 401 ? "The code was not accepted. Enter a current authenticator code or unused recovery code." : apiMessage(error, "Verification is unavailable. Try again or return to sign in."), true);
    } finally {
      body.code = ""; body.challenge_token = "";
      if (epoch === state.sessionEpoch) $("mfa-sign-in-submit").disabled = false;
    }
  });

  $("sign-out-button").addEventListener("click", () => void signOut());
  $("admin-tab").addEventListener("click", () => setView(allowed("users.manage") ? "admin" : "settings"));
  $("admin-return-button").addEventListener("click", () => setView("wall"));
  $("admin-settings-tab").addEventListener("click", () => { state.settingsSection = "storage"; setView("settings"); });
  $("security-tab").addEventListener("click", () => { state.settingsSection = "security"; setView("settings"); });
  $("settings-return-button").addEventListener("click", () => setView("wall"));
  $("refresh-cameras").addEventListener("click", () => void Promise.all([refreshCameras(true), refreshDiagnostics()]));
  $("camera-search").addEventListener("input", renderCameras);
  $("wall-tab").addEventListener("click", () => setView("wall"));
  $("live-tab").addEventListener("click", () => setView("live"));
  $("history-tab").addEventListener("click", () => setView("history"));
  $("toggle-recording").addEventListener("click", () => void toggleRecording());
  $("recent-recordings").addEventListener("click", () => void showLatestRecording());
  $("play-latest-recording").addEventListener("click", async () => {
    const session = state.sessionEpoch, deviceId = state.selected;
    if (await loadHistory() && session === state.sessionEpoch && deviceId === state.selected && state.view === "history") playLatestSpan();
  });
  $("retry-live").addEventListener("click", () => { if (state.selected) void selectCamera(state.selected); });
  $("play-live").addEventListener("click", () => void $("live-video").play().catch(() => message("live-state", "Unable to play live video. Try reconnecting.")));
  $("live-video").addEventListener("playing", () => {
    if (!state.token || state.view !== "live") return;
    // A transient HLS rebuffer must not abort an immutable person-frame POST.
    clearTimeout(state.personBufferTimer);
    state.personBufferTimer = null;
    $("live-placeholder").hidden = true; $("live-video-label").hidden = false; $("play-live").hidden = true;
    message("live-state", "Live video connected");
    renderPersonControls();
  });
  $("live-video").addEventListener("pause", () => {
    if (!state.personEnabled) return;
    if (state.personController) {
      // Chrome/HLS can emit pause during buffering after the immutable frame
      // was submitted. Preserve that one request: playback teardowns still
      // call stopPersonView() themselves and abort it immediately.
      const epoch = state.personEpoch;
      const video = $("live-video");
      if (state.personBufferTimer === null) {
        const frames = video.getVideoPlaybackQuality?.().totalVideoFrames;
        state.personBufferTimer = setTimeout(() => {
          state.personBufferTimer = null;
          checkPersonBuffer(epoch, video, frames);
        }, PERSON_BUFFER_GRACE_MS);
      }
      return;
    }
    stopPersonView("Sampled view stopped while live video is paused.");
  });
  function checkPersonBuffer(epoch, video, frames) {
    if (!state.personEnabled || state.personEpoch !== epoch) return;
    const current = video.getVideoPlaybackQuality?.().totalVideoFrames;
    if (video.paused || video.readyState < 2 || !Number.isFinite(frames)
      || !Number.isFinite(current) || current <= frames) {
      if (state.personController) {
        // An immutable sample is already in flight. Buffering the subsequent
        // live frames must not abort its authenticated, bounded inference.
        // Session revocation, camera changes and actual stream teardown still
        // call stopPersonView() and abort it immediately.
        state.personBufferTimer = setTimeout(() => {
          state.personBufferTimer = null;
          checkPersonBuffer(epoch, video, frames);
        }, 1000);
      } else {
        stopPersonView("Sampled view stopped while live video is buffering. Start it again when video returns.");
      }
    }
  }
  $("live-video").addEventListener("waiting", () => {
    if (state.personEnabled && state.personBufferTimer === null) {
      const epoch = state.personEpoch;
      const video = $("live-video");
      const frames = video.getVideoPlaybackQuality?.().totalVideoFrames;
      state.personBufferTimer = setTimeout(() => {
        state.personBufferTimer = null;
        checkPersonBuffer(epoch, video, frames);
      }, PERSON_BUFFER_GRACE_MS);
    }
    if (state.token && state.view === "live") {
      $("live-video-label").hidden = true;
      message("live-state", "Buffering live video…");
    }
  });
  $("toggle-person-view").addEventListener("click", () => {
    if (state.personEnabled) { stopPersonView(); return; }
    if (!canSamplePerson()) return;
    state.personEnabled = true;
    state.personTransient503 = 0;
    const epoch = ++state.personEpoch;
    renderPersonControls();
    message("person-view-message", "Processing a sampled frame…");
    // Cancel background inventory/status reads already awaiting the service.
    // Their AbortError paths cannot suspend account authority; the person POST
    // independently reauthenticates and checks camera grants before/after.
    state.cameraPollController?.abort();
    void samplePerson(epoch);
  });
  $("live-video").addEventListener("error", () => {
    if (state.token && state.media && state.view === "live" && state.nativeLive) scheduleLiveRetry(state.selectionEpoch, "The live stream is unavailable. Waiting for the camera…");
  });
  $("history-form").addEventListener("submit", (event) => { event.preventDefault(); void loadHistory(); });
  $("history-start").addEventListener("input", () => { state.historyRolling = false; });
  $("history-end").addEventListener("input", () => { state.historyRolling = false; });
  $("last-24-hours").addEventListener("click", () => rollingHistory(DAY));
  $("history-last-hour").addEventListener("click", () => rollingHistory(3600000));
  $("history-15-minutes").addEventListener("click", () => rollingHistory(900000));
  $("history-day").addEventListener("change", () => {
    const date = new Date(`${$("history-day").value}T00:00:00Z`);
    if (!Number.isFinite(date.getTime())) return;
    $("history-start").value = utcInput(date);
    $("history-end").value = utcInput(new Date(date.getTime() + DAY));
    state.historyRolling = false;
    void loadHistory();
  });
  $("playback-form").addEventListener("submit", (event) => void playRecording(event));
  $("clip-start").addEventListener("input", updateDownload);
  $("playback-duration").addEventListener("input", updateDownload);
  for (const { seconds, button } of durationPresetButtons) button.addEventListener("click", () => {
    updateDurationPresets();
    if (button.disabled) return;
    $("playback-duration").value = String(seconds);
    updateDownload();
  });
  $("download-recording").addEventListener("click", (event) => void prepareExport(event));
  $("playback-video").addEventListener("timeupdate", () => {
    if (!Number.isFinite(state.playbackStart)) return;
    const at = playbackUtc();
    timeline?.setPlayhead(at);
    playbackControls();
    if (state.playbackEnd - at <= 45000) prefetchPlayback(state.playbackEpoch);
  });
  $("playback-video").addEventListener("ended", () => void advancePlayback());
  $("playback-video").addEventListener("pause", playbackControls);
  $("playback-toggle").addEventListener("click", () => {
    const video = $("playback-video");
    if (!video.paused && !video.ended) video.pause();
    else if (video.ended) void advancePlayback();
    else if (video.getAttribute("src")) void video.play().catch(() => message("playback-message", "Select play in the video controls to begin.", true));
    else void playRecording({ preventDefault() {} });
  });
  $("playback-back").addEventListener("click", () => seekRecording(playbackUtc() - 10000));
  $("playback-forward").addEventListener("click", () => seekRecording(playbackUtc() + 10000));
  $("playback-previous").addEventListener("click", () => moveFootage(-1));
  $("playback-next").addEventListener("click", () => moveFootage(1));
  $("playback-speed").addEventListener("change", () => {
    const rate = Number($("playback-speed").value);
    if (![0.25, 0.5, 1, 2, 4].includes(rate)) return;
    state.playbackRate = rate;
    $("playback-video").playbackRate = rate;
  });
  $("clip-mark-in").addEventListener("click", () => {
    const at = playbackUtc(), end = coverageEnd(at);
    if (!Number.isFinite(at) || end === null || end - at < 1000) return;
    $("clip-start").value = utcInput(new Date(at), true);
    $("playback-duration").value = String(Math.max(1, Math.min(Number($("playback-duration").value) || 60, Math.floor((end - at) / 1000))));
    updateDownload();
  });
  $("clip-mark-out").addEventListener("click", () => {
    const at = playbackUtc(), start = parseUtc($("clip-start").value).getTime();
    const duration = Math.floor((at - start) / 1000);
    if (!Number.isFinite(duration) || duration < 1 || duration > 3600 || coverageEnd(start) === null || at > coverageEnd(start)) {
      message("export-message", "Choose a clip end after its start, within one hour of contiguous recorded footage.", true);
      return;
    }
    $("playback-duration").value = String(duration);
    updateDownload();
  });
  $("playback-video").addEventListener("playing", () => {
    playbackControls();
    if (!state.token || state.view !== "history" || state.playbackStart === null) return;
    message("playback-message", "Recorded video · Continuous across adjacent recordings. Gaps stop playback.");
    prefetchPlayback(state.playbackEpoch);
  });
  $("playback-video").addEventListener("error", () => {
    if (state.token && state.selectedSpan && state.playbackStart !== null) message("playback-message", "Playback is unavailable. Refresh history or select another interval.", true);
  });
  window.K5Playback = Object.freeze({ getUTC: playbackUtc, seekUTC: seekEventRecording });

  function canManageCameras() {
    return allowed("cameras.manage") && Boolean(state.token) && !state.signingOut;
  }

  function cameraVideoWorkspace() {
    if (cameraVideoSettings) return cameraVideoSettings;
    const dialog = $("camera-video-dialog"), form = $("camera-video-form");
    const keys = ["codec", "resolution", "frame_rate", "bitrate_kbps", "gop", "quality", "encoding_interval"];
    const numberKeys = keys.filter((key) => !["codec", "resolution"].includes(key));
    const id = (key) => "video-" + key.replaceAll("_", "-");
    let target = null, epoch = 0, controller = null, busy = false, applying = false, data = null;
    let handle = "", deadline = 0, timer = null;
    const numeric = (value) => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1e9;
    const size = (value) => value && Number.isInteger(value.width) && value.width > 0 && value.width <= 16384
      && Number.isInteger(value.height) && value.height > 0 && value.height <= 16384;
    const resolution = (value) => String(value.width) + "x" + String(value.height);
    const range = (value) => value === null || value && numeric(value.min) && numeric(value.max) && value.min <= value.max;
    function valid(value) {
      if (!value || value.camera_id !== target.id || typeof value.source_revision !== "string" || value.source_revision.length < 16 || value.source_revision.length > 256
        || typeof value.writable !== "boolean" || typeof value.shared_configuration !== "boolean"
        || !Number.isInteger(value.shared_profile_count) || value.shared_profile_count < 0 || value.shared_profile_count > 64
        || typeof value.configuration_readback_verified !== "boolean" || typeof value.stream_verified !== "boolean"
        || !(value.observed_fps === null || numeric(value.observed_fps))) return false;
      if (value.status === "unavailable") return value.writable === false && value.current === null && value.options === null;
      const c = value.current, o = value.options;
      return value.status === "available" && ["media1", "media2"].includes(value.protocol)
        && c && typeof c.codec === "string" && /^[A-Z0-9]{1,12}$/.test(c.codec) && size(c.resolution)
        && numberKeys.every((key) => c[key] === null || numeric(c[key]))
        && o && Array.isArray(o.codecs) && o.codecs.length <= 16
        && o.codecs.every((item) => item && typeof item.codec === "string" && /^[A-Z0-9]{1,12}$/.test(item.codec)
          && item.device_supported === true && typeof item.product_supported === "boolean")
        && (!value.writable || o.codecs.some((item) => item.codec === "H264" && item.product_supported))
        && (!value.shared_configuration || value.shared_profile_count >= 2)
        && Array.isArray(o.resolutions) && o.resolutions.length <= 128 && o.resolutions.every(size)
        && numberKeys.every((key) => range(o[key]))
        && (o.frame_rate === null || typeof o.frame_rate.integer_only === "boolean"
          && Array.isArray(o.frame_rate.values) && o.frame_rate.values.length <= 1024 && o.frame_rate.values.every(numeric))
        && Array.isArray(o.writable_fields) && o.writable_fields.length <= keys.length
        && new Set(o.writable_fields).size === o.writable_fields.length && o.writable_fields.every((key) => keys.includes(key));
    }
    function clearCredentials() {
      $("camera-video-username").value = ""; $("camera-video-password").value = "";
      $("camera-video-use-account").checked = false; $("camera-video-account").hidden = true;
    }
    function clearHandle() { handle = ""; deadline = 0; clearTimeout(timer); timer = null; }
    function current(version) {
      return dialog.open && target && target.session === state.sessionEpoch && target.id === state.selected
        && version === epoch && canManageCameras() && state.cameras.some((camera) => camera.device_id === target.id);
    }
    function editable(key) {
      return data?.status === "available" && data.writable && data.options.writable_fields.includes(key)
        && (key === "codec" ? data.options.codecs.some((item) => item.codec === "H264" && item.product_supported)
          : $("video-codec").value === "H264" && (key === "resolution" ? data.options.resolutions.length > 0 : data.options[key] !== null));
    }
    function readField(key) {
      const node = $(id(key));
      if (key === "codec") return node.value;
      if (key === "resolution") {
        const chosen = data.options.resolutions.find((item) => resolution(item) === node.value);
        return chosen || null;
      }
      const value = node.value === "" ? NaN : Number(node.value), limits = data.options[key];
      if (!numeric(value) || !limits || value < limits.min || value > limits.max) return null;
      if ((["bitrate_kbps", "gop", "encoding_interval"].includes(key) || key === "frame_rate" && limits.integer_only) && !Number.isInteger(value)) return null;
      if (key === "frame_rate" && limits.values.length && !limits.values.includes(value)) return null;
      return value;
    }
    function changes() {
      if (!data || data.status !== "available" || $("video-codec").value !== "H264") return null;
      const body = {};
      for (const key of keys) {
        if (!editable(key)) continue;
        const value = readField(key);
        if (value === null || key === "codec" && value !== "H264") return null;
        if (JSON.stringify(value) !== JSON.stringify(data.current[key])) body[key] = value;
      }
      return body;
    }
    function controls() {
      const active = dialog.open && target && canManageCameras();
      const ready = active && !busy && handle && performance.now() < deadline && data?.writable === true;
      form.setAttribute("aria-busy", String(busy));
      $("camera-video-values").disabled = !ready;
      for (const key of keys) $(id(key)).disabled = !ready || !editable(key);
      $("camera-video-use-account").disabled = !active || busy;
      $("camera-video-username").disabled = !active || busy; $("camera-video-password").disabled = !active || busy;
      $("camera-video-read").disabled = !active || busy;
      $("camera-video-refresh").disabled = !active || busy;
      $("video-shared-ack").disabled = !ready;
      const modified = changes();
      $("camera-video-apply").disabled = !ready || !modified || !Object.keys(modified).length
        || data.shared_configuration && !$("video-shared-ack").checked;
      $("camera-video-apply").textContent = busy ? "Working…" : "Apply video settings";
    }
    function option(value, label, disabled = false) {
      const node = document.createElement("option"); node.value = value; node.textContent = label; node.disabled = disabled; return node;
    }
    function render(value) {
      data = value; $("video-shared-ack").checked = false;
      $("camera-video-values").hidden = value?.status !== "available";
      $("camera-video-shared").hidden = value?.shared_configuration !== true;
      if (!value || value.status !== "available") {
        $("camera-video-verification").textContent = ""; controls(); return;
      }
      const c = value.current, o = value.options;
      $("video-codec").replaceChildren(...o.codecs.map((item) => option(item.codec,
        item.codec + (item.codec === "H264" && item.product_supported ? "" : " · unavailable for K5 changes"), item.codec !== "H264" || !item.product_supported)));
      if (!o.codecs.some((item) => item.codec === c.codec)) $("video-codec").append(option(c.codec, c.codec + " · current, read-only", true));
      $("video-codec").value = c.codec;
      $("video-codec-help").textContent = "K5 currently supports changing to H.264. Other reported codecs are read-only.";
      $("video-resolution").replaceChildren(...o.resolutions.map((item) => option(resolution(item), String(item.width) + " × " + String(item.height))));
      if (!o.resolutions.some((item) => resolution(item) === resolution(c.resolution))) $("video-resolution").append(option(resolution(c.resolution), resolution(c.resolution) + " · current, read-only", true));
      $("video-resolution").value = resolution(c.resolution);
      $("video-resolution-help").textContent = o.writable_fields.includes("resolution") ? "Choose a device-advertised H.264 resolution." : "The device did not advertise a safe writable resolution list.";
      for (const key of numberKeys) {
        const limits = o[key], old = $(id(key)), discrete = key === "frame_rate" && limits?.values.length;
        const node = document.createElement(discrete ? "select" : "input"); node.id = id(key); node.dataset.videoField = key;
        if (discrete) {
          node.append(...limits.values.map((n) => option(String(n), String(n))));
          if (c[key] !== null && !limits.values.includes(c[key])) node.append(option(String(c[key]), String(c[key]) + " · current, read-only", true));
        } else {
          node.type = "number"; node.step = ["quality", "frame_rate"].includes(key) && !(key === "frame_rate" && limits?.integer_only) ? "any" : "1";
          if (limits) { node.min = String(limits.min); node.max = String(limits.max); node.required = o.writable_fields.includes(key); }
        }
        node.value = c[key] === null ? "" : String(c[key]); old.replaceWith(node);
        $(id(key) + "-field").hidden = c[key] === null && limits === null;
        $(id(key) + "-help").textContent = limits && o.writable_fields.includes(key)
          ? discrete ? "Select one of the camera’s supported frame rates." : "Device range: " + limits.min + "–" + limits.max + (key === "frame_rate" && limits.integer_only ? " · whole fps" : "")
          : "Read-only: no safe writable range was advertised.";
      }
      $("camera-video-shared-notice").textContent = "This encoder configuration is shared by " + value.shared_profile_count + " camera profiles. Applying changes affects those profiles too.";
      const verified = typeof value.verification?.stream_verified === "boolean" ? value.verification.stream_verified : value.stream_verified === true;
      $("camera-video-verification").textContent = (value.configuration_readback_verified ? "Camera configuration readback verified." : "Current camera configuration loaded; no change has been applied.")
        + "\n" + (verified ? "Live stream verification passed." : "Live stream is not verified by this result.")
        + "\nObserved FPS: " + (value.observed_fps === null ? "not measured." : String(value.observed_fps));
      controls();
    }
    function accept(value, applying = false) {
      if (!valid(value)) throw new ApiError(502, "video_invalid_response");
      const camera = state.cameras.find((item) => item.device_id === target.id);
      if (!applying && typeof camera?.source_revision === "string" && camera.source_revision !== value.source_revision) throw new ApiError(409, "video_source_changed");
      if (applying) {
        // The authorized transaction may renew the private stream URI. Its
        // response is newer than a poll issued before the transaction committed.
        state.cameraListEpoch += 1;
        if (camera) camera.source_revision = value.source_revision;
      }
      target.source = value.source_revision;
      if (!applying && value.writable && value.status === "available") {
        if (typeof value.settings_handle !== "string" || !/^[A-Za-z0-9_-]{24,256}$/.test(value.settings_handle)
          || !Number.isInteger(value.expires_in_seconds) || value.expires_in_seconds < 1 || value.expires_in_seconds > 120) throw new ApiError(502, "video_invalid_response");
        handle = value.settings_handle; deadline = performance.now() + value.expires_in_seconds * 1000;
        timer = setTimeout(() => { if (dialog.open && !busy) { clearHandle(); controls(); message("camera-video-message", "This read authorization expired. Read fresh settings before applying.", true); } }, value.expires_in_seconds * 1000);
      }
      const display = { ...value }; delete display.settings_handle; delete display.expires_in_seconds;
      render(display);
      if (value.status !== "available" || !value.writable) message("camera-video-message", VIDEO_ERRORS[value.writable_reason] || "The camera did not provide safe writable ONVIF encoder options.", true);
      else if (applying) message("camera-video-message", value.configuration_readback_verified
        ? "Camera configuration readback verified. Read fresh settings before another change."
        : "The camera change was not verified. Read fresh settings before trying again.", !value.configuration_readback_verified);
      else message("camera-video-message", "Review the camera’s supported values, then apply your changes.");
    }
    function errorText(error) {
      if (VIDEO_ERRORS[error.code]) return VIDEO_ERRORS[error.code];
      if (error.status === 404) return "Video settings are unavailable in this running build.";
      if (error.status === 422) return "The camera did not accept these values. Read fresh settings and choose supported values.";
      return apiMessage(error, "Camera settings could not be verified. Read fresh values before another change.");
    }
    async function read(withAccount = false) {
      if (!target || !canManageCameras() || busy) return;
      const version = ++epoch, cameraId = target.id;
      controller?.abort(); controller = new AbortController(); clearHandle();
      const body = withAccount ? { username: $("camera-video-username").value, password: $("camera-video-password").value } : undefined;
      clearCredentials(); applying = false; busy = true; render(null); message("camera-video-message", "Reading camera settings…");
      try {
        const value = await request("/api/v1/operator/cameras/" + encodeURIComponent(cameraId) + "/video-settings" + (withAccount ? "/read" : ""), {
          method: withAccount ? "POST" : "GET", ...(withAccount ? { body } : {}), signal: controller.signal, timeout: 30000,
        });
        if (current(version)) accept(value);
      } catch (error) { if (current(version) && error.name !== "AbortError") message("camera-video-message", errorText(error), true); }
      finally { if (body) { body.username = ""; body.password = ""; } if (current(version)) { busy = false; controls(); } }
    }
    function close() {
      epoch += 1; controller?.abort(); controller = null; busy = false; applying = false; clearCredentials(); clearHandle();
      data = null; target = null; if (dialog.open) dialog.close(); form.reset(); $("camera-video-verification").textContent = ""; message("camera-video-message", "");
    }
    function invalidate(text) {
      epoch += 1; controller?.abort(); controller = null; busy = false; applying = false; clearCredentials(); clearHandle(); controls(); message("camera-video-message", text, true);
    }
    form.addEventListener("input", controls); form.addEventListener("change", controls);
    $("camera-video-use-account").addEventListener("change", () => { $("camera-video-account").hidden = !$("camera-video-use-account").checked; if (!$("camera-video-use-account").checked) clearCredentials(); });
    $("camera-video-read").addEventListener("click", () => { if ($("camera-video-use-account").checked) void read(true); });
    $("camera-video-refresh").addEventListener("click", () => void read());
    $("camera-video-close").addEventListener("click", close); $("camera-video-cancel").addEventListener("click", close);
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); close(); });
    dialog.addEventListener("close", () => { if (target) close(); });
    form.addEventListener("submit", async (event) => {
      event.preventDefault(); controls();
      if (!target || !canManageCameras() || busy || $("camera-video-apply").disabled) return;
      const requested = changes(); if (!requested || !Object.keys(requested).length) return;
      const body = { settings_handle: handle, ...requested, shared_config_ack: $("video-shared-ack").checked };
      const version = ++epoch, cameraId = target.id;
      controller?.abort(); controller = new AbortController(); clearCredentials(); clearHandle(); busy = true; applying = true; controls();
      message("camera-video-message", "Applying camera settings and reading back the result…");
      try {
        const value = await request("/api/v1/operator/cameras/" + encodeURIComponent(cameraId) + "/video-settings", { method: "PATCH", body, signal: controller.signal, timeout: 45000 });
        if (current(version)) accept(value, true);
      } catch (error) { if (current(version) && error.name !== "AbortError") message("camera-video-message", errorText(error), true); }
      finally {
        body.settings_handle = "";
        if (current(version)) {
          applying = false; busy = false;
          const camera = state.cameras.find((item) => item.device_id === target.id);
          if (typeof camera?.source_revision === "string") target.source = camera.source_revision;
          controls();
        }
      }
    });
    cameraVideoSettings = {
      close,
      open(camera) {
        close(); target = { id: camera.device_id, session: state.sessionEpoch, source: camera.source_revision || "" };
        $("camera-video-target").textContent = camera.name + " · " + camera.host;
        $("camera-video-values").hidden = true; $("camera-video-shared").hidden = true;
        dialog.showModal(); controls(); void read();
      },
      authority() {
        if (!dialog.open) return;
        if (canManageCameras()) { controls(); return; }
        if (!state.capabilitiesResolved) invalidate("Current permissions could not be verified. Read fresh settings after access is restored.");
        else close();
      },
      selection(cameraId) { if (target && target.id !== cameraId) close(); },
      inventory() {
        if (!target) return;
        const camera = state.cameras.find((item) => item.device_id === target.id);
        if (!camera || !canManageCameras()) { close(); return; }
        if (!applying && target.source && typeof camera.source_revision === "string" && camera.source_revision !== target.source) {
          target.source = camera.source_revision; invalidate("This camera connection changed. Read fresh settings before applying.");
        }
      },
    };
    return cameraVideoSettings;
  }
  $("camera-video-button").addEventListener("click", () => {
    const camera = currentCamera(); if (camera && canManageCameras()) cameraVideoWorkspace().open(camera);
  });

  function recordingSettingsWorkspace() {
    if (!cameraRecordingSettings) cameraRecordingSettings = window.K5RecordingSettings.create({
      dialog: $("recording-settings-dialog"), request,
      getSession: () => state.signingOut || !state.capabilitiesResolved ? null
        : ({ token: state.token, epoch: state.sessionEpoch, account: state.account }),
      onChanged: () => void refreshCameras(),
    });
    return cameraRecordingSettings;
  }
  $("camera-recording-settings-button").addEventListener("click", () => {
    const camera = currentCamera();
    if (camera && allowed("recording.manage")) recordingSettingsWorkspace().open(camera);
  });

  function cameraSetupType() {
    return $("camera-connection-type").value === "rtsp" ? "rtsp" : "onvif";
  }

  function renderCameraSetupType() {
    const direct = cameraSetupType() === "rtsp", updating = state.dialogMode === "update";
    $("camera-onvif-settings").hidden = direct;
    $("camera-stream-settings").hidden = !direct;
    $("camera-discovery-section").hidden = direct || updating;
    $("camera-setup-description").textContent = direct
      ? updating ? "Enter the replacement RTSP stream address for this camera. Reconnecting keeps its identity and recording history."
        : "Connect a camera or video source directly using its RTSP stream address, with an optional camera account."
      : updating ? "Sign in to this camera and test its available video streams. Reconnecting keeps its identity and recording history."
        : "Find an ONVIF camera on your network, then sign in to the camera. K5 finds its available video streams for you.";
    $("camera-account-help").textContent = direct
      ? "Leave the account blank for a stream that does not require authentication. The stream address, username and password are cleared after testing."
      : "Use the account configured on this camera. Its password is cleared after testing.";
    $("camera-profile-help").textContent = direct
      ? "This stream reports H.264 video for live viewing and continuous recording. K5 does not change the source settings."
      : "Choose an H.264 stream for live video and continuous recording. K5 does not change camera settings.";
  }

  function clearCameraProbe() {
    clearTimeout(state.cameraProbeTimer);
    state.cameraProbeTimer = null;
    state.cameraProbe = null;
    $("camera-profile").replaceChildren();
    $("camera-profile-section").hidden = true;
    $("save-camera").disabled = true;
    $("camera-clock-status").hidden = true;
    $("camera-clock-status").textContent = "";
  }

  function cameraClockReport(value) {
    if (!value || value.sync_verified !== false || !["measured", "unavailable"].includes(value.status)) return null;
    if (value.status === "unavailable") return { status: "unavailable" };
    if (typeof value.offset_seconds !== "number" || !Number.isFinite(value.offset_seconds) ||
        Math.abs(value.offset_seconds) > 315576000000 || typeof value.measured_at !== "string" ||
        !Number.isFinite(utcMilliseconds(value.measured_at)) ||
        typeof value.uncertainty_seconds !== "number" || !Number.isFinite(value.uncertainty_seconds) ||
        value.uncertainty_seconds < 0 || value.uncertainty_seconds > 15 ||
        !["ntp", "manual", "unknown"].includes(value.reported_mode)) return null;
    return value;
  }

  function renderCameraClock(value) {
    const clock = cameraClockReport(value);
    let text = "Camera time could not be checked. Time synchronization is not verified. Check Windows time synchronization and the camera's NTP settings.";
    let warning = true;
    if (clock?.status === "measured") {
      const offset = Math.abs(clock.offset_seconds);
      const mode = clock.reported_mode === "ntp" ? "Camera reports NTP mode." : clock.reported_mode === "manual" ? "Camera reports manual time." : "Camera time mode is unknown.";
      const alignment = offset > 5
        ? `Camera is ${offset.toFixed(1)} seconds ${clock.offset_seconds > 0 ? "ahead of" : "behind"} the recorder. Authentication uses camera time.`
        : `Camera and recorder differ by ${offset.toFixed(1)} seconds.`;
      text = `${alignment} Checked ${utcLabel(clock.measured_at)} UTC, with measurement uncertainty ±${clock.uncertainty_seconds.toFixed(1)} seconds. ${mode} Time synchronization is not verified. Check Windows time synchronization and camera NTP settings.`;
      warning = offset > 5;
    }
    $("camera-clock-status").textContent = text;
    $("camera-clock-status").classList.toggle("error", warning);
    $("camera-clock-status").hidden = false;
  }

  function renderStreamClock() {
    message("camera-clock-status", "RTSP does not provide a camera clock check. Recording history uses recorder UTC. Verify Windows time synchronization and the camera’s NTP settings.", true);
    $("camera-clock-status").hidden = false;
  }

  function setCameraSetupBusy(busy, action = "") {
    state.cameraSetupBusy = busy;
    const direct = cameraSetupType() === "rtsp";
    $("add-camera-form").setAttribute("aria-busy", String(busy));
    for (const id of ["new-camera-name", "new-camera-username", "new-camera-password"]) $(id).disabled = busy;
    for (const id of ["new-camera-host", "new-camera-port", "new-camera-secure"]) $(id).disabled = busy || direct;
    $("new-camera-stream-uri").disabled = busy || !direct;
    $("camera-connection-type").disabled = busy;
    $("find-cameras").disabled = busy || direct || !canManageCameras() || state.dialogMode === "update";
    $("test-camera-connection").disabled = busy || !canManageCameras();
    $("camera-profile").disabled = busy || !state.cameraProbe;
    const selected = state.cameraProbe?.profiles.find((profile) => profile.id === $("camera-profile").value);
    $("save-camera").disabled = busy || !canManageCameras() || !selected?.supported || state.cameraProbe?.kind !== cameraSetupType();
    $("find-cameras").textContent = action === "discovery" ? "Finding cameras…" : "Find cameras on this network";
    $("test-camera-connection").textContent = action === "profiles" ? "Testing camera…" : "Test connection";
    $("save-camera").textContent = action === "connect" ? "Connecting camera…" : state.dialogMode === "update" ? "Reconnect camera" : "Connect camera";
    for (const button of $("discovered-cameras").querySelectorAll("button")) button.disabled = busy;
  }

  function resetCameraSetup() {
    state.cameraSetupEpoch += 1;
    state.cameraSetupController?.abort();
    state.cameraSetupController = null;
    clearCameraProbe();
    $("add-camera-form").reset();
    state.cameraSetupTarget = null;
    $("new-camera-name").readOnly = false;
    $("new-camera-host").readOnly = false;
    $("discovered-cameras").replaceChildren();
    message("camera-discovery-message", "If Windows Firewall blocks discovery, enter the camera’s IP address below.");
    message("add-camera-message", "");
    state.dialogMode = "add";
    renderCameraSetupType();
    setCameraSetupBusy(false);
  }

  function closeAddCamera() {
    resetCameraSetup();
    if ($("add-camera-dialog").open) $("add-camera-dialog").close();
  }

  function cameraSetupChanged() {
    const previouslyTested = Boolean(state.cameraProbe) || state.cameraSetupBusy;
    state.cameraSetupEpoch += 1;
    state.cameraSetupController?.abort();
    state.cameraSetupController = null;
    clearCameraProbe();
    setCameraSetupBusy(false);
    if (previouslyTested) message("add-camera-message", "The camera details changed. Test the connection again.");
  }

  function cameraSetupError(error) {
    const messages = {
      discovery_unavailable: "Camera discovery is unavailable. Enter the camera’s IP address instead.",
      camera_auth_failed: "Camera authentication failed. Check the camera account and its time/NTP settings. Some cameras use a separate ONVIF account.",
      camera_unreachable: "The camera could not be reached. Check its power, IP address and camera settings port, and confirm ONVIF is enabled.",
      camera_unsupported: "This camera has no supported H.264 stream. Enable ONVIF and H.264 in its settings, then test again.",
      camera_invalid_response: "The camera did not return usable video settings. Check that ONVIF is enabled and try again.",
      camera_busy: "The camera is busy. Wait a moment, then test again.",
      camera_probe_expired: "The connection test expired. Enter the camera password and test again.",
      camera_profile_unsupported: "Choose an H.264 stream. Other video formats are not supported yet.",
    };
    if (cameraSetupType() === "rtsp") {
      Object.assign(messages, {
        camera_auth_failed: "Stream authentication failed. Check the camera username and password, then test again.",
        camera_unreachable: "The stream could not be reached. Check the camera address, stream port and path, and confirm RTSP is enabled.",
        camera_unsupported: "The stream does not report supported H.264 video. Choose an H.264 stream and test again.",
        camera_invalid_response: "The source did not return a usable RTSP stream. Check its address and stream settings.",
        camera_probe_expired: "The connection test expired. Enter the stream address and account, then test again.",
      });
      messages.stream_invalid = "Enter an rtsp:// or rtsps:// stream address with the camera’s numeric IP address and stream path. Use either the URL account or the separate account fields.";
      for (const name of ["auth_failed", "unsupported", "unreachable", "invalid_response"]) {
        messages[`stream_${name}`] = messages[`camera_${name}`];
      }
    }
    return messages[error.code] || (error.status === 410
      ? messages.camera_probe_expired
      : error.status === 409 ? "This camera is already configured. Select it in the camera list to reconnect."
        : error.status === 422 ? cameraSetupType() === "rtsp"
          ? "Check the RTSP address, numeric camera IP, stream port and account, then test again. Reconnecting uses the same camera IP address."
          : "Check the camera’s IP address, camera settings port and account, then test again."
          : apiMessage(error, "The camera connection did not complete. Check the camera settings and try again."));
  }

  function cameraConnection() {
    if (cameraSetupType() === "rtsp") {
      const source_uri = $("new-camera-stream-uri").value.trim();
      try {
        const parsed = new URL(source_uri);
        if (!source_uri || source_uri.length > 4096 || /[\s\\]/.test(source_uri) ||
          !["rtsp:", "rtsps:"].includes(parsed.protocol) || !parsed.hostname || parsed.hash) throw new SelectionError();
      } catch {
        message("add-camera-message", "Enter an rtsp:// or rtsps:// stream address with the camera’s numeric IP address and stream path.", true);
        $("new-camera-stream-uri").focus();
        return null;
      }
      return { source_uri, username: $("new-camera-username").value, password: $("new-camera-password").value };
    }
    const host = $("new-camera-host").value.trim();
    if (!host || /[\s/?#@\\]/.test(host) || host.includes("://")) {
      message("add-camera-message", "Enter the camera’s numeric IP address, without a web or video address.", true);
      $("new-camera-host").focus();
      return null;
    }
    if (!$("new-camera-port").reportValidity()) return null;
    const port = Number($("new-camera-port").value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return {
      host, port, secure: $("new-camera-secure").checked,
      username: $("new-camera-username").value, password: $("new-camera-password").value,
    };
  }

  function openCameraSetup(mode) {
    if (!canManageCameras()) return;
    const camera = mode === "update" ? currentCamera() : null;
    if (mode === "update" && !camera) return;
    if (mode === "update") stopPersonView();
    resetCameraSetup();
    state.dialogMode = mode;
    state.cameraSetupTarget = camera?.device_id || null;
    $("camera-connection-type").value = camera?.connection_type === "rtsp" ? "rtsp" : "onvif";
    $("new-camera-name").readOnly = mode === "update";
    $("new-camera-host").readOnly = mode === "update";
    $("add-camera-title").textContent = mode === "update" ? "Reconnect camera" : "Add a camera";
    renderCameraSetupType();
    if (camera) {
      $("new-camera-name").value = camera.name;
      $("new-camera-host").value = camera.host;
      $("new-camera-port").value = camera.management_port || 80;
      $("new-camera-secure").checked = camera.management_secure === true;
    }
    setCameraSetupBusy(false);
    $("add-camera-dialog").showModal();
    $(cameraSetupType() === "rtsp" ? "new-camera-stream-uri" : mode === "update" ? "new-camera-username" : "find-cameras").focus();
  }
  $("add-camera-button").addEventListener("click", () => openCameraSetup("add"));
  $("update-source-button").addEventListener("click", () => openCameraSetup("update"));
  $("close-add-camera").addEventListener("click", closeAddCamera);
  $("cancel-add-camera").addEventListener("click", closeAddCamera);
  $("add-camera-dialog").addEventListener("cancel", (event) => {
    event.preventDefault();
    closeAddCamera();
  });
  $("add-camera-dialog").addEventListener("close", () => {
    if ($("add-camera-dialog").open) return;
    $("new-camera-password").value = "";
    $("new-camera-username").value = "";
    $("new-camera-stream-uri").value = "";
  });
  for (const id of [
    "new-camera-name", "new-camera-host", "new-camera-port", "new-camera-username", "new-camera-password", "new-camera-stream-uri",
  ]) $(id).addEventListener("input", cameraSetupChanged);
  $("camera-connection-type").addEventListener("change", () => {
    cameraSetupChanged();
    $("new-camera-stream-uri").value = "";
    $("new-camera-username").value = "";
    $("new-camera-password").value = "";
    renderCameraSetupType();
    setCameraSetupBusy(false);
  });
  $("new-camera-secure").addEventListener("change", () => {
    if ($("new-camera-secure").checked && $("new-camera-port").value === "80") $("new-camera-port").value = "443";
    else if (!$("new-camera-secure").checked && $("new-camera-port").value === "443") $("new-camera-port").value = "80";
    cameraSetupChanged();
  });
  $("camera-profile").addEventListener("change", () => setCameraSetupBusy(false));

  $("find-cameras").addEventListener("click", async () => {
    if (!canManageCameras() || state.cameraSetupBusy) return;
    cameraSetupChanged();
    const epoch = state.sessionEpoch, setupEpoch = state.cameraSetupEpoch;
    const controller = new AbortController();
    state.cameraSetupController = controller;
    $("discovered-cameras").replaceChildren();
    setCameraSetupBusy(true, "discovery");
    message("camera-discovery-message", "Looking for ONVIF cameras on this network…");
    try {
      const found = await request("/api/v1/operator/camera-discovery", {
        method: "POST", body: {}, signal: controller.signal,
      });
      if (epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      if (!Array.isArray(found.cameras)) throw new SelectionError();
      for (const camera of found.cameras.slice(0, 64)) {
        if (typeof camera.host !== "string" || camera.host.length > 45 || /[\s/?#@\\]/.test(camera.host) ||
          !Number.isInteger(camera.port) || camera.port < 1 || camera.port > 65535 || typeof camera.secure !== "boolean") continue;
        const button = document.createElement("button");
        button.type = "button";
        button.className = "button secondary discovered-camera";
        const name = typeof camera.name === "string" && !camera.name.includes("://")
          ? camera.name.slice(0, 128) : "Network camera";
        button.textContent = (name || "Network camera") + " · " + camera.host;
        button.addEventListener("click", () => {
          cameraSetupChanged();
          $("new-camera-host").value = camera.host;
          $("new-camera-port").value = camera.port;
          $("new-camera-secure").checked = camera.secure;
          $("new-camera-username").value = "";
          $("new-camera-password").value = "";
          if (!$("new-camera-name").value.trim()) $("new-camera-name").value = name || "Network camera";
          message("add-camera-message", "Camera selected. Enter the account configured on this camera, then test the connection.");
          $("new-camera-username").focus();
        });
        $("discovered-cameras").append(button);
      }
      message("camera-discovery-message", $("discovered-cameras").children.length
        ? "Choose your camera below, or enter a different IP address."
        : "No ONVIF cameras were found. Enter the camera’s IP address below; discovery may be blocked by the network or Windows Firewall.");
    } catch (error) {
      if (controller.signal.aborted || epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      message("camera-discovery-message", cameraSetupError(error), true);
    } finally {
      if (epoch === state.sessionEpoch && setupEpoch === state.cameraSetupEpoch) {
        state.cameraSetupController = null;
        setCameraSetupBusy(false);
      }
    }
  });

  $("test-camera-connection").addEventListener("click", async () => {
    if (!canManageCameras() || state.cameraSetupBusy) return;
    const credentials = cameraConnection();
    if (!credentials) return;
    const kind = cameraSetupType(), direct = kind === "rtsp";
    clearCameraProbe();
    const epoch = state.sessionEpoch, setupEpoch = state.cameraSetupEpoch;
    const controller = new AbortController();
    state.cameraSetupController = controller;
    setCameraSetupBusy(true, "profiles");
    message("add-camera-message", direct ? "Checking the RTSP stream and its video format…" : "Signing in to the camera and reading its video streams…");
    try {
      const tested = await request(direct ? "/api/v1/operator/camera-stream-probe" : "/api/v1/operator/camera-profiles", {
        method: "POST", body: credentials, signal: controller.signal,
        // Allow the bounded native ONVIF probe and 18-second proxy budget to finish.
        // RTSP probe and all other API requests retain the normal 15-second limit.
        ...(direct ? {} : { timeout: CAMERA_PROFILE_REQUEST_MS }),
      });
      if (epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      if (typeof tested.probe_id !== "string" || !tested.probe_id || tested.probe_id.length > 256 || tested.probe_id.includes("://") ||
        !Array.isArray(tested.profiles) || tested.profiles.length > 64) throw new SelectionError();
      if (direct) renderStreamClock();
      else renderCameraClock(tested.clock);
      const profiles = tested.profiles.filter((profile) =>
        typeof profile.id === "string" && profile.id && profile.id.length <= 256 && !profile.id.includes("://") &&
        ["H264", "H265", "MJPEG", "UNKNOWN"].includes(profile.codec)
      ).map((profile) => ({
        id: profile.id, name: profile.name, codec: profile.codec, width: profile.width, height: profile.height,
        supported: profile.supported === true && profile.codec === "H264",
      }));
      const first = profiles.find((profile) => profile.supported);
      for (const profile of profiles) {
        const option = document.createElement("option");
        option.value = profile.id;
        const name = typeof profile.name === "string" && !profile.name.includes("://")
          ? profile.name.slice(0, 128) : "Camera stream";
        const dimensions = Number.isInteger(profile.width) && Number.isInteger(profile.height) &&
          profile.width > 0 && profile.height > 0 && profile.width <= 16384 && profile.height <= 16384
          ? " · " + profile.width + " × " + profile.height : "";
        option.textContent = (name || "Camera stream") + " · " + profile.codec + dimensions + (profile.supported ? "" : " · H.264 required");
        option.disabled = !profile.supported;
        $("camera-profile").append(option);
      }
      $("camera-profile-section").hidden = false;
      if (!first) {
        message("add-camera-message", direct
          ? "The stream does not report supported H.264 video. Choose an H.264 stream and test again."
          : "The camera account was accepted, but no H.264 stream is available. Enable H.264 in the camera settings, then test again.", true);
        return;
      }
      state.cameraProbe = { id: tested.probe_id, profiles, kind };
      $("camera-profile").value = first.id;
      const lifetime = Number.isInteger(tested.expires_in_seconds) && tested.expires_in_seconds > 0
        ? Math.min(tested.expires_in_seconds, 120) : 120;
      state.cameraProbeTimer = setTimeout(() => {
        if (epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch || !$("add-camera-dialog").open) return;
        state.cameraSetupEpoch += 1;
        state.cameraSetupController?.abort();
        state.cameraSetupController = null;
        clearCameraProbe();
        message("add-camera-message", direct
          ? "The connection test expired. Enter the stream address and account, then test again."
          : "The connection test expired. Enter the camera password and test again.", true);
        setCameraSetupBusy(false);
      }, lifetime * 1000);
      message("add-camera-message", direct
        ? "RTSP stream reports H.264 video. Connect to start live viewing and recording; video is confirmed after connecting."
        : "Camera account accepted. Choose an H.264 stream; video is checked after connecting.");
    } catch (error) {
      if (controller.signal.aborted || epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      if (direct) renderStreamClock();
      else renderCameraClock(error.clock);
      message("add-camera-message", cameraSetupError(error), true);
    } finally {
      credentials.password = "";
      if (direct) {
        credentials.source_uri = "";
        credentials.username = "";
      }
      if (epoch === state.sessionEpoch && setupEpoch === state.cameraSetupEpoch) {
        $("new-camera-password").value = "";
        if (direct) {
          $("new-camera-stream-uri").value = "";
          $("new-camera-username").value = "";
        }
        state.cameraSetupController = null;
        setCameraSetupBusy(false);
        if (state.cameraProbe) $("camera-profile").focus();
      }
    }
  });

  $("add-camera-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!canManageCameras() || state.cameraSetupBusy || $("save-camera").disabled || !state.cameraProbe) return;
    const epoch = state.sessionEpoch;
    const setupEpoch = state.cameraSetupEpoch;
    const updating = state.dialogMode === "update";
    const direct = state.cameraProbe.kind === "rtsp";
    const profile = state.cameraProbe.profiles.find((item) => item.id === $("camera-profile").value && item.supported);
    if (!profile) return;
    const camera = {
      name: $("new-camera-name").value.trim(), probe_id: state.cameraProbe.id, profile_id: profile.id,
      ...(direct && updating ? { device_id: state.cameraSetupTarget } : {}),
    };
    const controller = new AbortController();
    state.cameraSetupController = controller;
    setCameraSetupBusy(true, "connect");
    message("add-camera-message", updating ? "Reconnecting live video and recording…" : "Connecting your camera…");
    try {
      const created = await request(direct ? "/api/v1/operator/cameras/stream-connect" : "/api/v1/operator/cameras/connect", {
        method: "POST", body: camera, signal: controller.signal,
      });
      if (epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      clearCameraProbe();
      // The connection reply is newer than any outstanding inventory read.
      state.cameraListEpoch += 1;
      const deviceId = created?.device_id || created?.camera?.device_id;
      const cameraStatus = created?.camera || created;
      if (!cameraStatus || typeof deviceId !== "string" || !deviceId || cameraStatus.device_id !== deviceId
        || typeof cameraStatus.name !== "string" || !cameraStatus.name || typeof cameraStatus.host !== "string"
        || updating && deviceId !== state.cameraSetupTarget
        || cameraStatus.source_revision != null && (typeof cameraStatus.source_revision !== "string"
          || cameraStatus.source_revision.length < 16 || cameraStatus.source_revision.length > 256)) {
        suspendCapabilities();
        message("add-camera-message", "The connection was updated, but the camera details could not be verified. Refresh the camera list before making another change.", true);
        return;
      }
      // Replace the whole row so a legacy reply cannot retain an old revision.
      cameraVideoSettings?.close();
      const connected = { ...cameraStatus };
      state.cameras = state.cameras.some((item) => item.device_id === deviceId)
        ? state.cameras.map((item) => item.device_id === deviceId ? connected : item)
        : [...state.cameras, connected];
      renderCameras();
      closeAddCamera();
      const completedEpoch = state.cameraSetupEpoch;
      const navigationEpoch = state.navigationEpoch;
      state.cameraConnectionNotice = deviceId || null;
      const connection = cameraConnectionStatus(cameraStatus, state.workerStatus);
      notice(connection.text, connection.error, "camera_connection");
      await refreshCameras();
      if (deviceId && epoch === state.sessionEpoch && completedEpoch === state.cameraSetupEpoch &&
        navigationEpoch === state.navigationEpoch) await selectCamera(deviceId);
    } catch (error) {
      if (controller.signal.aborted || epoch !== state.sessionEpoch || setupEpoch !== state.cameraSetupEpoch) return;
      if (error.status === 410 || error.code === "camera_probe_expired") clearCameraProbe();
      message("add-camera-message", cameraSetupError(error), true);
    } finally {
      if (epoch === state.sessionEpoch && setupEpoch === state.cameraSetupEpoch) {
        state.cameraSetupController = null;
        setCameraSetupBusy(false);
      }
    }
  });

  function setRemovalBusy(busy) {
    state.removing = busy;
    for (const id of ["confirm-remove-camera", "cancel-remove-camera", "close-remove-camera"]) $(id).disabled = busy;
    $("confirm-remove-camera").textContent = busy ? "Removing…" : "Remove camera";
  }

  function closeRemoveCamera() {
    if (!state.removing) $("remove-camera-dialog").close();
  }

  $("remove-camera-button").addEventListener("click", () => {
    const camera = currentCamera();
    if (!camera || !canManageCameras()) return;
    state.removeTarget = { device_id: camera.device_id, name: camera.name, host: camera.host };
    $("remove-camera-name").textContent = `${camera.name} · ${camera.host}`;
    message("remove-camera-message", "");
    setRemovalBusy(false);
    $("remove-camera-dialog").showModal();
    $("cancel-remove-camera").focus();
  });
  $("cancel-remove-camera").addEventListener("click", closeRemoveCamera);
  $("close-remove-camera").addEventListener("click", closeRemoveCamera);
  $("remove-camera-dialog").addEventListener("cancel", (event) => { if (state.removing) event.preventDefault(); });
  $("remove-camera-dialog").addEventListener("close", () => { state.removeTarget = null; });
  $("remove-camera-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.removing || !state.removeTarget || !canManageCameras()) return;
    const target = state.removeTarget;
    const epoch = state.sessionEpoch;
    setRemovalBusy(true);
    message("remove-camera-message", "Removing camera and stopping new recording…");
    let delayed = false;
    try {
      try {
        await request(`/api/v1/operator/cameras/${encodeURIComponent(target.device_id)}`, { method: "DELETE" });
      } catch (error) {
        if (error.name === "AbortError" || epoch !== state.sessionEpoch) return;
        if (error.status === 503) {
          const refreshed = await refreshCameras();
          if (!refreshed || state.cameras.some((camera) => camera.device_id === target.device_id)) throw error;
          delayed = true;
        } else if (error.status !== 404) throw error;
      }
      if (epoch !== state.sessionEpoch) return;
      state.cameras = state.cameras.filter((camera) => camera.device_id !== target.device_id);
      if (state.selected === target.device_id) clearCameraSelection();
      else renderCameras();
      $("remove-camera-dialog").close();
      await Promise.all([refreshCameras(true), refreshDiagnostics()]);
      if (epoch !== state.sessionEpoch) return;
      notice(delayed
        ? "Camera removed from the workspace. The media service is restarting to finish applying the change. Existing recording files remain subject to retention."
        : "Camera removed. Existing recording files remain subject to retention.");
    } catch (error) {
      if (error.name === "AbortError" || epoch !== state.sessionEpoch) return;
      message("remove-camera-message", apiMessage(error, "Camera removal could not be confirmed. Refresh the camera list before trying again."), true);
    } finally {
      if (epoch === state.sessionEpoch) setRemovalBusy(false);
    }
  });

  $("connection-help-button").addEventListener("click", () => { renderDiagnostics(); $("connection-help-dialog").showModal(); });
  for (const id of ["close-connection-help", "done-connection-help"]) {
    $(id).addEventListener("click", () => $("connection-help-dialog").close());
  }

  $("sso-sign-in-button").addEventListener("click", async () => {
    if (state.token) return;
    const epoch = ++state.sessionEpoch; resetActivation(); $("sso-sign-in-button").disabled = true;
    message("sso-sign-in-message", "Opening organization sign-in…");
    try {
      const result = await request("/api/v1/auth/oidc/start", { method: "POST", body: {} });
      if (epoch !== state.sessionEpoch) return;
      if (typeof result?.authorization_url !== "string" || result.authorization_url.length > 8192) throw new ApiError(503);
      const destination = new URL(result.authorization_url);
      const local = destination.hostname === "127.0.0.1" || destination.hostname === "[::1]";
      if (destination.username || destination.password || !(destination.protocol === "https:" || (destination.protocol === "http:" && local))) throw new ApiError(503);
      window.location.assign(destination.href);
    } catch (error) {
      if (error.name !== "AbortError" && epoch === state.sessionEpoch) message("sso-sign-in-message", "Organization sign-in could not start. Use your local account or ask an administrator to check the identity provider.", true);
    } finally { if (epoch === state.sessionEpoch) $("sso-sign-in-button").disabled = false; }
  });
  async function initializeOrganizationSignIn() {
    const landing = new URL(window.location.href), code = landing.searchParams.get("sso_code");
    if (code !== null) {
      landing.searchParams.delete("sso_code"); window.history.replaceState(null, "", landing.pathname + landing.search + landing.hash);
      if (!/^[A-Za-z0-9_-]{16,512}$/.test(code)) { message("sign-in-message", "Organization sign-in could not be completed. Try signing in again.", true); return; }
      const epoch = ++state.sessionEpoch, body = { code };
      $("sign-in-button").disabled = true; message("sign-in-message", "Completing organization sign-in…");
      try { const result = await request("/api/v1/auth/oidc/complete", { method: "POST", body }); if (epoch === state.sessionEpoch) await acceptSignInResult(result, epoch); }
      catch (error) { if (error.name !== "AbortError" && epoch === state.sessionEpoch) { state.token = ""; message("sign-in-message", "Organization sign-in was not accepted. Your identity must be linked to an enabled K5 account. Try again or use local sign-in.", true); } }
      finally { body.code = ""; if (epoch === state.sessionEpoch) $("sign-in-button").disabled = false; }
      return;
    }
    try { const d = await request("/api/v1/auth/oidc"); if (!state.token && d?.available === true) { $("sso-sign-in").hidden = false; $("sso-sign-in-button").textContent = typeof d.display_name === "string" && d.display_name.length <= 128 ? `Sign in with ${d.display_name}` : "Sign in with your organization"; } }
    catch (_) { /* Local sign-in stays available when organization sign-in is unconfigured. */ }
  }
  void initializeOrganizationSignIn();

  window.addEventListener("pagehide", () => { administration?.hide(); settings?.hide(); cameraAnalytics?.clear(); cancelExport(); resetActivation(); wall?.hide(); stopLive(); stopPlayback(); });
  window.addEventListener("resize", fitCameraWall);
  $("recorder-overview").addEventListener("toggle", fitCameraWall);
  setLastDay();
  resetHistory();
})();
