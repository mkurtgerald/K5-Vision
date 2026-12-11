# Unattended Windows recording

The Windows service `K5VisionRecorder` owns recording independently of the
desktop client. A source change or a passing unit test does not qualify an
installer for unattended operation. Use the installer supplied in the shared
workspace and its matching Windows acceptance results.

## Required behavior

The graphical installer installs the recorder for the machine. Windows starts
it automatically without an interactive sign-in. Closing the camera wall,
quitting the desktop client, locking Windows, or signing out must leave
recording active. An unexpected recorder failure must trigger Windows service
recovery and resume recording from the saved camera configuration. A normal
administrative stop must finish safely without being treated as a crash.

The desktop app opens the local operator workspace and displays recorder
status. Its process lifetime does not control recording. Camera pause/resume,
users, roles, camera permissions, recording settings, playback, exports, and
audit remain authenticated product operations. Installation and first
administrator setup use graphical Windows elevation; operators do not run a
terminal or supply service-account credentials.

## Ownership and recovery

The service uses the dedicated virtual account
`NT SERVICE\K5VisionRecorder`, rather than an interactive user's identity.
Immutable application files live under Program Files. The Windows ProgramData
known folder supplies `K5Vision`, with private `identity`, `recordings`, and
`logs` directories. Only the recorder account, Windows Administrators, and
SYSTEM may access private site state. First-account creation executes under
the recorder identity so subsequent secret protection and file admission use
the same identity.

ProgramData remains a shared Windows container. Machine-state admission permits
its standard built-in Users attribute/extended-attribute rights only at that
exact native known-folder ancestor. Delete, delete-child, ownership and ACL
mutation remain forbidden there. The exception does not apply to K5's private
directories, other principals, arbitrary paths, or executable code. Windows'
global ProgramData permissions are never rewritten.

The pinned WinSW service wrapper supplies Windows Service Control Manager
integration. Recovery restarts are configured for 5, 15, and 60 seconds, with a
one-hour failure-count reset. The host owns its embedded Python backend and
worker job. Loss of that backend must end the host unsuccessfully so Windows
can recover the whole recorder. The desktop client cannot stop the service
through its ordinary status channel.

Local status exposes finite readiness information. Setup and administrative
control use a separate authenticated local pipe. Neither pipe accepts arbitrary
executables, profile paths, recording paths, or listening addresses. The
operator workspace remains local to this Windows station; this change does not
establish a supported remote-client or multi-recorder deployment.

## Automatic sleep and resume

Before starting recording workers, the recorder requests that Windows stay
awake. It retains the request while preparing recordings, waiting for motion,
reconnecting cameras, and stopping. The display may turn off normally.
After a Windows resume notification, a background worker obtains a fresh
request before releasing the previous one. Normal shutdown releases the request
and unregisters notifications. The desktop client warns when acquisition or
renewal cannot be confirmed; a power API failure does not stop camera recording.

An accepted request does not prove that Windows will enforce it. Explicit Sleep,
Shutdown, lid actions, critical battery and administrator power policy remain
Windows decisions. Modern Standby on battery can expire the request five minutes
after the sleep timeout. K5 does not periodically renew requests to override that
limit. A recorder crash also leaves a gap until Windows restarts the service.

Installed-service testing must observe the actual request, display-off recording
and motion arming beyond the idle timeout, renewal after an actual resume, and
release on stop or crash. API-only checks cannot establish those behaviors or
overnight reliability on the intended Windows hardware.

## Existing installations

The candidate includes a graphical, authenticated migration for a legacy per-user
site. Actual native upgrade, cancellation, retained playback/export and manual
reversal qualification is still required; implementation alone is not a passing
upgrade. An existing profile produces a visible migration-required state and
must never silently initialize an empty replacement site.

Use the same Windows account that owns the old profile, with administrator
permission for that account. Close the previous K5 app, then select **Move existing
K5 site** in the new client. Approve Windows elevation and sign in with the old
site's K5 administrator account and its authenticator or recovery code when MFA
is enabled. Elevation through a different Windows account is refused. This flow
does not import a site belonging to another Windows user.

The source is stopped and held under an exclusive lease while K5 makes a
copy-first snapshot. The migration preserves the site UUID, accounts and password
verifiers, role/camera grants, camera sources, recording policy, security
generations, recovery-code hashes, OIDC links, storage anchors, and recorded-file
names and timestamps. MFA secrets and OIDC client secrets are decrypted in the
old Windows user's context and protected again in the recorder account's context
through an authenticated private transfer. Their old ciphertext is not merely
copied, and protection is not changed to machine-wide DPAPI.

K5 checks capacity for the full recording/export copy plus a free-space reserve,
hash-verifies copied footage, and rechecks the source and administrator authority
before activating the target through a durable journal. The original profile and
footage remain intact. A failed pre-activation transaction must preserve the
original and recover its incomplete target instead of starting a blank site.
Large sites may take time, and a fresh retry can need another full copy; this
wizard does not promise resumable reuse of partial terabyte-scale transfers.

**Cancel** waits for the owned migration work to retire and checks durable
activation. If activation has already committed, cancellation or a lost final
reply does not roll the active site back. Reopen K5 to check the service's actual
state before retrying. Do not delete identity or journal files to clear a refusal.
Returning to the old application requires a controlled stop/removal and reinstall
procedure using the preserved original profile; new service footage and later
account changes are not automatically merged back. Until that exact native
reversal is qualified, do not present it as a general supported downgrade.

## Time integrity

Recording UTC, monotonic durations, clock-change compensation, camera-time
inspection, and retained-history integrity remain release requirements. A
Session 0 service cannot display an interactive Windows elevation prompt.
Host NTP configuration and resynchronization therefore need an explicit native
client approval path, while retaining authenticated administrator requests,
bounded private capabilities, exact live-issuer checks, cancellation, and
configuration readback. A successful configuration change alone does not prove
that UTC is accurate or that an NTP reference is reachable.

## Qualification required before release

The complete native workflow must pass, including its separate
`service-recording`, `time-administration`, camera, motion, upgrade, and clock
lanes. A graphical-installation witness alone does not qualify the service or
time controls. The service and time lanes use the original candidate artifact
from the same run, with matching source, installer, launcher, and manifest
identities; a failed GUI lane must not prevent independent diagnosis of those
boundaries. Older desktop-only publication checks are insufficient for this
architecture.

The candidate also requires a separate installed integration-admission lane
covering all 25 cross-process regressions, and failed-update recovery evidence.
Recovery qualification includes a separately identified failed-activation fixture,
an interrupted canonical installer with a real accepted configuration change,
and a planned reboot while an update is pending. Original GUI and clock journey
deadlines and the original normal-boot checks remain unchanged. Failed-update
recovery preserves live compatible site state; its protected pre-update copy is
not an automatic database rewind or a supported site-backup feature.

The actual installer and its source and payload hashes must be tied to a
Windows acceptance receipt that establishes:

- Native installation, exact service account, automatic startup, configured
  recovery actions, and a live recorder in Session 0.
- Actual recording growth after closing both browser and desktop client.
- Termination of the exact owned backend, Windows service recovery to a new
  process, renewed recording, retained site/users/cameras, and unchanged closed
  recording hashes.
- Authorized login, camera administration, decoded retained playback, and an
  exported MP4 that exists and opens after recovery.
- A confidential OIDC provider configured through authenticated graphical
  administration, with actual signed PKCE/client-secret exchanges before and
  after each recorder replacement. Unchanged protected-secret fingerprints,
  wrong-secret denial, linked local roles, and unlink/session revocation must
  accompany the exchanges. Provider readback alone is insufficient. The
  generated loopback IdP does not qualify an external identity tenant.
- Recording after a real Windows sign-out and after a real reboot before an
  interactive sign-in. Configuration readback does not establish either.
- Matching native camera, administration, motion, storage, and clock gates,
  including the existing forward/backward clock-correction protections.

Hosted Windows CI can prove service configuration, Session 0, desktop-client
independence, and crash recovery. Reboot and real sign-out require an observed
session/boot transition with an independent witness. Receipts must keep these
outcomes false until observed, rather than infer them from automatic startup.
Physical mixed-brand compatibility, intended-capacity endurance, outage and
disk-pressure recovery, and independent time-reference checks remain necessary
for commercial readiness.
