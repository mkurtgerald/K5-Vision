# Local operation without public services

K5's native Windows installation contains its Python runtime, media workers,
operator web assets and local person model. It does not fetch packages, models,
browser assets or executable workers at startup. Camera discovery, recording,
playback, exports, users and MFA operate on the Windows station and camera LAN.
Copy the graphical installer to an isolated station using your normal local
software-distribution process and install it normally.

All K5 inference paths select the locally admitted SDK no-usage-telemetry policy
before initializing inference. The real SDK, model checks and inference remain
in use. K5-Lab's bridge connects to an explicitly configured loopback service;
its source repository is not contacted to start or operate the bridge.

## Identity

Local accounts and authenticator MFA need no cloud identity provider. Optional
on-premises OIDC uses numeric LAN or loopback addresses. HTTPS certificates must
be valid for the configured IP address; HTTP is accepted only for loopback.
Public addresses, DNS hostnames and public discovered authorization/token/key
endpoints are not admitted by this offline configuration. Inherited HTTP proxy
settings do not redirect identity requests.

Existing provider configuration, protected secrets and account links are retained.
An incompatible cloud provider is unavailable for sign-in; it does not prevent
K5 from opening its existing site or using local accounts. An administrator can
configure an on-premises provider through Administration. Changing the issuer
does not automatically map external subjects to local authority.

## Time synchronization

An offline recorder still needs a trustworthy clock. In Administration, use a
numeric LAN NTP address or Windows domain time. K5 retains UTC/time-service and
recording-continuity checks; it does not substitute its own clock as proof of
absolute accuracy.

K5 reports inherited Windows time configuration truthfully. It does not silently
replace existing peers, disable Windows Time or contact a public peer to measure
it. A public or DNS-based manual reference requires a local reference before K5
will probe or resynchronize it. Domain time retains its existing hierarchy.
Domain policy may own the effective time source; local K5 configuration cannot
override that policy.

Windows and domain administrators control OS-wide automatic time settings and
other Windows network services. Configure the effective Windows/domain source
for the isolated network; an application setting does not change unrelated OS
network policy. Confirm actual UTC against your trusted local reference rather
than treating a configured NTP mode as a successful synchronization.

## Retained source and build inputs

Future installers use the owned local bundle described in
[Offline Windows build inputs](OFFLINE_BUILD.md). It includes exact runtime
wheels, native archives, model bytes, installer compiler and packaging tools.
Missing or changed files stop a build; there is no public-download fallback.
The source snapshot can accompany the same bundle without a remote checkout.

License text, source provenance, checksum identities and ONVIF/XML namespace
identifiers remain intact. Their URL-shaped identifiers do not cause network
fetches. Repository visibility and third-party attribution are unchanged.

The source changes and local-input checks do not qualify a new Windows installer
by themselves. A changed installer requires its own native build, graphical,
recording, analytics, identity and time qualification. Earlier beta evidence
remains tied to the exact installer that produced it.
