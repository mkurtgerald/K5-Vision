# Native Windows update recovery

This candidate adds a native transaction around the graphical Windows installer.
Installed-product qualification is required before describing the candidate as a
qualified beta. Portable source checks do not demonstrate Windows recovery.

Before replacing an admitted machine installation, Setup records its complete
application inventory, retains the original application directory and uninstaller,
and captures the Windows service configuration and uninstall registration. Recovery
runs through a protected native SYSTEM task. It waits for the original Setup
process and any installation helper to exit before taking the installation lease.
Boot and periodic triggers retain recovery after installer interruption or restart.
Before stopping the old recorder, Setup waits for and verifies the actual live
SYSTEM recovery process. Task registration alone is insufficient. If that process
cannot start, Setup cleans its preparation without stopping the previous recorder.

If extraction, admission or recorder activation fails, close Setup to allow
automatic recovery to continue. A new installation cannot start until unfinished
recovery has completed. No terminal command is part of this workflow. An ambiguous or
damaged snapshot is preserved and reported as a recovery failure; it is not treated
as a successful restoration.

The initial compatibility admission covers the retained `5247fd9` machine installer
and future installations committed by this transaction with profile format 1.
Other machine installations are refused before replacement. Existing per-user
legacy sites retain their separate copy-first migration path.

Format 1 admits code and profile versions with compatible persistent data. Recovery
restores application bytes, their original directory/file identities, service
configuration and uninstall registration. It preserves the current live users,
MFA state, camera settings, audit history, recording policies, footage and exports.
It never rewinds accepted compatible user changes. A protected non-media safety
snapshot remains available until recovery completes. A previously running recorder
must independently admit the live site and become ready; a previously stopped
recorder retains its stopped state. An activation failure retains recovery material
for retry. Future incompatible profile migrations require a new explicit admission
protocol instead of assuming that code rollback also rolls back data formats.

Success requires the recorder's attested running state for an initialized site.
The operating system reporting that its service is running or that recordings are
being prepared is insufficient to commit an initialized-site update. Fresh account
and legacy migration screens retain their explicit startup states. Automatic boot
of the new recorder is enabled only after the transaction is durably committed.
