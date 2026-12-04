# pulchra-server

The server behind Pulchra, an experimental communication platform. It manages accounts and communities and coordinates message delivery between clients.

**Experimental software. Use at your own risk.** Expect bugs, breaking changes, and possible data loss. Security and reliability are not guaranteed.

## Automatic Windows updates

The Windows installer enables automatic updates from public stable releases in
[`bs199pm/pulchra-server`](https://github.com/bs199pm/pulchra-server/releases).
It registers a Windows task for the installing user that checks every 15 minutes
while that user is logged in, starting one minute after installation. This matches
the server's existing per-user, start-at-login installation.

A newer `vMAJOR.MINOR.PATCH` release must contain
`pulchra-server-MAJOR.MINOR.PATCH-windows-x86_64-setup.exe` with GitHub's SHA-256
asset digest. The updater verifies the downloaded size and hash, runs the installer
silently, and restarts the server. Connections are interrupted during the upgrade;
the existing configuration, database, and blob storage are retained. Drafts,
prereleases, equal versions, and older versions are not installed. No GitHub login
or token is needed on the server computer.

Existing installations need one manual installation of an updater-enabled release.
Publishing source commits alone does not trigger updates: publish a stable release
with its completed Windows installer using `release.py`.

Download/verification failures leave the running server alone and are retried at
the next check. Installer failures are recorded in
`%LOCALAPPDATA%\PulchraServer\update.log`; server startup errors remain in
`data\server.log`. Upgrades use the existing installer and migrations; automatic
database rollback is not provided. Keep regular backups before publishing schema
changes. Uninstalling removes the update task along with the installation.

To disable automatic updates, open Task Scheduler and disable
`PulchraServerUpdate-<your Windows SID>`. Reinstalling or upgrading enables it again.
