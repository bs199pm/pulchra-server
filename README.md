# pulchra-server

The server behind Pulchra, an experimental communication platform. It manages accounts and communities and coordinates message delivery between clients.

**Experimental software. Use at your own risk.** Expect bugs, breaking changes, and possible data loss. Security and reliability are not guaranteed.

### Disappearing message storage

Apply migration 0016 and upgrade hosts and clients together before enabling timed messages or view-once galleries. Older readers cannot interpret these signed events.

The service needs write access to a private sibling of `blob_dir`. For example, with `/srv/pulchra/blobs` it uses `/srv/pulchra/blobs.expiring`. Keep this directory on persistent storage across service restarts. **Exclude it from all backups, volume snapshots and restore jobs.** This directory contains encrypted timed message bodies and protected attachment chunks, including view-once uploads. Restoring the database and ordinary blobs alone cannot reconstruct those bytes. Restoring a machine snapshot that includes this directory can recover content and roll back session state.

Use an empty protected directory when recovering from backup. Previously protected attachments and timed bodies will be unavailable even if their timers had time left. A normal restart keeps the directory and original deadlines. Expired bodies are removed at startup and during service operation. The signed event sequence, ciphertext digests and lifetime metadata remain for synchronization.

## Downloads

| Platform | Architecture | Download |
| :--- | :--- | :--- |
| ![](docs/downloads/windows.png) **Windows** | Intel / AMD x64 | [Windows installer (.exe)](https://github.com/bs199pm/pulchra-server/releases/download/v0.1.46/pulchra-server-0.1.46-windows-x86_64-setup.exe) |
| ![](docs/downloads/macos.png) **macOS** | Apple silicon | [Mac archive (.tar.gz)](https://github.com/bs199pm/pulchra-server/releases/download/v0.1.46/pulchra-server-0.1.46-macos-arm64.tar.gz) |
| ![](docs/downloads/linux.png) **Linux** | Intel / AMD x64 | [Linux archive (.tar.gz)](https://github.com/bs199pm/pulchra-server/releases/download/v0.1.46/pulchra-server-0.1.46-linux-x86_64.tar.gz) |

[Latest release and signatures](https://github.com/bs199pm/pulchra-server/releases/latest)

[Rebuild and verify the server executable](docs/REPRODUCIBLE_BUILDS.md) against a signed release package.

## Optional GIF search

This integration sends API requests through Pulchra Server. Obtain [prior written approval from KLIPY](https://docs.klipy.com/integration-requirements) for this architecture before enabling it. Configure content filtering in the KLIPY Partner Panel. Pulchra does not integrate the Ads API.

Place your own KLIPY API key on a single line in a plain text file named `klipy.key` beside the JSON file passed to `--config`. On a standard Windows installation this is `%LOCALAPPDATA%\PulchraServer\data\klipy.key`. Restrict file access to the server account. Keep it out of source control, shared configurations and public directories.

Restart the server after adding, replacing or removing the file. On startup the server checks trending GIFs with KLIPY. If verification fails, including during an outage, GIF discovery stays off until the next successful startup. Reconnect clients to refresh server capabilities.

Signed-in clients can browse categories and trending GIFs or search. Searches pass through the server to KLIPY. Clients download previews and shared GIFs directly from the media provider. The server key stays on the server. Removing the file disables discovery after restart and leaves previously shared message links intact.

## Server identity and mirrors

On first start the server writes its private ML-DSA-87 seed to `server-identity-v1.seed` in the configured `blob_dir`. Restrict that directory to the service account. Include the seed in protected backups and restore it with the deployment. Anyone with the seed can impersonate the server. Losing it causes existing Hosts to reject the replacement identity.

Point every address at the same running server. Keep the canonical public origin and network ID stable. Forward both POST endpoints `/v1/route/handshake` and `/v1/route/request` to that process. Allow at least 1040 KiB request bodies and disable response buffering for streamed updates. The second request consumes a one-use key held in memory for up to 15 seconds.

Upgrade the server before upgrading Host. Older clients using the original HTTP endpoints do not gain this protection automatically.
