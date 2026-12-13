# Pulchra server for Linux x86-64

This archive contains the server executable, configuration example, licenses and
source/binary hashes. PostgreSQL and an HTTPS reverse proxy are separate runtime
requirements. It is not a Docker image or a NAS app installer.

The CI binary is built on Ubuntu 22.04 (glibc 2.35 or newer). On UGOS, use a
compatible Linux container if the NAS operating system has an older glibc.

Extract the archive and copy `server.example.json` to `server.json`. Restrict the
configuration to the service account (`chmod 600 server.json`). Create a dedicated
PostgreSQL database and login, and a persistent blob directory writable by that
account. Set the database password, absolute blob directory, HTTPS public origin,
and a permanent 32-byte lowercase hexadecimal network ID (`openssl rand -hex 32`).
Preserve this ID when upgrading or restoring an existing database.

Both the HTTP listener and PostgreSQL must use literal loopback addresses. Put
the HTTPS proxy in the same network namespace. Separate Docker containers require
a shared network namespace; ordinary bridge-network service names do not work.

With PostgreSQL running and Python 3.11+ installed, start the service through the
included supervisor to enable automatic updates:

```sh
python3 /absolute/path/pulchra/run-server.py --config /absolute/path/server.json
```

The supervisor runs migrations, starts the server, and checks GitHub on startup
and every 15 minutes for a newer stable Linux x86-64 package. It verifies the
ML-DSA-65 signature using the installed server executable, then the release asset's SHA-256 and
size before stopping the server, runs migrations with
the new binary, and requires readiness before selecting the new installation.
It also reloads the updater shipped with the new package. Windows assets,
prereleases, repeats and downgrades are never installed. Failed downloads leave
the running server alone. A failed replacement attempts to restart the previous
binary; database migrations are not rolled back.

Keep the extracted installation directory on persistent writable storage owned by
the service account. Downloaded versions live under `versions/`; `current` selects
the active package. Keep configuration and blob storage outside `versions/`.
Only package files are replaced; PostgreSQL, configuration and blobs are retained.
Old version directories are retained for operator recovery and may be removed
when no longer needed, except for the directory selected by `current`.

Configure the proxy to forward HTTPS traffic to `127.0.0.1:8080`. Configure your
service manager or container restart policy to run the Python supervisor command
above for unattended operation. Running `pulchra-server` directly does not enable
updates. Back up PostgreSQL, blob storage and configuration together before
upgrading. The 0.1.6 Linux package requires one manual upgrade to get this launcher.

`curl --fail http://127.0.0.1:8080/health/ready` checks database/schema availability
and blob storage writability. Verify actual message delivery with real clients
before using the deployment. Voice/video also requires media configuration and a
reachable UDP address. Health checks alone do not establish message or call delivery.
