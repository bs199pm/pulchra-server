# pulchra-server

The server behind Pulchra, an experimental communication platform. It manages accounts and communities and coordinates message delivery between clients.

**Experimental software. Use at your own risk.** Expect bugs, breaking changes, and possible data loss. Security and reliability are not guaranteed.

## Release packages

The workspace-level `release.py` builds, signs and publishes a Windows installer,
a Linux x86-64 archive and an Apple silicon archive. For example, version `0.1.7` produces

- `pulchra-server-0.1.7-windows-x86_64-setup.exe`
- `pulchra-server-0.1.7-linux-x86_64.tar.gz`
- `pulchra-server-0.1.7-macos-arm64.tar.gz`

Each published package has a detached `.sig` signature. The Windows installer includes
PostgreSQL; the Linux archive requires PostgreSQL and an HTTPS reverse proxy.
See [Linux setup](packaging/linux/README.md) for configuration and NAS networking.

To build locally, run this command on each native x86-64 platform with the same
unused version:

```sh
python tools/package_release.py --version 0.1.7
```

Install Python 3.11+ and the Rust toolchain pinned in `tools/cargo_guard.py`
(currently `1.97.1`), plus native C/C++ build tools. Windows also needs NSIS and
the x64 Visual C++ redistributable files used by `tools/windows_installer.py`.
Use `--offline` to require cached Cargo dependencies and PostgreSQL installer
inputs. Outputs go to `dist/`. Linux binaries require the glibc version of their
build environment or newer; the workflow uses Ubuntu 22.04 (glibc 2.35).

The local release pipeline signs on Windows after retrieving the native builds.
The encrypted ML-DSA-65 PKCS#8 server key lives in `%LOCALAPPDATA%\PulchraServerRelease\update-ml-dsa-65.pk8`.
Back up this file and its passphrase separately. To copy the passphrase into a
password manager, run `tools\sign-update.ps1 -CopyBackupPassphrase` on the signing
workstation. To restore on another workstation, point `PULCHRA_SERVER_SIGNING_DIRECTORY`
at the restored key's directory and provide `PULCHRA_SERVER_UPDATE_PASSPHRASE`.
Release packages carry only the public verification key. The signature authenticates
the exact package filename (including version and platform) and SHA-256 digest.
Each installed server verifies ML-DSA-65 with the public key in its package. Older installations begin
enforcing signatures once they install a release containing the new updater.

The optional Windows/Linux Actions workflow still produces build artifacts. Its manual
publish option requires the encrypted PEM and its passphrase as the repository secrets
`PULCHRA_SERVER_ENCRYPTED_KEY` and `PULCHRA_SERVER_UPDATE_PASSPHRASE`.
The local three-platform pipeline needs neither repository secret.
The macOS archive contains the native Apple silicon executable, update supervisor,
version manifest and licenses.
The server needs a reachable PostgreSQL database.
Keep the Mac builder awake and reachable over SSH for server releases. The release
script reads the Mac mini entry in the workspace LAN SSH notes, or uses the SSH
alias in `PULCHRA_MAC_SSH_HOST`. It requires a saved host key, noninteractive SSH
authentication, Xcode Command Line Tools and the pinned Rust toolchain on the Mac.
Offline packaging uses the same LAN connection and the Mac's cached dependencies.
Each run returns the release archive to the workstation and removes its source
snapshot, compiled files and temporary packages from the Mac.
Its Linux build requires a running Docker Linux engine; the pinned builder image
and persistent Cargo caches are managed by `tools/build_linux_release.py`.
Offline builds require those image/dependency caches to be populated first.

Windows installations select only the Windows installer for automatic updates.
On Linux or macOS, extract the entire archive into a writable installation
directory and launch the included supervisor with the existing server configuration:

```sh
python3 /absolute/path/pulchra/run-server.py --config /absolute/path/server.json
```

The supervisor checks at startup and every 15 minutes. It selects the newer stable
archive for the running platform, verifies its SHA-256 and executable, and restarts
the server with the same configuration and blob directory. On Apple silicon, run
the supervisor with native ARM64 Python 3.9 or newer. The earlier executable-only
Mac package needs one manual upgrade to an archive containing the supervisor.
Version 0.1.6 Linux archives
need one manual upgrade to an archive containing this supervisor.
