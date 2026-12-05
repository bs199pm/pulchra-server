# pulchra-server

The server behind Pulchra, an experimental communication platform. It manages accounts and communities and coordinates message delivery between clients.

**Experimental software. Use at your own risk.** Expect bugs, breaking changes, and possible data loss. Security and reliability are not guaranteed.

## Release packages

Run the **Windows and Linux packages** GitHub Actions workflow with a version
such as `0.1.7`. It builds both platforms from the selected revision and provides
two downloadable workflow artifacts. Enable **publish** to publish a stable
GitHub release only after both platforms succeed and their checksums are verified:

- `pulchra-server-0.1.7-windows-x86_64-setup.exe`
- `pulchra-server-0.1.7-linux-x86_64.tar.gz`

Each package has a `.sha256` checksum file. The Windows installer includes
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

The workspace-level `release.py` also builds and publishes both server packages.
Its Linux build requires a running Docker Linux engine; the pinned builder image
and persistent Cargo caches are managed by `tools/build_linux_release.py`.
Offline builds require those image/dependency caches to be populated first.

Windows installations select only the Windows installer for automatic updates.
Linux installations must be launched with the included `run-server.py` supervisor
to enable automatic Linux updates. Both check for newer stable releases every
15 minutes and verify the selected asset's SHA-256. Version 0.1.6 Linux archives
need one manual upgrade to an archive containing this supervisor.
