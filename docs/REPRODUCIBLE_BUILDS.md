# Reproduce the server executable

The check compares the raw `pulchra-server` or `pulchra-server.exe` bytes. Each operating system has its own build. The installer, compression headers, packaged PostgreSQL, image and running service are outside this comparison.

## Inputs

1. Start with a trusted copy of this repository and its release verification key in `packaging/update-ml-dsa-65.pub`. Verify the key independently of the download. The verifier uses the existing ML-DSA-65 package signature.
2. Download the original package and its matching `.sig` from the [release page](https://github.com/bs199pm/pulchra-server/releases). Keep the original filenames in the same directory.
3. Check out the release tag in a clean directory. Preserve the committed file bytes, including Cargo.lock, migrations and the embedded public key. Use a trusted build environment. Building source runs its build scripts.

For example, use the current verifier with the older v0.1.34 source. Run from the root of the verifier checkout.

```sh
git clone --branch v0.1.34 --depth 1 https://github.com/bs199pm/pulchra-server.git ../server-0.1.34
git -C ../server-0.1.34 rev-parse HEAD
python tools/verify_release.py ../downloads/pulchra-server-0.1.34-linux-x86_64.tar.gz --source ../server-0.1.34
```

The v0.1.34 commit is `c620d6e7e8e9dbefa9de270f39e9e9e41f7076b7`. For a release containing this verifier, check out its tag and omit `--source` to use the current directory's sources. Replace the example package name and version with the asset being checked.

## Toolchains

Use Python 3.11 or later and Node.js 24.13.0 with ML-DSA support. For native builds install Rust with `rustup toolchain install 1.97.1 --profile minimal`. Use the same native toolchain and SDK as the release builder. Start with no custom compiler flags, Cargo profile overrides or linker wrappers.

| Package | Build environment |
| --- | --- |
| Linux x86-64 | Docker running Linux containers. The verifier selects linux/amd64 and the Rust 1.97.1 Bookworm image by digest from `tools/build_linux_release.py`. |
| Windows x86-64 | Native Windows, MSVC v143 x64 tools 14.44.35207, linker 14.44.35228.0 and Windows SDK 10.0.26100.0. Install the full 7-Zip CLI for NSIS support. Pass `--seven-zip "C:\Program Files\7-Zip\7z.exe"` if needed. |
| macOS ARM64 | Apple silicon, Command Line Tools with Apple clang 21.0.0 (clang-2100.4.1.1), ld 27106.1 and SDK 27.2. |

The verifier stages a fresh source directory and uses the repository's Cargo guard, locked dependencies and release profile. Linux uses the same package build as the release container. Native builds use the release coordinator's warnings policy and target selection. Compilation caches are separate from your working tree. Allow at least the guard's 15 GiB free-space reserve plus space for the build. No PostgreSQL service or private signing key is required.

Use `--offline` when the toolchain and dependency sources are already present. Linux also requires the pinned image and the registry volume populated by `tools/build_linux_release.py`. The default Linux run downloads dependencies into the disposable container. Native builds use the local Cargo registry.

## Check a build from another machine

You can supply an independently compiled executable instead of running another compiler. This checks the bytes you supply. It cannot attest to how that file was built.

```sh
python tools/verify_release.py ../downloads/pulchra-server-0.1.34-macos-arm64.tar.gz --binary ../build/pulchra-server
```

Success requires a valid signature and exact equality. The verifier prints both SHA-256 digests and exits with zero on a match. On a difference it exits nonzero and reports the first differing byte and both sizes. It never patches, strips or normalizes the executables. Check the tag, target, lockfile and native tool versions before investigating a mismatch.

## Historical releases

Independent builds from the v0.1.34 tag produced these results.

| Platform | Published executable SHA-256 | Result |
| --- | --- | --- |
| Linux x86-64 | `489372d0b292ec9dcae4fb6f064747c43760985ed5b7c08d25c534a2a6fded79` | All 16,945,256 bytes matched |
| macOS ARM64 | `bd9d255ed2a750c4ef5ebb324ae0389b1f820e94ae13d3cce35bb36a41ef63dd` | All 13,905,776 bytes matched |
| Windows x86-64 | `b8b585ddd062f63b860912c576086324a3f6c85b3e7874dffbbaf81cf82e5f3d` | Mismatch in linker timestamps and the CodeView debug identifier |

Windows v0.1.34 predates deterministic linking. New Windows builds use MSVC `/Brepro` through the guard. This change does not alter older downloads. A mismatch is a failed verification even if it is confined to metadata.

On 2026-12-19, two Windows x86-64 machines built the same unpublished source with the matching toolchain listed above and `/Brepro`. All 19,322,368 bytes matched. Verification against a signed Windows release still requires a release built with this change.
