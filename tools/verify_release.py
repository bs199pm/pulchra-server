"""Compare an independently built Pulchra Server with the signed release payload."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from build_linux_release import IMAGE

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = re.compile(r'pulchra-server-(\d+\.\d+\.\d+)-(linux-x86_64\.tar\.gz|macos-arm64\.tar\.gz|windows-x86_64-setup\.exe)')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def archive_binary(path):
    with tarfile.open(path, 'r:gz') as archive:
        entries = [item for item in archive if item.name == 'pulchra-server']
        if len(entries) != 1 or not entries[0].isfile():
            raise ValueError('Expected one regular pulchra-server executable')
        return archive.extractfile(entries[0]).read()


def signed_binary(package, seven_zip):
    # Verify before opening the archive. Never launch the installer or rely on
    # its embedded provenance to decide whether the compiled bytes match.
    subprocess.run(['node', str(ROOT / 'tools/sign-update.mjs'), 'verify', str(package)], check=True)
    if package.suffix != '.exe':
        return archive_binary(package)
    result = subprocess.check_output([seven_zip, 'x', '-so', '-r', str(package), 'pulchra-server.exe'])
    if not result.startswith(b'MZ'):
        raise ValueError('No Windows executable in installer')
    return result


def stage(source, work):
    # Only build inputs. In particular do not copy local operators' configuration,
    # existing binaries, or cached build products into the independent checkout.
    for name in ('Cargo.toml', 'Cargo.lock', 'target', 'LICENSE-MIT', 'LICENSE-APACHE',
                 'tools/cargo_guard.py', 'tools/package_release.py', 'tools/windows_installer.py',
                 'packaging/update-ml-dsa-65.pub'):
        dest = work / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, dest)
    for name in ('src', 'migrations', 'packaging/linux'):
        shutil.copytree(source / name, work / name)


def linux_build(work, version, offline):
    # Match the release container, with an empty compilation cache. Offline
    # users can reuse the registry volume populated by build_linux_release.py.
    command = ['docker', 'run', '--rm', '--platform', 'linux/amd64',
               '--mount', f'type=bind,source={work},target=/input,readonly', '--workdir', '/src']
    if offline:
        command += ['--pull', 'never', '--network', 'none', '--mount',
                    'type=volume,source=pulchra-server-linux-registry,target=/usr/local/cargo/registry']
    # Keep root-owned package outputs inside the disposable container.
    command += [IMAGE, 'sh', '-ec',
                'cp -R /input/. .; python3 tools/package_release.py "$@" >&2; '
                'tar -xzOf dist/*-linux-x86_64.tar.gz pulchra-server',
                'rebuild', '--version', version]
    if offline:
        command.append('--offline')
    return subprocess.check_output(command)


def native_build(work, windows, offline):
    expected = ('Windows', 'amd64') if windows else ('Darwin', 'arm64')
    if (platform.system(), platform.machine().lower()) != expected:
        raise ValueError('Build on the matching native platform or supply --binary')
    env = dict(os.environ, RUSTFLAGS='-D warnings')
    for name in ('CARGO_ENCODED_RUSTFLAGS', 'LINK', '_LINK_'):
        env.pop(name, None)
    target = [] if windows else ['--target', 'aarch64-apple-darwin']
    relative = 'release/pulchra-server.exe' if windows else 'aarch64-apple-darwin/release/pulchra-server'

    def guard(*args, capture=False):
        return subprocess.run([sys.executable, 'tools/cargo_guard.py', *args], cwd=work,
                              env=env, check=True, text=True, stdout=subprocess.PIPE if capture else None)

    guard('status')
    guard('policy')
    try:
        guard('run', '--', 'build', '--locked', '--release', *(['--offline'] if offline else []),
              *target, '--bin', 'pulchra-server')
        return Path(guard('path', '--relative', relative, capture=True).stdout.strip()).read_bytes()
    finally:
        # This guard belongs only to this unique temporary source directory.
        guard('clean', '--lane', 'stable')
        guard('status')


def compare(released, rebuilt):
    if not released or not rebuilt:
        raise ValueError('Empty executable')
    print('Published SHA-256  ', sha256(released))
    print('Rebuilt SHA-256    ', sha256(rebuilt))
    if released != rebuilt:
        offset = next((i for i, (a, b) in enumerate(zip(released, rebuilt)) if a != b),
                      min(len(released), len(rebuilt)))
        raise ValueError(f'Binary mismatch at byte {offset} (sizes {len(released)} and {len(rebuilt)})')
    print(f'MATCH: all {len(released)} executable bytes are identical.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path, help='Original release package next to its .sig')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--source', type=Path, help='Trusted source checkout (default: this repository)')
    mode.add_argument('--binary', type=Path, help='Compare an existing independent executable without building')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--seven-zip', default='7z', help='Full 7-Zip CLI for Windows installers')
    args = parser.parse_args()
    package = args.package.resolve(strict=True)
    match = PACKAGE.fullmatch(package.name)
    if not match:
        parser.error('Expected the original versioned Pulchra Server package name')
    version, target = match.groups()
    published = signed_binary(package, args.seven_zip)
    print('Verified release signature:', package.name, flush=True)
    if args.binary:
        rebuilt = args.binary.read_bytes()
    else:
        with tempfile.TemporaryDirectory(prefix='pulchra-verify-') as tmp:
            work = Path(tmp).resolve()
            stage(args.source or ROOT, work)
            if target.startswith('linux'):
                rebuilt = linux_build(work, version, args.offline)
            else:
                rebuilt = native_build(work, target.startswith('windows'), args.offline)
    compare(published, rebuilt)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f'Verification failed: {error}')
