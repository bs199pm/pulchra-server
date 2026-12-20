"""Build native Windows/Linux x86-64 packages through the Cargo guard."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from windows_installer import VERSION, build, next_version

ROOT = Path(__file__).resolve().parents[1]


def linux_archive(binary, version, manifest):
    header = binary.read_bytes()[:20]
    if header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
        raise ValueError('Expected an ELF64 little-endian x86-64 executable')
    destination = ROOT / 'dist' / f'pulchra-server-{version}-linux-x86_64.tar.gz'
    destination.parent.mkdir(exist_ok=True)
    if destination.exists():
        raise ValueError('Linux release version already exists')
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as file:
        staged = Path(file.name)
    try:
        with tarfile.open(staged, 'w:gz') as archive:
            files = [('pulchra-server', binary.read_bytes(), 0o755)]
            files.append(('update-ml-dsa-65.pub', (ROOT/'packaging/update-ml-dsa-65.pub').read_bytes(), 0o644))
            for name in ('LICENSE-MIT', 'LICENSE-APACHE'):
                files.append((name, (ROOT / name).read_bytes(), 0o644))
            for name in ('README.md', 'server.example.json', 'run-server.py'):
                files.append((name, (ROOT / 'packaging/linux' / name).read_bytes(), 0o600 if name.endswith('.json') else 0o644))
            files.append(('provenance.json', (json.dumps(manifest, indent=2) + '\n').encode(), 0o644))
            for name, data, mode in files:
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), mode
                archive.addfile(info, io.BytesIO(data))
        staged.chmod(0o644)  # The Docker builder and the release runner can have different UIDs.
        os.replace(staged, destination)
    finally:
        staged.unlink(missing_ok=True)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', help='Shared MAJOR.MINOR.PATCH release version')
    parser.add_argument('--offline', action='store_true', help='Require cached dependencies and installer inputs')
    args = parser.parse_args()
    if platform.machine().lower() not in ('amd64', 'x86_64') or sys.platform not in ('win32', 'linux'):
        parser.error('Build on x86-64 Windows or Linux')
    floor = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
    versions = [floor]
    for path in (ROOT / 'dist').glob('pulchra-server-*-linux-x86_64.tar.gz'):
        match = re.fullmatch(rf'pulchra-server-({VERSION})-linux-x86_64.tar.gz', path.name)
        if match:
            versions.append(match[1])
    version = args.version or next_version(max(versions, key=lambda v: tuple(map(int, v.split('.')))))
    if not re.fullmatch(VERSION, version):
        parser.error('Version must be MAJOR.MINOR.PATCH')
    if args.offline:
        os.environ['PULCHRA_OFFLINE'] = '1'
    windows = sys.platform == 'win32'
    target = 'x86_64-pc-windows-msvc' if windows else 'x86_64-unknown-linux-gnu'
    # The Windows release coordinator qualifies a native build without --target.
    if windows:
        os.environ['CARGO_ENCODED_RUSTFLAGS'] = '-D\x1fwarnings'
    target_args = [] if windows else ['--target', target]
    source = ROOT

    def guard(*arguments):
        result = subprocess.run([sys.executable, 'tools/cargo_guard.py', *arguments],
                                cwd=source, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-8000:])
        return result.stdout.strip()

    print(guard('status'), flush=True)
    print(guard('policy'), flush=True)
    try:
        print(f'Building {target} release {version}', flush=True)
        guard('run', '--', 'build', '--locked', *(['--offline'] if args.offline else []),
              '--release', *target_args, '--bin', 'pulchra-server')
    finally:
        print(guard('status'), flush=True)
    filename = 'pulchra-server.exe' if windows else 'pulchra-server'
    relative = f'release/{filename}' if windows else f'{target}/release/{filename}'
    binary = Path(guard('path', '--relative', relative))
    smoke = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    if smoke.returncode != 2 or 'usage: pulchra-server' not in smoke.stderr:
        raise RuntimeError('Native executable did not pass its CLI startup check')
    manifest = {'version': version, 'target': target, 'profile': 'release', 'wireVersion': 1,
                'standaloneSource': True,
                'sourceFiles': {p.relative_to(source).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in sorted([source / 'Cargo.toml', source / 'Cargo.lock',
                                                 *source.joinpath('src').rglob('*'),
                                                 *source.joinpath('migrations').rglob('*')]) if p.is_file()},
                'executableSha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
    if windows:
        destination = build(binary, version, manifest['executableSha256'])
    else:
        destination = linux_archive(binary, version, manifest)
    destination.with_name(destination.name + '.sha256').write_text(
        hashlib.sha256(destination.read_bytes()).hexdigest() + '  ' + destination.name + '\n')
    print(f'Package built: {destination}', flush=True)


if __name__ == '__main__':
    main()
