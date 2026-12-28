"""Build the macOS server package on the workspace's Apple silicon SSH builder."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'aarch64-apple-darwin'


def ssh_host():
    host = os.environ.get('PULCHRA_MAC_SSH_HOST')
    if not host:
        notes = ROOT.parent / 'LAN SSH CONNECTIONS.md'
        section = notes.read_text(encoding='utf-8').partition('## Mac mini')[2].split('\n## ', 1)[0]
        match = re.search(r'^ssh [^\n]+ ([\w.-]+@[\w.-]+)\s*$', section, re.MULTILINE)
        host = match[1] if match else ''
    if not re.fullmatch(r'(?:[\w.][\w.-]*@)?[\w.][\w.-]*', host):
        raise ValueError('Set PULCHRA_MAC_SSH_HOST to the Mac SSH alias or user@host')
    return host


def build_native(version, offline):
    if (platform.system(), platform.machine()) != ('Darwin', 'arm64'):
        raise RuntimeError('Expected an Apple silicon macOS builder')
    env = dict(os.environ, PATH=str(Path.home() / '.cargo/bin') + ':' + os.environ['PATH'],
               XDG_CACHE_HOME=str(ROOT.parent.parent / 'cache'), RUSTFLAGS='-D warnings', RUSTUP_AUTO_INSTALL='0')
    guard = [sys.executable, 'tools/cargo_guard.py']
    def run_guard(*args):
        subprocess.run([*guard, *args], cwd=ROOT, env=env, stdout=sys.stderr, check=True)

    run_guard('status')
    try:
        run_guard('run', '--', 'build', '--release', '--locked', *(['--offline'] if offline else []),
                  '--target', TARGET, '--bin', 'pulchra-server')
    finally:
        run_guard('status')
    path = subprocess.check_output([*guard, 'path', '--relative', TARGET + '/release/pulchra-server'],
                                   cwd=ROOT, env=env, text=True).strip()
    binary = Path(path)
    if subprocess.check_output(['lipo', '-archs', path], text=True).strip() != 'arm64':
        raise ValueError('Expected a native ARM64 executable')
    smoke = subprocess.run([path], capture_output=True, timeout=30)
    if smoke.returncode != 2 or b'usage: pulchra-server' not in smoke.stderr:
        raise RuntimeError('Mac executable failed its CLI startup check')

    archive = ROOT.parent / f'pulchra-server-{version}-macos-arm64.tar.gz'
    manifest = ROOT.parent / 'provenance.json'
    manifest.write_text(json.dumps({'version': version, 'target': TARGET,
        'executableSha256': hashlib.sha256(binary.read_bytes()).hexdigest()}) + '\n')
    with archive.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w') as tar:
            for file in (binary, ROOT / 'LICENSE-APACHE', ROOT / 'LICENSE-MIT',
                         ROOT / 'packaging/linux/run-server.py', ROOT / 'packaging/update-ml-dsa-65.pub', manifest):
                item = tarfile.TarInfo(file.name)
                item.size = file.stat().st_size
                item.mode = 0o755 if file == binary else 0o644
                with file.open('rb') as contents:
                    tar.addfile(item, contents)
    data = archive.read_bytes()
    sys.stdout.buffer.write(hashlib.sha256(data).hexdigest().encode() + b'\n' + data)


def build_remote(version, offline):
    host = ssh_host()
    # Include uncommitted release inputs, matching the local Windows/Linux
    # packaging stage which runs before release.py commits the working tree.
    files = subprocess.check_output(['git', 'ls-files', '--cached', '--others', '--exclude-standard',
        '-z', '--', 'Cargo.toml', 'Cargo.lock', 'target', 'src', 'migrations', 'LICENSE-*',
        'tools/cargo_guard.py', 'tools/build_macos_release.py', 'packaging/linux/run-server.py', 'packaging/update-ml-dsa-65.pub'], cwd=ROOT)
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    name = f'pulchra-server-{version}-macos-arm64.tar.gz'
    with tempfile.TemporaryDirectory(dir=dist) as tmp:
        stage = Path(tmp)
        snapshot = stage / 'source.tar.gz'
        with tarfile.open(snapshot, 'w:gz') as tar:
            for entry in sorted(set(filter(None, files.split(b'\0')))):
                relative = os.fsdecode(entry)
                file = ROOT / relative
                if file.is_symlink() or not file.resolve().is_relative_to(ROOT):
                    raise ValueError(f'Redirected build input: {relative}')
                if file.is_file():
                    tar.add(file, relative, recursive=False)
        # Cargo guard keys the cache by absolute checkout path. Acquire a
        # fresh, exclusive checkout there, preserving only the sibling cache.
        command = ('set -eu; umask 077; base="$HOME/Library/Caches/Pulchra/native-server"; '
                   'mkdir -p "$base"; work="$base/build"; mkdir "$work"; trap \'rm -rf "$work"\' EXIT; '
                   'mkdir "$work/source" "$work/tmp"; export TMPDIR="$work/tmp" PYTHONDONTWRITEBYTECODE=1; cd "$work/source"; tar -mxzf -; '
                   f'python3 tools/build_macos_release.py --native --version {version}')
        if offline:
            command += ' --offline'
        print(f'Building {name} on the Mac via SSH', flush=True)
        with snapshot.open('rb') as inputs:
            result = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'ConnectTimeout=10', host, command], stdin=inputs, stdout=subprocess.PIPE, check=True)
        digest, _, data = result.stdout.partition(b'\n')
        if not data or digest != hashlib.sha256(data).hexdigest().encode():
            raise ValueError('Mac archive failed transfer checksum verification')
        (stage / name).write_bytes(data)
        checksum = name + '.sha256'
        (stage / checksum).write_bytes(digest + b'  ' + name.encode() + b'\n')
        for filename in (name, checksum):
            os.replace(stage / filename, dist / filename)
    print(f'Verified {dist / name}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--native', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--offline', action='store_true', default=os.environ.get('PULCHRA_OFFLINE') == '1')
    args = parser.parse_args()
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', args.version):
        parser.error('Expected a MAJOR.MINOR.PATCH version')
    (build_native if args.native else build_remote)(args.version, args.offline)
