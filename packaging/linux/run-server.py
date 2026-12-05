"""Run Pulchra on Linux with verified, platform-specific automatic updates."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

REPOSITORY = 'bs199pm/pulchra-server'
API = f'https://api.github.com/repos/{REPOSITORY}/releases/latest'
VERSION = r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)'
LIMIT = 512 * 1024 * 1024
STOP = threading.Event()


def version(value):
    if not isinstance(value, str) or not re.fullmatch(VERSION, value):
        raise ValueError('Invalid release version')
    return tuple(map(int, value.split('.')))


def select_asset(release, installed):
    if release.get('draft') is not False or release.get('prerelease') is not False:
        return None
    tag = release.get('tag_name', '')
    if not tag.startswith('v'):
        raise ValueError('Invalid stable release tag')
    number = tag[1:]
    if version(number) <= version(installed):
        return None
    name = f'pulchra-server-{number}-linux-x86_64.tar.gz'
    assets = [a for a in release.get('assets', []) if a.get('name') == name]
    if len(assets) != 1:
        raise ValueError('Stable Linux package is not ready')
    asset = assets[0]
    expected_url = f'https://github.com/{REPOSITORY}/releases/download/{tag}/{name}'
    if (asset.get('state') != 'uploaded' or asset.get('browser_download_url') != expected_url
            or not re.fullmatch(r'sha256:[0-9a-fA-F]{64}', asset.get('digest', ''))
            or type(asset.get('size')) is not int or not 0 < asset['size'] <= LIMIT):
        raise ValueError('Invalid Linux release URL, digest or size')
    return number, asset


def request(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={
        'User-Agent': 'PulchraServer-Updater', 'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28'}), timeout=30)


def stage(root, number, asset):
    # Never extract arbitrary paths, links, devices or operator configuration.
    with tempfile.TemporaryDirectory(prefix='.update-', dir=root) as temporary:
        temporary = Path(temporary)
        archive = temporary / 'download.tar.gz'
        digest = hashlib.sha256()
        size = 0
        with request(asset['browser_download_url']) as response, archive.open('wb') as output:
            while chunk := response.read(1024 * 1024):
                if STOP.is_set():
                    raise InterruptedError('Update interrupted')
                size += len(chunk)
                if size > asset['size']:
                    raise ValueError('Download exceeds expected size')
                digest.update(chunk)
                output.write(chunk)
        if size != asset['size'] or digest.hexdigest() != asset['digest'][7:].lower():
            raise ValueError('Linux package failed SHA-256 or size verification')
        payload = temporary / 'payload'
        payload.mkdir()
        with tarfile.open(archive, 'r:gz') as bundle:
            members = bundle.getmembers()
            names = [m.name for m in members]
            if len(names) != len(set(names)) or any(not m.isfile() or '/' in m.name or '\\' in m.name for m in members):
                raise ValueError('Unsafe archive members')
            for name in ('pulchra-server', 'provenance.json', 'run-server.py'):
                member = bundle.getmember(name)
                if not 0 < member.size <= (LIMIT if name == 'pulchra-server' else 1024 * 1024):
                    raise ValueError('Invalid archive member size')
                with bundle.extractfile(member) as source, (payload / name).open('wb') as output:
                    shutil.copyfileobj(source, output)
        manifest = json.loads((payload / 'provenance.json').read_text())
        compile((payload / 'run-server.py').read_bytes(), 'run-server.py', 'exec')
        binary = payload / 'pulchra-server'
        header = binary.read_bytes()[:20]
        if (manifest.get('version') != number or manifest.get('target') != 'x86_64-unknown-linux-gnu'
                or header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00'
                or hashlib.sha256(binary.read_bytes()).hexdigest() != manifest.get('executableSha256')):
            raise ValueError('Linux executable provenance mismatch')
        binary.chmod(0o755)
        versions = root / 'versions'
        versions.mkdir(exist_ok=True)
        # A unique directory also permits retrying a failed version safely.
        destination = Path(tempfile.mkdtemp(prefix=number+'-', dir=versions))
        for file in payload.iterdir():
            os.replace(file, destination / file.name)
        return destination


def active(root):
    current = root / 'current'
    result = current.resolve() if current.is_symlink() else root
    if not result.is_relative_to(root):
        raise ValueError('Active package escaped installation directory')
    return result


def point(root, destination):
    link = root / '.current-next'
    link.unlink(missing_ok=True)
    link.symlink_to(destination.relative_to(root), target_is_directory=True)
    os.replace(link, root / 'current')


def stop(child):
    if child is not None and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def start(directory, config):
    binary = str(directory / 'pulchra-server')
    subprocess.run([binary, '--migrate', '--config', str(config)], check=True, timeout=120)
    child = subprocess.Popen([binary, '--config', str(config)])
    bind = json.loads(config.read_text())['bind']
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        deadline = time.monotonic() + 60
        while child.poll() is None and time.monotonic() < deadline and not STOP.is_set():
            try:
                with opener.open(f'http://{bind}/health/ready', timeout=2) as response:
                    if json.load(response).get('status') == 'ready':
                        return child
            except (OSError, ValueError):
                pass
            STOP.wait(0.2)
        raise RuntimeError('Packaged server failed readiness')
    except BaseException:
        stop(child)
        raise


def update(root, config, child):
    previous = active(root)
    installed = json.loads((previous / 'provenance.json').read_text())['version']
    with request(API) as response:
        release = json.loads(response.read(4 * 1024 * 1024))
    choice = select_asset(release, installed)
    if choice is None:
        return child, False
    number, asset = choice
    candidate = stage(root, number, asset)
    stop(child)
    replacement = None
    try:
        replacement = start(candidate, config)
        point(root, candidate)
    except Exception:
        stop(replacement)
        shutil.rmtree(candidate)
        # Files/configuration are retained. Database migrations are not rolled back.
        print('Update failed; restarting the previous executable', flush=True)
        return start(previous, config), False
    print(f'Installed Pulchra Server {number}', flush=True)
    return replacement, True


def run(root, config):
    root = root.resolve()
    config = config.resolve(strict=True)
    with (root / 'update.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        child = None
        try:
            child = start(active(root), config)
            while not STOP.is_set():
                try:
                    child, changed = update(root, config, child)
                    if changed:
                        # Reload the updater shipped with the verified release.
                        stop(child)
                        os.execv(sys.executable, [sys.executable, str(active(root) / 'run-server.py'),
                                                 '--directory', str(root), '--config', str(config)])
                except Exception as error:
                    print(f'Update check failed: {error}', file=sys.stderr, flush=True)
                for _ in range(900):
                    if STOP.wait(1):
                        break
                    if child.poll() is not None:
                        raise RuntimeError('Server exited unexpectedly')
        finally:
            stop(child)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--directory', type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        parser.error('This updater requires Linux x86-64')
    selected = active(args.directory.resolve()) / 'run-server.py'
    if selected.resolve() != Path(__file__).resolve():
        os.execv(sys.executable, [sys.executable, str(selected), '--directory',
                                 str(args.directory.resolve()), '--config', str(args.config.resolve())])
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: STOP.set())
    run(args.directory, args.config)


if __name__ == '__main__':
    main()
