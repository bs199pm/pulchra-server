"""Run on Apple silicon with two real release archives and a disposable database."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import urllib.request


@unittest.skipUnless(sys.platform in ('darwin','linux') and os.environ.get('PULCHRA_TEST_MAC_NEW'),
                     'requires two macOS packages and a disposable PostgreSQL database')
class MacUpgrade(unittest.TestCase):
    def test_supervised_upgrade(self):
        old = Path(os.environ['PULCHRA_TEST_MAC_OLD']).resolve()
        new = Path(os.environ['PULCHRA_TEST_MAC_NEW']).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(old) as archive:
                for item in archive:
                    self.assertTrue(item.isfile() and Path(item.name).name == item.name)
                    (root / item.name).write_bytes(archive.extractfile(item).read())
                    (root / item.name).chmod(item.mode)
            with tarfile.open(new) as archive:
                version = json.load(archive.extractfile('provenance.json'))['version']
            tag = 'v' + version
            prefix = f'https://github.com/bs199pm/pulchra-server/releases/download/{tag}/'
            names = [f'pulchra-server-{version}-windows-x86_64-setup.exe',
                     f'pulchra-server-{version}-'+('linux-x86_64' if sys.platform == 'darwin' else 'macos-arm64')+'.tar.gz', new.name]
            digest = hashlib.sha256(new.read_bytes()).hexdigest()
            assets = [dict(name=name, state='uploaded', digest='sha256:' + digest,
                           size=new.stat().st_size, browser_download_url=prefix + name) for name in names]
            latest = dict(draft=False, prerelease=False, tag_name=tag, assets=assets)

            # Substitute only GitHub transport, including after the supervisor
            # execs its replacement. All selection, validation and startup are real.
            (root / 'sitecustomize.py').write_text("""
import urllib.request
from pathlib import Path
import os
def fixture(request, **kwargs):
    root = Path(__file__).parent
    url = request.full_url
    with (root / 'requests').open('a') as log:
        print(url, file=log)
    if url == 'https://api.github.com/repos/bs199pm/pulchra-server/releases/latest':
        return (root / 'latest.json').open('rb')
    if url == os.environ['TEST_ASSET_URL']:
        return Path(os.environ['PULCHRA_TEST_MAC_NEW']).open('rb')
    if url == os.environ['TEST_ASSET_URL'] + '.sig':
        return Path(os.environ['PULCHRA_TEST_MAC_NEW'] + '.sig').open('rb')
    raise ValueError('Unexpected update request')
urllib.request.urlopen = fixture
""")
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                bind = '127.0.0.1:' + str(sock.getsockname()[1])
            blobs = root / 'blobs'
            blobs.mkdir()
            (blobs / 'retained').write_bytes(b'persistent blob')
            config = root / 'server.json'
            config.write_text(json.dumps(dict(bind=bind, public_origin='http://' + bind,
                allow_loopback_http=True, network_id='ab' * 32, blob_dir=str(blobs),
                database_url=os.environ['PULCHRA_TEST_DATABASE'])))
            original = config.read_bytes()
            env = dict(os.environ, PYTHONPATH=str(root), TEST_ASSET_URL=prefix + new.name,
                       PULCHRA_TEST_MAC_NEW=str(new))
            for corrupt in (True, False):
                assets[-1]['digest'] = 'sha256:' + ('0' * 64 if corrupt else digest)
                (root / 'latest.json').write_text(json.dumps(latest))
                (root / 'requests').write_text('')
                with (root / 'supervisor.log').open('w') as log:
                    child = subprocess.Popen([sys.executable, str(root / 'run-server.py'), '--config', str(config)],
                                             env=env, stdout=log, stderr=subprocess.STDOUT)
                    try:
                        deadline = time.monotonic() + 40
                        while time.monotonic() < deadline and child.poll() is None:
                            requests = (root / 'requests').read_text().splitlines()
                            output = (root / 'supervisor.log').read_text()
                            if corrupt and 'Invalid server update signature' in output:
                                self.assertFalse((root / 'current').exists())
                                break
                            if not corrupt and len(requests) >= 3 and requests[-1].endswith('/latest'):
                                installed = json.loads((root / 'current/provenance.json').read_bytes())
                                self.assertEqual(installed['version'], version)
                                break
                            time.sleep(0.1)
                        else:
                            self.fail((root / 'supervisor.log').read_text())
                        expected = [prefix + new.name + '.sig']
                        if not corrupt:
                            expected.append(prefix + new.name)
                        self.assertEqual([u for u in requests if not u.endswith('/latest')], expected)
                        with urllib.request.urlopen('http://' + bind + '/health/ready', timeout=3) as response:
                            self.assertEqual(json.load(response)['status'], 'ready')
                        self.assertEqual(config.read_bytes(), original)
                        self.assertEqual((blobs / 'retained').read_bytes(), b'persistent blob')
                    finally:
                        child.terminate()
                        child.wait(timeout=35)


if __name__ == '__main__':
    unittest.main()
