"""Linux updater acceptance with the real packaged server and PostgreSQL.

Run on Linux with PULCHRA_TEST_ARCHIVE pointing at a built Linux archive and
PULCHRA_TEST_DATABASE pointing at a disposable PostgreSQL database. Only the
GitHub HTTP transport is replaced; package verification and restart are real.
"""
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import package_release

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('linux_updater', SOURCE / 'packaging/linux/run-server.py')
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


def release(number='90.0.2', data=b'archive'):
    name = f'pulchra-server-{number}-linux-x86_64.tar.gz'
    return {'tag_name': 'v'+number, 'draft': False, 'prerelease': False, 'assets': [
        {'name': f'pulchra-server-{number}-windows-x86_64-setup.exe'},
        {'name': name, 'state': 'uploaded', 'size': len(data),
         'digest': 'sha256:'+hashlib.sha256(data).hexdigest(),
         'browser_download_url': f'https://github.com/{updater.REPOSITORY}/releases/download/v{number}/{name}'}]}


class SelectionTests(unittest.TestCase):
    def test_linux_only_and_newer_stable_only(self):
        choice = updater.select_asset(release(), '90.0.1')
        self.assertTrue(choice[1]['name'].endswith('-linux-x86_64.tar.gz'))
        for current in ('90.0.2', '90.0.3'):
            self.assertIsNone(updater.select_asset(release(), current))
        for flag in ('draft', 'prerelease'):
            value = release()
            value[flag] = True
            self.assertIsNone(updater.select_asset(value, '90.0.1'))

    def test_rejects_wrong_url_digest_missing_and_duplicate_assets(self):
        for key, value in [('browser_download_url', 'https://example.com/server'), ('digest', None), ('size', -1)]:
            item = release()
            item['assets'][1][key] = value
            with self.assertRaises((ValueError, TypeError)):
                updater.select_asset(item, '90.0.1')
        for assets in ([release()['assets'][0]], [release()['assets'][1]]*2):
            item = release()
            item['assets'] = assets
            with self.assertRaises(ValueError):
                updater.select_asset(item, '90.0.1')

    def test_rejects_archive_paths_and_symlinks(self):
        for name, kind in [('../escape', tarfile.REGTYPE), ('pulchra-server', tarfile.SYMTYPE)]:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w:gz') as archive:
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = '/etc/passwd' if kind == tarfile.SYMTYPE else ''
                archive.addfile(member)
            data = stream.getvalue()
            with tempfile.TemporaryDirectory() as directory, patch.object(updater, 'request', return_value=io.BytesIO(data)), \
                    patch.object(updater, 'verify_signature'):
                with self.assertRaises(ValueError):
                    updater.stage(Path(directory), '90.0.2', release(data=data)['assets'][1])
                self.assertFalse((Path(directory) / 'current').exists())


@unittest.skipUnless(os.environ.get('PULCHRA_TEST_ARCHIVE'), 'requires built Linux archive and disposable PostgreSQL')
class UpgradeAcceptance(unittest.TestCase):
    def test_real_upgrade_preserves_config_blob_and_rejects_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with tarfile.open(os.environ['PULCHRA_TEST_ARCHIVE']) as archive:
                for member in archive.getmembers():
                    if not member.isfile() or Path(member.name).name != member.name:
                        raise ValueError('Unexpected acceptance archive member')
                    (root / member.name).write_bytes(archive.extractfile(member).read())
                    (root / member.name).chmod(member.mode)
            manifest = json.loads((root / 'provenance.json').read_text())
            manifest['version'] = '90.0.1'
            (root / 'provenance.json').write_text(json.dumps(manifest))
            config = root / 'server.json'
            blobs = root / 'blobs'
            blobs.mkdir()
            (blobs / 'retained').write_bytes(b'persistent blob')
            config.write_text(json.dumps({'bind':'127.0.0.1:18086', 'public_origin':'http://127.0.0.1:18086',
                'allow_loopback_http':True, 'network_id':'ab'*32, 'blob_dir':str(blobs),
                'database_url':os.environ['PULCHRA_TEST_DATABASE']}))
            config_before = config.read_bytes()
            inputs = root / 'inputs'
            (inputs / 'packaging/linux').mkdir(parents=True)
            for name in ('LICENSE-MIT','LICENSE-APACHE'):
                shutil.copy2(SOURCE / name, inputs / name)
            for name in ('README.md','server.example.json','run-server.py'):
                shutil.copy2(SOURCE / 'packaging/linux' / name, inputs / 'packaging/linux' / name)
            key_tool = SOURCE/'tools/update-fixture-key.mjs'
            subprocess.run(['node', key_tool, 'init', root], check=True)
            shutil.copy2(root/'update-ml-dsa-65.pub', inputs/'packaging')
            manifest['version'] = '90.0.2'
            with patch.object(package_release, 'ROOT', inputs):
                archive = package_release.linux_archive(root / 'pulchra-server', '90.0.2', manifest)
            data = archive.read_bytes()
            metadata = release(data=data)
            def sign_fixture():
                return base64.b64decode(subprocess.check_output(['node', key_tool, 'sign', root, archive]))
            signature = sign_fixture()
            downloaded = []
            def transport(url):
                if url == updater.API:
                    return io.BytesIO(json.dumps(metadata).encode())
                downloaded.append(url)
                return io.BytesIO(signature if url.endswith('.sig') else data)
            child = updater.start(root, config)
            original_pid = child.pid
            try:
                # Digest failure must leave the running server untouched.
                corrupted = dict(metadata['assets'][1], digest='sha256:'+'0'*64)
                with patch.object(updater, 'request', side_effect=transport):
                    with self.assertRaises(ValueError):
                        updater.stage(root, '90.0.2', corrupted)
                    self.assertIsNone(child.poll())
                    child, changed = updater.update(root, config, child)
                    self.assertTrue(changed)
                    self.assertNotEqual(child.pid, original_pid)
                    self.assertEqual(json.loads((updater.active(root)/'provenance.json').read_text())['version'], '90.0.2')
                    self.assertEqual(config.read_bytes(), config_before)
                    self.assertEqual((blobs/'retained').read_bytes(), b'persistent blob')
                    repeated, changed = updater.update(root, config, child)
                    self.assertFalse(changed)
                    self.assertEqual(repeated.pid, child.pid)
                self.assertTrue(all(url.removesuffix('.sig').endswith('-linux-x86_64.tar.gz') for url in downloaded))
                # A verified but unusable executable must restart the previous version.
                broken = inputs / 'broken'
                broken.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00')
                manifest.update(version='90.0.3', executableSha256=hashlib.sha256(broken.read_bytes()).hexdigest())
                with patch.object(package_release, 'ROOT', inputs):
                    archive = package_release.linux_archive(broken, '90.0.3', manifest)
                data = archive.read_bytes()
                metadata = release('90.0.3', data)
                signature = sign_fixture()
                with patch.object(updater, 'request', side_effect=transport):
                    child, changed = updater.update(root, config, child)
                self.assertFalse(changed)
                self.assertIsNone(child.poll())
                self.assertEqual(json.loads((updater.active(root)/'provenance.json').read_text())['version'], '90.0.2')
                updater.stop(child)
                # Exercise the actual supervisor entry point and exec reload.
                # Rewrite only HTTP transport in these private fixture packages.
                class Feed(BaseHTTPRequestHandler):
                    def do_GET(self):
                        body = {'/latest': json.dumps(metadata).encode(), '/package': data, '/signature': signature}[self.path]
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(body)
                    def log_message(self, *_):
                        pass
                feed = ThreadingHTTPServer(('127.0.0.1', 0), Feed)
                threading.Thread(target=feed.serve_forever, daemon=True).start()
                original = (SOURCE / 'packaging/linux/run-server.py').read_text()
                fixture = original.replace('urllib.request.Request(url, headers={',
                    f'urllib.request.Request("http://127.0.0.1:{feed.server_port}/" + ("latest" if url == API else "signature" if url.endswith(".sig") else "package"), headers={{')
                (root / 'run-server.py').write_text(fixture)
                (inputs / 'packaging/linux/run-server.py').write_text(fixture)
                (root / 'current').unlink()
                manifest.update(version='90.0.4', executableSha256=hashlib.sha256((root/'pulchra-server').read_bytes()).hexdigest())
                with patch.object(package_release, 'ROOT', inputs):
                    archive = package_release.linux_archive(root/'pulchra-server', '90.0.4', manifest)
                data = archive.read_bytes()
                metadata = release('90.0.4', data)
                signature = sign_fixture()
                supervisor = subprocess.Popen(['python3', str(root/'run-server.py'), '--config', str(config)])
                try:
                    deadline = time.monotonic()+30
                    while time.monotonic() < deadline:
                        if supervisor.poll() is not None:
                            self.fail('Automatic update supervisor exited')
                        if json.loads((updater.active(root)/'provenance.json').read_text())['version'] == '90.0.4':
                            try:
                                with urllib.request.urlopen('http://127.0.0.1:18086/health/ready', timeout=1) as response:
                                    if json.load(response)['status'] == 'ready':
                                        break
                            except OSError:
                                pass
                        time.sleep(0.1)
                    else:
                        self.fail('Supervisor did not automatically upgrade and become ready')
                    # Allow exec reload to settle and verify it stays running.
                    time.sleep(1)
                    self.assertIsNone(supervisor.poll())
                    self.assertEqual(config.read_bytes(), config_before)
                    self.assertEqual((blobs/'retained').read_bytes(), b'persistent blob')
                finally:
                    updater.stop(supervisor)
                    feed.shutdown()
                    feed.server_close()
            finally:
                updater.stop(child)


if __name__ == '__main__':
    unittest.main()
