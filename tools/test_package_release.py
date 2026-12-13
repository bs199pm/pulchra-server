"""Archive contract checks; real native builds are verified separately."""
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import package_release as package


class LinuxArchiveTests(unittest.TestCase):
    def test_archive_contains_executable_config_and_matching_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'packaging/linux').mkdir(parents=True)
            for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'packaging/linux/README.md', 'packaging/update-ml-dsa-65.pub',
                         'packaging/linux/server.example.json', 'packaging/linux/run-server.py'):
                (root / name).write_text('{}')
            binary = root / 'server'
            binary.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00')
            manifest = {'executableSha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
            with patch.object(package, 'ROOT', root):
                output = package.linux_archive(binary, '0.1.6', manifest)
                with tarfile.open(output) as archive:
                    self.assertEqual(set(archive.getnames()), {'pulchra-server', 'LICENSE-MIT',
                                     'LICENSE-APACHE', 'README.md', 'server.example.json', 'provenance.json', 'run-server.py', 'update-ml-dsa-65.pub'})
                    self.assertEqual(archive.getmember('pulchra-server').mode, 0o755)
                    self.assertEqual(archive.getmember('server.example.json').mode, 0o600)
                    digest = hashlib.sha256(archive.extractfile('pulchra-server').read()).hexdigest()
                    self.assertEqual(json.load(archive.extractfile('provenance.json'))['executableSha256'], digest)
                with self.assertRaises(ValueError):
                    package.linux_archive(binary, '0.1.6', manifest)

    def test_rejects_windows_and_other_architectures(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'server'
            for data in (b'MZ' + bytes(18), b'\x7fELF\x02\x01' + bytes(12) + b'\xb7\x00'):
                binary.write_bytes(data)
                with self.assertRaises(ValueError):
                    package.linux_archive(binary, '0.1.6', {})


if __name__ == '__main__':
    unittest.main()
