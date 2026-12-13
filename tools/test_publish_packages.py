import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import publish_packages


class PublishPackagesTests(unittest.TestCase):
    @patch.object(publish_packages.subprocess, 'run')
    def test_requires_both_packages_and_correct_checksums(self, verify):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for suffix in ('windows-x86_64-setup.exe', 'linux-x86_64.tar.gz'):
                with self.assertRaises(FileNotFoundError):
                    publish_packages.packages(root, '0.1.7')
                package = root / ('pulchra-server-0.1.7-'+suffix)
                package.write_bytes(suffix.encode())
                package.with_name(package.name+'.sha256').write_text(
                    hashlib.sha256(package.read_bytes()).hexdigest()+'  '+package.name+'\n')
                with self.assertRaises(FileNotFoundError):
                    publish_packages.packages(root, '0.1.7')
                package.with_name(package.name+'.sig').touch()
            self.assertEqual(len(publish_packages.packages(root, '0.1.7')), 6)
            self.assertEqual(verify.call_args.args[0][-2:], ['verify', str(package)])
            package.write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                publish_packages.packages(root, '0.1.7')

    def test_publication_attaches_both_in_one_release_operation(self):
        pair = [Path('windows.exe'), Path('windows.exe.sha256'), Path('linux.tar.gz'), Path('linux.tar.gz.sha256')]
        with patch.object(publish_packages, 'packages', return_value=pair), \
                patch('sys.argv', ['publish_packages.py', '--version', '0.1.7', '--revision', 'a'*40]), \
                patch.object(publish_packages.subprocess, 'run') as run:
            publish_packages.main()
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ['gh', 'release', 'create', 'v0.1.7'])
        self.assertEqual(command[4:8], list(map(str, pair)))
        run.assert_called_once()


if __name__ == '__main__':
    unittest.main()
