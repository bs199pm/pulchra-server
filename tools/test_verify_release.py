import contextlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import verify_release as verify


class VerifyReleaseTests(unittest.TestCase):
    def test_compare_every_byte_and_length(self):
        with contextlib.redirect_stdout(io.StringIO()):
            verify.compare(b'server', b'server')
            for changed in (b'serVer', b'serve', b'server!', b''):
                with self.assertRaises(ValueError):
                    verify.compare(b'server', changed)

    def test_signature_failure_stops_before_extraction(self):
        package = Path('pulchra-server-1.0.0-linux-x86_64.tar.gz')
        with patch.object(verify.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'node')), \
                patch.object(verify, 'archive_binary') as extract:
            with self.assertRaises(subprocess.CalledProcessError):
                verify.signed_binary(package, '7z')
            extract.assert_not_called()

    def test_compare_real_archive_member_not_provenance(self):
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp) / 'archive.tar.gz'
            for count in range(3):
                with tarfile.open(package, 'w:gz') as archive:
                    for name in ['provenance.json'] + ['pulchra-server'] * count:
                        contents = b'server' if name == 'pulchra-server' else b'{}'
                        item = tarfile.TarInfo(name)
                        item.size = len(contents)
                        archive.addfile(item, io.BytesIO(contents))
                if count == 1:
                    self.assertEqual(verify.archive_binary(package), b'server')
                else:
                    with self.assertRaises(ValueError):
                        verify.archive_binary(package)

    def test_staging_includes_update_key_and_excludes_private_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            verify.stage(verify.ROOT, root)
            self.assertTrue((root / 'target').is_file())
            self.assertTrue((root / 'packaging/update-ml-dsa-65.pub').is_file())
            self.assertFalse((root / 'dist').exists())
            self.assertFalse((root / 'test-results').exists())
            self.assertEqual((root / 'Cargo.lock').read_bytes(), (verify.ROOT / 'Cargo.lock').read_bytes())


if __name__ == '__main__':
    unittest.main()
