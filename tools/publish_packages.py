"""Publish a complete, checksum-verified pair of native packages."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess


def packages(directory, version):
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', version):
        raise ValueError('Invalid release version')
    result = []
    for suffix in ('windows-x86_64-setup.exe', 'linux-x86_64.tar.gz'):
        package = directory / f'pulchra-server-{version}-{suffix}'
        checksum = package.with_name(package.name + '.sha256')
        expected = hashlib.sha256(package.read_bytes()).hexdigest() + '  ' + package.name
        if checksum.read_text().strip() != expected:
            raise ValueError('Release checksum mismatch: ' + package.name)
        signature = package.with_name(package.name + '.sig')
        if not signature.is_file():
            raise FileNotFoundError(signature)
        subprocess.run(['node', str(Path(__file__).with_name('sign-update.mjs')),
                        'verify', str(package)], check=True)
        result.extend([package, checksum, signature])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--directory', type=Path, default=Path('dist'))
    args = parser.parse_args()
    assets = packages(args.directory, args.version)
    subprocess.run(['gh', 'release', 'create', 'v'+args.version, *map(str, assets),
                    '--target', args.revision, '--title', 'v'+args.version,
                    '--notes', 'Pulchra Server for Windows and Linux x86-64'], check=True)


if __name__ == '__main__':
    main()
