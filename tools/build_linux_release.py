"""Build the Linux companion package locally using the pinned Docker toolchain."""
import argparse
import os
from pathlib import Path
import re
import subprocess

IMAGE = 'mirror.gcr.io/library/rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', args.version):
        parser.error('Invalid release version')
    root = Path(__file__).resolve().parents[1]
    offline = os.environ.get('PULCHRA_OFFLINE') == '1'
    command = ['docker', 'run', '--rm', '--pull', 'never' if offline else 'missing',
               '--mount', f'type=bind,source={root},target=/src',
               '--mount', 'type=volume,source=pulchra-server-linux-build-cache,target=/root/.cache',
               '--mount', 'type=volume,source=pulchra-server-linux-registry,target=/usr/local/cargo/registry',
               '--workdir', '/src']
    if offline:
        command += ['--network', 'none']
    command += [IMAGE, 'python3', 'tools/package_release.py', '--version', args.version]
    if offline:
        command += ['--offline']
    subprocess.run(command, check=True)


if __name__ == '__main__':
    main()
