"""Build the offline current-user Windows installer from the qualified server executable."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PG_URL = 'https://get.enterprisedb.com/postgresql/postgresql-18.7-1-windows-x64-binaries.zip'
PG_HASH = 'ead0bbc27fb678fa24dcf86b738981323042abd073c744103bf7f3aed23f9a33'

VERSION = r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)'
INSTALLER = re.compile(rf'pulchra-server-({VERSION})-windows-x86_64-setup\.exe')


def installers():
    dist = ROOT / 'dist'
    if dist.resolve() != dist:
        raise ValueError('Refusing redirected installer directory')
    if dist.is_dir():
        for entry in dist.iterdir():
            match = INSTALLER.fullmatch(entry.name)
            if match and entry.is_file() and not entry.is_symlink():
                yield entry, tuple(map(int, match[1].split('.')))


def next_version(floor):
    if not re.fullmatch(VERSION, floor):
        raise ValueError('Invalid server version')
    major, minor, patch = max([tuple(map(int, floor.split('.'))), *(v for _, v in installers())])
    return f'{major}.{minor}.{patch + 1}'


def postgres_bundle():
    directory = ROOT / '.package-work/installer-input'
    directory.mkdir(parents=True, exist_ok=True)
    bundle = directory / 'postgres-18.7.zip'
    if not bundle.exists():
        if os.environ.get('PULCHRA_OFFLINE') == '1':
            raise RuntimeError(f'Offline prerequisite missing: {bundle}')
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
            tmp = Path(out.name)
        try:
            urllib.request.urlretrieve(PG_URL, tmp)
            verify(tmp)
            os.replace(tmp, bundle)
        finally:
            tmp.unlink(missing_ok=True)
    verify(bundle)
    return bundle


def verify(path):
    with path.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != PG_HASH:
            raise ValueError('PostgreSQL Windows runtime digest mismatch: ' + str(path))


def compiler():
    if os.environ.get('MAKENSIS') or shutil.which('makensis'):
        return os.environ.get('MAKENSIS') or shutil.which('makensis')
    cache = Path(os.environ['LOCALAPPDATA']) / 'electron-builder/Cache/nsis-3.0.4.1'
    return next(cache.glob('*/makensis.exe'), Path(os.environ['ProgramFiles(x86)']) / 'NSIS/makensis.exe')


def translation_without_editor_paths(data):
    """Blank editor-only header values without changing MO offsets or messages."""
    byte_order = {b'\xde\x12\x04\x95': '<', b'\x95\x04\x12\xde': '>'}.get(data[:4])
    if byte_order is None:
        raise ValueError('Invalid PostgreSQL translation catalog')
    _, _, count, originals, translations = struct.unpack_from(byte_order + '5I', data)
    for index in range(count):
        length, _ = struct.unpack_from(byte_order + '2I', data, originals + 8 * index)
        if length:
            continue
        size, offset = struct.unpack_from(byte_order + '2I', data, translations + 8 * index)
        header = data[offset:offset + size]
        header = re.sub(rb'(?m)^(X-Poedit-(?:Basepath|SearchPath-[0-9]+):)[^\r\n]*',
                        lambda match: match[1] + b' ' * (len(match[0]) - len(match[1])), header)
        return data[:offset] + header + data[offset + size:]
    return data


def build(binary, version, expected_hash):
    if not re.fullmatch(VERSION, version):
        raise ValueError('Invalid installer version')
    current = tuple(map(int, version.split('.')))
    previous = list(installers())
    if any(v >= current for _, v in previous):
        raise ValueError('Installer version must exceed existing installers')
    bundle = postgres_bundle()
    destination = ROOT/'dist'/f'pulchra-server-{version}-windows-x86_64-setup.exe'
    destination.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=bundle.parent.parent) as temp:
        work = Path(temp)
        app = work/'payload'
        app.mkdir()
        shutil.copyfile(binary, app/'pulchra-server.exe')
        with (app/'pulchra-server.exe').open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != expected_hash:
                raise ValueError('Server binary differs from the qualification pin')
        (app/'provenance.json').write_text(json.dumps({
            'version': version, 'executableSha256': expected_hash,
        }) + '\n', encoding='utf-8')
        for name in ('LICENSE-MIT', 'LICENSE-APACHE'):
            shutil.copyfile(ROOT/name, app/name)
        shutil.copyfile(ROOT/'packaging/local-server.ps1', app/'local-server.ps1')
        shutil.copyfile(ROOT/'packaging/update-ml-dsa-65.pub', app/'update-ml-dsa-65.pub')
        shutil.copyfile(ROOT/'packaging/update-server.ps1', app/'update-server.ps1')
        programs = {'postgres.exe','pg_ctl.exe','initdb.exe','psql.exe'}
        with zipfile.ZipFile(bundle) as z:
            for entry in z.infolist():
                parts = Path(entry.filename).parts
                if entry.is_dir() or len(parts)<2 or parts[0]!='pgsql':
                    continue
                if not (parts[1] in ('lib','share') or
                        len(parts)==2 and 'license' in parts[1].lower() or
                        len(parts)==3 and parts[1]=='bin' and
                        (parts[2] in programs or parts[2].endswith('.dll'))):
                    continue
                output = app/'postgres'/Path(*parts[1:])
                output.parent.mkdir(parents=True, exist_ok=True)
                with z.open(entry) as src, output.open('wb') as dst:
                    if parts[1:3] == ('share', 'locale') and output.suffix == '.mo':
                        dst.write(translation_without_editor_paths(src.read()))
                    else:
                        shutil.copyfileobj(src, dst)
        # App-local Microsoft redistributables also support clean Windows installs.
        crt = os.environ.get('PULCHRA_VC_REDIST')
        if not crt:
            vs = Path(os.environ['ProgramFiles'])/'Microsoft Visual Studio'
            candidates = sorted(vs.glob('*/*/VC/Redist/MSVC/*/x64/Microsoft.VC*.CRT'))
            if not candidates:
                raise RuntimeError('Set PULCHRA_VC_REDIST to the licensed x64 Visual C++ redistributable CRT directory')
            crt = candidates[-1]
        for name in ('msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll'):
            shutil.copyfile(Path(crt)/name, app/'postgres/bin'/name)
            shutil.copyfile(Path(crt)/name, app/name)
        removals = work/'remove.nsh'
        rows = sorted(app.rglob('*'), key=lambda p:(len(p.parts), str(p)), reverse=True)
        removals.write_text('\n'.join(('RMDir' if p.is_dir() else 'Delete') +
            ' "$INSTDIR\\' + str(p.relative_to(app)) + '"' for p in rows),encoding='utf-8-sig')
        output = work/destination.name
        payload_kib = (sum(p.stat().st_size for p in rows if p.is_file()) + 1023) // 1024
        subprocess.run([compiler(), '/V2', f'/DOUTPUT={output}', f'/DVERSION={version}',
                        f'/DPAYLOAD_KIB={payload_kib}',
                        f'/DPAYLOAD={app}', f'/DREMOVALS={removals}', ROOT/'packaging/windows.nsi'], check=True)
        # On Windows, moving out of a private TemporaryDirectory keeps its ACL.
        # Create the release asset in the shared output folder before replacing.
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as f:
            staged = Path(f.name)
        try:
            shutil.copyfile(output, staged)
            os.replace(staged, destination)
        finally:
            staged.unlink(missing_ok=True)
        for old, _ in previous:
            old.unlink(missing_ok=True)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--next-version', metavar='FLOOR')
    parser.add_argument('binary', type=Path, nargs='?')
    parser.add_argument('--sha256')
    parser.add_argument('version', nargs='?')
    args = parser.parse_args()
    if args.next_version:
        print(next_version(args.next_version))
    elif args.binary and args.version and args.sha256:
        print(build(args.binary.resolve(), args.version, args.sha256))
    else:
        parser.error('Supply binary, version and --sha256')
