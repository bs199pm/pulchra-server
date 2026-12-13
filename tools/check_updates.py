"""Exercise the real Windows installer/updater with an isolated PostgreSQL deployment.

Uses a previously built server binary and the pinned PostgreSQL bundle. GitHub
metadata/downloads are fixture transports; no public release is created.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

import windows_installer as installer


def powershell(script):
    result = subprocess.run(
        ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
        text=True, capture_output=True, timeout=240,
    )
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--postgres-bundle', type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    binary = args.binary.resolve()
    bundle = args.postgres_bundle.resolve()
    installer.verify(bundle)
    identifier = 'PulchraUpdaterTest-' + uuid.uuid4().hex
    report = {'githubTransport': 'fixture', 'realInstaller': True, 'realPostgres': True,
              'serverSha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
    with tempfile.TemporaryDirectory(prefix='pulchra-updater-') as temporary:
        workspace = Path(temporary)
        root = workspace / 'installed'
        fixture = workspace / 'source'
        fixture.mkdir()
        (fixture / 'packaging').mkdir()
        (fixture / '.package-work').mkdir()
        for name in ('LICENSE-APACHE', 'LICENSE-MIT'):
            shutil.copy2(source / name, fixture / name)
        shutil.copy2(source / 'packaging/pulchra.ico', fixture / 'packaging/pulchra.ico')
        for name in ('local-server.ps1', 'update-server.ps1', 'windows.nsi'):
            text = (source / 'packaging' / name).read_text(encoding='utf-8')
            # Isolate only installation identity/paths, keeping production behavior.
            text = text.replace("Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PulchraServer'", quote(root))
            text = text.replace('$LOCALAPPDATA\\PulchraServer', str(root))
            text = text.replace('Uninstall\\PulchraServer', 'Uninstall\\' + identifier)
            text = text.replace('Local\\PulchraServerSetup', 'Local\\' + identifier)
            text = text.replace('"PulchraServer"', '"' + identifier + '"')
            text = text.replace('Pulchra Server address.lnk', identifier + '.lnk')
            text = text.replace("'PulchraServerUpdate-'", "'" + identifier + "-'")
            (fixture / 'packaging' / name).write_text(text, encoding='utf-8')
        key_tool = source/'tools/update-fixture-key.mjs'
        subprocess.run(['node', key_tool, 'init', workspace], check=True)
        shutil.copy2(workspace/'update-ml-dsa-65.pub', fixture/'packaging')
        installer.ROOT = fixture
        cached_bundle = fixture / '.package-work/postgres.zip'
        shutil.copy2(bundle, cached_bundle)
        installer.postgres_bundle = lambda: cached_bundle
        # The two fixture releases deliberately contain the same server binary:
        # this tests the upgrade lifecycle, rather than changing database schemas.
        print('Building first fixture installer', flush=True)
        first = installer.build(binary, '90.0.1', report['serverSha256'])
        retained = workspace / first.name
        shutil.copy2(first, retained)
        print('Building update fixture installer', flush=True)
        second = installer.build(binary, '90.0.2', report['serverSha256'])
        try:
            print('Installing fixture server', flush=True)
            powershell(f"$ErrorActionPreference='Stop'; $p=Start-Process -FilePath {quote(retained)} -ArgumentList '/S' -WindowStyle Hidden -PassThru; $p.WaitForExit(); if($p.ExitCode){{throw \"First installer failed: $($p.ExitCode)\"}}")
            task = powershell(f". {quote(root/'update-server.ps1')}; Get-UpdateTaskName")
            powershell(f"Disable-ScheduledTask -TaskName {quote(task)} | Out-Null")
            config_hash = hashlib.sha256((root / 'data/server.json').read_bytes()).hexdigest()
            database = fr"""
$ErrorActionPreference='Stop'
$root={quote(root)}
$db=[uri](Get-Content -Raw -LiteralPath "$root\data\server.json" | ConvertFrom-Json).database_url
$env:PGPASSWORD=$db.UserInfo.Split(':')[1]
"""
            powershell(database + r"""
& "$root\postgres\bin\psql.exe" -X -w -v ON_ERROR_STOP=1 -U pulchra -h 127.0.0.1 -p $db.Port -d pulchra -c "CREATE TABLE updater_acceptance(value text); INSERT INTO updater_acceptance VALUES ('preserved');"
if ($LASTEXITCODE) {throw 'Cannot seed database'}
""")
            pid_script = f"@(Get-Process -Name pulchra-server | Where-Object Path -eq {quote(root/'pulchra-server.exe')})[0].Id"
            before = powershell(pid_script)
            size = second.stat().st_size
            digest = hashlib.sha256(second.read_bytes()).hexdigest()
            signature = subprocess.check_output(['node', key_tool, 'sign', workspace, second], text=True)
            update_script = f"""
$ErrorActionPreference='Stop'
. {quote(root/'update-server.ps1')}
$fixtureSignature=[Convert]::FromBase64String('{signature}')
function Invoke-RestMethod {{param($Uri,$Headers,$TimeoutSec,[switch]$UseBasicParsing)
    if ($Uri -ne 'https://api.github.com/repos/bs199pm/pulchra-server/releases/latest') {{throw 'Wrong repository'}}
    return [pscustomobject]@{{tag_name='v90.0.2';draft=$false;prerelease=$false;assets=@(
        [pscustomobject]@{{name='pulchra-server-90.0.2-windows-x86_64-setup.exe';state='uploaded';size={size};digest='sha256:{digest}';
        browser_download_url='https://github.com/bs199pm/pulchra-server/releases/download/v90.0.2/pulchra-server-90.0.2-windows-x86_64-setup.exe'}})}}
}}
function Invoke-WebRequest {{param($Uri,$Headers,$OutFile,$TimeoutSec,[switch]$UseBasicParsing)
    if ($Uri.EndsWith('.sig')) {{return [pscustomobject]@{{RawContentStream=[IO.MemoryStream]::new($fixtureSignature)}}}}
    Copy-Item -LiteralPath {quote(second)} -Destination $OutFile
}}
Invoke-ServerUpdate {quote(root)}
"""
            print('Applying update to the running fixture server', flush=True)
            powershell(update_script)
            after = powershell(pid_script)
            assert before and after and before != after, 'Server process was not restarted'
            assert (root / 'installed-version').read_text() == '90.0.2'
            assert hashlib.sha256((root / 'data/server.json').read_bytes()).hexdigest() == config_hash
            value = powershell(database + r"""
& "$root\postgres\bin\psql.exe" -X -w -A -t -v ON_ERROR_STOP=1 -U pulchra -h 127.0.0.1 -p $db.Port -d pulchra -c 'SELECT value FROM updater_acceptance'
if ($LASTEXITCODE) {throw 'Cannot read preserved database'}
""")
            assert value == 'preserved', value
            powershell(update_script)
            assert powershell(pid_script) == after, 'Same version restarted the server again'
            report.update(version='90.0.2', restarted=True, databasePreserved=True,
                          configurationPreserved=True, repeatCheckSkipped=True)
        finally:
            if (root / 'Uninstall.exe').exists():
                powershell(f"$p=Start-Process -FilePath {quote(root/'Uninstall.exe')} -ArgumentList '/S' -WindowStyle Hidden -PassThru; $p.WaitForExit(); if($p.ExitCode){{throw 'Fixture uninstall failed'}}")
                # NSIS uninstall may launch a temporary copy and return early.
                powershell(f"for($i=0;$i -lt 120 -and (Test-Path -LiteralPath {quote(root/'data')});$i++){{Start-Sleep -Milliseconds 250}}; if(Test-Path -LiteralPath {quote(root/'data')}){{throw 'Fixture database was not removed'}}")
            report['uninstalled'] = not (root / 'data').exists()
    output = source / 'test-results/update-acceptance.json'
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
