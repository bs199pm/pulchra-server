"""Build only copied standalone sources, through the unchanged Cargo guard."""
import hashlib,json,shutil,subprocess,sys,tempfile,tomllib
from windows_installer import build, next_version
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
work=ROOT/'.package-work';work.mkdir(exist_ok=True)
source=Path(tempfile.mkdtemp(prefix='release-source-',dir=work))
for name in ['Cargo.toml','Cargo.lock','AGENTS.md','target','LICENSE-APACHE','LICENSE-MIT']:
    shutil.copy2(ROOT/name,source/name)
for name in ['src','migrations']:
    shutil.copytree(ROOT/name,source/name,dirs_exist_ok=True,ignore=shutil.ignore_patterns('.git','target','__pycache__'))
(source/'tools').mkdir(exist_ok=True);shutil.copy2(ROOT/'tools/cargo_guard.py',source/'tools/cargo_guard.py')
def run(*args):
    r=subprocess.run(args,cwd=source,capture_output=True,text=True)
    if r.returncode:raise RuntimeError((r.stdout+r.stderr)[-4000:])
    return r.stdout.strip()
run(sys.executable,'tools/cargo_guard.py','status');run(sys.executable,'tools/cargo_guard.py','policy')
log=run(sys.executable,'tools/cargo_guard.py','run','--','build','--locked','--offline','--release','--bin','pulchra-server')
exe=Path(run(sys.executable,'tools/cargo_guard.py','path','--relative','release/pulchra-server.exe'))
version=next_version(tomllib.loads((ROOT/'Cargo.toml').read_text())['package']['version'])
manifest={'version':version,'target':'x86_64-pc-windows-msvc','profile':'release','wireVersion':1,'independentCopiedSource':True,'sourceFiles':{str(p.relative_to(source)).replace('\\','/'):hashlib.sha256(p.read_bytes()).hexdigest() for p in source.rglob('*') if p.is_file()},'executableSha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'guardStatus':run(sys.executable,'tools/cargo_guard.py','status')}
dist=ROOT/'.package-work/qualification';dist.mkdir(parents=True,exist_ok=True)
shutil.copy2(exe,dist/'pulchra-server.exe')
(dist/'provenance.json').write_text(json.dumps(manifest,indent=2)+'\n')

installer=build(exe,version,manifest['executableSha256'])
print(f'Installer built: {installer}')
