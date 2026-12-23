"""Create a new local delivery. Never overwrite an existing delivery or publish."""
from brand import BRAND, ROOT, BUILD_PAYLOAD
from app_artifacts import new_output
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile

def checksum(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def source(target):
    with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
        for entry in sorted(ROOT.iterdir()):
            if entry.name not in {'AGENTS.md','brand.json','go.mod','go.sum','Makefile','LICENSE','README.md','CHANGELOG.md','THIRD_PARTY.md','assets','cmd','internal','mac','docs','tools','design','tests','helper','.gitignore'}:
                continue
            if entry.is_symlink():
                raise ValueError('不允许符号链接 '+entry.name)
            files=sorted(entry.rglob('*')) if entry.is_dir() else [entry]
            for file in files:
                if file.is_symlink(): raise ValueError('不允许符号链接 '+file.name)
                if not file.is_file() or file.name=='.DS_Store' or '__pycache__' in file.parts: continue
                rel=file.relative_to(ROOT)
                if file.match('lanvia-*-modules.zip'):
                    raise ValueError('离线依赖仅限本地交付 '+str(rel))
                if file.name.startswith('.env') or file.name.endswith('.local.json') or file.suffix.lower() in ['.key','.p12','.pem','.private','.cer','.env','.lv','.log','.mobileprovision','.dmg','.app','.provisionprofile','.xcuserstate'] or any(p in rel.parts for p in ['node_modules','.git','.build','.codex','.github','dist','private']): raise ValueError('不允许的文件 '+str(rel))
                z.write(file,'lanvia/'+str(rel))

def dependencies(target):
    cache = Path(subprocess.check_output(['go','env','GOMODCACHE'],text=True).strip())/'cache/download'
    rows = [line.split() for line in (ROOT/'go.sum').read_text().splitlines()]
    with zipfile.ZipFile(target,'x',zipfile.ZIP_STORED) as z:
        for name,version,digest in rows:
            meta=version.endswith('/go.mod')
            version=version.split('/')[0]
            name=''.join('!'+x.lower() if x.isupper() else x for x in name)
            assert name and not name.startswith('/') and '..' not in Path(name).parts and '/' not in version
            base=name+'/@v/'+version
            if not meta: assert (cache/(base+'.ziphash')).read_text().strip()==digest
            for suffix in (['.mod'] if meta else ['.info','.zip']):
                z.write(cache/(base+suffix),'modules/'+base+suffix)

def main():
    if len(sys.argv)!=2: raise SystemExit('需要指定一个新建的本地输出目录')
    os.chdir(ROOT)
    target=Path(sys.argv[1]).resolve()
    if target==ROOT or ROOT in target.parents: raise SystemExit('交付目录必须独立于项目')
    name=BRAND['product']
    version=BRAND['version']
    dist=ROOT/'dist'
    subprocess.run(['go','mod','verify'],check=True)
    subprocess.run(['python3','tests/bundle.py'],check=True)
    subprocess.run(['python3','tests/independence.py'],check=True)
    subprocess.run(['python3','tests/documents.py'],check=True)
    subprocess.run(['shasum','-a','256','-c','SHA256SUMS'],cwd=dist,check=True)
    manifest=(dist/'SHA256SUMS').read_text().strip().split()
    if len(manifest)!=2 or manifest[1]!=name+'-'+version+'-arm64.dmg':
        raise ValueError('镜像版本与源码版本不一致')
    with new_output(target) as stage:
        count=assemble(stage,dist,name,version)
    print(str(count)+' 份文件已打包并计算 SHA-256')

def assemble(target,dist,name,version):
    # The verified DMG already contains the full app. Don't leave a second
    # launchable copy in every local delivery.
    dmg=dist/(name+'-'+version+'-arm64.dmg')
    shutil.copyfile(dmg,target/dmg.name)
    source(target/('lanvia-'+version+'-source.zip'))
    dependencies(target/('lanvia-'+version+'-modules.zip'))
    for f in ['SBOM.cdx.json','ThirdPartyNotices.txt']:
        shutil.copyfile(BUILD_PAYLOAD/'Contents/Resources'/f,target/f)
    for folder in ['docs','design','assets']:
        shutil.copytree(ROOT/folder,target/folder,ignore=shutil.ignore_patterns('.DS_Store','__pycache__'))
    for name in ['README.md','CHANGELOG.md','THIRD_PARTY.md']:
        shutil.copyfile(ROOT/name,target/name)
    shutil.copyfile(ROOT/'LICENSE',target/'LICENSE')
    files = sorted(p for p in target.rglob('*') if p.is_file() and p.name!='.DS_Store')
    (target/'SHA256SUMS').write_text(''.join(checksum(p)+'  '+str(p.relative_to(target))+'\n' for p in files))
    return len(files)
if __name__=='__main__':main()
