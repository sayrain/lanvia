"""Assemble a flat, explicitly enumerated GitHub release without uploading it."""
from brand import BRAND, ROOT
from deliver import checksum
from verify_image import verified_image
from app_artifacts import temporary_workspace
from pathlib import Path
import os
import shutil
import stat
import subprocess
import sys

def regular(path):
    meta=path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_nlink!=1:
        raise ValueError('unexpected file type or ownership',path.name)
    return path

def prepare(delivery,out):
    if delivery.is_symlink() or out.is_symlink():
        raise ValueError('symbolic link')
    delivery,out=delivery.resolve(),out.resolve()
    if any(a.is_relative_to(b) for a,b in [(out,ROOT),(delivery,ROOT),(delivery,out),(out,delivery)]):
        raise ValueError('use two independent directories outside the repository')
    version=BRAND['version']
    signed={'Lanvia-update.json',f'Lanvia-{version}-arm64.zip'}
    if {f.name for f in out.iterdir()}!=signed:
        raise ValueError('expected only the signed update and manifest')
    for name in signed:regular(out/name)
    verified=ROOT/'.build/verify-update'
    with verified_image(delivery) as app:
        subprocess.run([verified,app,out],check=True)
    # The offline modules ZIP belongs only in the local delivery.
    include={f'Lanvia-{version}-arm64.dmg',f'lanvia-{version}-source.zip',
             'SBOM.cdx.json','ThirdPartyNotices.txt'}
    hashes={}
    for row in regular(delivery/'SHA256SUMS').read_text().splitlines():
        value,rel=row.split('  ',1)
        if rel in include:hashes[rel]=value
    if set(hashes)!=include:raise ValueError('incomplete delivery')
    with temporary_workspace(out.parent,'.lanvia-release-') as stage:
        for name in sorted(include):
            shutil.copyfile(regular(delivery/name),stage/name)
            if checksum(stage/name)!=hashes[name]:
                raise ValueError('mismatched release file',name)
        table=''.join(checksum((out if name in signed else stage)/name)+'  '+name+'\n'
                      for name in sorted(include|signed))
        (stage/'SHA256SUMS').write_text(table)
        for name in sorted(include|{'SHA256SUMS'}):
            with (stage/name).open('rb') as source,(out/name).open('xb') as dest:
                shutil.copyfileobj(source,dest)
    if {f.name for f in out.iterdir()}!=signed|include|{'SHA256SUMS'}:
        raise ValueError('unexpected public release files')
    subprocess.run(['shasum','-a','256','-c','SHA256SUMS'],cwd=out,check=True)
    print('Release assets verified ·',len(signed|include)+1)

if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('usage: release_files.py DELIVERY SIGNED_UPDATE_DIRECTORY')
    prepare(Path(sys.argv[1]),Path(sys.argv[2]))
