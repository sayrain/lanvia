"""Check a read-only mounted product without launching or installing it."""
from brand import BRAND, ROOT, BUNDLE
import hashlib
import os
import plistlib
import subprocess
import tempfile
from pathlib import Path
import sys

folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT/'dist'
image=folder/('{}-{}-arm64.dmg'.format(BRAND['product'],BRAND['version']))
def tree(directory):
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob('*') if p.is_file() and p.name!='.DS_Store'}
assert not image.is_symlink() and image.is_file()
subprocess.run(['hdiutil','verify','-quiet',image], check=True)
with tempfile.TemporaryDirectory() as tmp:
    mount=Path(tmp)
    result=subprocess.check_output(['hdiutil','attach','-plist','-readonly','-nobrowse','-noautoopen','-mountpoint',mount,image])
    try:
        entities=plistlib.loads(result)['system-entities']
        assert any('mount-point' in entry and Path(entry['mount-point']).resolve()==mount.resolve() for entry in entities)
        app=mount/(BRAND['product']+'.app')
        assert not app.is_symlink() and os.readlink(mount/'Applications')=='/Applications'
        assert tree(app)==tree(folder/app.name)
        assert (mount/'.VolumeIcon.icns').read_bytes()==(app/'Contents/Resources/Lanvia.icns').read_bytes()==(ROOT/'assets/App/Lanvia.icns').read_bytes()
        assert subprocess.check_output(['/usr/bin/GetFileInfo','-aC',mount]).strip()==b'1'
        assert not [f for f in mount.iterdir() if f.name not in (app.name,'Applications') and not f.name.startswith('.')]
        assert plistlib.loads((app/'Contents/Info.plist').read_bytes())['CFBundleIdentifier']==BUNDLE
        subprocess.run(['codesign','--verify','--strict','--deep',app],check=True)
        print('镜像只读挂载、B 原版卷图标、Applications 链接、标识、签名、逐文件 SHA-256 核对通过')
    finally:
        subprocess.run(['hdiutil','detach','-quiet',mount], check=True)
