"""Check a read-only mounted product without launching or installing it."""
from contextlib import contextmanager
from brand import BRAND, ROOT, BUNDLE, BUILD_PAYLOAD
from app_artifacts import mounted_image
import hashlib
import os
import plistlib
import subprocess
from pathlib import Path
import sys


def tree(directory):
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob('*') if p.is_file() and p.name!='.DS_Store'}


@contextmanager
def verified_image(folder):
    image=folder/('{}-{}-arm64.dmg'.format(BRAND['product'],BRAND['version']))
    assert not image.is_symlink() and image.is_file()
    subprocess.run(['hdiutil','verify','-quiet',image],check=True)
    with mounted_image(image) as mount:
        app=mount/(BRAND['product']+'.app')
        assert not app.is_symlink() and os.readlink(mount/'Applications')=='/Applications'
        assert (mount/'.VolumeIcon.icns').read_bytes()==(app/'Contents/Resources/Lanvia.icns').read_bytes()==(ROOT/'assets/App/Lanvia.icns').read_bytes()
        assert subprocess.check_output(['/usr/bin/GetFileInfo','-aC',mount]).strip()==b'1'
        assert not [f for f in mount.iterdir() if f.name not in (app.name,'Applications') and not f.name.startswith('.')]
        assert plistlib.loads((app/'Contents/Info.plist').read_bytes())['CFBundleIdentifier']==BUNDLE
        subprocess.run(['codesign','--verify','--strict','--deep',app],check=True)
        yield app


if __name__=='__main__':
    folder=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'dist'
    with verified_image(folder) as app:
        assert tree(app)==tree(BUILD_PAYLOAD)
    print('镜像只读挂载、B 原版卷图标、Applications 链接、标识、签名、逐文件 SHA-256 核对通过')
