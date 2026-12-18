"""Produce the authenticated update archive from a verified macOS application.

No network requests, private key generation or uploads. The offline signing
tool reads only a separate owner-only key selected by its operator.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tempfile
import zipfile
from brand import BRAND, ROOT

def digest(data):
    return hashlib.sha256(data).hexdigest()

def swift_signer():
    work=ROOT/'.build'
    work.mkdir(exist_ok=True)
    program=work/'sign-update'
    subprocess.run(['xcrun','swiftc','-parse-as-library','-swift-version','5','-module-cache-path',
                    work/'clang',ROOT/'tools/SignUpdate.swift','-o',program],check=True)
    return program

def checked_hash(app):
    subprocess.run(['/usr/bin/codesign','--verify','--strict','--deep',app],check=True)
    data=subprocess.check_output(['/usr/bin/codesign','-dvvv',app],stderr=subprocess.STDOUT,text=True)
    return re.search('^CDHash=([a-f0-9]{40})$',data,re.MULTILINE).group(1)

def files_and_hash(app,archive):
    records=[]
    total=0
    if app.is_symlink() or app.name!='Lanvia.app':
        raise ValueError('unexpected app')
    with zipfile.ZipFile(archive,'x') as out:
        for f in sorted(app.rglob('*')):
            st=f.lstat()
            if (f.is_symlink() or st.st_uid!=os.getuid() or st.st_mode & 0o7022 or
                any(c in str(f) for c in '\r\n\t')):
                raise ValueError('untrusted file or permissions')
            if f.is_dir():continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>128*1024*1024:
                raise ValueError('invalid bundle file')
            rel=f.relative_to(app).as_posix()
            contents=f.read_bytes()
            total+=len(contents)
            if len(records)>=2000 or total>256*1024*1024:
                raise ValueError('oversized application')
            flag='x' if st.st_mode & 0o111 else '-'
            records.append((rel+'\t'+flag+'\t'+digest(contents)+'\n').encode())
            entry=zipfile.ZipInfo('Lanvia.app/'+rel,(2020,1,1,0,0,0))
            entry.create_system=3
            entry.external_attr=(stat.S_IFREG | (0o755 if flag=='x' else 0o644)) << 16
            out.writestr(entry,contents,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    if not records or archive.stat().st_size>96*1024*1024:
        raise ValueError('invalid release size')
    return digest(b''.join(sorted(records)))

def sign(payload,signer,key,public):
    data=json.dumps(payload,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
    signature=subprocess.check_output([signer,'sign',key,public],input=data).decode().strip()
    if len(base64.b64decode(signature,validate=True))!=64:
        raise ValueError('signature')
    envelope={'payload':base64.b64encode(data).decode(),'signature':signature}
    return (json.dumps(envelope,indent=2)+'\n').encode()

def package(app,out,signer,key):
    info=plistlib.loads((app/'Contents/Info.plist').read_bytes())
    version=info['CFBundleShortVersionString']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',version) or not info['LanviaUpdatesEnabled']:
        raise ValueError('release identity')
    cdhash=checked_hash(app)
    filename='Lanvia-'+version+'-arm64.zip'
    archive=out/filename
    tree=files_and_hash(app,archive)
    payload=dict(schema=1,platform='macos-arm64',repository=info['LanviaRepositoryID'],
                 bundleID=info['CFBundleIdentifier'],version=version,build=int(info['CFBundleVersion']),
                 minimumOS=info['LSMinimumSystemVersion'],asset=filename,tree=tree,cdhash=cdhash,
                 size=archive.stat().st_size,sha256=digest(archive.read_bytes()))
    data=sign(payload,signer,key,info['LanviaUpdateKey'])
    with (out/'Lanvia-update.json').open('xb') as stream:stream.write(data)
    return payload

def main():
    parser=argparse.ArgumentParser(description='在本机生成验签清单和更新包，不上传。')
    parser.add_argument('private_key',type=Path)
    parser.add_argument('destination',type=Path)
    args=parser.parse_args()
    out=args.destination.resolve()
    key=args.private_key.absolute()
    app=ROOT/'dist/Lanvia.app'
    if (key.is_symlink() or key.resolve().is_relative_to(ROOT) or key.resolve().is_relative_to(out)
        or out.exists() or out.is_relative_to(ROOT)):
        raise SystemExit('请选择仓库外的独立密钥和新的输出目录。')
    subprocess.run(['python3','tests/bundle.py'],cwd=ROOT,check=True)
    subprocess.run(['python3','tests/independence.py'],cwd=ROOT,check=True)
    signer=swift_signer()
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        stage=Path(work)
        meta=package(app,stage,signer,key)
        if (meta['version'],meta['build'],meta['bundleID'])!=(BRAND['version'],BRAND['build'],BRAND['bundleID']):
            raise ValueError('release metadata')
        out.mkdir(mode=0o700)
        for name in (meta['asset'],'Lanvia-update.json'):
            (stage/name).rename(out/name)
        print(meta['asset'],meta['size'],meta['sha256'])
if __name__=='__main__':main()
