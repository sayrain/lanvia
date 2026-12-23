"""Static release constraints. Operate only on this product and its output."""
from pathlib import Path
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys

root=Path(__file__).resolve().parents[1]
brand=json.loads((root/'brand.json').read_text())
expected=os.environ.get('LANVIA_BUNDLE_ID',brand['bundleID'])
app=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'dist/Lanvia.payload'
contents=app/'Contents'
resources=contents/'Resources'
assert not app.is_symlink() and app.is_dir()
info=plistlib.loads((contents/'Info.plist').read_bytes())
assert info['CFBundleIdentifier']==expected and info['LanviaKeychain']==expected+'.vault'
assert (info['CFBundleShortVersionString'],info['CFBundleVersion'])==(brand['version'],str(brand['build']))
assert info['CFBundleIconFile']=='Lanvia.icns'
assert info['LanviaUpdateURL']==brand['updateURL']=='https://github.com/sayrain/lanvia/releases/latest/download/Lanvia-update.json'
assert info['LanviaUpdateKey']==brand['updatePublicKey'] and info['LanviaRepositoryID']==brand['repositoryID']=='1501732920'
assert info['LanviaUpdatesEnabled']==(expected==brand['bundleID']) and not brand['telemetry']
assert info['LanviaUpdater']==brand['updater']=='lanvia-update'
assert len(__import__('base64').b64decode(info['LanviaUpdateKey'],validate=True))==32
assert not any(k.startswith(('SU','NSAppTransportSecurity')) for k in info)
assert not (root/'.gitmodules').exists() and not (root/'.github').exists()
assert not (root/'go.work').exists()
assert not re.search(r'(?m)^\s*(replace|toolchain)\s',(root/'go.mod').read_text())
disallowed=(b'connaio',b'ryanzhangtianran',b'clash://',b'clash-verge-rev',b'io.github.clash',b'wailsapp',
            b'/ai-workspace/', b'/private/var/folders/',b'/users/', b'crashlytics', b'api.github.com/repos/')
# This pinned geosite list contains an analytics hostname as routing data.
# Permit only the entire hash-checked table, never a separate reference.
region=root/'internal/policy/region'
geo=(region/'cn-domains.txt').read_bytes()
assert hashlib.sha256(geo).hexdigest()==json.loads((region/'sources.json').read_text())[0]['outputSha256']
def scan(p):
    assert not p.is_symlink(),p.name
    if not p.is_file(): return
    data=p.read_bytes()
    if p.name in ('cn-domains.txt','lanvia-core','lanvia'):
        data=data.replace(geo,b'',1)
    data=data.lower()
    assert not any(word in data for word in disallowed),p.name
for name in ('brand.json','go.mod','go.sum','Makefile','cmd','helper','mac','internal','tools','design'):
    path=root/name
    for file in (path.rglob('*') if path.is_dir() else [path]):
        if '__pycache__' in file.parts or file.suffix=='.md': continue
        scan(file)
for file in app.rglob('*'): scan(file)
assert (resources/'AppIcon.png').read_bytes()==(root/'assets/App/Lanvia.iconset/icon_512x512@2x.png').read_bytes()
assert (resources/'Lanvia.icns').read_bytes()==(root/'assets/App/Lanvia.icns').read_bytes()
for a,b in [('Menu','LanviaMenu.xcassets'),('states.csv','states.csv')]:
    path=root/'assets/Menu'/b
    for f in (path.rglob('*') if path.is_dir() else [path]):
        if not f.is_file() or f.name=='.DS_Store':continue
        dest=resources/a/f.relative_to(path) if f!=path else resources/a
        assert dest.read_bytes()==f.read_bytes(),f.name
for name in ['SBOM.cdx.json','ThirdPartyNotices.txt']:
    assert (resources/name).read_bytes()==(root/'docs'/name).read_bytes(),name+' differs from source snapshot'
assert (resources/'LICENSE').read_bytes()==(root/'LICENSE').read_bytes()
sbom=json.loads((resources/'SBOM.cdx.json').read_text())
assert sbom['metadata']['component']['version']==brand['version']
modules={(c['name'],c['version']) for c in sbom['components'] if 'purl' in c}
linked=set()
for binary in (contents/'MacOS/lanvia-core',contents/'Helpers/lanvia'):
    report=subprocess.check_output(['go','version','-m',binary],text=True)
    assert '=>\t' not in report
    for line in report.splitlines():
        row=line.split()
        if len(row)>=3 and row[0]=='dep': linked.add(tuple(row[1:3]))
assert linked==modules,(linked-modules,modules-linked)
assert len(set(c['bom-ref'] for c in sbom['components']))==len(sbom['components'])
print(f'独立性检查通过 · {len(linked)} 个实际链接模块与 SBOM 一致，签名包不含参考品牌、开发机路径或上游服务标识')
