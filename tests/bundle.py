"""Run against a built bundle. APFS may be case insensitive."""
import json
import os
import re
from pathlib import Path
import plistlib
import subprocess
import sys

app=Path(sys.argv[1] if len(sys.argv)>1 else 'dist/Lanvia.app').resolve()
contents=app/'Contents'
meta=plistlib.loads((contents/'Info.plist').read_bytes())
main=contents/'MacOS'/meta['CFBundleExecutable']
cli=contents/'Helpers'/meta['LanviaCLI']
core=contents/'MacOS'/meta['LanviaCore']
guard=contents/'Helpers'/meta['LanviaGuard']
network=contents/'Helpers'/meta['LanviaNetwork']
updater=contents/'Helpers'/meta['LanviaUpdater']
helpers={'cli':cli,'core':core,'proxy':guard,'network':network,'update':updater}
assert updater.name=='lanvia-update' and set(meta['LanviaCodeHashes'])==set(helpers)
bundle=meta['CFBundleIdentifier']
fonts=Path(__file__).resolve().parents[1]/'assets/Fonts'
for file in fonts.iterdir():
    if file.is_file() and file.name!='.DS_Store':
        assert file.read_bytes()==(contents/'Resources/Fonts'/file.name).read_bytes()
assert b'The Google Sans Project Authors' in (contents/'Resources/ThirdPartyNotices.txt').read_bytes()
service=meta['LanviaHelper']
assert service==bundle+'.network'
folder=contents/'Library/LaunchDaemons'
assert {x.name for x in folder.iterdir()}=={service+'.plist'}
pl=plistlib.loads((folder/(service+'.plist')).read_bytes())
assert pl==dict(Label=service,BundleProgram=str(network.relative_to(app)),AssociatedBundleIdentifiers=[bundle],
                MachServices={service:True},KeepAlive=False,RunAtLoad=False)
core_report = subprocess.check_output(['codesign','-dvvv',core],stderr=subprocess.STDOUT,text=True)
if 'Authority=' in core_report:
    cert_leaf = meta.get('LanviaCodeSigningFingerprint', '')
    assert re.fullmatch(r'[0-9a-f]{40}', cert_leaf), '证书签名包缺少有效的 LanviaCodeSigningFingerprint'
    requirement = 'identifier "'+bundle+'.core" and certificate leaf = H"'+cert_leaf+'"'
else:
    requirement = 'identifier "'+bundle+'.core" and cdhash H"'+meta['LanviaCodeHashes']['core']+'"'
assert requirement.encode() in network.read_bytes()
subprocess.run(['codesign','--verify','--strict','-R='+requirement,core],check=True)
assert subprocess.run(['codesign','--verify','--strict','-R='+requirement,cli],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
binaries=[main,*helpers.values()]
assert all(p.is_file() for p in binaries), '主程序与小写命令行工具必须位于不同目录'
assert len(set(p.stat().st_ino for p in binaries))==len(binaries)
for role,path in helpers.items():
    report = subprocess.check_output(['codesign','-dvvv',path],stderr=subprocess.STDOUT,text=True)
    assert 'Identifier='+meta['CFBundleIdentifier']+'.'+role+'\n' in report
    assert 'runtime' in report and ('Signature=adhoc' in report or 'Authority=' in report)
    assert re.search(r'^CDHash=([0-9a-f]{40})$', report, re.MULTILINE).group(1) == meta['LanviaCodeHashes'][role]
for binary in binaries:
    assert subprocess.check_output(['lipo','-archs',binary]).strip()==b'arm64'
subprocess.run(['codesign','--verify','--strict','--deep',app],check=True)
assert meta['CFBundleURLTypes']==[{'CFBundleURLName':meta['CFBundleIdentifier'],'CFBundleURLSchemes':['lanvia']}]
expected_version=f"{meta['CFBundleName']} {meta['CFBundleShortVersionString']} · API {meta['LanviaAPI']}"
try:
    actual=subprocess.run([cli,'version'],check=True,timeout=3,capture_output=True,text=True)
except subprocess.TimeoutExpired:
    raise SystemExit('包内命令行程序版本检查超过 3 秒') from None
except subprocess.CalledProcessError as error:
    raise SystemExit(f'包内命令行程序版本检查失败，退出状态 {error.returncode}') from None
assert actual.stdout.strip()==expected_version and not actual.stderr, '包内版本与清单不一致'
print(len(binaries),'个独立 arm64 可执行文件、辅助组件签名哈希与 Scheme 通过')
