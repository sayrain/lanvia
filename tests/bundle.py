"""Run against a built bundle. APFS may be case insensitive."""
import json
import os
import re
from pathlib import Path
import plistlib
import subprocess
import sys

app=Path(sys.argv[1] if len(sys.argv)>1 else 'dist/Lanvia.payload').resolve()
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
brand=json.loads((Path(__file__).resolve().parents[1]/'brand.json').read_text())
sealed=subprocess.check_output(['/bin/launchctl','plist','__TEXT,__info_plist',network],text=True)
for key,expected in [('CFBundleIdentifier',service),('CFBundleShortVersionString',brand['networkVersion']),
                     ('CFBundleVersion',str(brand['networkBuild']))]:
    assert f'"{key}" = "{expected}";' in sealed, '后台服务内嵌版本与独立清单不一致: '+key
assert not (contents/'Library/LaunchDaemons').exists(), '不应在应用包内残留旧版 SMAppService LaunchDaemons 清单'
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
    helper_ent = subprocess.check_output(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', path], stderr=subprocess.DEVNULL)
    assert not helper_ent.strip(), f'辅助组件 {role} 不应携带 entitlements'
for binary in binaries:
    assert subprocess.check_output(['lipo','-archs',binary]).strip()==b'arm64'
subprocess.run(['codesign','--verify','--strict','--deep',app],check=True)
assert isinstance(meta.get('NSAppleEventsUsageDescription'), str) and meta['NSAppleEventsUsageDescription'].strip(), '主应用缺少 NSAppleEventsUsageDescription'
main_ent_raw = subprocess.check_output(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', app], stderr=subprocess.DEVNULL)
main_ent = plistlib.loads(main_ent_raw) if main_ent_raw.strip() else {}
assert main_ent == {'com.apple.security.automation.apple-events': True}, f'主应用 entitlements 超出最小权限范围: {main_ent}'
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
