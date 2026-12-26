"""Single local brand contract. Build inputs never consult Git or a release service."""
import base64
import csv
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
BRAND = json.loads((ROOT / 'brand.json').read_text())
BUILD_PAYLOAD = ROOT / 'dist' / (BRAND['product'] + '.payload')
BUNDLE = os.environ.get('LANVIA_BUNDLE_ID', BRAND['bundleID'])
if not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+){2,}', BUNDLE) or 'lanvia' not in BUNDLE.lower().split('.'):
    raise SystemExit('Bundle ID 必须使用独立的 lanvia 命名空间')
if not re.fullmatch(r'\d+\.\d+\.\d+', BRAND['version']) or BRAND['telemetry']:
    raise SystemExit('请核对本地版本及离线策略')
if (not re.fullmatch(r'\d+\.\d+\.\d+', BRAND['networkVersion']) or
    type(BRAND['networkBuild']) is not int or not 29 <= BRAND['networkBuild'] <= 0xffffffff):
    raise SystemExit('请核对后台网络服务的独立版本及构建号，不得低于已发布的构建 29')

if (BRAND['updateURL'] != 'https://github.com/sayrain/lanvia/releases/latest/download/Lanvia-update.json'
    or BRAND['repositoryID']!='1501732920' or len(base64.b64decode(BRAND['updatePublicKey'],validate=True))!=32
    or BRAND['updater']!='lanvia-update'):
    raise SystemExit('更新源、公钥或组件标识不匹配')

if BRAND.get('codeSigningFingerprint') or BRAND.get('codeSigningCert'):
    _fp = BRAND.get('codeSigningFingerprint', '')
    _der = base64.b64decode(BRAND.get('codeSigningCert', ''), validate=True)
    if not re.fullmatch(r'[0-9a-f]{40}', _fp) or hashlib.sha1(_der).hexdigest() != _fp:
        raise SystemExit('代码签名公钥证书与指纹不匹配')

def info():
    b = BRAND
    return dict(CFBundleName=b['product'], CFBundleDisplayName=b['product'],
                CFBundleExecutable=b['product'], CFBundleIdentifier=BUNDLE, CFBundlePackageType='APPL',
                CFBundleShortVersionString=b['version'], CFBundleVersion=str(b['build']),
                CFBundleIconFile=b['product'] + '.icns', CFBundleInfoDictionaryVersion='6.0',
                LSMinimumSystemVersion=b['minimumOS'], CFBundleDevelopmentRegion='zh_CN',
                NSHighResolutionCapable=True, NSPrincipalClass='NSApplication',
                NSLocalNetworkUsageDescription='Lanvia 在你选择本地出口时访问局域网设备和指定的网络服务。',
                NSAppleEventsUsageDescription='Lanvia 仅在你主动安装或修复签名证书及后台网络服务时请求管理员授权。',
                CFBundleURLTypes=[dict(CFBundleURLName=BUNDLE, CFBundleURLSchemes=[b['scheme']])],
                LanviaAPI=b['api'], LanviaCore=b['core'], LanviaCLI=b['cli'], LanviaLocalized=b['localized'],
                LanviaUpdater=b['updater'], LanviaUpdateURL=b['updateURL'], LanviaRepositoryID=b['repositoryID'],
                LanviaUpdateKey=b['updatePublicKey'], LanviaUpdatesEnabled=BUNDLE==b['bundleID'],
                LanviaGuard=b['proxyGuard'], LanviaNetwork=b['network'],
                LanviaHelper=BUNDLE+'.network', LanviaKeychain=BUNDLE+'.vault', LanviaScheme=b['scheme'],
                LanviaCodeSigningFingerprint=b.get('codeSigningFingerprint', ''),
                LanviaCodeSigningCert=b.get('codeSigningCert', ''))

def size(path):
    buf = path.read_bytes()
    assert buf[:8] == b'\x89PNG\r\n\x1a\n', path
    return struct.unpack('>II', buf[16:24])

def check_assets(root=ROOT/'assets'):
    hashes = json.loads((root / 'sources.json').read_text())
    assert len(hashes) == 83
    for name, digest in hashes.items():
        assert hashlib.sha256((root/name).read_bytes()).hexdigest() == digest, name
    for points in [16, 32, 128, 256, 512]:
        for scale in [1, 2]:
            filename = 'icon_{}x{}{}.png'.format(points,points,'@2x' if scale==2 else '')
            assert size(root/'App/Lanvia.iconset'/filename) == (points*scale,)*2
    assert (root/'App/Lanvia.icns').read_bytes()[:4] == b'icns'
    font=root/'Fonts'
    origin=json.loads((font/'source.json').read_text())
    assert origin['license']=='OFL-1.1' and set(origin['sha256'])=={'GoogleSans.ttf','OFL.txt','METADATA.pb'}
    for filename,digest in origin['sha256'].items():
        assert hashlib.sha256((font/filename).read_bytes()).hexdigest()==digest,filename
    menu = root/'Menu'
    states = {'未连接':'off', '已连接':'connected', '连接中':'connecting', '等待动态口令':'otp', '连接异常':'error'}
    modes = {'均关闭':'no-routing', 'TUN':'tun', '系统代理':'system-proxy', 'TUN + 系统代理':'tun-system-proxy'}
    seen = set()
    with (menu/'states.csv').open(encoding='utf-8-sig', newline='') as src:
        reader = csv.reader(src)
        assert next(reader) == ['VPN','TUN 与系统代理','资源名称']
        for vpn, mode, name in reader:
            assert name == 'Lanvia-VPN-{}-{}-Template'.format(states[vpn],modes[mode])
            assert (vpn,mode) not in seen
            seen.add((vpn,mode))
            assert (menu/'SVG'/(name+'.svg')).is_file()
            group = menu/'LanviaMenu.xcassets'/(name+'.imageset')
            manifest = json.loads((group/'Contents.json').read_text())
            assert manifest['properties']['template-rendering-intent']=='template'
            assert {x['scale'] for x in manifest['images']}=={'1x','2x'}
            for item in manifest['images']:
                pixels = 18*int(item['scale'][0])
                assert item['idiom']=='mac' and size(group/item['filename'])==(pixels,pixels)
    assert len(seen)==20 and len(list((menu/'LanviaMenu.xcassets').glob('*.imageset')))==20

def check():
    check_assets()
    b = BRAND
    assert (b['product'],b['localized'],b['project'],b['core'],b['cli'],b['scheme'])==('Lanvia','岚渡','lanvia','lanvia-core','lanvia','lanvia')
    assert (b['network'],b['proxyGuard']) == ('lanvia-network','lanvia-proxy')
    ui = json.loads((ROOT/'design/package.json').read_text())
    assert (ui['name'],ui['version'])==(b['frontend'],b['version'])
    assert (ROOT/'go.mod').read_text().startswith('module '+b['project']+'\n')
    assert not (ROOT/'.gitmodules').exists()
    assert not (ROOT/'.github/workflows').exists()
    print('品牌与图标检查通过 · 83 份原始文件 · 20 个状态 · 40 个菜单栏位图 · Google Sans 字库与授权')

if __name__ == '__main__':
    check()
