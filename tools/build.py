#!/usr/bin/env python3
"""Build only from this tree, pinned modules and the Apple SDK."""
from brand import BRAND, ROOT, BUNDLE, BUILD_PAYLOAD, check, info
from app_artifacts import mounted_image, temporary_workspace
from notices import generate
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile

def run(*args):
    subprocess.run([str(a) for a in args], check=True, cwd=ROOT)

SIGN_IDENTITY = os.environ.get('LANVIA_SIGN_IDENTITY', '').strip() or '-'
SIGN_KEYCHAIN = os.environ.get('LANVIA_SIGN_KEYCHAIN', '').strip()

def sign(path,role=None):
    options = ['--identifier',BUNDLE+'.'+role] if role else []
    if SIGN_KEYCHAIN:
        options = ['--keychain', SIGN_KEYCHAIN, *options]
    if role is None:
        # 主应用需声明 AppleEvents entitlement，osascript 管理员授权（证书信任 / 后台服务安装）才不被 TCC 拦截。
        options = ['--entitlements', str(ROOT/'tools'/'Lanvia.entitlements'), *options]
    run('/usr/bin/codesign','--force','--sign',SIGN_IDENTITY,'--timestamp=none','--options','runtime',*options,path)
    run('/usr/bin/codesign','--verify','--strict',path)
    report=subprocess.check_output(['/usr/bin/codesign','-d','-vvv',path],stderr=subprocess.STDOUT,text=True)
    if SIGN_IDENTITY != '-':
        fp = BRAND.get('codeSigningFingerprint', '')
        if not fp:
            raise SystemExit('证书签名构建必须在 brand.json 中配置 codeSigningFingerprint')
        # 校验签出产物的叶证书与 brand.json 声明指纹严格一致
        verify_id = (BUNDLE + '.' + role) if role else BUNDLE
        run('/usr/bin/codesign','--verify','--strict',f'-R=identifier "{verify_id}" and certificate leaf = H"{fp}"',path)
    return re.search(r'^CDHash=([a-f0-9]{40})$',report,re.MULTILINE).group(1)

def swift(module, sources, output):
    run('xcrun','swiftc','-target','arm64-apple-macosx'+BRAND['minimumOS'],'-swift-version','5',
        '-parse-as-library','-O','-module-name',module,'-module-cache-path',ROOT/'.build/clang',
        '-file-prefix-map',str(ROOT)+'=.',*sources,'-o',output)

def build(dest):
    product = BRAND['product']
    app = dest / BUILD_PAYLOAD.name
    contents = app/'Contents'
    exe = contents/'MacOS'
    res = contents/'Resources'
    exe.mkdir(parents=True)
    res.mkdir()
    (contents/'Helpers').mkdir()
    metadata=info()
    hashes=metadata['LanviaCodeHashes']={}
    shutil.copyfile(ROOT/'assets/App/Lanvia.icns',res/(product+'.icns'))
    shutil.copyfile(ROOT/'assets/App/Lanvia.iconset/icon_512x512@2x.png', res/'AppIcon.png')
    shutil.copyfile(ROOT/'LICENSE',res/'LICENSE')
    shutil.copytree(ROOT/'assets/Fonts',res/'Fonts')
    generate(res)
    shutil.copytree(ROOT/'assets/Menu/LanviaMenu.xcassets', res/'Menu')
    shutil.copyfile(ROOT/'assets/Menu/states.csv', res/'states.csv')
    cert_leaf = BRAND.get('codeSigningFingerprint', '') if SIGN_IDENTITY != '-' else ''
    for key in ['core','cli']:
        name = BRAND[key]
        output = (exe if key=='core' else contents/'Helpers')/name
        flags = '-s -w -X lanvia/internal/build.Version='+BRAND['version']+' -X lanvia/internal/build.API='+str(BRAND['api'])
        flags+=' -X lanvia/internal/build.BundleID='+BUNDLE
        if cert_leaf:
            flags+=' -X lanvia/internal/build.CertLeaf='+cert_leaf
        run('go','build','-trimpath','-buildvcs=false','-mod=readonly','-ldflags',flags,'-o',output,'./cmd/'+name)
        hashes[key]=sign(output,key)
    guard=contents/'Helpers'/BRAND['proxyGuard']
    swift('LanviaProxy',sorted((ROOT/'helper').glob('Proxy*.swift')),guard)
    hashes['proxy']=sign(guard,'proxy')
    updater=contents/'Helpers'/BRAND['updater']
    swift('LanviaUpdate',[ROOT/'mac/UpdateKit.swift',ROOT/'helper/UpdateHost.swift'],updater)
    hashes['update']=sign(updater,'update')
    service=metadata['LanviaHelper']
    helper=contents/'Helpers'/BRAND['network']
    if cert_leaf:
        allowed='identifier "'+BUNDLE+'.core" and certificate leaf = H"'+cert_leaf+'"'
        self_req='identifier "'+BUNDLE+'.network" and certificate leaf = H"'+cert_leaf+'"'
    else:
        allowed='identifier "'+BUNDLE+'.core" and cdhash H"'+hashes['core']+'"'
        self_req=''
    helper_plist = dest / 'lanvia-network-info.plist'
    # UI-only releases must not change the sealed service code or its downgrade floor.
    helper_plist.write_bytes(plistlib.dumps({
        'CFBundleIdentifier': BUNDLE + '.network',
        'CFBundleName': BRAND['network'],
        'CFBundleShortVersionString': BRAND['networkVersion'],
        'CFBundleVersion': str(BRAND['networkBuild']),
        'LanviaProtoRev': 2,
    }))
    try:
        run('xcrun','clang','-arch','arm64','-std=gnu17','-Wall','-Wextra','-Werror','-O2','-fblocks',
            '-mmacosx-version-min='+BRAND['minimumOS'],
            '-DLV_SERVICE='+json.dumps(service),
            '-DLV_CLIENT_REQ='+json.dumps(allowed),
            '-DLV_SELF_REQ='+json.dumps(self_req),
            '-DLV_CORE_NAME='+json.dumps(BRAND['core']),
            '-DLV_HELPER_NAME='+json.dumps(BRAND['network']),
            '-DLV_HELPER_BUILD='+str(BRAND['networkBuild']),
            '-Wl,-sectcreate,__TEXT,__info_plist,'+str(helper_plist),
            'helper/Network.c','-framework','Security',
            '-framework','SystemConfiguration','-framework','CoreFoundation','-o',helper)
    finally:
        helper_plist.unlink(missing_ok=True)
    hashes['network']=sign(helper,'network')
    # 后台网络服务已全面采用标准系统级 /Library/LaunchDaemons + /Library/PrivilegedHelperTools，
    # 不再在应用包内放置 Contents/Library/LaunchDaemons/*.plist，避免 macOS BTM 重复扫描建档。
    (contents/'Info.plist').write_bytes(plistlib.dumps(metadata))
    swift('LanviaUI',sorted((ROOT/'mac').glob('*.swift')),exe/product)
    sign(app)
    run('/usr/bin/codesign','--verify','--deep','--strict',app)
    run('python3','tests/bundle.py',app)
    for file in exe.iterdir():
        if file.is_file():
            assert subprocess.check_output(['lipo','-archs',file]).decode().strip()=='arm64'
    return app

def replace_app(source, dest):
    old = dest.with_suffix('.old.payload')
    if dest.is_symlink() or old.exists() or old.is_symlink():
        raise SystemExit('输出路径存在符号链接或旧备份，未覆盖')
    if dest.exists():
        if plistlib.loads((dest/'Contents/Info.plist').read_bytes()).get('CFBundleIdentifier')!=BUNDLE:
            raise SystemExit('拒绝替换其他应用')
        dest.rename(old)
    try:
        source.rename(dest)
    except Exception:
        if old.exists(): old.rename(dest)
        raise
    if old.exists(): shutil.rmtree(old)

def disk_image(stage, out):
    name=BRAND['product']
    filename='{}-{}-arm64.dmg'.format(name,BRAND['version'])
    image=out/filename
    hashes=out/'SHA256SUMS'
    if any(p.is_symlink() or (p.exists() and not p.is_file()) for p in [image,hashes]):
        raise SystemExit('拒绝覆盖异常镜像输出路径')
    (stage/'Applications').symlink_to('/Applications')
    icon=ROOT/'assets/App/Lanvia.icns'
    shutil.copyfile(icon,stage/'.VolumeIcon.icns')
    with tempfile.TemporaryDirectory(dir=out) as temp:
        work=Path(temp)
        rw=work/'stage.dmg'
        compressed=work/filename
        run('hdiutil','create','-quiet','-format','UDRW','-fs','HFS+','-volname',name,'-srcfolder',stage,rw)
        with mounted_image(rw,writable=True) as mount:
            assert (mount/'.VolumeIcon.icns').read_bytes()==icon.read_bytes()
            run('/usr/bin/SetFile','-a','C',mount)
        run('hdiutil','convert','-quiet',rw,'-format','UDZO','-o',compressed)
        run('hdiutil','verify','-quiet',compressed)
        check=work/'SHA256SUMS'
        check.write_text(hashlib.sha256(compressed.read_bytes()).hexdigest()+'  '+filename+'\n')
        compressed.replace(image)
        check.replace(hashes)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dmg',action='store_true')
    args = parser.parse_args()
    check()
    out=ROOT/'dist'
    if out.is_symlink(): raise SystemExit('输出目录不可为符号链接')
    out.mkdir(exist_ok=True)
    os.environ.update(GOWORK='off', GOVCS='*:off', GOOS='darwin', GOARCH='arm64', CGO_ENABLED='1',
                      GOTOOLCHAIN='local', GOPROXY='off', MACOSX_DEPLOYMENT_TARGET=BRAND['minimumOS'])
    # A build after 'go test' can otherwise reuse cgo objects targeting the
    # host OS. Include the deployment target in the Go build cache key.
    target='-mmacosx-version-min='+BRAND['minimumOS']
    os.environ.update(CGO_CFLAGS='-O2 -g '+target, CGO_LDFLAGS='-O2 -g '+target)
    locations=('Lanvia.app',) if args.dmg else ()
    with temporary_workspace(out,'.build-',*locations) as stage:
        app=build(stage)
        if args.dmg:
            # Only the disk image needs a Finder-launchable bundle.
            image_app=app.rename(stage/'Lanvia.app')
            disk_image(stage,out)
            image_app.rename(app)
        replace_app(app,BUILD_PAYLOAD)
    print('ARM64 · ' + ('ad hoc' if SIGN_IDENTITY == '-' else SIGN_IDENTITY) + ' · ' + str(BUILD_PAYLOAD))

if __name__=='__main__': main()
