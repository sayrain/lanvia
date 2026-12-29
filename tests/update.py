"""Exercise a real app update in a disposable Applications directory.

No elevated rights. Both GUI and installer are built with a fixture-only
location guard. The trusted ephemeral key is never a release key.
"""
from pathlib import Path
import base64
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
from app_fixture import BASE,fixture_info,gui_fixture,temporary_workspace

root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'tools'))
from package_update import BRAND,package,sign,swift_signer,checked_hash
os.chdir(root)
build=root/'.build'
def run(*args):
    subprocess.run(args,check=True)

def swift(output,sources):
    run('xcrun','swiftc','-D','LANVIA_QA','-D','LANVIA_UPDATE_TEST','-parse-as-library','-swift-version','5',
        '-target','arm64-apple-macosx15.0','-O','-module-cache-path',build/'clang',*sources,'-o',output)

def helper(file,role):
    identity=BRAND['bundleID']+'.'+role
    run('codesign','--force','--sign','-','--timestamp=none','--options','runtime','--identifier',identity,file)
    return checked_hash(file)

def prepare_app(dest,identity,public,ui,updater,oldcore,installer_hash,core_hash,version=None,build_num=None,use_old_core=False):
    shutil.copytree(BASE,dest)
    contents=dest/'Contents'
    info=contents/'Info.plist'
    p=plistlib.loads(info.read_bytes())
    fixture_info(p,identity)
    p['LanviaUpdateKey']=public
    p['LanviaCodeHashes']['update']=installer_hash
    if use_old_core:
        shutil.copy2(oldcore,contents/'MacOS/lanvia-core')
        p['LanviaCodeHashes']['core']=core_hash
    if version is not None:
        p['CFBundleShortVersionString']=version
    if build_num is not None:
        p['CFBundleVersion']=str(build_num)
    shutil.copy2(ui,contents/'MacOS/Lanvia')
    shutil.copy2(updater,contents/'Helpers/lanvia-update')
    info.write_bytes(plistlib.dumps(p))
    run('codesign','--force','--timestamp=none','--options','runtime','--sign','-',dest)

def scenario(tmp,mode,identity,public,key,tools):
    signer,ui,updater,oldcore,installer_hash,core_hash=tools
    for sub in ['Applications','candidate']:(tmp/sub).mkdir()
    current=tmp/'Applications/Lanvia.app'
    replacement=tmp/'candidate'/BASE.name
    (tmp/'mode').write_text(mode)
    prepare_app(current,identity,public,ui,updater,oldcore,installer_hash,core_hash,version='0.0.1',build_num=1,use_old_core=True)

    if mode=='recheck-replace':
        # 构造两份合法升级包：首包 v0.0.2 (build 2)，随后发现更高有效版本 BRAND['version'] (BRAND['build'])
        mid=tmp/'candidate-mid'/BASE.name
        mid.parent.mkdir()
        prepare_app(mid,identity,public,ui,updater,oldcore,installer_hash,core_hash,version='0.0.2',build_num=2,use_old_core=False)
        prepare_app(replacement,identity,public,ui,updater,oldcore,installer_hash,core_hash,use_old_core=False)
        mid_dir=tmp/'pkg-mid'
        v2_dir=tmp/'pkg-v2'
        mid_dir.mkdir();v2_dir.mkdir()
        mid_payload=package(mid,mid_dir,signer,key)
        payload=package(replacement,v2_dir,signer,key)
        shutil.copy2(mid_dir/'Lanvia-update.json',tmp/'Lanvia-update.json')
        shutil.copy2(mid_dir/mid_payload['asset'],tmp/mid_payload['asset'])
        shutil.copy2(v2_dir/'Lanvia-update.json',tmp/'Lanvia-update-v2.json')
        shutil.copy2(v2_dir/payload['asset'],tmp/payload['asset'])
    else:
        prepare_app(replacement,identity,public,ui,updater,oldcore,installer_hash,core_hash,use_old_core=(mode=='badcore'))
        payload=package(replacement,tmp,signer,key)

    original=checked_hash(current)
    assert payload['cdhash']!=original
    envelope=tmp/'Lanvia-update.json'
    archive=tmp/payload['asset']
    if mode in ('recheck-bad-new','recheck-download-fail'):
        # Sign a real newer build before damaging one byte of the archive.
        newer=tmp/'newer'/BASE.name
        newer.parent.mkdir()
        prepare_app(newer,identity,public,ui,updater,oldcore,installer_hash,core_hash,
                    version='9.9.9',build_num=BRAND['build']+1)
        second=package(newer,newer.parent,signer,key)
        shutil.copy2(newer.parent/'Lanvia-update.json',tmp/'Lanvia-update-v2.json')
        if mode=='recheck-bad-new':
            contents=bytearray((newer.parent/second['asset']).read_bytes())
            assert hashlib.sha256(contents).hexdigest()==second['sha256']
            contents[34]^=1
            (tmp/second['asset']).write_bytes(contents)
    elif mode=='signature':
        doc=json.loads(envelope.read_text())
        doc['signature']=base64.b64encode(bytes(64)).decode()
        envelope.write_text(json.dumps(doc))
    elif mode=='archive':
        a=bytearray(archive.read_bytes());a[34]^=1;archive.write_bytes(a)
    elif mode in ('cdhash','tree'):
        payload[mode]='0'*len(payload[mode])
        envelope.write_bytes(sign(payload,signer,key,public))
    elif mode=='current':
        payload.update(version='0.0.1',build=1,asset='Lanvia-0.0.1-arm64.zip')
        envelope.write_bytes(sign(payload,signer,key,public))

    # -W observes the initial instance. A successful update launches a
    # distinct instance through NSWorkspace; its receipt must also appear.
    def launch():
        subprocess.run(['/usr/bin/open','-n','-W',current],check=True,timeout=75)
    def events(prefix):return list(tmp.glob(prefix+'-*'))
    launch()
    if mode=='interrupted':
        folders=list(current.parent.glob('.lanvia-update-*'))
        assert events('interrupted') and events('staged-payload') and len(folders)==1
        assert (folders[0]/'pending').is_dir() and not list(folders[0].rglob('*.app'))
        (tmp/'mode').write_text('disabled')
        launch()
    install_modes={'success','defer','stale-proxy','restart-cancel','recheck-fail','recheck-same','recheck-bad-new','recheck-download-fail','recheck-replace','recheck-cancel'}
    relaunch_modes=install_modes|{'rollback','badcore'}
    tag={'rollback':'restored','badcore':'restored','disabled':'opted-out','interrupted':'opted-out','cancel':'cancelled','manual-cancel':'cancelled'}.get(mode,'booted' if mode in install_modes else 'stopped')
    deadline=time.monotonic()+75
    while time.monotonic()<deadline:
        if events(tag) and not list(current.parent.glob('.lanvia-update-*')):break
        if events('timeout') or events('install-no-handoff') or events('unexpected') or events('lost-staged') or (events('stopped') and tag!='stopped'):break
        time.sleep(.1)
    seen=sorted(f.name for f in tmp.iterdir() if f.is_file() and f.suffix not in ['.json','.zip'])
    assert events(tag),(mode,seen)
    assert not events('unexpected') and not events('timeout'),(mode,'unexpected update state',seen)
    assert not events('install-no-handoff'),(mode,'installNow 未触发正式交接',seen)
    assert not list(current.parent.glob('.lanvia-update-*')),(mode,'staging left behind',seen)

    expected_checks=0 if mode=='disabled' else (2 if mode.startswith('recheck-') else 1)
    assert len(events('checked'))==expected_checks,(mode,'query count',seen)
    expected_downloads=0 if mode in ('disabled','current','signature') else (2 if mode in ('recheck-replace','recheck-bad-new','recheck-download-fail') else 1)
    assert len(events('downloaded'))==expected_downloads,(mode,'download count',seen)

    if mode=='success':
        assert events('staged-payload') and events('awaited-user') and events('handoff'),seen
    if mode=='corrupted-staged':
        assert events('damaged-payload') and events('stopped-corrupted') and not events('handoff'),seen
    if mode=='defer':
        assert events('deferred') and events('handoff'),seen
    if mode=='stale-proxy':
        assert events('blocked-residual') and len(events('handoff'))==1,seen
    if mode=='recheck-fail':
        assert events('preserved-staged') and events('handoff'),seen
    if mode=='recheck-same':
        assert events('reused-staged') and events('handoff'),seen
    if mode in ('recheck-bad-new','recheck-download-fail'):
        assert events('preserved-after-bad-new') and events('handoff'),seen
        assert bool(events('delivered-corrupt-archive'))==(mode=='recheck-bad-new'),seen
    if mode=='recheck-replace':
        assert events('replaced-staged') and events('handoff'),seen
    if mode=='recheck-cancel':
        assert events('recheck-menu-busy') and events('preserved-on-cancel') and len(events('handoff'))==1,seen
    if mode=='restart-cancel':
        assert events('restart-cancelled') and len(events('handoff'))==1,seen
    if mode in ('cancel','manual-cancel','recheck-cancel'):
        assert len(events('request-waiting'))==len(events('request-cancelled'))==1,seen

    if mode in relaunch_modes:
        assert events('handoff') and events('protected-backup'),seen
        assert len(events('start-'+BRAND['version']))==1,seen
        assert len(events('start-0.0.1'))==(2 if mode in ('rollback','badcore') else 1),seen
        if mode=='rollback':assert events('failed-start'),seen
        # Wait for the new instance itself to terminate, not just the receipt.
        launched=int(events(tag)[0].name.rsplit('-',1)[1])
        until=time.monotonic()+8
        while time.monotonic()<until:
            try:os.kill(launched,0)
            except ProcessLookupError:break
            time.sleep(.1)
        else:raise AssertionError((mode,'fixture failed to quit',seen))
    else:
        assert len(events('start'))==(2 if mode=='interrupted' else 1),seen
    assert checked_hash(current)==(payload['cdhash'] if mode in install_modes else original),seen

ALL_MODES=[
    'success','defer','stale-proxy','restart-cancel','recheck-fail','recheck-same','recheck-download-fail','recheck-bad-new','recheck-replace','recheck-cancel','corrupted-staged',
    'disabled','current','cancel','manual-cancel','signature','archive','tree','cdhash','rollback','badcore','interrupted'
]

def main():
    modes=sys.argv[1:] or ALL_MODES
    assert set(modes)<=set(ALL_MODES)
    build.mkdir(exist_ok=True)
    with temporary_workspace(build,'update-fixtures-') as components:
        run_scenarios(modes,components)

def run_scenarios(modes,components):
    signer=swift_signer(components)
    ui,updater,oldcore=[components/f for f in ('Lanvia','lanvia-update','lanvia-core')]
    swift(ui,[*sorted((root/'mac').glob('*.swift')),'tests/UpdateScenario.swift'])
    swift(updater,['mac/UpdateKit.swift','helper/UpdateHost.swift'])
    flags='-s -w -X lanvia/internal/build.Version=0.0.1 -X lanvia/internal/build.API='+str(BRAND['api'])+' -X lanvia/internal/build.BundleID='+BRAND['bundleID']
    run('go','build','-trimpath','-buildvcs=false','-mod=readonly','-ldflags',flags,'-o',oldcore,'./cmd/lanvia-core')
    tools=(signer,ui,updater,oldcore,helper(updater,'update'),helper(oldcore,'core'))
    for mode in modes:
        with gui_fixture(update=True) as (tmp,identity):
            key=tmp/'fixture.key'
            public=subprocess.check_output([signer,'create',key],text=True).strip()
            assert public!=BRAND['updatePublicKey']
            scenario(tmp,mode,identity,public,key,tools)
        assert not tmp.exists()
        print('PASS',mode,'· formal manual handoff, signed state and cleanup verified',flush=True)

if __name__=='__main__':main()
