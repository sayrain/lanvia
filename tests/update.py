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
import tempfile
import time
import uuid

root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'tools'))
from package_update import BRAND,package,sign,swift_signer,checked_hash
os.chdir(root)
base=root/'dist/Lanvia.app'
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

def scenario(tmp,mode,identity,public,key,tools):
    signer,ui,updater,oldcore,installer_hash,core_hash=tools
    for sub in ['Applications','candidate']:(tmp/sub).mkdir()
    current=tmp/'Applications/Lanvia.app'
    replacement=tmp/'candidate/Lanvia.app'
    (tmp/'mode').write_text(mode)
    for app in [current,replacement]:
        shutil.copytree(base,app)
        contents=app/'Contents'
        info=contents/'Info.plist'
        p=plistlib.loads(info.read_bytes())
        p['CFBundleIdentifier']=identity
        p['LanviaUpdateKey']=public
        p['LanviaCodeHashes']['update']=installer_hash
        if app==current or mode=='badcore':
            shutil.copy2(oldcore,contents/'MacOS/lanvia-core')
            p['LanviaCodeHashes']['core']=core_hash
        if app==current:
            p['CFBundleShortVersionString']='0.0.1'
            p['CFBundleVersion']='1'
        shutil.copy2(ui,contents/'MacOS/Lanvia')
        shutil.copy2(updater,contents/'Helpers/lanvia-update')
        info.write_bytes(plistlib.dumps(p))
        run('codesign','--force','--timestamp=none','--options','runtime','--sign','-',app)
    payload=package(replacement,tmp,signer,key)
    original=checked_hash(current)
    assert payload['cdhash']!=original
    envelope=tmp/'Lanvia-update.json'
    archive=tmp/payload['asset']
    if mode=='signature':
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
    subprocess.run(['/usr/bin/open','-n','-W',current],check=True,timeout=65)
    def events(prefix):return list(tmp.glob(prefix+'-*'))
    deadline=time.monotonic()+70
    tag={'rollback':'restored','badcore':'restored','disabled':'opted-out','cancel':'cancelled','success':'booted','defer':'booted'}.get(mode,'stopped')
    while time.monotonic()<deadline:
        if events(tag) and not list(current.parent.glob('.lanvia-update-*')):break
        if events('timeout') or (events('stopped') and tag!='stopped'):break
        time.sleep(.1)
    seen=sorted(f.name for f in tmp.iterdir() if f.is_file() and f.suffix not in ['.json','.zip'])
    assert events(tag),(mode,seen)
    assert not list(current.parent.glob('.lanvia-update-*')),(mode,'staging left behind',seen)
    assert len(events('checked'))==(0 if mode=='disabled' else 1),(mode,'automatic query count',seen)
    assert len(events('downloaded'))==(0 if mode in ('disabled','current','signature') else 1),(mode,'download count',seen)
    if mode in ('success','defer','rollback','badcore'):
        assert len(events('start-'+BRAND['version']))==1,seen
        assert len(events('start-0.0.1'))==(2 if mode in ('rollback','badcore') else 1),seen
        if mode=='defer':assert events('deferred'),seen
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
        assert len(events('start'))==1,seen
    assert checked_hash(current)==(payload['cdhash'] if mode in ('success','defer') else original),seen
    print('PASS',mode,'· initial start, signed state and cleanup verified',flush=True)

def main():
    modes=sys.argv[1:] or ['success','defer','disabled','current','cancel','signature','archive','tree','cdhash','rollback','badcore']
    assert set(modes)<={'success','defer','disabled','current','cancel','signature','archive','tree','cdhash','rollback','badcore'}
    signer=swift_signer()
    # Persistent compiled test components for an incremental second test run.
    components=build/'update-fixtures'
    components.mkdir(exist_ok=True)
    ui,updater,oldcore=[components/f for f in ('Lanvia','lanvia-update','lanvia-core')]
    swift(ui,[*sorted((root/'mac').glob('*.swift')),'tests/UpdateScenario.swift'])
    swift(updater,['mac/UpdateKit.swift','helper/UpdateHost.swift'])
    flags='-s -w -X lanvia/internal/build.Version=0.0.1 -X lanvia/internal/build.API='+str(BRAND['api'])+' -X lanvia/internal/build.BundleID='+BRAND['bundleID']
    run('go','build','-trimpath','-buildvcs=false','-mod=readonly','-ldflags',flags,'-o',oldcore,'./cmd/lanvia-core')
    tools=(signer,ui,updater,oldcore,helper(updater,'update'),helper(oldcore,'core'))
    for mode in modes:
        with tempfile.TemporaryDirectory(dir=build,prefix='update-test-') as d:
            tmp=Path(d)
            key=tmp/'fixture.key'
            public=subprocess.check_output([signer,'create',key],text=True).strip()
            assert public!=BRAND['updatePublicKey']
            scenario(tmp,mode,'local.lanvia.test.u'+uuid.uuid4().hex,public,key,tools)

if __name__=='__main__':main()
