"""Test the guard protocol with a private fake network service. No admin calls."""
import base64
import json
import os
from pathlib import Path
import plistlib
import select
import signal
import subprocess
import tempfile

root=Path(__file__).resolve().parents[1]
guard=root/'.build/guard-test'
key=base64.b64encode(os.urandom(32)).decode()
grant=base64.b64encode(os.urandom(32)).decode()

def line(p):
    assert select.select([p.stdout],[],[],5)[0],"guard did not respond"
    return p.stdout.readline().decode().strip()

def start(op='enable',status='on',**extra):
    p=subprocess.Popen([guard,'--stdio'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,cwd=d)
    p.stdin.write(json.dumps(dict(dict(api="1",op=op,key=key,port=40821,authorization=grant),**extra)).encode()+b'\n')
    p.stdin.flush()
    result=line(p)
    assert result==status,(result,status)
    if status!='on': assert p.wait(3)==(0 if status in ('off','none') else 1 if status!='invalid' else 2)
    return p

with tempfile.TemporaryDirectory(prefix='lanvia-guard-test-',dir=root/'.build') as td:
    d=Path(td)
    cfg=d/'fixture.plist'
    journal=d/'proxy-recovery.lv'
    refusal=d/'refuse'
    original={'HTTPEnable':0,'HTTPPort':8399,'ExceptionsList':['example.test']}
    def read():return plistlib.loads(cfg.read_bytes())
    def write(doc):cfg.write_bytes(plistlib.dumps(doc))
    write(original)
    start(status='invalid',api='2')
    assert read()==original
    for sig in [None,signal.SIGTERM,signal.SIGHUP]:
        p=start()
        try:
            assert read()['HTTPPort']==40821 and journal.stat().st_mode & 0o777==0o600
            start(status='recovery')
            start('recover','recovery')
            assert read()['HTTPPort']==40821
            if sig is None:p.stdin.close()
            else:p.send_signal(sig)
            assert line(p)=='off' and p.wait(3)==0
            assert read()==original and not journal.exists()
        finally:
            if p.poll() is None:p.kill();p.wait()
    p=start()
    p.kill()
    p.wait(3)
    assert journal.exists()
    start('recover','journal',key=base64.b64encode(os.urandom(32)).decode())
    assert read()['HTTPPort']==40821
    foreign=dict(read(),HTTPPort=41000,ExceptionsList=['after.test'])
    write(foreign)
    start('recover','changed')
    assert read()==dict(original,HTTPPort=41000,HTTPEnable=1,HTTPProxy='127.0.0.1',ExceptionsList=['after.test'])
    start(status='conflict')
    assert not journal.exists()
    write(original)
    p=start()
    refusal.touch()
    p.stdin.close()
    assert line(p)=='recovery' and p.wait(3)==1 and journal.exists()
    refusal.unlink()
    start('recover','off')
    assert read()==original and not journal.exists()
    # 无待恢复日志时重复 recover 不得误报 off，应明确返回 none。
    start('recover','none')
    assert read()==original and not journal.exists()
    print('Guard mock · EOF, signals, killed process, bad key/API, restore denial, idempotent no-journal and third-party changes passed')
