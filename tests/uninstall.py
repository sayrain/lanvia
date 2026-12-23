"""Exercise a real temporary signed copy. No installed application or
system-management API is modified during this test."""
from pathlib import Path
import os
from app_fixture import BASE,temporary_workspace
import shutil
import subprocess

root=Path(__file__).resolve().parent.parent
tool=root/'.build/uninstall-check'
with temporary_workspace(root/'.build','uninstall-', 'Applications/Lanvia.app', 'TestTrash/Lanvia.app') as tmp:
    home=Path(tmp)
    env=dict(os.environ,LANVIA_DISPOSABLE_HOME=tmp)
    apps=home/'Applications'
    apps.mkdir()
    (home/'TestTrash').mkdir()
    app=apps/'Lanvia.app'
    preserved=apps/'Another.app'
    preserved.mkdir()
    other=preserved/'sentinel'
    other.write_text('untouched')
    recovery=home/'Library/Application Support/Lanvia/proxy-recovery.lv'
    recovery.parent.mkdir(parents=True)
    state=recovery.parent/'settings.lv'
    state.write_text('not a real config')
    def invoke(*args,ok=False):
        r=subprocess.run([tool,'--user',*args],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert (r.returncode==0)==ok, (args,r.stderr,r.stdout)
        assert other.read_text()=='untouched' and state.read_text()=='not a real config'
    invoke('--trash')
    app.symlink_to(preserved)
    invoke('--trash')
    app.unlink()
    shutil.copytree(BASE,app)
    invoke(ok=True)
    assert app.exists()
    invoke('--trash','--other')
    for marker in [home/'running',recovery]:
        marker.touch()
        invoke('--trash')
        marker.unlink()
    target=app/'Contents/Resources/states.csv'
    raw=target.read_bytes()
    target.write_bytes(b'not original')
    invoke('--trash')
    target.write_bytes(raw)
    invoke('--trash',ok=True)
    assert not app.exists()
    assert (home/'TestTrash/Lanvia.app/Contents/Resources/states.csv').read_bytes()==raw
    print("卸载预演、模拟移入废纸篓、异常签名、符号链接、运行中和待恢复保护通过")
