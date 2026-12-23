"""Tamper only with a disposable copy of a successful local build."""
import pathlib
import plistlib
import shutil
import subprocess
from app_fixture import BASE,temporary_workspace
from pathlib import Path

root=Path(__file__).resolve().parents[1]
with temporary_workspace(root/'.build','components-', 'Lanvia.app') as temp:
    app=Path(temp)/'Lanvia.app'
    contents=app/'Contents'
    binary=contents/'MacOS/Lanvia'
    shutil.copytree(BASE,app)
    info=plistlib.loads((contents/'Info.plist').read_bytes())
    guard=contents/'Helpers'/info['LanviaGuard']
    cli=contents/'Helpers'/info['LanviaCLI']
    flags=['-D','LANVIA_NETWORK_BUILT'] if 'network' in info['LanviaCodeHashes'] else []
    subprocess.run(['xcrun','swiftc','-parse-as-library','-module-cache-path','.build/clang',*flags,'mac/Components.swift','mac/Brand.swift','tests/ComponentChecks.swift','-o',binary],cwd=root,check=True)
    subprocess.run(['codesign','--force','--sign','-','--timestamp=none',app],check=True)
    subprocess.run([binary],check=True,timeout=5)
    guard.unlink()
    guard.symlink_to(cli)
    assert subprocess.run([binary],timeout=5).returncode == 3
    guard.unlink()
    shutil.copyfile(cli,guard)
    subprocess.run(['codesign','--force','--sign','-','--timestamp=none','--identifier',info['CFBundleIdentifier']+'.proxy',guard],check=True)
    assert subprocess.run([binary],timeout=5).returncode == 3
    print('Component replacement · symlink and correctly named different binary rejected')
