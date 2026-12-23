"""Native test driver and disposable identities shared by the update tests."""
from contextlib import contextmanager
from pathlib import Path
import os
import plistlib
import re
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from app_artifacts import temporary_workspace
from brand import BUILD_PAYLOAD as BASE

BUILD = ROOT / '.build'


def fixture_info(info, identity):
    info['CFBundleIdentifier'] = identity
    info['CFBundleDisplayName'] = 'Lanvia 更新测试' if '.test.u' in identity else 'Lanvia 原生测试'
    # The real app keeps its scheme. A fixture must not register as its handler.
    info.pop('CFBundleURLTypes', None)


def clear_preferences(domain):
    if not re.fullmatch(r'local\.lanvia\.(?:qa\.u[0-9a-f]{32}(?:\.updates)?|test\.u[0-9a-f]{32})', domain):
        raise ValueError('Expected a disposable test identity')
    path = Path.home() / 'Library/Preferences' / (domain + '.plist')
    if path.is_symlink():
        raise RuntimeError('Unexpected test preference link')
    subprocess.run(['/usr/bin/defaults', 'delete', domain], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)
    # cfprefsd can leave an empty plist even after removing the domain.
    if path.exists():
        if path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid() or plistlib.loads(path.read_bytes()) != {}:
            raise RuntimeError('未能清除本轮测试偏好', domain)
        path.unlink(missing_ok=True)


@contextmanager
def gui_fixture(*, update=False):
    parent = BUILD if update else BUILD / 'qa'
    parent.mkdir(parents=True, exist_ok=True)
    identity = ('local.lanvia.test.u' if update else 'local.lanvia.qa.u') + uuid.uuid4().hex
    location = 'Applications/Lanvia.app' if update else 'Lanvia.app'
    try:
        with temporary_workspace(parent, 'update-test-' if update else 'run.', location) as tmp:
            yield tmp, identity
    finally:
        clear_preferences(identity)
        if not update:
            clear_preferences(identity + '.updates')


def native(args):
    if args not in ([], ['--offline-auth'], ['--offline-routes']):
        raise SystemExit('Expected --offline-auth, --offline-routes or no arguments')
    os.chdir(ROOT)
    with gui_fixture() as (work, identity):
        app = work / 'Lanvia.app'
        shutil.copytree(BASE, app)
        plist = app / 'Contents/Info.plist'
        info = plistlib.loads(plist.read_bytes())
        fixture_info(info, identity)
        plist.write_bytes(plistlib.dumps(info))
        binary = app / 'Contents/MacOS/Lanvia'
        sources = [*sorted(Path('mac').glob('*.swift')), *sorted(Path('tests').glob('Native*.swift'))]
        subprocess.run(['xcrun', 'swiftc', '-parse-as-library', '-O', '-D', 'LANVIA_QA',
                        '-swift-version', '5', '-target', 'arm64-apple-macosx15.0',
                        '-module-cache-path', '.build/clang', *sources, 'tests/Measurements.swift',
                        '-o', binary], check=True)
        subprocess.run(['codesign', '--force', '--timestamp=none', '--sign', '-', app], check=True)
        subprocess.run(['codesign', '--verify', '--strict', '--deep', app], check=True)
        runner = [] if args == ['--offline-routes'] else ['go', 'run', '-mod=readonly', '-buildvcs=false', './tests/native']
        subprocess.run([*runner, binary, *args], check=True)


if __name__ == '__main__':
    native(sys.argv[1:])
