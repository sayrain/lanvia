"""Exercise real, temporary Launch Services records and preferences on macOS."""
import os
from pathlib import Path
import plistlib
import shutil
import signal
import subprocess

from app_fixture import BASE, fixture_info, gui_fixture
from app_artifacts import LSREGISTER, new_output, temporary_workspace
from verify_image import verified_image


def register(app, identity):
    shutil.copytree(BASE, app)
    plist = app / 'Contents/Info.plist'
    info = plistlib.loads(plist.read_bytes())
    fixture_info(info, identity)
    assert info['CFBundleDisplayName'] != 'Lanvia' and 'CFBundleURLTypes' not in info
    plist.write_bytes(plistlib.dumps(info))
    subprocess.run(['codesign', '--force', '--timestamp=none', '--sign', '-', app], check=True)
    subprocess.run([LSREGISTER, '-f', app], check=True)
    subprocess.run(['/usr/bin/defaults', 'write', identity, 'fixture', '-bool', 'YES'], check=True)


def check_records(present, absent):
    # A path may remain registered even if the corresponding file was removed.
    records = subprocess.check_output([LSREGISTER, '-dump'])
    for path, identity in present + absent:
        expected = (path, identity) in present
        assert (os.fsencode(path) in records) == expected, ('registration', path)
        assert path.is_dir() == expected, ('bundle', path)
        prefs = Path.home() / 'Library/Preferences' / (identity + '.plist')
        assert prefs.exists() == expected, ('preferences', identity)


def main():
    assert BASE.is_dir() and not list(BASE.parent.glob('*.app')), 'dist 中仍有可启动副本'
    with temporary_workspace(None, 'delivery-check-') as root:
        delivery = root / 'delivery'
        try:
            with new_output(delivery) as stage:
                (stage / 'partial.dmg').touch()
                signal.raise_signal(signal.SIGTERM)
        except KeyboardInterrupt:
            pass
        assert not delivery.exists() and not stage.exists()
        try:
            with new_output(delivery) as stage:
                delivery.mkdir()
                (delivery / 'sentinel').touch()
        except FileExistsError:
            pass
        assert (delivery / 'sentinel').is_file() and not stage.exists()
    with gui_fixture() as (first, native):
        keep = (first / 'Lanvia.app', native)
        register(*keep)
        try:
            with gui_fixture(update=True) as (second, update):
                interrupted = (second / 'Applications/Lanvia.app', update)
                register(*interrupted)
                check_records([keep, interrupted], [])
                signal.raise_signal(signal.SIGTERM)
                raise AssertionError('SIGTERM ignored')
        except KeyboardInterrupt:
            pass
        check_records([keep], [interrupted])
        assert not second.exists()
    check_records([], [keep, interrupted])
    assert not first.exists()

    try:
        with verified_image(BASE.parent) as app:
            assert app.is_dir() and app.parent.is_mount()
            signal.raise_signal(signal.SIGTERM)
            raise AssertionError('SIGTERM ignored')
    except KeyboardInterrupt:
        pass
    assert not app.parent.exists()
    print('PASS · 清理测试登记、偏好、挂载和中断交付，保留并行测试与已有输出')


if __name__ == '__main__':
    main()
