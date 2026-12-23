"""Short-lived macOS bundles used by local tests and packaging only."""
from contextlib import contextmanager
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import sys
import tempfile

LSREGISTER = Path('/System/Library/Frameworks/CoreServices.framework/Frameworks/'
                  'LaunchServices.framework/Support/lsregister')


@contextmanager
def interruptible():
    # Let TemporaryDirectory and finally run on shell termination as on Ctrl-C.
    handlers = {s: signal.signal(s, signal.default_int_handler) for s in (signal.SIGTERM, signal.SIGHUP)}
    try:
        yield
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def unregister_removed(app):
    # Only pass the literal, now absent path. Never resolve an app symlink,
    # unregister a bundle ID, enumerate system registrations or reset an index.
    if app.name != 'Lanvia.app' or not app.is_absolute() or os.path.lexists(app):
        raise ValueError('Expected a removed temporary application', app)
    try:
        # An app that was never registered also returns a non-zero status.
        subprocess.run([LSREGISTER, '-u', app], timeout=10, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as error:
        print('无法清理临时应用登记', app, error, file=sys.stderr)


@contextmanager
def temporary_workspace(parent, prefix, *locations):
    """Keep the exact paths even if the test moves/deletes the bundles first."""
    with interruptible():
        work = tempfile.TemporaryDirectory(dir=parent, prefix=prefix, suffix='.noindex')
        root = Path(work.name).resolve()
        try:
            with work:
                yield root
        finally:
            for relative in locations:
                path = root / relative
                if not path.is_relative_to(root) or '..' in path.parts:
                    raise ValueError('Unexpected fixture path')
                unregister_removed(path)


@contextmanager
def new_output(target):
    """Only expose a complete delivery. Never replace a pre-existing target."""
    if os.path.lexists(target):
        raise FileExistsError(target)
    with temporary_workspace(target.parent, '.lanvia-package-') as stage:
        yield stage
        target.mkdir(mode=0o700)
        stage.rename(target)


@contextmanager
def mounted_image(image, *, writable=False):
    """Only detach our own private mount point. Never recursively delete a mount."""
    with interruptible():
        mount = Path(tempfile.mkdtemp(prefix='lanvia-image-', suffix='.noindex')).resolve()
        try:
            flags = [] if writable else ['-readonly']
            result = subprocess.check_output(['/usr/bin/hdiutil', 'attach', '-plist', *flags,
                                              '-nobrowse', '-noautoopen', '-mountpoint', mount, image])
            entities = plistlib.loads(result)['system-entities']
            if not any('mount-point' in entry and Path(entry['mount-point']).resolve() == mount
                       for entry in entities):
                raise RuntimeError('未挂载到本次创建的目录')
            yield mount
        finally:
            if mount.is_mount():
                subprocess.run(['/usr/bin/hdiutil', 'detach', '-quiet', mount], check=True)
            if mount.exists():
                mount.rmdir()
            unregister_removed(mount / 'Lanvia.app')
