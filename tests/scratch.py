"""Clean a standalone check's scratch files even when it exits on an assertion."""
import os
import subprocess
import sys
from app_fixture import temporary_workspace

if __name__ == '__main__':
    with temporary_workspace(None, 'lanvia-check-') as tmp:
        result = subprocess.run(sys.argv[1:], env=dict(os.environ, TMPDIR=str(tmp)))
    sys.exit(result.returncode)
