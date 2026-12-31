"""Windows ACL sandbox shim for CPython 3.13+ directory modes.

CPython 3.13 maps os.mkdir(path, 0o700) on Windows to a protected, owner-only
DACL. A directory created that way no longer inherits the capability-SID ACE
from the sandbox-granted parent, so the confined process cannot write inside
its own freshly created private directory (tempfile.mkdtemp, pytest tmp_path).

When the Windows ACL runner launched this interpreter it sets
DSH_WINDOWS_ACL_SANDBOX=1 and prepends this directory to PYTHONPATH. The shim
maps only the exact 0o700 mode to 0o777 so the directory takes the ordinary
inherited ACL of its granted parent; the ACL boundary itself is unchanged.
On every other interpreter the shim is inert and only chains the
sitecustomize it shadows.
"""

import importlib.machinery
import importlib.util
import os
import sys

_SHIM_DIR = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))


def _chain_existing_sitecustomize():
    """Execute the next sitecustomize.py on sys.path, skipping this shim."""
    for entry in list(sys.path):
        if not entry:
            continue
        try:
            candidate_dir = os.path.normcase(os.path.realpath(entry))
        except OSError:
            continue
        if candidate_dir == _SHIM_DIR:
            continue
        spec = importlib.machinery.PathFinder.find_spec("sitecustomize", [entry])
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return


def _install_mkdir_mode_shim():
    """Map os.mkdir(0o700) to 0o777 for this confined interpreter only."""
    original_mkdir = os.mkdir

    def mkdir(path, mode=0o777, **kwargs):
        if mode == 0o700:
            mode = 0o777
        return original_mkdir(path, mode, **kwargs)

    os.mkdir = mkdir


_chain_existing_sitecustomize()
if sys.platform == "win32" and os.environ.get("DSH_WINDOWS_ACL_SANDBOX") == "1":
    _install_mkdir_mode_shim()
