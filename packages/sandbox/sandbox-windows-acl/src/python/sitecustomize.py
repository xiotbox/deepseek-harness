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
_CHAIN_GUARD_ATTR = "_dsh_windows_acl_sitecustomize_chaining"
_MISSING = object()


def _chain_existing_sitecustomize():
    """Execute the next sitecustomize.py on sys.path, skipping this shim.

    A process-local guard stops two different installation copies of this shim
    from chaining into each other forever. While the host module runs it is
    temporarily registered as sys.modules["sitecustomize"] (some stdlib
    helpers, e.g. dataclasses/typing, look the module up by that name); the
    previous entry is restored afterwards. Empty sys.path entries (cwd) are
    resolved like Python's own import system does.
    """
    if getattr(sys, _CHAIN_GUARD_ATTR, False):
        return
    previous_guard = getattr(sys, _CHAIN_GUARD_ATTR, _MISSING)
    setattr(sys, _CHAIN_GUARD_ATTR, True)
    try:
        for entry in list(sys.path):
            try:
                candidate_dir = os.path.normcase(os.path.realpath(entry if entry else os.getcwd()))
            except OSError:
                continue
            if candidate_dir == _SHIM_DIR:
                continue
            spec = importlib.machinery.PathFinder.find_spec("sitecustomize", [entry])
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            previous = sys.modules.get("sitecustomize")
            sys.modules["sitecustomize"] = module
            try:
                spec.loader.exec_module(module)
            finally:
                if previous is None:
                    sys.modules.pop("sitecustomize", None)
                else:
                    sys.modules["sitecustomize"] = previous
            return
    finally:
        if previous_guard is _MISSING:
            try:
                delattr(sys, _CHAIN_GUARD_ATTR)
            except AttributeError:
                pass
        else:
            setattr(sys, _CHAIN_GUARD_ATTR, previous_guard)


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
