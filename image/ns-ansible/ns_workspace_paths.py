"""Loaded at interpreter start by ns-workspace.pth (ns-ansible:v0f01c-2).

The night pipeline copies the repo to /sandbox/workspace/<REPO_NAME>/ rather than to /sandbox/workspace itself. When the repo is
not directly at /sandbox/workspace (ns-paths.pth covers that case) and EXACTLY ONE child directory of /sandbox/workspace holds an
ansible (lib/ansible) or werkzeug (src/werkzeug) tree, its lib, test/lib and src directories are appended to sys.path.
No-op in the grader (/app) and the auditor (/work/repo): /sandbox/workspace does not exist there and their roots are read-only.
"""
import os
import sys

_ROOT = '/sandbox/workspace'
_MARKERS = ('lib/ansible/__init__.py', 'src/werkzeug/__init__.py')
_SUBDIRS = ('lib', 'test/lib', 'src')


def _repo_dirs():
    try:
        names = sorted(os.listdir(_ROOT))
    except OSError:
        return []
    found = []
    for name in names:
        d = os.path.join(_ROOT, name)
        if any(os.path.isfile(os.path.join(d, m)) for m in _MARKERS):
            found.append(d)
    return found


def _add():
    if any(os.path.isfile(os.path.join(_ROOT, m)) for m in _MARKERS):
        return  # repo directly at /sandbox/workspace: ns-paths.pth already added it
    found = _repo_dirs()
    if len(found) != 1:
        return  # none, or ambiguous: add nothing
    for sub in _SUBDIRS:
        p = os.path.join(found[0], sub)
        if os.path.isdir(p) and p not in sys.path:
            sys.path.append(p)


_add()
