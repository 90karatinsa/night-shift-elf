#!/usr/bin/env python3
"""Writes and checks /etc/profile.d/ns-env.sh at image build time (Dockerfile target ns-ansible-v0f01c-3).

Why: OpenShell 0.1.12 drops the image's ENV in `sandbox exec` and SSH sessions, but both start a login shell, which reads
/etc/profile and so /etc/profile.d/*.sh. The grading container (`docker run`) gets the ENV directly.

One source: the values are taken from this RUN step's environment, i.e. from the Dockerfile's ENV instruction, so the
file cannot drift from it. Mirrored names: every variable the Dockerfile adds with ENV (this environment minus the
names the base image python:3.11-slim already has, listed by the ns-base-env stage) plus LANG, which the base image
sets and the grading container therefore has. PATH, GPG_KEY, PYTHON_VERSION and PYTHON_SHA256 are not mirrored.
A variable that is already set when the file is read keeps its value (as `docker run -e` wins over ENV).

Check: login shells (bash and sh, uid 1000, HOME=/sandbox, cwd /sandbox) started with an EMPTY environment must give
every mirrored value byte for byte, and preset values must survive. Any difference exits 1 and fails the build.

Usage (root, in the build): python3 -I -B ns_env_gen.py <base-env-names.json> /etc/profile.d/ns-env.sh
(-B: -I ignores PYTHONDONTWRITEBYTECODE, and stdlib .pyc files would otherwise land in the layer.)
"""
import json
import os
import re
import shlex
import subprocess
import sys

ALSO = ('LANG',)          # base-image variable that the grading container has and OpenShell drops
NEVER = {'PATH', 'HOME', 'HOSTNAME', 'PWD', 'OLDPWD', 'SHLVL', '_', 'TERM', 'USER', 'LOGNAME', 'SHELL'}
NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
SHELLS = ('/bin/bash', '/bin/sh')
UID = GID = 1000
PRESET = 'ns-env-preset-value'


def fail(msg):
    print('ns_env_gen: FAIL: ' + msg, file=sys.stderr)
    sys.exit(1)


def mirrored_names(base_names, environ):
    names = sorted({n for n in environ if n not in base_names} | {n for n in ALSO if n in environ})
    if not names:
        fail('nothing to mirror: the build environment has no variable beyond the base image')
    for n in names:
        if n in NEVER or not NAME_RE.match(n):
            fail('refusing to mirror %r (runtime or invalid name)' % n)
        if '\n' in environ[n] or '\0' in environ[n]:
            fail('value of %s has a newline or NUL' % n)
    return names


def render(names, environ):
    lines = ['# /etc/profile.d/ns-env.sh: generated at image build time by ns_env_gen.py from the image ENV. Do not edit.',
             '# OpenShell sessions (sandbox exec, SSH) do not get the image ENV; their login shell reads this file.',
             '# A variable that is already set keeps its value.']
    for n in names:
        lines.append('if [ -z "${%s+set}" ]; then %s=%s; fi; export %s' % (n, n, shlex.quote(environ[n]), n))
    return '\n'.join(lines) + '\n'


def login_env(shell, env):
    r = subprocess.run([shell, '-l', '-c', 'exec /usr/bin/env -0'], env=env, cwd='/sandbox', user=UID, group=GID,
                       extra_groups=[], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    if r.returncode != 0 or r.stderr:
        fail('%s -l exited %d, stderr %r' % (shell, r.returncode, r.stderr[:500]))
    return dict(item.split('=', 1) for item in r.stdout.decode().split('\0') if item)


def check(names, environ):
    for shell in SHELLS:
        got = login_env(shell, {'HOME': '/sandbox'})
        for n in names:
            if got.get(n) != environ[n]:
                fail('%s -l from an empty environment: %s=%r, image ENV has %r' % (shell, n, got.get(n), environ[n]))
        preset = dict({n: PRESET for n in names}, HOME='/sandbox')
        got = login_env(shell, preset)
        for n in names:
            if got.get(n) != PRESET:
                fail('%s -l overwrote a preset %s (got %r)' % (shell, n, got.get(n)))


def main():
    if len(sys.argv) != 3:
        fail('usage: ns_env_gen.py <base-env-names.json> <output>')
    with open(sys.argv[1]) as f:
        base_names = set(json.load(f))
    environ = dict(os.environ)
    names = mirrored_names(base_names, environ)
    out = sys.argv[2]
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = out + '.tmp'
    with open(tmp, 'w') as f:
        f.write(render(names, environ))
    os.chmod(tmp, 0o644)
    os.replace(tmp, out)
    check(names, environ)
    print('ns_env_gen: OK %s mirrors %s; %s login shells, uid %d, empty environment: values equal, presets kept'
          % (out, ' '.join(names), ' and '.join(SHELLS), UID))


if __name__ == '__main__':
    main()
