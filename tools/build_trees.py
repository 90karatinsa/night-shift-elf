#!/usr/bin/env python3 -I
"""Build the per-task starting trees (tar, deterministic) and the hidden grader directories.

Inputs (untrusted data, only read as files): tasks/dl/src/x-<short>/ (unpacked GitHub archives at the base commit)
and tasks/dl/official/<prefix>/ (official SWE-bench_Pro-os files).
Outputs: tasks/trees/<short>.tar, tasks/trees/SHA256SUMS, tasks/hidden/<short>/*.
"""
import hashlib, json, os, shutil, sys, tarfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(ROOT, 'tasks')
SRC = os.path.join(T, 'dl', 'src'); OFF = os.path.join(T, 'dl', 'official')
MTIME = 1700000000

def build_tar(srcdir, out):
    names = []
    for dp, dns, fns in os.walk(srcdir):
        dns.sort()
        for n in dns + fns:
            names.append(os.path.relpath(os.path.join(dp, n), srcdir))
    names.sort()
    with tarfile.open(out, 'w', format=tarfile.GNU_FORMAT) as tf:
        for rel in names:
            full = os.path.join(srcdir, rel)
            ti = tf.gettarinfo(full, arcname=rel)
            ti.uid = ti.gid = 1000; ti.uname = ti.gname = ''; ti.mtime = MTIME
            ti.mode &= 0o755 if ti.isdir() or ti.mode & 0o111 else 0o644
            if ti.isreg():
                with open(full, 'rb') as f: tf.addfile(ti, f)
            else:
                tf.addfile(ti)
    h = hashlib.sha256(open(out, 'rb').read()).hexdigest()
    return h

def stats(srcdir):
    files = loc = nb = 0
    for dp, dns, fns in os.walk(srcdir):
        for n in fns:
            files += 1
            if n.endswith('.py') and not os.path.islink(os.path.join(dp, n)):
                with open(os.path.join(dp, n), 'rb') as f:
                    for line in f:
                        loc += 1
                        if line.strip(): nb += 1
    return files, loc, nb

if __name__ == '__main__':
    shorts = sys.argv[1:]
    sums = {}
    sp = os.path.join(T, 'trees', 'SHA256SUMS')
    if os.path.exists(sp):
        for l in open(sp):
            h, n = l.split(); sums[n] = h
    for s in shorts:
        out = os.path.join(T, 'trees', s + '.tar')
        h = build_tar(os.path.join(SRC, 'x-' + s), out)
        sums[s + '.tar'] = h
        print(s, h, os.path.getsize(out), stats(os.path.join(SRC, 'x-' + s)))
    with open(sp, 'w') as f:
        for n in sorted(sums): f.write('%s  %s\n' % (sums[n], n))
