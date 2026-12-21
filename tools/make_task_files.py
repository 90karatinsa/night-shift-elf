#!/usr/bin/env python3 -I
"""Generate tasks/manifest.json, tasks/spec_real.json and tasks/specs/<short>.json from the hidden dirs + trees.
Run after tools/build_trees.py. Pure file processing; nothing from the downloaded sources is executed."""
import ast, json, os, sys, tarfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_trees as bt
ROOT = bt.ROOT; T = bt.T
ORDER = [('d9f1866', 1), ('1c06c46', 2), ('f86c58e', 3), ('5e36960', 4), ('d62496f', 5), ('d33bedc', 6), ('werkzeug-25577', 7)]
rows = {r['instance_id']: r for r in json.load(open(os.path.join(T, 'source', 'pro_v2.json')))}
sums = dict(l.split()[::-1] for l in open(os.path.join(T, 'trees', 'SHA256SUMS')) if l.strip())

def plist(v):
    if isinstance(v, list): return v
    for f in (json.loads, ast.literal_eval):
        try: return f(v)
        except Exception: pass
    return []

def patch_stats(text):
    files = [l[len('diff --git a/'):].split(' b/')[0] for l in text.splitlines() if l.startswith('diff --git ')]
    add = sum(1 for l in text.splitlines() if l.startswith('+') and not l.startswith('+++'))
    dele = sum(1 for l in text.splitlines() if l.startswith('-') and not l.startswith('---'))
    return {'bytes': len(text.encode()), 'files': len(files), 'added_lines': add, 'removed_lines': dele, 'paths': files}

manifest = {'generated_for': 'Night Shift Elf, real task set', 'image': 'ns-ansible:v0f01c-3', 'python': '3.11 (python:3.11-slim)',
            'tasks': {}}
spec_all = {'baseline': None, 'baseline_ref': None, 'image': 'ns-ansible:v0f01c-3', 'test_runner': 'pytest',
            'timeout_seconds': 900, 'cpus': '2', 'memory': '4g', 'pids_limit': 1024, 'issues': {}}
os.makedirs(os.path.join(T, 'specs'), exist_ok=True)
un = os.path.join(T, 'trees', 'unpacked')
for short, num in ORDER:
    h = os.path.join(T, 'hidden', short)
    cfg = json.load(open(os.path.join(h, 'config.json')))
    f2p, p2p = plist(cfg['fail_to_pass']), plist(cfg['pass_to_pass'])
    gold = open(os.path.join(h, 'gold.patch')).read()
    tdir = os.path.join(un, short)
    if os.path.isdir(tdir): shutil.rmtree(tdir)
    os.makedirs(tdir)
    with tarfile.open(os.path.join(T, 'trees', short + '.tar')) as tf:
        tf.extractall(tdir, filter='data')
    files, loc, nb = bt.stats(tdir)
    if short.startswith('werkzeug'):
        m = {'instance_id': None, 'source': 'pallets/werkzeug', 'base_commit': 'cf275f42ac' , 'fix_commit': '517cac5a80',
             'categories': ['security', 'cve-2023-25577', 'input_validation', 'denial_of_service'], 'hard': False,
             'license': 'BSD-3-Clause (werkzeug); own runner/parser, no SWE-bench Pro task exists',
             'test_files': cfg['selected_test_files_to_run']}
    else:
        r = [v for k, v in rows.items() if k.startswith('instance_ansible__ansible-' + short)][0]
        m = {'instance_id': r['instance_id'], 'source': 'ansible/ansible via SWE-bench Pro V2', 'base_commit': r['base_commit'],
             'categories': {'issue_specificity': json.loads(r['issue_specificity']), 'issue_categories': json.loads(r['issue_categories'])},
             'hard': r.get('hard') in (True, 'True'), 'license': 'GPL-3.0-or-later (ansible); SWE-bench_Pro-os scripts MIT',
             'test_files': plist(r['selected_test_files_to_run'])}
    m.update(short_id=short, issue_number=num, tree=short + '.tar', tree_sha256=sums[short + '.tar'], tree_bytes=os.path.getsize(os.path.join(T, 'trees', short + '.tar')),
             tree_files=files, tree_python_loc_physical=loc, tree_python_loc_nonblank=nb, f2p_count=len(f2p), p2p_count=len(p2p),
             gold_patch=patch_stats(gold), test_patch=patch_stats(open(os.path.join(h, 'test_patch.patch')).read()))
    manifest['tasks'][short] = m
    # test ids that embed the checkout path (test_manager.py parametrises on /app/test/units/config/test.cfg) must name the
    # auditor's mount point instead (/work/repo); the official config.json keeps /app for tools/grade.py
    f2p_s = [x.replace('/app/', '/work/repo/') for x in f2p]; p2p_s = [x.replace('/app/', '/work/repo/') for x in p2p]
    tp = os.path.join(h, 'test_patch.patch')
    issue = {'fail_to_pass': f2p, 'pass_to_pass': p2p, 'test_patch': os.path.relpath(tp, T), 'allow_test_changes': False}
    issue_s = dict(issue, fail_to_pass=f2p_s, pass_to_pass=p2p_s, test_patch=os.path.relpath(tp, os.path.join(T, 'specs')))
    spec = dict(spec_all, baseline=os.path.relpath(tdir, os.path.join(T, 'specs')), issues={str(num): issue_s})
    json.dump(spec, open(os.path.join(T, 'specs', short + '.json'), 'w'), indent=1)
    spec_all['issues'][str(num)] = dict(issue, fail_to_pass=f2p_s, pass_to_pass=p2p_s)
    if num == 1: spec_all['baseline'] = os.path.relpath(tdir, T)
json.dump(spec_all, open(os.path.join(T, 'spec_real.json'), 'w'), indent=1)
json.dump(manifest, open(os.path.join(T, 'manifest.json'), 'w'), indent=1)
print('ok', {k: (v['tree_files'], v['tree_python_loc_nonblank'], v['f2p_count'], v['p2p_count']) for k, v in manifest['tasks'].items()})
