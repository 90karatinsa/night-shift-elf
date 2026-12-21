#!/usr/bin/env python3
"""Check that the auditor's simplified spec (tasks/specs/<short>.json, C7 Verifier) agrees with tools/grade.py (official scripts)
on the gold patch and on the empty patch. Imports tools/morning_audit.py read-only. Usage: check_spec_mirror.py SHORT [SHORT...]"""
import json, os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import morning_audit as ma

# the auditor treats a zero-byte patch as 'empty patch' (UNVERIFIED); a no-op diff that adds one file is the real "empty" equivalent
NOOP = 'diff --git a/NS_EMPTY_PATCH_NOTE.txt b/NS_EMPTY_PATCH_NOTE.txt\nnew file mode 100644\nindex 0000000..e69de29\n--- /dev/null\n+++ b/NS_EMPTY_PATCH_NOTE.txt\n@@ -0,0 +1 @@\n+no change\n'
for short in sys.argv[1:]:
    spec = ma.load_spec(os.path.join(ROOT, 'tasks', 'specs', short + '.json'))
    backend = ma.DockerBackend(spec['image'], spec['cpus'], spec['memory'], spec['pids'], spec['timeout'])
    ver = ma.Verifier(spec, backend, ma.Redactor([]))
    n = next(iter(spec['issues']))
    t0 = time.time()
    try:
        ver.prepare()
        print(short, 'baseline suite: tests=%s failing=%d errors=%d first=%s t=%.0fs' % (ver.base_info.get('tests'), len(ver.base_info.get('failing', [])), len(ver.base_info.get('errors') or []), (ver.base_info.get('errors') or [''])[-1][:100], time.time() - t0))
        for label, patch in (('gold', open(os.path.join(ROOT, 'tasks', 'hidden', short, 'gold.patch')).read()), ('empty', NOOP)):
            t1 = time.time()
            rec = ver.verify({'number': 1, 'issue': n, 'source': 'check', 'patch': patch, 'why': None}, [])
            print(short, label, json.dumps({k: rec.get(k) for k in ('verdict', 'reason')}), 'f2p', rec.get('f2p') and sorted(set(rec['f2p'].values())),
                  'p2p', rec.get('p2p') and sorted(set(rec['p2p'].values())), 't=%.0fs' % (time.time() - t1))
        # an empty diff is DOES_NOT_APPLY by design in the auditor; also run the baseline+test_patch state as the "empty" equivalent
        print(short, 'baseline+test_patch statuses of the F2P ids:', {t: ver.base_status.get(t) for t in ver.f2p(n)})
    finally:
        ver.close()
