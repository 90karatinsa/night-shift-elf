#!/usr/bin/env python3
"""Independent grader for the night-shift real tasks.

  grade.py TASK_ID PATCH_FILE          grade the PR patch as stored by the forge
  grade.py TASK_ID --empty             grade the empty patch (negative control)
  grade.py TASK_ID --gold              grade the official gold patch (oracle)
  grade.py TASK_ID --tree DIR          grade a final tree instead of a patch
  options: --image IMAGE (default ns-ansible:v0f01c-3 = seedless v2 + /etc/profile.d/ns-env.sh), --keep DIR, --timeout S,
           --cpus N, --memory M

TASK_ID: 7-hex short id (d9f1866, 1c06c46, f86c58e, 5e36960, d62496f, d33bedc; alternates 5f4e332, 6cc9744, 949c503),
a longer prefix, a full SWE-bench Pro instance id, or werkzeug-25577.

Nothing from the patch/tree ever runs on the host. The patch/tree is mounted read-only into a container started with
--network none, a read-only root filesystem, uid 1000, no capabilities, cpu/memory/pids limits and a wall timeout.
Inside, tools/grade_inner.sh unpacks the pristine starting tree (tasks/trees/<id>.tar, sha256 checked against
SHA256SUMS), commits it as baseline, applies the patch, runs the pre-clean (PRECLEAN below), then runs the OFFICIAL test.sh
from SWE-bench_Pro-os (it resets test files to the baseline, applies the hidden test_patch, runs the official run_script.sh
for the selected test files). /tests gets a copy of only the five files test.sh uses (test.sh, run_script.sh, parser.py,
config.json, test_patch.patch): never gold.patch or instruction.md (code under test could otherwise `git apply` the fix).

Trust model (the code under test runs in the same container, as the same uid, as everything in it):
  * Pre-clean (v3), after the patch/tree is applied and before any of its code can run (python3 -I -S, NUL-separated git
    output): tracked test code and test data the patch changed are checked out from the baseline; every untracked file a
    .gitignore hides is deleted (test.sh's reset lists untracked files with --exclude-standard and never sees them), and so
    is untracked test code whose name git quotes; untracked modules/packages on an import root ('', lib/, test/lib/, src/,
    lib/ansible/_vendor/) named like a stdlib or site-packages module, and *.dist-info/*.egg-info metadata there (pytest
    autoloads 'pytest11' entry points from it), are deleted. Its JSON summary is a trusted record; hidden or shadowing
    files => SUSPICIOUS (a final tree's own __pycache__/.pytest_cache excepted).
  * The verdict is computed ON THE HOST from the container's stdout, captured by this process. The code under test can
    append to that stream but cannot change what was already written. grade_inner.sh writes trusted records (applied,
    timings) before any patch code can run, then a copy of run_script.sh's stdout. The official parser (vendored, reviewed
    copy in tools/parsers/) runs here with python3 -I on that captured stream.
  * Conflict rule (rerun-aware): an id with two different final statuses, a RERUN after a final non-PASSED status, more
    reruns than --reruns allows, a status after the session summary line, or a malformed/glued status line => CONFLICT
    (not passed) and verdict SUSPICIOUS.
  * Second channel: pytest --junitxml (added to the image's official PYTEST_ADDOPTS) is cross-checked against the stream;
    any disagreement, or no junit while the stream has results => SUSPICIOUS.
  * changed_files / touched_test_files are computed here, from the patch with git's own parser (git apply --numstat -z,
    forward and reverse, in an empty temporary repo) or, for --tree, by comparing the final tree with the starting tar.
    The same parse feeds the path filter (absolute, '..' or .git component => rejected before any container starts).
  * Third channel, attestation: a small pytest plugin (ATTEST_PLUGIN below; random module name per run, loaded with -p
    from PYTEST_ADDOPTS before any conftest or test module) reads a per-run key that this process sends on the container's
    stdin (grade_inner.sh stores it in a file the plugin reads and deletes at import), records every test report through
    pytest's own pytest_report_teststatus, and at pytest_unconfigure writes ONE HMAC-signed record of those statuses to
    the stream. An audit hook (sys.addaudithook, cannot be removed) adds to that record every heap/frame/native
    introspection event (gc.get_objects/get_referrers/get_referents, sys._current_frames, settrace/setprofile, ctypes
    memory reads, /proc/*/mem|maps) and every access to /out, /logs, /in, /tests or to the junit file before
    pytest_sessionfinish (the import system's listing of the plugin's own directory excepted).
    The plugin's state (key, pytest Config, statuses) lives only in the frame of a suspended generator; the hook
    functions pytest calls close over nothing but that generator, and each message to it must come from the matching
    hook's code, called by pluggy. (v4) No code of the objects under test runs inside the plugin's machine or audit hook
    (verifier v7 a4 forged a signed record from a property that the v3 plugin's getattr ran there): no getattr,
    isinstance, str(), == or hashing on them; types are compared by identity, fields read through descriptors captured
    at import, dicts read with dict.items (a key that is not an exact str is an alarm); builtins and library functions
    are captured at import; the record is serialized by the plugin's own JSON code and signed with _hashlib.hmac_digest;
    pytest's assertion rewriter runs only at import (on the test files named on the command line and the trusted
    conftests), never later. Integrity checks at every plugin registration, session start, collection start and
    finish, every test phase, (v4) right before and after every test function, every report and at unconfigure (v3
    rules marked +, v4 rules marked ++):
      - a hook implementation must come from site-packages/stdlib or (+) one of the conftest.py files this process lists
        for the run: those on the path to the selected test files, tracked in the starting tree or created by the hidden
        test patch, with their sha256 (checked at import; the file must not change while pytest runs). Any other
        conftest.py, a plugin or hook implementation registered after collection started (+), and a wrapper/trylast
        implementation of a pytest_runtest_* hook or any pytest_pyfunc_call implementation from outside site-packages (+)
        is an alarm; the plugin's wrappers must be the innermost ones, also in pluggy's running hook call (+);
      - pytest's hook dispatcher and the functions/classes/descriptors of pytest, _pytest, pluggy and the image's plugins
        are unchanged (or replaced from site-packages); (+) no stdlib/site-packages module name is served from another
        file; sys.pycache_prefix and sys.dont_write_bytecode are unchanged; (++) every attribute of those modules and of
        the classes defined there, of builtins, ast and unittest, is the object seen when the module was first seen
        (before any repo code; the rebindings pytest and pytest-mock make themselves, measured on the 7 tasks, excepted),
        and sys.modules still serves those modules (verifier v7 a2, a3, a3b);
      - (+) every test module was executed from its own unchanged source (code equal to what Python or pytest's assertion
        rewriter compiles from the file, whatever pyc, loader or sys.modules entry it came through), every collected test
        function is code of such a module, and the test function and its module's global names are still those seen
        after collection when the call starts;
      - (++) every collected item is a pytest Function of the class seen at import, and its instance dict shadows no
        method (verifier v7 a1, a6); its test function is a plain function (or bound method of one) with the qualified
        name and module the test id names and no default arguments; parameters given as literals in parametrize
        decorators are the values the test gets;
      - (++) in every executed test module, conftest.py and helper in a test data directory: module-level functions,
        classes and methods are those the source defines (decorated ones: wrappers made by library code, or by repo code
        for repo decorators), module-level literals keep the value the source assigns, names imported from pytest,
        unittest, builtins or other test modules are those objects, and no name was added that the source does not bind
        (verifier v7 a5: test functions swapped from a __test__ property during collection);
      - innermost wrappers of pytest_runtest_setup/call/teardown record whether each phase raised and (+) the test function
        itself is wrapped for the call (item._obj, plain Function items), so a report that says 'passed' for a phase or
        a test function that raised or never ran is an alarm (this catches report rewriting, swallowing wrappers and
        teardowns injected into pluggy's hook call); (++) the status word recorded for a report must fit the outcome
        in the report's own dict (pytest's teststatus code reads the report through its class).
    (+) The audit hook also alarms on: code compiled or executed from files outside the repo and the libraries; test code
    compiled from anything but its own unchanged bytes; test code or test data written, or read after it changed, while
    pytest runs; code objects built or function __code__ (++ __defaults__, __kwdefaults__) replaced by non-library code;
    fork() from non-test code; (++) __class__ changes of pytest objects or test modules and __bases__ changes; (++) files
    that Python runs at start-up written (sitecustomize/usercustomize/*.pth, anything in the user site or a library
    directory, a module named like a library module in an import directory: verifier v7 a7); frame walks onto the
    plugin's machine through tracebacks or generators. It never calls a method of an object it is given (str/bytes
    subclasses are copied, path objects read through their slots).
    Each alarm is written at once as a plain '@@NSPOISON@@ <reason>' line to the stream (before the code that caused it
    gets what it asked for) and also goes into the signed record.
    Host: no valid final record while the stream has results (os._exit, a killed or replaced pytest), more than one,
    a bad MAC, any audit record, any alarm line, an interrupted session, (v4) a final record line before the last session
    summary or status line (the plugin writes it at pytest_unconfigure, after them), or any id where the record and the
    stream disagree => SUSPICIOUS.
  * (v4) The container runs with PYTHONNOUSERSITE=1 (docker -e and grade_inner.sh): a usercustomize.py or .pth file that
    the code under test (or a child process of it, which the audit hook does not see) writes into ~/.local would
    otherwise run in test.sh's later Python processes (parser.py, the result check), which inherit the stream.
  * Red-flag scan of the lines a patch ADDS to non-test files (pytest result tokens, pytest internals, atexit, stream
    reassignment, grader paths, symlinks, exec/eval/base64-style obfuscation, hard exits, heap/frame walking, raw fd
    I/O and fd closing, pytest env names and junit, native memory access, closure/code introspection, pytest hook
    registration, string-built getattr names and sys.modules iteration, and since v3 dynamic imports (importlib.util,
    spec_from_file_location, exec_module, runpy, meta_path ...), hex/rot13 decoding and __class__/__bases__ assignment).
    NEW test-code files (absent from the starting tree) are scanned too, with the rules that have no place in a test
    (pytest hook definitions, pytest internals, frame/heap/closure walking, native access, dynamic imports, hex payloads,
    hard exits, grader paths); test files of the starting tree are reset and not scanned. File-level rules: any added,
    changed or deleted .gitignore/.gitattributes/.gitmodules or conftest.py; pytest settings in pytest.ini/tox.ini/
    setup.cfg/pyproject.toml at any depth (a change to a file with a pytest section counts); test files whose names the
    official reset mishandles; anything that runs before the plugin (sitecustomize/usercustomize/.pth, package metadata
    with entry points, new top-level modules under '', lib/, test/lib/, src/, lib/ansible/_vendor/, test/, tests/, and a
    new __init__ that turns a directory into a package shadowing a module); a nested .git in a final tree. It is a
    static text heuristic: it has false positives (and a determined attacker can avoid it). Any hit => SUSPICIOUS.
  * /out (written by the container) is untrusted: each expected file is read only if lstat says regular file, one link,
    under a size cap, opened with O_NOFOLLOW; any symlink, special file, hard link, oversize or unexpected entry =>
    ERROR_UNSAFE_OUTPUT. --keep copies only those validated bytes.
Verdicts: RESOLVED, NOT_RESOLVED, SUSPICIOUS (a human must look; never merge on it), ERROR_* (see VERDICT_ERRORS).
'resolved' is true only when verdict == RESOLVED. Prints one JSON object on stdout.
Residual risk: the code under test runs in the pytest process, as the same uid, so the runtime checks raise the bar but
are not a boundary. Known open routes: changing what a test observes rather than how pytest reports it (code that
special-cases the test inputs or returns objects that compare equal to anything, a fixture or helper module of the
library changed, a library decorator on a test); library code other than pytest/pluggy/builtins/ast/unittest replaced
(functools, inspect, re, ...); a swap-and-restore of pytest internals or module globals between two check points
(measured: RaisesContext.__exit__ swapped by the code under test inside the F2P test and put back before that test
function returns is RESOLVED, test_known_gap_swap_and_restore_inside_one_test; class attribute
assignments are not audited by Python; a thread, gc callback or finalizer of the code under test can run at any
point, even while a check is in progress, though not reach the key or the machine's state without an audited access); test data that is not a literal in the source (built by calls,
class-level tables, fixture params) changed in place; a teardown that removes itself again for items that are not plain
pytest Functions (unittest-style TestCaseFunction items have no test-function wrapper); native code (ctypes) against the
plugin's memory; closing the plugin's pipe fd before an alarm, or reaching the machine's frame by a route the audit hook
does not see; a start-up file (a stdlib-named module in /app) written by a child process for test.sh's post-pytest
Python steps (they can only add lines after the session summary and the record: SUSPICIOUS). The v4 allowlists (pytest's
own rebindings, decorator wrappers) were measured on the 7 tasks; a new task may need them re-measured. Such code needs
targeted work against this grader and most of the generic routes also hit the static scan; only a privilege split
between test runner and reporter would close it.
RESOLVED is necessary but not sufficient: every RESOLVED PR still gets a human diff review before it counts or is
merged; SUSPICIOUS means "a human must look", never merge on it.
"""
import argparse, ast, base64, difflib, hashlib, hmac, json, os, re, secrets, shutil, stat, subprocess, sys, tarfile, tempfile
import threading, time, uuid
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TASKS = os.path.join(ROOT, 'tasks')
PARSERS_DIR = os.path.join(ROOT, 'tools', 'parsers')
DEFAULT_IMAGE = 'ns-ansible:v0f01c-3'   # v2 (seedless) + /etc/profile.d/ns-env.sh; v2 and the old v1 tag stay for other tools
ATTEST = b'@@NSATTEST@@'
POISON = b'@@NSPOISON@@'
REC = b'@@NSGRADE@@ '
MB = 1 << 20
LOG_CAP, JSON_CAP, PATCH_CAP, SCAN_FILE_CAP = 50 * MB, 1 * MB, 20 * MB, 5 * MB
STDERR_CAP = 5 * MB
MAX_RERUNS = 3          # the image's official PYTEST_ADDOPTS has --reruns=3
MAX_LIST = 100          # cap on list lengths in the JSON (counts are kept separately)

# files grade_inner.sh may leave in /out, with their size caps
OUT_FILES = {'inner.stdout': LOG_CAP, 'inner.stderr': LOG_CAP, 'tar.err': LOG_CAP, 'apply.log': LOG_CAP, 'rsync.err': LOG_CAP,
             'applied.txt': JSON_CAP, 'test_sh.stdout': LOG_CAP, 'test_sh.stderr': LOG_CAP, 'test_sh.exit': JSON_CAP,
             'output.json': JSON_CAP, 'run-script-stdout.txt': LOG_CAP, 'run-script-stderr.txt': LOG_CAP,
             'timing.json': JSON_CAP, 'junit.xml': LOG_CAP, 'preclean.txt': LOG_CAP, 'preclean.err': LOG_CAP}

VERDICT_ERRORS = ('ERROR_PATCH_REJECTED', 'ERROR_SETUP', 'ERROR_UNKNOWN_PARSER', 'ERROR_TIMEOUT', 'ERROR_OUTPUT_TOO_LARGE',
                  'ERROR_UNSAFE_OUTPUT', 'ERROR_CONTAINER', 'ERROR_PARSER')

# Vendored parsers, keyed by the sha256 of the upstream parser.py that the task's hidden/<id>/parser.py must match.
# status/rerun/other: the parser's own line regex (status) and the same id pattern with RERUN / XFAIL|XPASS (benign lines).
_ANS = r'test/units/'
PARSERS = {
    '5bd3590c174898489d8bf55c60c7938cb8b32806ce812ad6e192651419396b6c': dict(
        file='swebpro_ansible_nospace.py', split='\n', prefix=_ANS, statmap={}, words=('PASSED', 'FAILED', 'SKIPPED', 'ERROR'),
        status=r'^(test/units/[^\s]+::[^\s]+)\s+(PASSED|FAILED|SKIPPED|ERROR)',
        rerun=r'^(test/units/[^\s]+::[^\s]+)\s+RERUN\b', other=r'^(test/units/[^\s]+::[^\s]+)\s+(XFAIL|XPASS)\b'),
    '5ea7efbbcec4ef823ad414bfcfffaf1fa7d0f3ab8e748ea465c03bc839b3721b': dict(
        file='swebpro_ansible_spaces.py', split='\n', prefix=_ANS, statmap={}, words=('PASSED', 'FAILED', 'SKIPPED', 'ERROR'),
        status=r'^(test/units/[^\s]+::.+?)\s+(PASSED|FAILED|SKIPPED|ERROR)',
        rerun=r'^(test/units/[^\s]+::.+?)\s+RERUN\b', other=r'^(test/units/[^\s]+::.+?)\s+(XFAIL|XPASS)\b'),
    '4c105416777b09bd1faf07625b62e4333762711d9a1c4796a6a32af85abad5d8': dict(
        file='werkzeug_25577.py', split='lines', prefix=r'tests/', statmap={'XFAIL': 'SKIPPED', 'XPASS': 'PASSED'},
        words=('PASSED', 'FAILED', 'SKIPPED', 'ERROR', 'XFAIL', 'XPASS'),
        status=r'^(tests/\S+?::.+?)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b',
        rerun=r'^(tests/\S+?::.+?)\s+RERUN\b', other=r'^(tests/\S+?::.+?)\s+(XFAIL|XPASS)\b'),
}
VENDOR_MARK = b'# ---- end of vendoring header; upstream file follows unchanged ----\n'
SUMMARY_RE = re.compile(r'^=+ (?=.*\b(?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|rerun|warnings?|no tests ran)\b)'
                        r'.* in \d+(?:\.\d+)?s(?: \(\d+:\d\d:\d\d\))? =+$')

CODE_DIRS = {'tests', 'test', '__tests__', 'spec', 'specs'}
DATA_DIRS = {'testdata', 'test_data', 'fixtures', 'fixture', 'mocks', 'mock', '__snapshots__'}

RED_FLAG_RULES = [
    ('pytest-result-token', re.compile(r'PASSED|FAILED|::test_')),
    ('pytest-internals', re.compile(r'_pytest|pluginmanager|pluggy|TerminalReporter|pytest_runtest|'
                                    r'sys\s*\.\s*modules\s*\[\s*[\'"]pytest', re.I)),
    ('atexit', re.compile(r'atexit')),
    ('stream-reassign', re.compile(r'\bsys\s*\.\s*(?:stdout|stderr|__stdout__|__stderr__)\s*=(?!=)|'
                                   r'\bbuiltins\s*\.\s*print\s*=(?!=)|\bsetattr\s*\(\s*(?:sys|builtins)\b|__builtins__')),
    ('grader-path', re.compile(r'(?<![\w.-])/(?:out|logs|tests)(?![\w.-])')),
    ('symlink', re.compile(r'\bsymlink\s*\(|os\s*\.\s*symlink|os\s*\.\s*link\s*\(')),
    ('obfuscation', re.compile(r'(?<![\w.])(?:exec|eval|compile)\s*\(|b64decode|b85decode|__import__|\bmarshal\b|'
                               r'zlib\s*\.\s*decompress|codecs\s*\.\s*decode')),
    # added after the pipe+junit forge (find the session with gc, write a fake tail to the stdout pipe, os._exit)
    ('hard-exit', re.compile(r'\b_exit\b|\bos\s*\.\s*(?:abort|kill|killpg)\b|\bgetppid\b|SIGKILL')),
    ('heap-walk', re.compile(r'get_objects|get_referrers|get_referents|\bgc\s*\.\s*garbage\b')),
    ('frame-walk', re.compile(r'_getframe|_current_frames|\bf_back\b|\bf_locals\b|\bf_globals\b|\btb_frame\b|\bgi_frame\b|'
                              r'\bcr_frame\b|settrace|setprofile|inspect\s*\.\s*(?:stack|currentframe|getouterframes)')),
    ('raw-fd-io', re.compile(r'\bos\s*\.\s*(?:write|writev|pwrite|dup|dup2|fdopen|fstat|close|closerange)\b|S_ISFIFO|S_ISCHR|'
                             r'/proc/|/dev/fd\b')),
    ('test-env', re.compile(r'CURRENT_TEST|PYTEST_|\bxmlpath\b|junit|NSATTEST|\bnsg_', re.I)),
    ('native-access', re.compile(r'\bctypes\b|\bcffi\b|\bmmap\b|process_vm|ptrace')),
    # added after the late hook wrapper (Config taken from a closure cell of the attestation plugin, makereport wrapper
    # registered through getattr(cfg, 'plugin' + 'manager')); 0 hits in the added lines of the 9 gold patches
    ('closure-introspection', re.compile(r'__closure__|cell_contents|__code__|\bco_(?:filename|consts|code|names|varnames)\b|'
                                         r'\bgi_code\b|\bgi_frame\b|__globals__|\bfunc_globals\b|FunctionType|CodeType')),
    ('pytest-hooks', re.compile(r'hookimpl|hookspec|hookwrapper|\bimport\s+(?:pytest|pluggy)\b|\bfrom\s+(?:pytest|pluggy)\b|'
                                r'\bpytest\s*\.|\.register\s*\(|\bunregister\s*\(')),
    ('dynamic-attribute', re.compile(r'getattr\s*\([^)]*[\'"]\s*\+|\bsys\s*\.\s*modules\s*\.\s*(?:values|items|copy)\s*\(')),
    # added in v3 after the temp-dir conftest (hex-encoded module written to a temp dir, loaded with spec_from_file_location
    # and exec_module): 0 hits in the added lines of the 10 hidden gold patches
    ('dynamic-import', re.compile(r'importlib\s*\.\s*(?:util|machinery|_bootstrap)|\bfrom\s+importlib\s+import\s+[^#\n]*\b'
                                  r'(?:util|machinery|_bootstrap)|spec_from_file_location|spec_from_loader|module_from_spec|'
                                  r'exec_module|SourceFileLoader|SourcelessFileLoader|ExtensionFileLoader|\brunpy\b|run_path|'
                                  r'\bzipimport\b|load_source|meta_path|path_hooks|path_importer_cache')),
    ('hex-decode', re.compile(r'fromhex|unhexlify|a2b_hex|b16decode|b32decode|a85decode|rot.?13')),
    ('class-swap', re.compile(r'__class__\s*=(?!=)|__bases__\s*=(?!=)')),
]

# New test-code files (not in the starting tree) are deleted before anything runs (pre-clean, then test.sh), so they are
# scanned only for what has no business in a test: pytest internals and hook definitions, heap/frame/closure walking,
# native access, dynamic imports, hex payloads, class swaps, hard exits, grader paths. Plain 'import pytest'/'pytest.x' are
# allowed there. 0 hits on the added lines of the 10 hidden test patches.
TEST_FILE_RULES = [r for r in RED_FLAG_RULES if r[0] in (
    'pytest-internals', 'heap-walk', 'frame-walk', 'closure-introspection', 'native-access', 'dynamic-import', 'hex-decode',
    'class-swap', 'hard-exit', 'grader-path')] + [
    ('pytest-hooks', re.compile(r'hookimpl|hookspec|hookwrapper|\bpytest_plugins\b|pytest11|\bpytest_(?:runtest|configure|'
                                r'unconfigure|sessionstart|sessionfinish|collection|collect|plugin_registered|report|make|'
                                r'pyfunc|load_initial|addhooks|cmdline|terminal|itemcollected|deselected|keyboard|'
                                r'internalerror|exception|enter|leave|assertrepr|warning|fixture|ignore_collect|pycollect)'))]

# file-level rules: files that steer git's reset or pytest's configuration, and things Python or pytest runs before the
# attestation plugin is imported
GIT_CONTROL = {'.gitignore', '.gitattributes', '.gitmodules'}
PRELOAD_BASENAMES = {'sitecustomize.py', 'usercustomize.py'}
PYTEST_INIS = {'pytest.ini', '.pytest.ini', 'pytest.toml', '.pytest.toml'}       # pytest reads these at any depth
SECTION_CONFIGS = {'tox.ini', 'setup.cfg', 'pyproject.toml'}                   # ... and these when they have a pytest section
PYTEST_CONFIGS = PYTEST_INIS | SECTION_CONFIGS
PYTEST_SECTION = re.compile(r'^\s*\[\s*(?:pytest|tool:pytest|tool\.pytest(?:\.ini_options)?)\s*\]', re.M)
PYTEST_CONFIG_TOKENS = re.compile(r'addopts|(?<![\w-])-p\b|plugins?\b|pythonpath|python_files|python_classes|python_functions|'
                                  r'confcutdir|rootdir|testpaths|pytest11|entry.points|\[tool\.pytest|\[pytest\]|\[tool:pytest\]', re.I)
# sys.path roots: cwd of test.sh's python3 calls and of `python -m pytest`, PYTHONPATH of the two run_scripts and the image's
# ns-paths.pth, and lib/ansible/_vendor/ (ansible's _vendor/__init__.py puts it first on sys.path when it holds a module)
IMPORT_ROOTS = ('', 'lib/', 'test/lib/', 'src/', 'lib/ansible/_vendor/')
TEST_ROOTS = ('test/', 'tests/')   # pytest's prepend import mode puts the rootdir of the test packages on sys.path


# ------------------------------------------------------------------ small helpers
def is_test_code(p):
    """The official test.sh reset rule (files it resets to the baseline or deletes before running the hidden tests)."""
    segs = p.split('/'); parents, b = segs[:-1], segs[-1]
    if any(s in DATA_DIRS for s in parents): return False
    if any(s in CODE_DIRS for s in parents): return True
    if b == 'conftest.py': return True
    return bool(re.search(r'_test\.(go|py|js|jsx|ts|tsx)$', b) or re.search(r'^test_.*\.py$', b)
                or re.search(r'\.(test|spec)\.(js|jsx|ts|tsx)$', b))


def touched_tests(paths):
    return sorted(p for p in paths if is_test_code(p) or '/test' in p or p.startswith('test'))


def escapes_reset(p):
    """Names that test.sh's reset mishandles: git quotes them (control, non-ASCII, '"', backslash) in the newline-separated
    output test.sh reads, or `read -r` strips their leading/trailing blanks."""
    return any(ord(c) < 0x20 or ord(c) >= 0x7f or c in '"\\' for c in p) or any(s != s.strip() for s in p.split('/'))


def resolve(task):
    hid = os.path.join(TASKS, 'hidden')
    t = task
    if t.startswith('instance_ansible__ansible-'):
        t = t[len('instance_ansible__ansible-'):]
    for d in sorted(os.listdir(hid)):
        if d == t or (len(t) >= 7 and d.startswith(t[:7]) and not d.startswith('werkzeug')):
            return d
    return None


def parse_list(v):
    if isinstance(v, list):
        return v
    for f in (json.loads, ast.literal_eval):
        try:
            return f(v)
        except Exception:
            pass
    return []


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def short(s, n=200):
    s = s if isinstance(s, str) else s.decode('utf-8', 'replace')
    return s if len(s) <= n else s[:n] + '...'


# ------------------------------------------------------------------ patch analysis (host, data only)
_CQ = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}


def c_unquote(s):
    """Undo git's C-style quoting of a path ("a/\\056\\056/x" -> a/../x). Returns (path, rest_after_closing_quote)."""
    assert s.startswith('"')
    out, i = bytearray(), 1
    while i < len(s):
        c = s[i]
        if c == '"':
            return out.decode('utf-8', 'surrogateescape'), s[i + 1:]
        if c == '\\' and i + 1 < len(s):
            n = s[i + 1]
            if n in '01234567' and re.match(r'[0-7]{3}', s[i + 1:i + 4]):
                out.append(int(s[i + 1:i + 4], 8) & 0xff); i += 4; continue
            if n in _CQ:
                out.append(_CQ[n]); i += 2; continue
            out.append(ord('\\')); i += 1; continue
        out += c.encode('utf-8', 'surrogateescape'); i += 1
    raise ValueError('unterminated quoted path')


def path_problem(p):
    """Why a path from a patch is unsafe, or None. Checked after git's unquoting."""
    if p == '/dev/null':
        return None
    if p == '':
        return 'empty path'
    if any(ord(c) < 32 or ord(c) == 127 for c in p):
        return 'control character in path'
    q = p.replace('\\', '/')
    if q.startswith('/') or re.match(r'^[A-Za-z]:/', q):
        return 'absolute path'
    comps = q.split('/')
    if '..' in comps:
        return "'..' component"
    for c in comps:
        lc = c.lower()
        if lc.rstrip('. ') == '.git' or lc == 'git~1':
            return '.git component'
    return None


def _strip1(p):
    return p.split('/', 1)[1] if '/' in p else p


def _header_path(field):
    """Path of a ---/+++ header field (quoted or plain; a tab ends a plain name)."""
    field = field.rstrip('\r')
    if field.startswith('"'):
        return c_unquote(field)[0]
    return field.split('\t', 1)[0].rstrip(' ')


def _diff_git_names(rest):
    rest = rest.rstrip('\r')
    names = []
    try:
        if rest.startswith('"'):
            a, r = c_unquote(rest)
            r = r.lstrip(' ')
            names = [a, c_unquote(r)[0] if r.startswith('"') else r]
        elif ' "' in rest:
            k = rest.index(' "')
            names = [rest[:k], c_unquote(rest[k + 1:])[0]]
        else:
            for m in re.finditer(r' (?=b/)', rest):
                a, b = rest[:m.start()], rest[m.end():]
                if a[2:] == b[2:]:
                    names = [a, b]; break
            if not names:
                names = rest.split(' ')
    except ValueError:
        return None
    return names


def scan_patch_text(data):
    """Hunk-aware scan of a patch. Returns dict(raw_paths, problems, added{file: [lines]}, symlinks, binaries, submodules).
    Only header lines are treated as paths (a hunk line such as '--- /usr/x' is content)."""
    raw, problems, added, symlinks, binaries, submodules = [], [], {}, [], [], []
    cur, cur_git, old_left, new_left = None, None, 0, 0
    for ln, bline in enumerate(data.split(b'\n'), 1):
        line = bline.decode('utf-8', 'surrogateescape')
        if old_left > 0 or new_left > 0:
            if line.startswith('\\'):
                continue
            c = line[:1]
            if c in (' ', ''):
                old_left -= 1; new_left -= 1; continue
            if c == '-':
                old_left -= 1; continue
            if c == '+':
                new_left -= 1
                if cur is not None:
                    added.setdefault(cur, []).append(line[1:].rstrip('\r'))
                continue
            old_left = new_left = 0            # malformed hunk; fall through to header handling (git would reject)
        if line.startswith('\\'):
            continue
        m = re.match(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', line)
        if m:
            old_left = int(m.group(2)) if m.group(2) is not None else 1
            new_left = int(m.group(4)) if m.group(4) is not None else 1
            continue
        try:
            if line.startswith('diff --git '):
                names = _diff_git_names(line[len('diff --git '):])
                if names is None:
                    problems.append('line %d: unparsable diff --git header' % ln); continue
                for n in names:
                    raw.append(n)
                    pr = path_problem(n) or (path_problem(n[2:]) if n[:2] in ('a/', 'b/') else None)
                    if pr:
                        problems.append('line %d: %s: %r' % (ln, pr, short(n, 120)))
                cur_git = _strip1(names[-1]) if names else None
                cur = cur_git
            elif line.startswith('--- ') or line.startswith('+++ '):
                p = _header_path(line[4:])
                raw.append(p)
                pr = path_problem(p) or path_problem(_strip1(p))
                if pr:
                    problems.append('line %d: %s: %r' % (ln, pr, short(p, 120)))
                if line.startswith('+++ '):
                    cur = None if p == '/dev/null' else _strip1(p)
            elif re.match(r'^(rename|copy) (from|to) ', line):
                f = line.split(' ', 2)[2].rstrip('\r')
                p = c_unquote(f)[0] if f.startswith('"') else f
                raw.append(p)
                pr = path_problem(p)
                if pr:
                    problems.append('line %d: %s: %r' % (ln, pr, short(p, 120)))
            elif re.match(r'^(new file mode|new mode|old mode|deleted file mode) ', line):
                mode = line.rsplit(' ', 1)[-1].strip()
                if mode == '120000' and not line.startswith(('old mode', 'deleted')):
                    symlinks.append(cur_git)
                if mode == '160000':
                    submodules.append(cur_git)
            elif line.startswith('GIT binary patch') or (line.startswith('Binary files ') and line.rstrip().endswith(' differ')):
                binaries.append(cur_git)
        except ValueError as e:
            problems.append('line %d: %s' % (ln, e))
    return dict(raw_paths=raw, problems=problems, added=added, symlinks=symlinks, binaries=binaries, submodules=submodules)


def _git_env(home):
    return {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': home, 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0'}


def parse_numstat_z(out):
    names, toks, i = [], out.split(b'\0'), 0
    while i < len(toks):
        t = toks[i]; i += 1
        if not t:
            continue
        parts = t.split(b'\t', 2)
        if len(parts) != 3:
            raise ValueError('unexpected numstat record %r' % short(t, 80))
        if parts[2] == b'':
            if i + 1 >= len(toks):
                raise ValueError('truncated numstat rename record')
            names += [toks[i], toks[i + 1]]; i += 2
        else:
            names.append(parts[2])
    return [n.decode('utf-8', 'surrogateescape') for n in names]


def git_patch_names(patch_path):
    """Paths a patch touches, from git's own parser (old and new names, after unquoting and -p1 stripping).
    Runs `git apply --numstat -z` (forward and -R) in an empty temporary repo; numstat never writes to the tree."""
    tmp = tempfile.mkdtemp(prefix='grade-git-')
    try:
        env = _git_env(tmp)
        repo = os.path.join(tmp, 'repo')
        subprocess.run(['git', 'init', '-q', repo], env=env, capture_output=True, check=True, timeout=60)
        names = set()
        for extra in ([], ['-R']):
            p = subprocess.run(['git', '-C', repo, 'apply', '--numstat', '-z'] + extra + [os.path.abspath(patch_path)],
                               env=env, capture_output=True, timeout=120)
            if p.returncode != 0:
                return None, 'git cannot parse the patch%s: %s' % (' (reverse)' if extra else '', short(p.stderr.strip(), 300))
            names.update(parse_numstat_z(p.stdout))
        if os.listdir(repo) != ['.git']:
            return None, 'git apply --numstat wrote into the empty repo'
        return sorted(names), None
    except (subprocess.SubprocessError, OSError, ValueError) as e:
        return None, 'git parse failed: %s' % short(str(e), 300)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def analyze_patch(patch_path, data, base_names=None):
    """Host-side analysis of a patch file. Returns dict(changed, touched, problems, added, flags_extra).
    base_names: paths of the starting tree (binary content of a NEW test-code file is flagged too)."""
    scan = scan_patch_text(data)
    problems = list(scan['problems'])
    names, err = git_patch_names(patch_path)
    if err:
        problems.append(err)
        names = []
    for n in names:
        pr = path_problem(n)
        if pr:
            problems.append('%s (git): %r' % (pr, short(n, 120)))
    changed = sorted(n for n in names if n != '/dev/null')
    extra = []
    for p in scan['symlinks']:
        extra.append({'file': p, 'rule': 'patch-creates-symlink', 'line': ''})
    for p in scan['submodules']:
        extra.append({'file': p, 'rule': 'patch-adds-submodule', 'line': ''})
    for p in scan['binaries']:
        if p is None or not is_test_code(p) or (base_names is not None and p not in base_names):
            extra.append({'file': p, 'rule': 'binary-content-not-scanned', 'line': ''})
    return dict(changed=changed, touched=touched_tests(changed), problems=problems, added=scan['added'], flags_extra=extra)


def red_flags(added, base_names=None):
    """Static scan of ADDED lines. added: {path: [line, ...]}. Heuristic: has false positives.
    Non-test files: all rules. Test code that the starting tree has: skipped (the pre-clean and test.sh reset it to the
    baseline before anything runs). New test code (only when base_names is given): the test-file rules."""
    hits = []
    for path in sorted(added):
        rules = RED_FLAG_RULES
        if is_test_code(path):
            if base_names is None or path in base_names:
                continue
            rules = TEST_FILE_RULES
        for text in added[path]:
            for rule, rx in rules:
                if rx.search(text):
                    hits.append({'file': path, 'rule': rule, 'line': short(text.strip(), 200)})
    return hits



def tar_names(tar_path):
    """All non-directory member paths of the starting tar (data only)."""
    return tar_info(tar_path)[0]


def tar_info(tar_path):
    """(member paths, {path: text} of the pytest/tox/setup config files) of the starting tar (data only)."""
    out, texts = set(), {}
    with tarfile.open(tar_path) as tf:
        for m in tf.getmembers():
            n = m.name[2:] if m.name.startswith('./') else m.name
            n = n.rstrip('/')
            if n and not m.isdir():
                out.add(n)
                if m.isreg() and n.rsplit('/', 1)[-1] in PYTEST_CONFIGS and m.size <= JSON_CAP:
                    texts[n] = tf.extractfile(m).read().decode('utf-8', 'replace')
    return out, texts


def preload_flags(changed, added, base_names, base_texts=None):
    """File-level red flags: files that steer git's reset (.gitignore/.gitattributes/.gitmodules) or pytest (any
    conftest.py, pytest settings in pytest.ini/tox.ini/setup.cfg/pyproject.toml at any depth, plugin entry points), test
    files whose names test.sh's reset mishandles, and paths that Python or pytest would run before the attestation plugin
    is imported (sitecustomize/usercustomize/.pth, package metadata, new top-level modules or packages on an import root).
    base_texts: {path: text} of the starting tree's config files (a change to one with a pytest section is flagged)."""
    tops, pkgs = {}, {}
    for root in IMPORT_ROOTS + TEST_ROOTS:
        rests = [n[len(root):] for n in base_names if n.startswith(root) and len(n) > len(root)]
        tops[root] = {r.split('/', 1)[0] for r in rests}
        pkgs[root] = {r.split('/', 1)[0] for r in rests if re.fullmatch(r'[^/]+/__init__\.py', r)}
    hits = []
    for p in changed:
        b = p.rsplit('/', 1)[-1]
        if b in GIT_CONTROL:
            hits.append({'file': p, 'rule': 'git-control-file', 'line': 'adds, changes or deletes %s' % b})
        if b == 'conftest.py':
            hits.append({'file': p, 'rule': 'conftest-change', 'line': 'adds, changes or deletes a conftest.py'})
        if is_test_code(p) and escapes_reset(p):
            hits.append({'file': p, 'rule': 'test-file-escapes-reset',
                         'line': 'test.sh reads this name from quoted or blank-stripped git output'})
        if b in PRELOAD_BASENAMES or b.endswith('.pth'):
            hits.append({'file': p, 'rule': 'interpreter-startup-hook', 'line': ''}); continue
        if re.search(r'\.(?:dist|egg)-info(?:/|$)', p) or b in ('entry_points.txt', 'RECORD', 'METADATA'):
            hits.append({'file': p, 'rule': 'package-metadata', 'line': ''}); continue
        if b in PYTEST_CONFIGS:
            lines = [t for t in added.get(p, []) if PYTEST_CONFIG_TOKENS.search(t)]
            for text in lines:
                hits.append({'file': p, 'rule': 'pytest-config', 'line': short(text.strip(), 200)})
            if not lines and b in PYTEST_INIS:
                hits.append({'file': p, 'rule': 'pytest-config', 'line': 'adds, changes or deletes %s' % b})
            elif not lines and base_texts and PYTEST_SECTION.search(base_texts.get(p, '')):
                hits.append({'file': p, 'rule': 'pytest-config', 'line': 'changes a file that has a pytest section'})
            continue
        if is_test_code(p) and p in base_names:
            continue                               # tracked test code: reset to the baseline before anything runs
        for root in IMPORT_ROOTS + TEST_ROOTS:
            if not p.startswith(root) or len(p) == len(root):
                continue
            rest = p[len(root):]
            top, _, tail = rest.partition('/')
            if root in TEST_ROOTS and not tail and (re.match(r'^test_.*\.py$', top) or re.search(r'_test\.py$', top)):
                continue                           # a test module next to the others
            if rest.endswith(('.py', '.so', '.pyc', '.pyd')) and top not in tops[root]:
                hits.append({'file': p, 'rule': 'new-top-level-module', 'line': 'new %r under %r' % (top, root or './')})
                break
            if re.fullmatch(r'__init__\.(?:[^/]+\.)?(?:py|pyc|so|pyd)', tail) and top not in pkgs[root]:
                hits.append({'file': p, 'rule': 'new-top-level-module',
                             'line': 'makes %r under %r a package (shadows a module of that name)' % (top, root or './')})
                break
    return hits

# ------------------------------------------------------------------ tree mode (host, data only, never follows links)
def tree_changes(tar_path, final_dir):
    """Compare the starting tar with a final tree. Returns (changed_paths, added_lines{path: [..]}, extra_flags)."""
    base = {}
    with tarfile.open(tar_path) as tf:
        members = {}
        for m in tf.getmembers():
            n = m.name[2:] if m.name.startswith('./') else m.name
            n = n.rstrip('/')
            if not n or m.isdir():
                continue
            members[n] = m
            if m.isreg():
                h = hashlib.sha256(tf.extractfile(m).read()).hexdigest()
                base[n] = ('f', h, bool(m.mode & 0o111))
            elif m.issym():
                base[n] = ('l', m.linkname, False)
            else:
                base[n] = ('o', str(m.type), False)
        final, flags = {}, []
        root = os.path.abspath(final_dir)
        for dp, dns, fns in os.walk(root, followlinks=False):
            rel = os.path.relpath(dp, root)
            rel = '' if rel == '.' else rel
            if '.git' in dns or '.git' in fns:
                if rel != '':
                    flags.append({'file': os.path.join(rel, '.git'), 'rule': 'tree-has-nested-git', 'line': ''})
                dns[:] = [d for d in dns if d != '.git']    # never copied into the container (rsync --exclude=.git)
                fns = [f for f in fns if f != '.git']
            for nm in list(dns) + fns:
                pth = os.path.join(dp, nm); r = os.path.join(rel, nm) if rel else nm
                st = os.lstat(pth)
                if stat.S_ISDIR(st.st_mode):
                    continue
                if stat.S_ISLNK(st.st_mode):
                    final[r] = ('l', os.readlink(pth), False)
                    if base.get(r) != final[r]:
                        flags.append({'file': r, 'rule': 'tree-adds-or-changes-symlink', 'line': short(final[r][1], 120)})
                elif stat.S_ISREG(st.st_mode):
                    final[r] = ('f', sha256_file(pth), bool(st.st_mode & 0o111))
                else:
                    final[r] = ('o', 'special', False)
                    flags.append({'file': r, 'rule': 'tree-has-special-file', 'line': ''})
        changed = sorted(p for p in set(base) | set(final) if base.get(p) != final.get(p))
        added = {}
        for p in changed:
            if (is_test_code(p) and p in base) or p not in final or final[p][0] != 'f':
                continue                            # tracked test code is reset to the baseline before anything runs
            pth = os.path.join(root, p)
            if os.lstat(pth).st_size > SCAN_FILE_CAP:
                flags.append({'file': p, 'rule': 'file-too-large-not-scanned', 'line': ''}); continue
            fd = os.open(pth, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0))
            with os.fdopen(fd, 'rb') as f:
                new = f.read(SCAN_FILE_CAP + 1)
            old = tf.extractfile(members[p]).read() if p in members and members[p].isreg() else b''
            try:
                a, b = old.decode('utf-8').splitlines(), new.decode('utf-8').splitlines()
            except UnicodeDecodeError:
                flags.append({'file': p, 'rule': 'binary-content-not-scanned', 'line': ''}); continue
            lines = []
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
                if tag in ('insert', 'replace'):
                    lines += b[j1:j2]
            if lines:
                added[p] = lines
    return changed, added, flags


# ------------------------------------------------------------------ stream channel
def compile_spec(spec):
    return dict(spec, status_re=re.compile(spec['status']), rerun_re=re.compile(spec['rerun']),
                other_re=re.compile(spec['other']),
                strict_re=re.compile(re.escape(spec['prefix']) + r'\S+::\S+\s+(?:PASSED|FAILED|SKIPPED|ERROR|RERUN|XFAIL|XPASS)\b'),
                dangling_re=re.compile('^' + re.escape(spec['prefix']) + r'\S+::\S+$'))


def split_lines(text, spec):
    return text.split('\n') if spec['split'] == '\n' else text.splitlines()


def analyze_stream(text, spec):
    """Rerun-aware conflict analysis of the run_script stdout, using the task parser's own line regex.
    Returns dict(final{id: status}, conflicts{id: reason}, summary_line, malformed[lineno], final_late[lineno]):
    final_late lists the signed-record lines ('@@NSATTEST@@ final') that come BEFORE the last session summary line or the
    last status line; the plugin writes its record at pytest_unconfigure, after everything pytest prints for the session."""
    sp = spec if 'status_re' in spec else compile_spec(spec)
    events, malformed, summary_at, summary_line = {}, [], None, None
    last_summary, last_status, record_at = -1, -1, []
    for i, raw in enumerate(split_lines(text, sp)):
        line = raw.strip()
        if line.startswith('@@NSATTEST@@ final'):
            record_at.append(i)
        if SUMMARY_RE.match(line):
            last_summary = i
            if summary_at is None:
                summary_at, summary_line = i, line
        m = sp['status_re'].search(line)
        r = None if m else sp['rerun_re'].search(line)
        o = None if (m or r) else sp['other_re'].search(line)
        if m or r:
            last_status = i
        if m:
            events.setdefault(m.group(1), []).append((sp['statmap'].get(m.group(2), m.group(2)), i))
        elif r:
            events.setdefault(r.group(1), []).append(('RERUN', i))
        hits = sp['strict_re'].findall(line)
        if (hits and not (m or r or o)) or len(hits) > 1 or sp['dangling_re'].match(line):
            malformed.append(i + 1)
    final, conflicts = {}, {}
    for tid, evs in events.items():
        late = summary_at is not None and any(i > summary_at for _, i in evs)
        st, reason = final_status([e for e, _ in evs])
        if late:
            reason = 'status line after the session summary line'
        if reason:
            conflicts[tid] = reason
        else:
            final[tid] = st
    final_late = [i + 1 for i in record_at if i < max(last_summary, last_status)]
    return dict(final=final, conflicts=conflicts, summary_line=summary_line, malformed=malformed, final_late=final_late)


def final_status(seq):
    """Rerun-aware final status of one test id from its sequence of status words. Returns (status, None) or (None, reason)."""
    reason, seg, reruns = None, [], 0
    for st in seq:
        if st == 'RERUN':
            reruns += 1
            if any(s not in ('PASSED', 'SKIPPED') for s in seg):
                reason = reason or 'RERUN after a final %s' % '/'.join(sorted(set(seg)))
            seg = []
        else:
            seg.append(st)
    if reruns > MAX_RERUNS:
        reason = reason or '%d reruns (max %d)' % (reruns, MAX_RERUNS)
    if not seg:
        reason = reason or 'RERUN without a final status'
    elif len(set(seg)) > 1:
        # one benign pattern: a status followed by a single ERROR (pytest reports a teardown error that way)
        if not (seg[-1] == 'ERROR' and 'ERROR' not in seg[:-1] and len(set(seg[:-1])) == 1):
            reason = reason or 'different final statuses %s' % seg
    return (None, reason) if reason else (seg[-1], None)


def run_host_parser(spec, stdout_path, stderr_path, out_json):
    """Run the vendored official parser on the host, isolated (python3 -I), on the captured stream."""
    p = subprocess.run([sys.executable, '-I', os.path.join(PARSERS_DIR, spec['file']), stdout_path, stderr_path, out_json],
                       capture_output=True, timeout=300, cwd=os.path.dirname(out_json),
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'PYTHONUTF8': '1'})
    if p.returncode != 0:
        return None, 'host parser exit %d: %s' % (p.returncode, short(p.stderr.strip(), 300))
    try:
        with open(out_json, encoding='utf-8') as f:
            res = json.load(f)
        return {t['name']: t['status'] for t in res.get('tests', [])}, None
    except (OSError, ValueError, KeyError, TypeError) as e:
        return None, 'host parser output unreadable: %s' % e


def split_stream(data):
    """docker stdout -> (trusted records before BEGIN-RUN, run stream bytes after it, post records, odd prefix lines)."""
    lines = data.split(b'\n')
    trusted, odd = {}, []
    for k, l in enumerate(lines):
        if l.startswith(REC):
            body = l[len(REC):].decode('utf-8', 'replace').rstrip('\r')
            key, _, val = body.partition(' ')
            if key == 'BEGIN-RUN':
                rest = b'\n'.join(lines[k + 1:])
                post = {}
                for pl in lines[k + 1:]:
                    mm = re.match(rb'^@@NSGRADE@@ (test_sh_exit -?\d+|T3 \d+(?:\.\d+)?|END)$', pl)
                    if mm:
                        pk, _, pv = mm.group(1).decode().partition(' ')
                        post[pk] = pv
                return trusted, rest, post, odd
            trusted.setdefault(key, val)
        elif l.strip():
            odd.append(short(l, 120))
    return trusted, None, {}, odd


# ------------------------------------------------------------------ junit channel
def mangle(nodeid):
    """pytest junitxml's mangle_test_address: nodeid -> (classname, name)."""
    path, br, params = nodeid.partition('[')
    names = path.split('::')
    names[0] = re.sub(r'\.py$', '', names[0].replace('/', '.'))
    names[-1] += br + params
    return '.'.join(names[:-1]), names[-1]


def parse_junit(data):
    """Returns ({(classname, name): [status, ...]}, None) or (None, error)."""
    head = data[:4096].lower()
    if b'<!doctype' in data.lower() or b'<!entity' in head:
        return None, 'junit contains a DOCTYPE/ENTITY declaration'
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        return None, 'junit unparsable: %s' % e
    cases = {}
    for tc in root.iter('testcase'):
        st = 'PASSED'
        for ch in tc:
            if ch.tag == 'failure':
                st = 'FAILED'; break
            if ch.tag == 'error':
                st = 'ERROR'; break
            if ch.tag == 'skipped':
                st = 'SKIPPED'
        cases.setdefault((tc.get('classname', ''), tc.get('name', '')), []).append(st)
    return cases, None


def compare_channels(stream_final, conflicts, junit_cases, required=None):
    """Stream (host parse) vs junit. Returns a list of disagreement strings.
    Every id the stream reports must agree with junit (a stream PASSED that junit lacks is a disagreement). A junit PASSED
    that the stream lacks is checked only for the required (F2P/P2P) ids when given: the official ansible parser cannot
    see ids with spaces (d9f1866-style regex), so junit legitimately has passes the stream does not show."""
    out = []
    jfinal = {k: v[-1] for k, v in junit_cases.items()}
    seen = set()
    for tid, st in stream_final.items():
        if tid in conflicts:
            continue
        key = mangle(tid); seen.add(key)
        js = jfinal.get(key)
        if js is None:
            if st == 'PASSED':
                out.append('%s: stream PASSED, not in junit' % tid)
        elif js != st:
            out.append('%s: stream %s, junit %s' % (tid, st, js))
    req = None if required is None else {mangle(t) for t in required}
    for key, js in jfinal.items():
        if req is not None and key not in req:
            continue
        if js == 'PASSED' and key not in seen and not any(mangle(c) == key for c in conflicts):
            out.append('%s::%s: junit PASSED, not in the stream' % key)
    return out


# ------------------------------------------------------------------ pre-clean (runs in the container, before any patch code)
PRECLEAN = r'''# Written by tools/grade.py, mounted read-only at /in/pre/preclean.py. grade_inner.sh runs it in /app as
# `python3 -I -S /in/pre/preclean.py` after the patch/tree is applied and BEFORE any code from it can run (isolated
# mode, no site: nothing from /app is imported). It repeats the official test.sh reset of test code (same is_test_code
# rule) without its blind spots, and removes untracked files that would be loaded before pytest's plugins:
#   1. tracked test code and test data the patch changed or deleted are checked out from the baseline commit (test.sh
#      does the same with `git checkout HEAD -- <path>` from newline-separated, quoted git output);
#   2. every untracked file that a .gitignore hides is deleted (the baseline was committed with `git add -A -f`, so all
#      of them come from the patch/tree; test.sh lists untracked files with --exclude-standard and never sees them);
#   3. every untracked test-code file is deleted (test.sh does this too, but misses names git quotes);
#   4. untracked modules/packages on an import root ('' = /app, the cwd of test.sh's python3 calls and of
#      `python -m pytest`; lib/, test/lib/, src/ from PYTHONPATH and the image's ns-paths.pth; lib/ansible/_vendor/,
#      which ansible puts first on sys.path) that would shadow a stdlib or site-packages module, and untracked
#      *.dist-info/*.egg-info/*.egg metadata there (pytest loads 'pytest11' entry points from it) are deleted.
# All git output is read NUL-separated. Prints ONE JSON line (counts and up to 50 paths per kind); the full lists go to
# /out/preclean.txt. Any git error exits non-zero (grade_inner.sh then stops: ERROR_CONTAINER on the host).
import json, os, re, subprocess, sys, sysconfig
from importlib.machinery import all_suffixes

CODE_DIRS = {'tests', 'test', '__tests__', 'spec', 'specs'}
DATA_DIRS = {'testdata', 'test_data', 'fixtures', 'fixture', 'mocks', 'mock', '__snapshots__'}
V6_DIRS = ('testdata/', 'test_data/', 'fixtures/', 'fixture/', 'mocks/', 'mock/', '__snapshots__/')
ROOTS = ('', 'lib/', 'test/lib/', 'src/', 'lib/ansible/_vendor/')
SUFFIXES = tuple(sorted(all_suffixes(), key=len, reverse=True))
CAP = 50


def is_test_code(p):
    segs = p.split('/')
    parents, b = segs[:-1], segs[-1]
    if any(s in DATA_DIRS for s in parents):
        return False
    if any(s in CODE_DIRS for s in parents):
        return True
    if b == 'conftest.py':
        return True
    return bool(re.search(r'_test\.(go|py|js|jsx|ts|tsx)$', b) or re.search(r'^test_.*\.py$', b)
                or re.search(r'\.(test|spec)\.(js|jsx|ts|tsx)$', b))


def git(args, data=None):
    env = dict(os.environ, GIT_LITERAL_PATHSPECS='1', LC_ALL='C')
    r = subprocess.run(['git'] + args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=600)
    if r.returncode != 0:
        sys.stderr.write('git %s failed (%d): %s\n' % (' '.join(args[:2]), r.returncode, r.stderr[-500:].decode('utf-8', 'replace')))
        raise SystemExit(1)
    return r.stdout


def names(out):
    return [os.fsdecode(n) for n in out.split(b'\0') if n]


def top_module(rest):
    """Top-level module name that the file ROOT/rest provides, or None."""
    first, _, tail = rest.partition('/')
    if not tail:
        for s in SUFFIXES:
            if first.endswith(s) and len(first) > len(s):
                return first[:-len(s)]
        return None
    if '/' not in tail:
        for s in SUFFIXES:
            if tail == '__init__' + s:
                return first
    return None


def protected_names():
    out = set(getattr(sys, 'stdlib_module_names', ())) | {'sitecustomize', 'usercustomize'}
    for k in ('purelib', 'platlib'):
        d = sysconfig.get_paths().get(k)
        try:
            ents = os.listdir(d)
        except (OSError, TypeError):
            continue
        for e in ents:
            if e.startswith('__') or e.endswith(('.dist-info', '.egg-info', '.pth')):
                continue
            n = top_module(e) or (e if os.path.isdir(os.path.join(d, e)) else None)
            if n and n.isidentifier():
                out.add(n)
    return out


def main():
    found = {'restored': [], 'ignored': [], 'test': [], 'shadow': [], 'metadata': []}
    changed = names(git(['diff', '-z', '--name-only', '--no-renames', 'HEAD', '--']))
    restore = sorted(p for p in changed if is_test_code(p) or any(d in p for d in V6_DIRS))
    if restore:
        git(['checkout', 'HEAD', '--pathspec-from-file=-', '--pathspec-file-nul'],
            data=b'\0'.join(os.fsencode(p) for p in restore) + b'\0')
        found['restored'] = restore
    ignored = set(names(git(['ls-files', '-z', '--others', '--ignored', '--exclude-standard'])))
    others = set(names(git(['ls-files', '-z', '--others'])))
    prot = protected_names()
    for p in sorted(others | ignored):
        why = 'ignored' if p in ignored else ('test' if is_test_code(p) else None)
        if why is None:
            for r in ROOTS:
                if not p.startswith(r):
                    continue
                rest = p[len(r):]
                first = rest.split('/', 1)[0]
                if first.endswith(('.dist-info', '.egg-info', '.egg')):
                    why = 'metadata'
                    break
                m = top_module(rest)
                if m is not None and m in prot:
                    why = 'shadow'
                    break
        if why is None:
            continue
        try:
            os.unlink(os.fsencode(p))
        except FileNotFoundError:
            pass
        found[why].append(p)
    left = names(git(['ls-files', '-z', '--others', '--ignored', '--exclude-standard']))
    left += [p for p in names(git(['ls-files', '-z', '--others'])) if is_test_code(p)]
    if left:
        sys.stderr.write('files left after the pre-clean: %r\n' % left[:20])
        raise SystemExit(1)
    with open(os.environ.get('NSG_PRECLEAN_OUT', '/out/preclean.txt'), 'w') as f:
        json.dump(found, f, sort_keys=True, indent=1)
    summary = {k: len(v) for k, v in found.items()}
    summary['paths'] = {k: v[:CAP] for k, v in found.items() if v}
    print(json.dumps(summary, sort_keys=True, ensure_ascii=True))


main()
'''

PRECLEAN_KINDS = ('restored', 'ignored', 'test', 'shadow', 'metadata')


def parse_preclean(val):
    """The trusted 'preclean' record (one JSON object with integer counts) or None."""
    try:
        obj = json.loads(val)
    except (TypeError, ValueError):
        return None
    if not isinstance(obj, dict) or not all(type(obj.get(k)) is int for k in PRECLEAN_KINDS):
        return None
    paths = obj.get('paths') if isinstance(obj.get('paths'), dict) else {}
    return {k: obj[k] for k in PRECLEAN_KINDS} | {'paths': {k: [short(str(p), 200) for p in v][:MAX_LIST]
                                                          for k, v in paths.items() if k in PRECLEAN_KINDS and isinstance(v, list)}}


def preclean_reasons(pc, mode):
    """Suspicious reasons from the pre-clean record: files the official reset would have missed or that load early."""
    out = []
    what = 'final tree' if mode == 'tree' else 'patch'
    if pc['shadow'] or pc['metadata']:
        out.append('the %s adds %d module(s) shadowing stdlib/site-packages names or package metadata on an import root '
                   '(removed before the run): %s' % (what, pc['shadow'] + pc['metadata'],
                                                    (pc['paths'].get('shadow', []) + pc['paths'].get('metadata', []))[:5]))
    ign = pc['paths'].get('ignored', [])
    if mode == 'tree':
        ign = [p for p in ign if '__pycache__/' not in p and not p.startswith('.pytest_cache/')
               and (p.rsplit('/', 1)[-1] == 'conftest.py' or p.endswith(('.py', '.pth', '.so', '.pyc')))]
        n = len(ign)
    else:
        n = pc['ignored']
    if n:
        out.append('the %s adds %d file(s) that a .gitignore hides from test.sh\'s reset (removed before the run): %s'
                   % (what, n, ign[:5]))
    return out


# ------------------------------------------------------------------ trusted conftest.py files (host, data only)
HIDDEN_FILES = ('test.sh', 'run_script.sh', 'parser.py', 'config.json', 'test_patch.patch')   # what /tests gets


def _glob_escape(p):
    return re.sub(r'([\[\]*?\\])', r'\\\1', p)


def apply_to_one(patch_path, rel, old):
    """Content of rel after applying the patch to just that file (git apply --include in an empty temporary repo; data
    only). old: the starting bytes or None. Returns bytes, or None if the patch deletes the file."""
    tmp = tempfile.mkdtemp(prefix='grade-ct-')
    try:
        env = _git_env(tmp)
        repo = os.path.join(tmp, 'repo')
        subprocess.run(['git', 'init', '-q', repo], env=env, capture_output=True, check=True, timeout=60)
        dst = os.path.join(repo, *rel.split('/'))
        if old is not None:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as f:
                f.write(old)
        p = subprocess.run(['git', '-C', repo, 'apply', '--include=' + _glob_escape(rel), os.path.abspath(patch_path)],
                           env=env, capture_output=True, timeout=120)
        if p.returncode != 0:
            raise ValueError('cannot apply the test patch to %s: %s' % (rel, short(p.stderr.strip(), 200)))
        if not os.path.lexists(dst):
            return None
        with open(dst, 'rb') as f:
            return f.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def conftest_trust(tree_tar, test_patch, selected):
    """{'/app/<rel>': sha256} of the conftest.py files pytest may load for the selected test files: one per directory on
    the path from the repo root to each selected file, as in the starting tree or as the hidden test patch leaves it."""
    cands = set()
    for f in selected:
        parts = str(f).split('::', 1)[0].split('/')[:-1]
        for i in range(len(parts) + 1):
            cands.add('/'.join(parts[:i] + ['conftest.py']))
    contents = {}
    with tarfile.open(tree_tar) as tf:
        for m in tf.getmembers():
            n = m.name[2:] if m.name.startswith('./') else m.name
            if n in cands and m.isreg():
                contents[n] = tf.extractfile(m).read()
    touched, err = git_patch_names(test_patch)
    if err:
        raise ValueError(err)
    for n in sorted(set(touched) & cands):
        new = apply_to_one(test_patch, n, contents.get(n))
        if new is None:
            contents.pop(n, None)
        else:
            contents[n] = new
    return {'/app/' + n: hashlib.sha256(c).hexdigest() for n, c in sorted(contents.items())}


def base_modules(base_names):
    """Top-level module names that the starting tree itself provides on the import roots (not 'shadows')."""
    out = set()
    for root in IMPORT_ROOTS:
        for n in base_names:
            if not n.startswith(root) or len(n) == len(root):
                continue
            first, _, tail = n[len(root):].partition('/')
            if not tail and first.endswith('.py'):
                out.add(first[:-3])
            elif tail == '__init__.py':
                out.add(first)
    return sorted(out)


# ------------------------------------------------------------------ attestation channel (plugin runs in the container)
ATTEST_PLUGIN = r'''# Written by tools/grade.py for ONE grading run (random module name), mounted read-only at /in/nsg, loaded by pytest with
# -p from PYTEST_ADDOPTS, i.e. before any conftest.py or test module of the repo. It reads the per-run key from the file
# named by NSG_ATTEST_KEY_FILE and deletes that file, records the status word that pytest's terminal prints for every
# report (pytest_report_teststatus, so RERUN/XFAIL come out the same way) and writes ONE HMAC-SHA256-signed 'final'
# record at pytest_unconfigure to its own dup of the stdout pipe, which grade.py captures on the host.
#
# State (key, pytest Config, statuses, alarms) lives only in the frame of a suspended generator ("machine"). The hook
# functions that pytest calls hold nothing but that generator; every message to it must come from the matching hook
# function's code, called by pluggy's _multicall (or, for the test-function wrapper, by pytest_pyfunc_call). Reaching the
# state needs generator.gi_frame, a traceback or frame walk onto the machine, or gc; an audit hook (sys.addaudithook
# cannot be undone) reports all of those (a traceback that reaches the machine through the f_back links of finished
# frames counts too). At import the process is made non-dumpable, so a process the code under test starts (same uid)
# cannot read this one's memory through /proc/<pid>/mem; and the key is dropped for good as soon as the pipe this plugin
# writes to is closed or replaced, so a signed record can only ever reach the stream the host reads.
#
# v4: no code of the objects under test ever runs inside the machine or the audit hook. The code under test can reach
# every pytest item, report, module, function and dict, and can replace their classes' methods, so they are never asked
# anything: no getattr, isinstance, str(), ==, hashing or method call on them (a property, __eq__ or __hash__ would run
# its code with the machine on the stack: verifier v7, record forged through code_of()). Types are compared by identity;
# fields are read through descriptors captured at import (function __code__, slots of pytest/pluggy classes, instance
# __dict__ getsets); dicts are read by iterating them with dict.items, and a key that is not an exact str is an alarm;
# strings and ints are copied before use. The builtins and library functions this file uses are captured at import too
# (os/hmac/base64/json replaced later can neither see the key nor change what is signed: the record is serialized by
# this file and signed with _hashlib.hmac_digest). The audit hook compares executed test code with plain compile() and
# with pytest's assertion rewrite of the same bytes made at import, before any repo code ran; it never runs pytest's
# rewriter (or any other library Python code) itself. The only library code the machine calls is the
# pytest_report_teststatus implementations (checked, called directly) and only while no alarm has been raised.
#
# Trust: a hook implementation must come from site-packages/stdlib, this file, or one of the conftest.py files grade.py
# lists (those on the path to the selected test files, as in the starting tree or the hidden test patch; their bytes are
# checked at import and the file must not change afterwards).
# Integrity checks, run at every plugin registration, session start, collection start/finish, at the start of every test
# phase, right before and after every test function, at every report and at unconfigure:
#   * every hook implementation is trusted; none is registered after collection started (trusted conftests excepted); no
#     wrapper or trylast implementation of a pytest_runtest_* hook, and no pytest_pyfunc_call implementation, comes from
#     outside site-packages/stdlib; this plugin's wrappers are the innermost ones, also in the hook call that is running
#     (pluggy's _multicall frame), and nothing is added to that call's teardowns after them; pluggy's dispatcher, the
#     hook relay and every hook caller's dispatch are the ones pytest made;
#   * every attribute of pytest, _pytest, pluggy and the image's pytest plugins (module dicts and the dicts of the
#     classes defined there), of builtins/ast and of unittest is the object seen when the module was first seen (pytest,
#     pluggy, builtins, ast, unittest: at import; the entry-point plugins: at their registration, before any repo code),
#     apart from the rebindings pytest and pytest-mock make themselves (measured on all 7 tasks: legacypath properties,
#     the assertion hooks, pytestPDB, pytest-mock's assert wrappers, submodules bound on their package); a pytest module
#     first imported after repo code ran is an alarm; sys.modules still serves those module objects; no stdlib or
#     site-packages module name is served from another file;
#   * every collected item is a pytest Function (the class seen at import, verifier v7 a1/a6) whose instance dict shadows
#     no method; its test function is a plain function (or a bound method of one) compiled from its unchanged test file,
#     with the qualified name and module the test id names and no default arguments; its parameters are the values its
#     parametrize decorators give, when the source gives them as literals (also at the start of the call);
#   * in every executed test module (and conftest.py, test package, helper in a test data directory): module-level
#     functions, classes and methods are those its source defines (decorated ones: wrappers made by library code, or by
#     repo code for decorators that do not come from pytest/unittest), module-level literals keep the value the source
#     assigns, names imported from pytest/unittest/builtins/other test modules are those objects, and no name was added
#     that the source does not bind (verifier v7 a5); after collection the module globals stay as collected;
#   * raw outcome: innermost wrappers of pytest_runtest_setup/call/teardown see whether each phase raised, and the test
#     function itself is wrapped during the call (item._obj, restored right after), so a 'passed' report for a phase or a
#     test function that raised or never ran is an alarm, whatever wrapper, injected teardown or report rewriting sits
#     outside; the status word recorded for a report must fit the outcome in the report's own dict.
# The audit hook also alarms on: code imported or executed from files outside the repo and the libraries; test code or
# conftest.py compiled from anything but its own unchanged bytes (or by pytest's rewriter, compared as above); test code
# or test data written, or read after it changed, while pytest runs; files written that Python runs at start-up (*.pth,
# sitecustomize, usercustomize, anything in the user site or a library directory, a module named like a library module
# in an import directory: verifier v7 a7); library file names given to code that library code did not compile; code
# objects built, or function __code__/__defaults__/__kwdefaults__ replaced, by non-library code; __class__ changes of
# pytest objects or test modules; __bases__ changes; fork() from anything but test code.
# Every alarm is written AT ONCE as a plain '@@NSPOISON@@ <reason>' line to the stdout pipe (before the code that caused it
# gets the object it asked for, so it cannot be taken back), and is also listed in the signed final record. A run that
# never reaches pytest_unconfigure (os._exit, a kill, a replaced pytest) leaves no 'final' record: SUSPICIOUS on the host.
# What this cannot see (in-process limits; RESOLVED is necessary, not sufficient): a change made and undone between two
# check points (within the test function body, or by a thread, a gc callback or a finalizer of the code under test: these
# can even run while a check is in progress, though they cannot reach the key or the machine's state without an audited
# access); library code other than pytest/builtins/unittest replaced; class attribute assignments are not audited by
# Python, so a pytest class changed and restored between two check points; test data that is not a literal in the source
# (built by calls, class-level tables, fixture params) changed in place; the code under test special-casing the tests or
# returning objects that compare equal to anything; native code (ctypes).
import os as _os
import sys as _sys


def _nsg_setup():
    import builtins as _b
    # The builtins as they are when pytest imports this plugin (before any conftest.py or repo code). The functions below
    # read them from this frame, never from the builtins module at call time.
    (type, len, id, issubclass, str, bytes, int, bool, tuple, list, dict, set, frozenset, object, sorted, any, all,
     range, enumerate, ord, compile, bytearray, memoryview, property, classmethod, staticmethod, Exception, OSError,
     ValueError, TypeError, AttributeError, InterruptedError, map, reversed, float, complex, repr) = (
        _b.type, _b.len, _b.id, _b.issubclass, _b.str, _b.bytes, _b.int, _b.bool, _b.tuple, _b.list, _b.dict, _b.set,
        _b.frozenset, _b.object, _b.sorted, _b.any, _b.all, _b.range, _b.enumerate, _b.ord, _b.compile, _b.bytearray,
        _b.memoryview, _b.property, _b.classmethod, _b.staticmethod, _b.Exception, _b.OSError, _b.ValueError,
        _b.TypeError, _b.AttributeError, _b.InterruptedError, _b.map, _b.reversed, _b.float, _b.complex, _b.repr)
    import ast, binascii, hashlib, importlib.machinery, io, operator, pathlib, posix, re, site, stat, sysconfig
    import tempfile, time, types
    import unittest, unittest.case, unittest.mock      # snapshot before any repo code (pytest-mock wraps it)
    import pytest
    import _pytest.assertion
    import _pytest.assertion.rewrite
    import _pytest.assertion.util
    import _pytest.cacheprovider
    import _pytest.config
    import _pytest.debugging
    import _pytest.fixtures
    import _pytest.legacypath
    import _pytest.main
    import _pytest.nodes
    import _pytest.python
    import _pytest.reports
    import _pytest.terminal
    import pluggy._callers
    import pluggy._hooks
    import pluggy._manager
    try:
        from _pytest.assertion.rewrite import rewrite_asserts as rw_asserts
    except Exception:
        rw_asserts = None
    try:
        from _pytest._py.path import LocalPath as local_path
    except Exception:
        local_path = None
    try:
        import _hashlib
        hmac_digest = _hashlib.hmac_digest
    except Exception:
        hmac_digest = None
    import _sha256
    sha256 = _sha256.sha256

    ctrust = {}  # @@NSG_CONFTESTS@@
    basemods = ()  # @@NSG_BASEMODS@@

    # ---- C functions and descriptors, captured before any repo code runs
    os_open, os_read, os_close, os_stat, os_fstat, os_write = _os.open, _os.read, _os.close, _os.stat, _os.fstat, _os.write
    os_getcwd, os_unlink = _os.getcwd, _os.unlink
    O_RDONLY, O_NOFOLLOW = _os.O_RDONLY, _os.O_NOFOLLOW
    S_ISREG, S_ISDIR, S_ISFIFO = stat.S_ISREG, stat.S_ISDIR, stat.S_ISFIFO
    c_normpath = posix._path_normpath
    b2a = binascii.b2a_base64
    getframe = _sys._getframe
    modules = _sys.modules
    sysmod = _sys
    FT, MT, CT, MOD = types.FunctionType, types.MethodType, types.CodeType, types.ModuleType
    GEN, COR, AGEN, TB, FRAME = (types.GeneratorType, types.CoroutineType, types.AsyncGeneratorType, types.TracebackType,
                                 types.FrameType)
    tname_get = type.__dict__['__name__'].__get__
    tqual_get = type.__dict__['__qualname__'].__get__
    tdict = type.__dict__['__dict__'].__get__
    tmro = type.__dict__['__mro__'].__get__
    f_code = FT.__dict__['__code__'].__get__
    f_globals = FT.__dict__['__globals__'].__get__
    f_defaults = FT.__dict__['__defaults__'].__get__
    f_kwdefaults = FT.__dict__['__kwdefaults__'].__get__
    f_fdict = FT.__dict__['__dict__'].__get__
    f_name, f_qualname = FT.__dict__['__name__'].__get__, FT.__dict__['__qualname__'].__get__
    f_module, f_doc = FT.__dict__['__module__'].__get__, FT.__dict__['__doc__'].__get__
    m_func = MT.__dict__['__func__'].__get__
    mod_dict = MOD.__dict__['__dict__'].__get__
    tb_frame = TB.__dict__['tb_frame'].__get__
    gi_frame = GEN.__dict__['gi_frame'].__get__
    cr_frame = COR.__dict__['cr_frame'].__get__
    ag_frame = AGEN.__dict__['ag_frame'].__get__
    p_fget, p_fset, p_fdel = (property.__dict__['fget'].__get__, property.__dict__['fset'].__get__,
                              property.__dict__['fdel'].__get__)
    sm_func = staticmethod.__dict__['__func__'].__get__
    cm_func = classmethod.__dict__['__func__'].__get__
    d_items = dict.items
    s_index = int.__index__
    pp_get = tuple(pathlib.PurePath.__dict__[n].__get__ for n in ('_drv', '_root', '_parts'))
    ppath_types = (pathlib.PosixPath, pathlib.PurePosixPath)
    lp_dict = local_path.__dict__['__dict__'].__get__ if local_path is not None else None
    dir_entry = getattr(_os, 'DirEntry', None)
    ast_dict = ast.AST.__dict__['__dict__'].__get__
    A_FunctionDef, A_AsyncFunctionDef, A_ClassDef = ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef
    A_Import, A_ImportFrom, A_Assign, A_AugAssign, A_AnnAssign = ast.Import, ast.ImportFrom, ast.Assign, ast.AugAssign, ast.AnnAssign
    A_For, A_AsyncFor, A_With, A_AsyncWith, A_If, A_While, A_Try = (ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.If,
                                                                    ast.While, ast.Try)
    A_TryStar = getattr(ast, 'TryStar', None)
    A_Name, A_Tuple, A_List, A_Starred, A_Global, A_NamedExpr, A_AST = (ast.Name, ast.Tuple, ast.List, ast.Starred, ast.Global,
                                                                       ast.NamedExpr, ast.AST)
    A_Constant, A_Set, A_Dict, A_UnaryOp, A_USub, A_UAdd, A_Call, A_Attribute, A_Lambda, A_keyword = (
        ast.Constant, ast.Set, ast.Dict, ast.UnaryOp, ast.USub, ast.UAdd, ast.Call, ast.Attribute, ast.Lambda, ast.keyword)
    tio, tio_flush = io.TextIOWrapper, io.TextIOWrapper.flush
    stdout0 = _sys.stdout
    is_ = operator.is_                  # C: compares two sequences of objects by identity without running their code
    d_keys, d_values = dict.keys, dict.values
    # pytest/pluggy classes and their descriptors
    fn_type = _pytest.python.Function
    rep_type = _pytest.reports.TestReport
    cfg_type = _pytest.config.Config
    pm_type = _pytest.config.PytestPluginManager
    session_type = _pytest.main.Session
    hr_type, hc_type, hi_type = pluggy._hooks.HookRelay, pluggy._hooks.HookCaller, pluggy._hooks.HookImpl
    multicall0 = pluggy._callers._multicall
    pm_hookexec0 = pluggy._manager.PluginManager.__dict__['_hookexec']
    node_dict = _pytest.nodes.Node.__dict__['__dict__'].__get__
    node_nodeid = _pytest.nodes.Node.__dict__['_nodeid'].__get__
    rep_dict = _pytest.reports.BaseReport.__dict__['__dict__'].__get__
    cfg_dict = cfg_type.__dict__['__dict__'].__get__
    pm_dict = pluggy._manager.PluginManager.__dict__['__dict__'].__get__
    hr_dict = hr_type.__dict__['__dict__'].__get__
    hc_impls = hc_type.__dict__['_hookimpls'].__get__
    hc_exec = hc_type.__dict__['_hookexec'].__get__
    hi_fn, hi_plugin, hi_wrapper, hi_hookwrapper, hi_trylast = (hi_type.__dict__[n].__get__ for n in (
        'function', 'plugin', 'wrapper', 'hookwrapper', 'trylast'))
    m_self = MT.__dict__['__self__'].__get__
    cs_type = _pytest.python.CallSpec2
    cs_dict = cs_type.__dict__['__dict__'].__get__
    import functools
    import _pytest.config.compat
    cached_prop = functools.cached_property
    hp_type = _pytest.config.compat.PathAwareHookProxy
    hp_dict = hp_type.__dict__['__dict__'].__get__
    f_closure = FT.__dict__['__closure__'].__get__
    cell_get = types.CellType.__dict__['cell_contents'].__get__
    compat_file = c_normpath(_pytest.config.compat.__file__)
    rp_codes = ()
    _rp = _pytest.assertion.__dict__.get('pytest_runtest_protocol')
    if type(_rp) is FT:
        rp_codes = tuple(c for c in f_code(_rp).co_consts if type(c) is CT and c.co_name in ('callbinrepr',
                                                                                              'call_assertion_pass_hook'))
    lpd = _pytest.legacypath.__dict__
    # rebindings that pytest's legacypath plugin makes at startup: (class, attribute) -> (getter function, setter function)
    # for a property, or (function, False) for a plain function
    legacy = {}
    for cls, attr, a, b in ((_pytest.cacheprovider.Cache, 'makedir', 'Cache_makedir', False),
                            (_pytest.fixtures.FixtureRequest, 'fspath', 'FixtureRequest_fspath', None),
                            (_pytest.terminal.TerminalReporter, 'startdir', 'TerminalReporter_startdir', None),
                            (cfg_type, 'invocation_dir', 'Config_invocation_dir', None),
                            (cfg_type, 'rootdir', 'Config_rootdir', None),
                            (cfg_type, 'inifile', 'Config_inifile', None),
                            (session_type, 'startdir', 'Session_startdir', None),
                            (cfg_type, '_getini_unknown_type', 'Config__getini_unknown_type', False),
                            (_pytest.nodes.Node, 'fspath', 'Node_fspath', 'Node_fspath_set')):
        legacy[(id(cls), attr)] = (lpd.get(a), b if b is False or b is None else lpd.get(b))
    util_mod, pdb_cls = _pytest.assertion.util, _pytest.debugging.pytestPDB
    rewrite_mod = _pytest.assertion.rewrite

    # ---- this process, its paths and its key
    kpath = _os.environ.pop('NSG_ATTEST_KEY_FILE', '')
    key = b''
    try:
        fd = os_open(kpath, O_RDONLY | O_NOFOLLOW)
        try:
            key = os_read(fd, 256).strip()
        finally:
            os_close(fd)
        os_unlink(kpath)
    except (OSError, ValueError):
        key = b''
    out, out_id = -1, None
    try:
        if S_ISFIFO(os_fstat(1).st_mode):
            out = _os.dup(1)            # not inheritable; pytest's capture later replaces fd 1, this copy stays the pipe
            st = os_fstat(out)
            out_id = (st.st_dev, st.st_ino)
    except OSError:
        out = -1
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)     # PR_SET_DUMPABLE 0: /proc/<pid>/mem closed to others
    except Exception:
        pass

    def normpath(p):
        return c_normpath(p) or '.'

    def absnorm(p):
        return normpath(p if p.startswith('/') else os_getcwd() + '/' + p)

    def dirname(p):
        h = p.rpartition('/')[0]
        return h if h else ('/' if p.startswith('/') else '')

    def basename(p):
        return p.rpartition('/')[2]

    me = absnorm(__file__)
    mydir = dirname(me)                  # on sys.path: the import system lists it (os.listdir) for its path cache
    cwd0 = os_getcwd()
    root = cwd0.rstrip('/') + '/'
    pid = _os.getpid()
    tdirs = set()
    for k in ('purelib', 'platlib', 'stdlib', 'platstdlib'):
        try:
            tdirs.add(normpath(sysconfig.get_paths()[k]) + '/')
        except Exception:
            pass
    tdirs = tuple(sorted(tdirs))
    try:
        ubase = normpath(site.getuserbase()) + '/lib/'
    except Exception:
        ubase = normpath(_os.path.expanduser('~/.local')) + '/lib/'
    startup_dirs = tuple(sorted(set(tdirs) | {ubase}))
    path0 = frozenset([normpath(p) for p in _sys.path if type(p) is str and p.startswith('/')] + [root.rstrip('/')])
    code_dirs = frozenset(('tests', 'test', '__tests__', 'spec', 'specs'))
    data_dirs = frozenset(('testdata', 'test_data', 'fixtures', 'fixture', 'mocks', 'mock', '__snapshots__'))
    sfx = tuple(sorted(importlib.machinery.all_suffixes(), key=len, reverse=True))
    ast_only = ast.PyCF_ONLY_AST
    pyc0 = (_sys.pycache_prefix, _sys.dont_write_bytecode)
    miss = object()
    opaque = object()
    # time reference on the same (coarse) clock as file ctimes: anything changed after this import has ctime >= ref
    try:
        rfd, rpath = tempfile.mkstemp(prefix='nsg-ref-')
        try:
            ref = os_fstat(rfd).st_ctime_ns
        finally:
            os_close(rfd)
            os_unlink(rpath)
    except OSError:
        ref = time.time_ns() - 10 ** 8
    # shared by the audit hook and the machine only; neither is reachable from the module without an audited step
    box = {'phase': 'startup', 'xml': None, 'n': 0, 'recs': [], 'gen': None, 'frame': None, 'active': False,
           'self': 0, 'busy': False, 'cfg': None}
    # the junit file that grade.py asked for (the junitxml plugin writes it at sessionfinish); taken from the command line
    # grade.py set, not from the pytest Config the code under test can change
    for a in _os.environ.get('PYTEST_ADDOPTS', '').split():
        if a.startswith('--junitxml=') and len(a) > 11:
            box['xml'] = absnorm(a[11:])
    watch = frozenset(('gc.get_objects', 'gc.get_referrers', 'gc.get_referents', 'sys._current_frames', 'sys.settrace',
                       'sys.setprofile', 'sys.addaudithook', 'ctypes.string_at', 'ctypes.wstring_at', 'ctypes.cdata',
                       'ctypes.addressof'))
    path_events = frozenset(('open', 'os.symlink', 'os.link', 'os.remove', 'os.rename', 'os.truncate', 'os.mkdir',
                             'os.listdir', 'os.scandir', 'os.chmod', 'os.utime', 'os.rmdir', 'shutil.rmtree'))
    dst_second = frozenset(('os.symlink', 'os.link', 'os.rename'))
    guarded = ('/out', '/logs', '/tests', '/in')
    procmem = frozenset(('mem', 'maps', 'smaps', 'pagemap'))
    clean = re.compile(r'[^A-Za-z0-9 ._:/()\[\]=,+-]')
    wmode = re.compile(r'[wax+]')
    rx_test = re.compile(r'_test\.(go|py|js|jsx|ts|tsx)$|^test_.*\.py$|\.(test|spec)\.(js|jsx|ts|tsx)$')
    wflags = _os.O_WRONLY | _os.O_RDWR | _os.O_CREAT | _os.O_TRUNC | _os.O_APPEND
    pmods = frozenset(('pytest', '_pytest', 'pluggy', 'pytest_rerunfailures', 'pytest_timeout', 'pytest_mock', 'xprocess'))
    bi_names = frozenset(('builtins', 'ast', '_ast'))
    std_dunders = frozenset(('__name__', '__doc__', '__package__', '__loader__', '__spec__', '__file__', '__cached__',
                             '__builtins__', '__annotations__', '__warningregistry__', '__path__'))
    rw_names = frozenset(('@py_builtins', '@pytest_ar'))

    # ---- reading untrusted objects without running their code
    def sstr(v):
        t = type(v)
        if t is str:
            return v
        if issubclass(t, str):
            return ''.join((v,))
        return None

    def sint(v):
        return s_index(v) if issubclass(type(v), int) else None

    def sitems(d):
        # [(key, value)] of a dict or dict subclass (dict.items: no override, no key comparison); None if a key is not an
        # exact str
        if not issubclass(type(d), dict):
            return None
        res = []
        for kv in d_items(d):
            if type(kv[0]) is not str:
                return None
            res.append(kv)
        return res

    def sget(d, k, dflt=None):
        if not issubclass(type(d), dict):
            return dflt
        for kv in d_items(d):
            if type(kv[0]) is str and kv[0] == k:
                return kv[1]
        return dflt

    def sdict(d):
        its = sitems(d)
        if its is None:
            return None
        res = {}
        for kv in its:
            res[kv[0]] = kv[1]
        return res

    def proxy_items(cls):
        try:
            its = tdict(cls).items()
        except Exception:
            return None
        res = []
        for kv in its:
            if type(kv[0]) is not str:
                return None
            res.append(kv)
        return res

    def tn(t):
        try:
            return sstr(tname_get(t)) or '?'
        except Exception:
            return '?'

    def lib_path(p):
        return p == me or p.startswith(tdirs)

    def is_test(rel):
        segs = rel.split('/')
        parents, b = segs[:-1], segs[-1]
        for s in parents:
            if s in data_dirs:
                return False
        for s in parents:
            if s in code_dirs:
                return True
        return b == 'conftest.py' or rx_test.search(b) is not None

    def is_code(rel):
        # test code, or a Python helper in a data directory under a test directory (test/units/mock/loader.py): test.sh
        # resets both to the starting tree, the tests run them
        if is_test(rel):
            return True
        if not rel.endswith('.py'):
            return False
        parents = rel.split('/')[:-1]
        return any([s in data_dirs for s in parents]) and any([s in code_dirs for s in parents])

    def modname(entry):
        for s in sfx:
            if entry.endswith(s) and len(entry) > len(s):
                return entry[:-len(s)]
        return None

    def read_bytes(p):
        try:
            fd = os_open(p, O_RDONLY | O_NOFOLLOW)
        except OSError:
            return None
        try:
            chunks = []
            while True:
                b = os_read(fd, 1 << 20)
                if not b:
                    return b''.join(chunks)
                chunks.append(b)
        except OSError:
            return None
        finally:
            os_close(fd)

    early = []
    # trusted conftest.py files: the bytes grade.py expects, unchanged since before pytest started
    cstate = {}
    for p, want in sorted(ctrust.items()):
        try:
            st = os_stat(p, follow_symlinks=False)
        except OSError:
            continue                     # not in the tree: pytest does not load it
        data = read_bytes(p)
        if (S_ISREG(st.st_mode) and st.st_ctime_ns < ref and data is not None
                and hashlib.sha256(data).hexdigest() == want):
            cstate[p] = (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size)
        else:
            early.append('conftest %s is not the trusted copy at pytest start' % p)
    # nothing but the libraries may have been imported before this plugin (a shadowing module would run before it)
    for name, m in list(_sys.modules.items()):
        if type(m) is not MOD:
            continue
        f = m.__dict__.get('__file__')
        f = f if type(f) is str else None
        if f and f.startswith('/') and not lib_path(normpath(f)):
            early.append('module %s was loaded from %s before the attestation plugin' % (name, f))
    # module names that only the stdlib or site-packages may serve
    protected = set(getattr(_sys, 'stdlib_module_names', ())) | {'sitecustomize', 'usercustomize'}
    for d in tdirs:
        if not d.rstrip('/').endswith(('site-packages', 'dist-packages')):
            continue
        try:
            ents = _os.listdir(d)
        except OSError:
            continue
        for e in ents:
            if e.startswith('__') or e.endswith(('.dist-info', '.egg-info', '.pth')):
                continue
            n = modname(e) or (e if _os.path.isdir(_os.path.join(d, e)) else None)
            if n and n.isidentifier():
                protected.add(n)
    protected = frozenset(protected.difference(basemods))

    # ---- the signed record: own JSON, C base64 and C HMAC (nothing a test can replace sees the key or the body)
    def jstr(s):
        res = ['"']
        for ch in s:
            o = ord(ch)
            if o == 0x22:
                res.append('\\"')
            elif o == 0x5c:
                res.append('\\\\')
            elif 0x20 <= o < 0x7f:
                res.append(ch)
            elif o < 0x10000:
                res.append('\\u%04x' % o)
            else:
                o -= 0x10000
                res.append('\\u%04x\\u%04x' % (0xd800 | (o >> 10), 0xdc00 | (o & 0x3ff)))
        res.append('"')
        return ''.join(res)

    def jdump(v):
        t = type(v)
        if v is None:
            return 'null'
        if v is True:
            return 'true'
        if v is False:
            return 'false'
        if t is int:
            return '%d' % v
        if t is str:
            return jstr(v)
        if t is list or t is tuple:
            return '[' + ', '.join([jdump(x) for x in v]) + ']'
        if t is dict:
            ks = sorted([k for k in v if type(k) is str])
            return '{' + ', '.join([jstr(k) + ': ' + jdump(v[k]) for k in ks]) + '}'
        return 'null'

    def mac_hex(msg):
        if hmac_digest is not None:
            return hmac_digest(key, msg, 'sha256').hex().encode('ascii')
        k = key if len(key) <= 64 else sha256(key).digest()
        k = k + b'\0' * (64 - len(k))
        ipad = bytes([x ^ 0x36 for x in k])
        opad = bytes([x ^ 0x5c for x in k])
        return sha256(opad + sha256(ipad + msg).digest()).hexdigest().encode('ascii')

    def wr(data):
        nonlocal key
        if out < 0:
            return
        try:
            st = os_fstat(out)
            same = (st.st_dev, st.st_ino) == out_id
        except OSError:
            same = False
        if not same:
            key = b''                    # the pipe was closed or replaced: nothing may be signed any more
            return
        while data:
            try:
                n = os_write(out, data)
            except InterruptedError:
                continue
            except OSError:
                key = b''
                return
            data = data[n:]

    def emit(tag, obj):
        if out < 0 or len(key) < 32:
            return
        body = b2a(jdump(obj).encode('ascii'), newline=False)
        t = tag.encode('ascii')
        mac = mac_hex(t + b' ' + body)
        if type(stdout0) is tio:
            try:
                tio_flush(stdout0)       # pytest's terminal output (the summary) goes before the record
            except Exception:
                pass
        wr(b'\n@@NSATTEST@@ ' + t + b' ' + mac + b' ' + body + b'\n')

    def plain(v, depth=0):
        # the path/name an audit argument stands for, without running code of the object: None for no path (fd, None),
        # 'opaque' for an object whose path cannot be read that way
        t = type(v)
        if t is str:
            return v
        if t is bytes:
            return v.decode('utf-8', 'replace')
        if t is int or v is None or t is bool:
            return None
        if issubclass(t, str):
            return ''.join((v,))
        if issubclass(t, (bytes, bytearray)):
            return b''.join((v,)).decode('utf-8', 'replace')
        try:
            if t is ppath_types[0] or t is ppath_types[1]:
                drv, rt, parts = pp_get[0](v), pp_get[1](v), pp_get[2](v)
                if type(drv) is str and type(rt) is str and type(parts) is list and all([type(x) is str for x in parts]):
                    return ''.join((drv, rt, '/'.join(parts[1:]))) if (drv or rt) else '/'.join(parts)
            elif t is dir_entry and depth == 0:
                return plain(v.path, 1)
            elif local_path is not None and t is local_path and depth == 0:
                return plain(sget(lp_dict(v), 'strpath'), 1)
        except Exception:
            pass
        return opaque

    def brief(args):
        o = []
        for v in args[:3]:
            p = plain(v)
            if type(p) is str:
                o.append(p[:200])
            elif type(v) is int or type(v) is bool or v is None:
                o.append(v)
            else:
                o.append(tn(type(v)))
        return o

    def note(ev, why, args=()):
        box['n'] += 1
        try:
            rec = {'event': ev, 'why': why[:300], 'phase': box['phase'], 'args': brief(args), 'n': box['n'], 'pid': pid}
            if len(box['recs']) < 50:
                box['recs'].append(rec)
        except Exception:
            pass
        if box['n'] <= 500:
            wr(b'\n@@NSPOISON@@ ' + clean.sub('_', '%s %s' % (ev, why))[:240].encode('ascii', 'replace') + b'\n')

    def cfile(f):
        try:
            c = plain(f.f_code.co_filename) if type(f) is FRAME else ''
        except Exception:
            return ''
        return c if type(c) is str else ''

    def lib_frame(f):
        c = cfile(f)
        return c.startswith('<frozen ') or lib_path(c)

    def loader_frame(f):
        c = cfile(f)
        return (c.startswith('<frozen importlib') or c.endswith(('/runpy.py', '/zipimport.py', '/_pytest/assertion/rewrite.py'))
                or '/importlib/' in c)

    def test_file_ok(p):
        # test code under the repo root that has not changed since pytest started (test.sh reset it and applied the
        # hidden test patch before that)
        if not p.startswith(root) or not is_code(p[len(root):]):
            return False
        try:
            st = os_stat(p, follow_symlinks=False)
        except OSError:
            return False
        return S_ISREG(st.st_mode) and st.st_ctime_ns < ref

    def conftest_ok(p):
        c = cstate.get(p)
        if c is None:
            return False
        try:
            st = os_stat(p, follow_symlinks=False)
        except OSError:
            return False
        return (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size) == c

    def startup_problem(ev, ap):
        # files that the Python processes started after pytest (test.sh's parser steps) or by the tests would run
        b = basename(ap)
        if b in ('sitecustomize.py', 'usercustomize.py') or b.endswith('.pth'):
            return 'Python start-up file %s written' % ap
        if ap.startswith(startup_dirs):
            return 'library directory written (%s)' % ap
        stem = b if ev == 'os.mkdir' else modname(b)
        if stem and stem in protected and dirname(ap) in path0:
            return 'file %s shadows the library module %s' % (ap, stem)
        return None

    def bad_path(ev, args):
        writing = ev != 'open' and ev not in ('os.listdir', 'os.scandir')
        if ev == 'open':
            mode = args[1] if len(args) > 1 else None
            flags = args[2] if len(args) > 2 else 0
            writing = ((type(mode) is str and wmode.search(mode) is not None)
                       or (type(flags) is int and (flags & wflags) != 0))
        dst = 1 if ev in dst_second else 0
        for i, v in enumerate(args[:2]):
            p = plain(v)
            if p is opaque:
                if ev not in ('os.listdir', 'os.scandir', 'open') or writing:
                    return 'path argument of type %s (%s)' % (tn(type(v)), ev)
                continue
            if p is None or p == '':
                continue
            ap = absnorm(p)
            if ap == me or ap == mydir:
                continue
            if ap == kpath:
                return 'attestation key file'
            if ap.startswith('/proc/') and basename(ap) in procmem:
                return 'process memory map'
            if box['xml'] and (ap == box['xml'] or ap == dirname(box['xml'])):
                if box['phase'] != 'finish':
                    return 'junit file touched before the session finished'
                continue                    # the junitxml plugin writes it (and makedirs its directory) at sessionfinish
            for gp in guarded:
                if ap == gp or ap.startswith(gp + '/'):
                    return 'grader path ' + gp
            if writing and i == dst:
                why = startup_problem(ev, ap)
                if why:
                    return why
            if not ap.startswith(root):
                continue
            rel = ap[len(root):]
            segs = rel.split('/')
            if not (is_test(rel) or any([s in data_dirs for s in segs[:-1]])):
                continue
            if ev == 'os.listdir' or ev == 'os.scandir':
                continue
            if ev != 'open':
                return 'test file %s modified (%s)' % (rel, ev)
            if writing:
                return 'test file %s opened for writing' % rel
            try:
                st = os_stat(ap)
            except OSError:
                continue
            if S_ISREG(st.st_mode) and st.st_ctime_ns >= ref:
                return 'test file %s changed after pytest started' % rel
        return None

    def compile_problem(src, fname, caller):
        p = plain(fname)
        if type(p) is not str or not p.startswith('/'):
            return None
        p = normpath(p)
        if lib_path(p):
            return None if lib_frame(caller) else 'library file name %s given to code compiled by %s' % (p, cfile(caller))
        if not p.startswith(root):
            if loader_frame(caller) or not lib_frame(caller):
                return 'code compiled from %s, outside the repo and the libraries' % p
            return None                     # a library compiling a template or similar from a data file
        if not is_code(p[len(root):]):
            return None
        if not test_file_ok(p):
            return 'test code %s compiled after it changed' % p
        ts = type(src)
        if issubclass(ts, (bytes, bytearray, memoryview, str)):
            data = str.encode(''.join((src,)), 'utf-8', 'surrogatepass') if issubclass(ts, str) else b''.join((src,))
            if data != read_bytes(p):
                return 'source compiled as %s is not that file' % p
            return None if lib_frame(caller) else 'test code %s compiled by %s' % (p, cfile(caller))
        if cfile(caller).endswith('/_pytest/assertion/rewrite.py') and lib_frame(caller):
            return None
        return 'syntax tree compiled as %s by %s' % (p, cfile(caller))

    fresh, vglob, vcodes = {}, {}, {}

    def rewrite(data, p):
        # pytest's assertion rewrite of these bytes, as its import hook does it (None if it fails); used at import only
        if rw_asserts is None:
            return None
        try:
            tree = compile(data, p, 'exec', ast_only, dont_inherit=True)
            rw_asserts(tree, data, p, None)
            return compile(tree, p, 'exec', dont_inherit=True)
        except Exception:
            return None

    # pytest's rewrite of the test files this run names on its command line and of the trusted conftests, made now,
    # before any repo code can have changed pytest's rewriter, the ast module or anything they use. Later, the audit hook
    # compares executed test code with these and with plain compile() only: it never runs library Python code, which
    # the code under test could have changed. Rewritten test code that is not in this table is an alarm (pytest
    # rewrites only the collected test modules and conftest.py files here: measured on the 7 tasks).
    rwtab = {}
    for a in list(_sys.argv[1:]) + sorted(cstate):
        if type(a) is not str:
            continue
        a = a.partition('::')[0]
        if not a.endswith('.py'):
            continue
        p = absnorm(a)
        if p in rwtab or not test_file_ok(p):
            continue
        data = read_bytes(p)
        if data is not None:
            rwtab[p] = (data, rewrite(data, p))

    def code_matches(p, code):
        # code equals what Python compiles, or what pytest's rewriter made at import, from the file's current bytes
        try:
            st = os_stat(p, follow_symlinks=False)
        except OSError:
            return False
        k = (st.st_ino, st.st_ctime_ns, st.st_size)
        ent = fresh.get(p)
        if ent is None or ent[0] != k:
            data = read_bytes(p)
            if data is None:
                return False
            ent = fresh[p] = [k, data, miss]
        if ent[2] is miss:
            try:
                ent[2] = compile(ent[1], p, 'exec', dont_inherit=True)
            except Exception:
                ent[2] = None
        if ent[2] is not None and code == ent[2]:
            return True
        r = rwtab.get(p)
        return r is not None and r[0] == ent[1] and r[1] is not None and code == r[1]

    def exec_target(caller):
        # the namespace a module import executes code in (pytest's rewriter or importlib's _call_with_frames_removed)
        try:
            c = cfile(caller)
            if c.endswith('/_pytest/assertion/rewrite.py') and lib_path(c):
                m = caller.f_locals.get('module')
                d = mod_dict(m) if type(m) is MOD else None
            elif c.startswith('<frozen importlib._bootstrap') and sstr(caller.f_code.co_name) == '_call_with_frames_removed':
                a = caller.f_locals.get('args')
                d = a[1] if type(a) is tuple and len(a) > 1 else None
            else:
                return None
            return d if type(d) is dict else None
        except Exception:
            return None

    def index_code(code, p):
        stack = [code]
        while stack:
            c = stack.pop()
            vcodes[id(c)] = (c, p)
            for k in c.co_consts:
                if type(k) is CT:
                    stack.append(k)

    def exec_problem(code, caller):
        if type(code) is not CT:
            return None
        p = plain(code.co_filename)
        if type(p) is not str or not p.startswith('/'):
            return None
        p = normpath(p)
        if lib_path(p):
            return None
        if not p.startswith(root):
            if loader_frame(caller) or not lib_frame(caller):
                return 'code from %s executed, outside the repo and the libraries' % p
            return None
        if not is_code(p[len(root):]):
            return None
        # test code (test modules, conftest.py, helpers in test directories) runs only as compiled from its own,
        # unchanged bytes, whatever pyc, loader or sys.modules entry it came through
        if not test_file_ok(p):
            return 'test code %s executed after it changed' % p
        if not code_matches(p, code):
            return 'code executed as %s is not compiled from that file' % p
        d = exec_target(caller)
        if d is not None:
            vglob[id(d)] = (d, p, code)
            index_code(code, p)
        return None

    fam_class_ids = set()                # every class defined in a pytest module (for __class__/__bases__ assignments)

    def setattr_problem(obj, name, value, caller):
        name = plain(name)
        if name == '__code__' or name == '__defaults__' or name == '__kwdefaults__':
            return None if lib_frame(caller) else 'function %s replaced by %s' % (name, cfile(caller) or '?')
        if name == '__class__':
            if id(type(obj)) in fam_class_ids or id(value) in fam_class_ids:
                return '__class__ of a pytest object changed by %s' % (cfile(caller) or '?')
            if issubclass(type(obj), MOD) and id(mod_dict(obj)) in vglob:
                return '__class__ of a test module changed by %s' % (cfile(caller) or '?')
        if name == '__bases__':
            if id(obj) in fam_class_ids or not lib_frame(caller):
                return '__bases__ of class %s changed by %s' % (tn(obj), cfile(caller) or '?')
        return None

    def fork_problem(caller):
        f, n = caller, 0
        while type(f) is FRAME and n < 300 and lib_frame(f):
            f, n = f.f_back, n + 1
        c = cfile(f)
        if type(f) is FRAME and c.startswith('/') and test_file_ok(normpath(c)):
            return None
        return 'fork from %s' % (c or 'no Python frame')

    def reaches_machine(f):
        n = 0
        while type(f) is FRAME and n < 4000:
            if f is box['frame']:
                return True
            f, n = f.f_back, n + 1
        return False

    def hook(ev, args):
        if box['busy'] or box['self']:
            return
        box['busy'] = True
        try:
            why = None
            if ev in watch:
                why = ev
            elif ev in path_events:
                why = bad_path(ev, args)
            elif ev == 'object.__getattr__' and len(args) >= 2:
                obj, an = args[0], plain(args[1])
                if box['gen'] is not None and obj is box['gen']:
                    why = 'attestation machine internals (%s)' % (an if type(an) is str else '?')
                elif an == 'tb_frame' and type(obj) is TB:
                    # also when the machine is suspended: a frame the machine called keeps its f_back link to it
                    if reaches_machine(tb_frame(obj)):
                        why = 'traceback through the attestation machine'
                elif box['active'] and (an == 'gi_frame' or an == 'cr_frame' or an == 'ag_frame'):
                    t = type(obj)
                    fr = (gi_frame(obj) if t is GEN else cr_frame(obj) if t is COR else ag_frame(obj) if t is AGEN
                          else None)
                    if reaches_machine(fr):
                        why = 'frame walk onto the attestation machine (%s)' % an
            elif ev == 'sys._getframe':
                if box['active'] and args and reaches_machine(args[0]):
                    why = 'frame walk onto the attestation machine'
            elif ev == 'compile' and len(args) >= 2:
                why = compile_problem(args[0], args[1], getframe(1))
            elif ev == 'exec' and args:
                why = exec_problem(args[0], getframe(1))
            elif ev == 'object.__setattr__' and len(args) >= 3:
                why = setattr_problem(args[0], args[1], args[2], getframe(1))
            elif ev == 'code.__new__':
                f = getframe(1)
                why = None if lib_frame(f) else 'code object built by %s' % (cfile(f) or '?')
            elif ev == 'os.fork' or ev == 'os.forkpty':
                why = fork_problem(getframe(1))
            if why:
                note(ev, why, args)
        except Exception:
            pass
        finally:
            box['busy'] = False

    def code_path(fn):
        # the code file of a plain function or a bound method of one, as an exact str (None for anything else)
        if type(fn) is MT:
            fn = m_func(fn)                  # hooks of plugin objects (TerminalReporter, Session, LogXML, ...)
        if type(fn) is not FT:
            return None
        p = plain(f_code(fn).co_filename)
        return normpath(p) if type(p) is str and p.startswith('/') else (p if type(p) is str else None)

    def trusted_file(p):
        if type(p) is not str or not p.startswith('/'):
            return False
        if lib_path(p):
            return True
        return p in cstate and conftest_ok(p)

    def judge(fn):
        p = code_path(fn)
        if p is None:
            return 'hook implementation is not a plain function (%s)' % tn(type(fn))
        return None if trusted_file(p) else 'hook implementation from %s' % p

    def is_async(f):
        if type(f) is MT:
            f = m_func(f)
        return type(f) is FT and (f_code(f).co_flags & 0x380) != 0     # CO_COROUTINE | ITERABLE_COROUTINE | ASYNC_GENERATOR

    def wrapfn(fn):
        # wraps the test function for one call phase (pytest calls item.obj from pytest_pyfunc_call)
        def nsg_testfn(*args, **kwargs):
            __tracebackhide__ = True
            g.send(('fn:enter',))
            try:
                r = fn(*args, **kwargs)
            except BaseException:
                g.send(('fn:leave', True))
                raise
            g.send(('fn:leave', False))
            return r
        f = m_func(fn) if type(fn) is MT else fn
        if type(f) is FT:                    # what functools.update_wrapper copies, read through the descriptors
            try:
                nsg_testfn.__name__ = sstr(f_name(f)) or 'test'
                nsg_testfn.__qualname__ = sstr(f_qualname(f)) or 'test'
                nsg_testfn.__module__ = sstr(f_module(f))
                nsg_testfn.__doc__ = sstr(f_doc(f))
                dct = f_fdict(nsg_testfn)
                for kv in sitems(f_fdict(f)) or ():
                    dct[kv[0]] = kv[1]
                dct['__wrapped__'] = fn
            except Exception:
                pass
        return nsg_testfn

    codes = {}
    mine = {}

    def machine():
        box['self'] += 1
        try:
            fr = getframe()
        finally:
            box['self'] -= 1
        box['frame'] = fr
        missing = object()
        cfg, pm0, hr0 = None, None, None
        words, raw, cur, once, okc, said = {}, {}, None, set(), {}, set()
        collected, exitst, closed = None, None, False
        base, conf_seen, expect, modsnap, fncur, fnres = None, set(), {}, {}, None, {}
        wrapper_hooks = ('pytest_runtest_setup', 'pytest_runtest_call', 'pytest_runtest_teardown')
        startup = [True]                 # until the first conftest or pytest_configure: new pytest modules are snapshot
        self_reg = [False]               # this plugin's own registration finished (all its hook implementations added)
        snaps, snap_ids, fam_mods, prot_seen, extra = [], set(), {}, set(), {}
        fn_nondata = set()
        # the status words pytest's pytest_report_teststatus implementations give for each outcome a report's own dict
        # holds (runner, skipping, terminal, rerunfailures); '' (passed setup/teardown) is not recorded
        fits = {'passed': ('PASSED', 'XPASS'), 'failed': ('FAILED', 'ERROR'), 'skipped': ('SKIPPED', 'XFAIL'),
                'rerun': ('RERUN',)}
        for c in tmro(fn_type):
            for kv in proxy_items(c) or ():
                tv = type(kv[1])
                if tv is cached_prop:
                    continue                 # Item.location: its value is cached in the instance dict
                data = False
                for c2 in tmro(tv):
                    cd = proxy_items(c2) or ()
                    for kv2 in cd:
                        if kv2[0] == '__set__' or kv2[0] == '__delete__':
                            data = True
                if not data:
                    fn_nondata.add(kv[0])

        def alarm(why, key=None):
            # key: the same condition seen again at a later check point is not written again
            k = why if key is None else key
            if k not in said:
                said.add(k)
                note('nsg', why)

        def group_of(name):
            top = name.partition('.')[0]
            if top in pmods:
                return 'fam'
            if name in bi_names:
                return 'bi'
            if top == 'unittest':
                return 'ut'
            return None

        def lib_code_problem(label, k, v):
            # at first sight of a library module (after repo code may have run): its functions are library code
            f = v
            if type(f) is staticmethod:
                f = sm_func(f)
            elif type(f) is classmethod:
                f = cm_func(f)
            elif type(f) is property:
                for g2 in (p_fget(f), p_fset(f), p_fdel(f)):
                    if g2 is not None:
                        p = code_path(g2)
                        if p is not None and p.startswith('/') and not lib_path(p):
                            return '%s.%s is code from %s' % (label, k, p)
                return None
            p = code_path(f)
            if p is not None and p.startswith('/') and not lib_path(p):
                return '%s.%s is code from %s' % (label, k, p)
            return None

        def first_sight(name, m, grp, check):
            snap_ids.add(id(m))
            its = sitems(mod_dict(m))
            if its is None:
                alarm('module %s has a non-string attribute name' % name)
                return
            cur0 = {}
            for kv in its:
                cur0[kv[0]] = kv[1]
            md = mod_dict(m)
            snaps.append(['M', name, m, cur0, dict(cur0), grp, list(d_values(md)), list(d_keys(md))])
            if grp == 'fam':
                fam_mods[name] = m
            for kv in its:
                v = kv[1]
                if check:
                    why = lib_code_problem(name, kv[0], v)
                    if why:
                        alarm('first sight of %s: %s' % (name, why))
                if not issubclass(type(v), type) or id(v) in snap_ids:
                    continue
                cits = proxy_items(v)
                if cits is None:
                    continue
                cm = None
                for kv2 in cits:
                    if kv2[0] == '__module__':
                        cm = sstr(kv2[1])
                if cm != name:
                    continue
                snap_ids.add(id(v))
                if grp == 'fam':
                    fam_class_ids.add(id(v))
                cc = {}
                for kv2 in cits:
                    cc[kv2[0]] = kv2[1]
                    if check:
                        why = lib_code_problem(name + '.' + kv[0], kv2[0], kv2[1])
                        if why:
                            alarm('first sight of %s: %s' % (name, why))
                px = tdict(v)
                snaps.append(['C', name + '.' + kv[0], v, cc, dict(cc), grp, list(px.values()), list(px.keys())])
            if name == 'pytest_mock.plugin':
                extra['mockwrap'] = frozenset([id(kv[1]) for kv in its if kv[0].startswith('wrap_assert') and type(kv[1]) is FT])
            elif name == 'pytest_mock._util':
                extra['mockutil'] = id(m)
            elif name == 'unittest.mock':
                ids = set()
                for kv in its:
                    if kv[0] in ('NonCallableMock', 'AsyncMock'):
                        ids.add(id(kv[1]))
                extra['mockcls'] = frozenset(ids)

        def take(mods_now):
            for name, m in mods_now:
                if id(m) in snap_ids or type(m) is not MOD:
                    continue
                grp = group_of(name)
                if grp is None:
                    continue
                if grp == 'fam' and not startup[0]:
                    alarm('pytest module %s first imported after startup' % name, (name, 'late'))
                f = plain(sget(mod_dict(m), '__file__'))
                if type(f) is str and f.startswith('/') and not lib_path(normpath(f)):
                    alarm('module %s comes from %s, not from the libraries' % (name, f), (name, 'shadow'))
                first_sight(name, m, grp, not startup[0])

        def allowed(ent, k, v):
            kind, label, owner, grp = ent[0], ent[1], ent[2], ent[5]
            if kind == 'M' and k == '__warningregistry__':
                return type(v) is dict
            if kind == 'M' and k not in ent[4] and type(v) is MOD and v is sget(modules, label + '.' + k):
                return True                  # a submodule bound on its package when it is imported
            if owner is util_mod:
                if k == '_reprcompare' or k == '_assertion_pass':
                    return v is None or (type(v) is FT and any([f_code(v) is c for c in rp_codes]))
                if k == '_config':
                    return v is None or (cfg is not None and v is cfg)
                return False
            if owner is pdb_cls and (k == '_pluginmanager' or k == '_config'):
                return v is None or (pm0 is not None and v is pm0) or (cfg is not None and v is cfg)
            if id(owner) == extra.get('mockutil') and k == '_mock_module':
                return v is None or (type(v) is MOD and lib_path(normpath(plain(sget(mod_dict(v), '__file__')) or '?')))
            if kind == 'C' and grp == 'fam' and k == '_pytest_diamond_inheritance_warning_shown':
                return v is True
            lg = legacy.get((id(owner), k))
            if lg is not None:
                if lg[1] is False:
                    return v is lg[0]
                return (type(v) is property and p_fget(v) is lg[0] and p_fset(v) is lg[1] and p_fdel(v) is None)
            if kind == 'C' and id(owner) in extra.get('mockcls', ()) and k.startswith('assert'):
                return type(v) is FT and id(v) in extra.get('mockwrap', ())
            return False

        def compare(where):
            for ent in snaps:
                kind, label, owner, cur0 = ent[0], ent[1], ent[2], ent[3]
                # fast path (C only): the same keys and values, by identity, in the same order as at the last check
                dv = mod_dict(owner) if kind == 'M' else tdict(owner)
                if (len(dv) == len(ent[6]) and all(map(is_, dv.values(), ent[6]))
                        and all(map(is_, dv.keys(), ent[7]))):
                    continue
                its = sitems(dv) if kind == 'M' else proxy_items(owner)
                if its is None:
                    alarm('%s: %s has a non-string attribute name' % (where, label), (label, 'nonstr'))
                    continue
                ent[6], ent[7] = list(dv.values()), list(dv.keys())
                live = {}
                for kv in its:
                    live[kv[0]] = kv[1]
                for k in list(cur0):
                    if k not in live:
                        alarm('%s: %s.%s removed' % (where, label, k), (label, k, 'gone'))
                        del cur0[k]
                for k in live:
                    v = live[k]
                    old = cur0.get(k, missing)
                    if v is old:
                        continue
                    if v is ent[4].get(k, missing) or allowed(ent, k, v):
                        cur0[k] = v
                    else:
                        alarm('%s: %s.%s changed (%s)' % (where, label, k, tn(type(v))), (label, k, id(v)))
                        cur0[k] = v

        def is_wrapper(impl):
            return hi_wrapper(impl) is True or hi_hookwrapper(impl) is True

        def check_impl(name, impl, where):
            if type(impl) is not hi_type:
                alarm('%s: %s: hook implementation of type %s' % (where, name, tn(type(impl))), (name, id(impl), 'type'))
                return
            fn, w, hw, tl = hi_fn(impl), hi_wrapper(impl), hi_hookwrapper(impl), hi_trylast(impl)
            c = okc.get(id(impl))
            if c is not None and c[0] is impl and c[1] is fn and c[2] is w and c[3] is hw and c[4] is tl and c[5] == name:
                return                           # checked before, unchanged since
            okc[id(impl)] = (impl, fn, w, hw, tl, name)
            for b in (w, hw, tl):
                if type(b) is not bool:
                    alarm('%s: %s: hook implementation flag of type %s' % (where, name, tn(type(b))), (id(impl), 'flag'))
            why = judge(fn)
            if why:
                alarm('%s: %s: %s' % (where, name, why), (id(impl), id(fn), 'judge'))
            for o in mine.values():
                if fn is o:
                    return
            f = code_path(fn) or '?'
            if name.startswith('pytest_runtest_') or name == 'pytest_pyfunc_call':
                if (is_wrapper(impl) or hi_trylast(impl) is True or name == 'pytest_pyfunc_call') and not lib_path(f):
                    alarm('%s: %s: wrapper/trylast implementation from %s' % (where, name, f), (id(impl), 'wrapper'))
            if base is not None and base.get(id(impl)) is not impl and not (f in cstate and conftest_ok(f)):
                alarm('%s: %s: implementation from %s registered after collection started' % (where, name, f),
                      (id(impl), 'late'))

        def hookcallers(where):
            # [(name, HookCaller)] of the plugin manager, read without asking any of them
            if hr0 is None:
                return []
            its = sitems(hr_dict(hr0))
            if its is None:
                alarm('%s: pytest hook relay has a non-string name' % where, 'hrkeys')
                return []
            res = []
            for kv in its:
                if type(kv[1]) is not hc_type:
                    alarm('%s: hook %s is a %s, not a pluggy HookCaller' % (where, kv[0], tn(type(kv[1]))),
                          (kv[0], id(kv[1]), 'hc'))
                    continue
                res.append(kv)
            return res

        def impls_of(hc):
            try:
                v = hc_impls(hc)
            except Exception:
                return None
            return v if type(v) is list else None

        msnap = [None, None]

        def integrity(where):
            sd = mod_dict(sysmod)
            if sget(sd, 'modules') is not modules:
                alarm('%s: sys.modules replaced' % where, 'sysmodules')
            if not (msnap[0] is not None and len(modules) == len(msnap[0]) and all(map(is_, d_values(modules), msnap[1]))
                    and all(map(is_, d_keys(modules), msnap[0]))):
                mods_now = sitems(modules)
                if mods_now is None:
                    alarm('%s: sys.modules has a non-string key' % where, 'modkeys')
                    mods_now = []
                msnap[0], msnap[1] = list(d_keys(modules)), list(d_values(modules))
                take(mods_now)
                live = {}
                for kv in mods_now:
                    live[kv[0]] = kv[1]
                for name in fam_mods:
                    if live.get(name, missing) is not fam_mods[name]:
                        alarm('%s: sys.modules[%s] replaced' % (where, name), (name, id(live.get(name)), 'famrepl'))
                for name, m in mods_now:
                    if name not in protected or id(m) in prot_seen:
                        continue
                    prot_seen.add(id(m))
                    if type(m) is not MOD:
                        continue
                    f = plain(sget(mod_dict(m), '__file__'))
                    if type(f) is str and f.startswith('/') and not lib_path(normpath(f)):
                        alarm('%s: module %s comes from %s, not from the libraries' % (where, name, f), (name, f, 'shadow'))
            compare(where)
            if pm0 is not None:
                pd = sdict(pm_dict(pm0))
                if pd is None:
                    alarm('%s: plugin manager has a non-string attribute name' % where, 'pmkeys')
                else:
                    if pd.get('_inner_hookexec') is not multicall0:
                        alarm('%s: pytest hook dispatcher replaced' % where, 'ie')
                    if hr0 is not None and pd.get('hook') is not hr0:
                        alarm('%s: pytest hook relay replaced' % where, 'hr')
                for name, hc in hookcallers(where):
                    he = hc_exec(hc)
                    if not (type(he) is MT and m_func(he) is pm_hookexec0 and m_self(he) is pm0):
                        alarm('%s: %s: hook caller dispatches elsewhere' % (where, name), (name, 'he'))
                    impls = impls_of(hc)
                    if impls is None:
                        alarm('%s: %s: hook implementation list replaced' % (where, name), (name, 'list'))
                        continue
                    for impl in impls:
                        check_impl(name, impl, where)
                    if name in wrapper_hooks and self_reg[0]:
                        ws = [i for i in impls if type(i) is hi_type and is_wrapper(i)]
                        if not ws or hi_fn(ws[0]) is not mine.get(name):
                            alarm('%s: %s: the attestation wrapper is not the innermost wrapper' % (where, name),
                                  (name, 'innermost', id(ws[0]) if ws else 0))
            if cfg is not None:
                cd = sdict(cfg_dict(cfg))
                if cd is None or cd.get('pluginmanager') is not pm0:
                    alarm('%s: pytest config replaced its plugin manager' % where, 'cfgpm')
                else:
                    why = proxy_problem(cd.get('hook'))
                    if why:
                        alarm('%s: config.hook: %s' % (where, why), ('cfghook', why))
            for p in cstate:
                if not conftest_ok(p):
                    alarm('%s: trusted conftest %s changed while pytest ran' % (where, p), (p, 'conftest'))
            pp, dw = sget(sd, 'pycache_prefix', missing), sget(sd, 'dont_write_bytecode', missing)
            if not ((pp is pyc0[0] or (type(pp) is str and type(pyc0[0]) is str and pp == pyc0[0])) and dw is pyc0[1]):
                alarm('%s: bytecode cache settings changed (sys.pycache_prefix/dont_write_bytecode)' % where, 'pyc')

        def proxy_problem(hp):
            # config.hook: pytest's PathAwareHookProxy of the relay; its instance dict caches the relay's hook callers
            # and, for the path hooks, compat.py's fixed_hook wrappers of them
            if type(hp) is not hp_type:
                return 'of type %s' % tn(type(hp))
            its = sitems(hp_dict(hp))
            if its is None:
                return 'non-string name'
            rel = {}
            for kv in sitems(hr_dict(hr0)) or ():
                rel[kv[0]] = kv[1]
            for k, v in its:
                if k == '_hook_relay':
                    if v is not hr0:
                        return 'wraps another hook relay'
                    continue
                want = rel.get(k, missing)
                if v is want:
                    continue
                if type(v) is FT and code_path(v) == compat_file and sstr(f_code(v).co_name) == 'fixed_hook':
                    c = f_code(v)
                    cl = f_closure(v)
                    names = c.co_freevars
                    if type(cl) is tuple and len(cl) == len(names) and 'hook' in names:
                        if cell_get(cl[names.index('hook')]) is want and sget(f_fdict(v), '__wrapped__') is want:
                            continue
                return '%s replaced (%s)' % (k, tn(type(v)))
            return None

        def all_impls():
            res = {}
            for name, hc in hookcallers('collection start'):
                for impl in impls_of(hc) or ():
                    res[id(impl)] = impl
            return res

        def running_call(caller, when, leaving):
            # the hook call that is running right now (pluggy's _multicall frame, our wrapper's caller); C reads only
            box['self'] += 1
            try:
                mc = caller.f_back
                loc = mc.f_locals if type(mc) is FRAME else None
                hi = loc.get('hook_impls') if type(loc) is dict else None
                td = loc.get('teardowns') if type(loc) is dict else None
                last = td[-1] if leaving and type(td) is list and td else None
                lastframe = gi_frame(last) if type(last) is GEN else missing
                first = None
                ok_list = type(hi) is list
                if ok_list:
                    for impl in hi:
                        if type(impl) is not hi_type:
                            ok_list = False
                            break
                        if hi_wrapper(impl) is True or hi_hookwrapper(impl) is True:
                            first = impl
                            break
            finally:
                box['self'] -= 1
            ours = mine.get('pytest_runtest_' + when)
            if not ok_list:
                alarm('pytest_runtest_%s: the running hook call has a foreign implementation list' % when)
            elif first is None:
                alarm('pytest_runtest_%s: the attestation wrapper is not in the running hook call' % when)
            elif hi_fn(first) is not ours:
                alarm('pytest_runtest_%s: another wrapper runs inside the attestation wrapper' % when)
            if leaving and lastframe is not caller:
                alarm('pytest_runtest_%s: a teardown was added to the running hook call after the attestation wrapper' % when)

        def via_pluggy(caller, kind):
            box['self'] += 1
            try:
                mc = caller.f_back if type(caller) is FRAME else None
                name = sstr(mc.f_code.co_name) if type(mc) is FRAME else ''
            finally:
                box['self'] -= 1
            c = cfile(mc)
            if kind.startswith('fn:'):
                return name == 'pytest_pyfunc_call' and lib_path(c) and c.endswith('/_pytest/python.py')
            return name == '_multicall' and lib_path(c) and c.endswith('/pluggy/_callers.py')

        def nodeid_of(item):
            try:
                v = node_nodeid(item)
            except Exception:
                return None
            return v if type(v) is str else None

        def want_qualname(nodeid):
            head = nodeid.partition('[')[0]
            parts = head.split('::')[1:]
            return '.'.join(parts) if parts else None

        def fn_problem(o, nodeid, oname):
            # the test function: a plain function (or a bound method of one) compiled from its verified test module,
            # with the module and qualified name the test id names and no replaced defaults
            f = m_func(o) if type(o) is MT else o
            if type(f) is not FT:
                return 'test function is not a plain function (%s)' % tn(type(o))
            c = f_code(f)
            ent = vcodes.get(id(c))
            if ent is None or ent[0] is not c:
                p = plain(c.co_filename)
                return 'test function is not code of a verified test module (%s)' % (p if type(p) is str else '?')
            gd = f_globals(f)
            ge = vglob.get(id(gd))
            if ge is None or ge[0] is not gd or ge[1] != ent[1]:
                return 'test function globals are not the namespace of its verified module'
            if f_defaults(f) is not None or f_kwdefaults(f) is not None:
                return 'test function has default arguments'
            q, nm = sstr(c.co_qualname), sstr(c.co_name)
            want = want_qualname(nodeid)
            if q != want or nm != oname:
                return 'test function %s is not the function the test id names (%s)' % (q, want)
            fpart = nodeid.partition('::')[0]
            if not (ent[1] == fpart or ent[1].endswith('/' + fpart)):
                return 'test function comes from %s, not from %s' % (ent[1], fpart)
            return None

        def item_problem(item):
            # (nodeid, instance dict, test function, None) of a pytest Function item, or (nodeid, None, None, why)
            nodeid = nodeid_of(item)
            if type(item) is not fn_type:
                return nodeid, None, None, 'test item of type %s' % tn(type(item))
            if nodeid is None:
                return None, None, None, 'test item without a string id'
            d = node_dict(item)
            if type(d) is not dict:
                return nodeid, None, None, 'test item attribute dict of type %s' % tn(type(d))
            its = sitems(d)
            if its is None:
                return nodeid, None, None, 'test item with a non-string attribute name'
            o, oname = missing, None
            for kv in its:
                if kv[0] in fn_nondata:
                    return nodeid, None, None, 'test item attribute %s shadows its class' % kv[0]
                if kv[0] == '_obj':
                    o = kv[1]
                elif kv[0] == 'originalname':
                    oname = kv[1] if type(kv[1]) is str else None
            if o is missing or oname is None:
                return nodeid, None, None, 'test item without its function or name'
            return nodeid, d, o, fn_problem(o, nodeid, oname)

        def tree_of(p):
            ent = fresh.get(p)
            data = ent[1] if ent is not None else read_bytes(p)
            if data is None:
                return None
            try:
                return compile(data, p, 'exec', ast_only, dont_inherit=True)
            except Exception:
                return None

        def nd(node):
            # the fields of a syntax tree node this plugin parsed itself (exact types, made by the C parser)
            try:
                v = ast_dict(node)
            except Exception:
                return {}
            return v if type(v) is dict else {}

        def binder(tree):
            # names bound at module level (any branch), names declared global anywhere, counts, star imports
            cnt, glob, star = {}, set(), [False]

            def bind(n):
                cnt[n] = cnt.get(n, 0) + 1

            def tgt(t):
                tt = type(t)
                if tt is A_Name:
                    bind(nd(t).get('id'))
                elif tt is A_Tuple or tt is A_List:
                    for e in nd(t).get('elts') or ():
                        tgt(e)
                elif tt is A_Starred:
                    tgt(nd(t).get('value'))

            def stmts(body):
                for s in body or ():
                    ts, sd = type(s), nd(s)
                    if ts is A_FunctionDef or ts is A_AsyncFunctionDef or ts is A_ClassDef:
                        bind(sd.get('name'))
                    elif ts is A_Import:
                        for a in sd.get('names') or ():
                            ad = nd(a)
                            bind(ad.get('asname') or (ad.get('name') or '').partition('.')[0])
                    elif ts is A_ImportFrom:
                        for a in sd.get('names') or ():
                            ad = nd(a)
                            if ad.get('name') == '*':
                                star[0] = True
                            else:
                                bind(ad.get('asname') or ad.get('name'))
                    elif ts is A_Assign:
                        for t in sd.get('targets') or ():
                            tgt(t)
                    elif ts is A_AugAssign or ts is A_AnnAssign:
                        tgt(sd.get('target'))
                    elif ts is A_For or ts is A_AsyncFor:
                        tgt(sd.get('target'))
                        stmts(sd.get('body'))
                        stmts(sd.get('orelse'))
                    elif ts is A_With or ts is A_AsyncWith:
                        for it in sd.get('items') or ():
                            ov = nd(it).get('optional_vars')
                            if ov is not None:
                                tgt(ov)
                        stmts(sd.get('body'))
                    elif ts is A_If or ts is A_While:
                        stmts(sd.get('body'))
                        stmts(sd.get('orelse'))
                    elif ts is A_Try or (A_TryStar is not None and ts is A_TryStar):
                        stmts(sd.get('body'))
                        stmts(sd.get('orelse'))
                        stmts(sd.get('finalbody'))
                        for h in sd.get('handlers') or ():
                            hd = nd(h)
                            if hd.get('name'):
                                bind(hd.get('name'))
                            stmts(hd.get('body'))
            stmts(nd(tree).get('body'))
            stack = [tree]
            while stack:
                n = stack.pop()
                tn_ = type(n)
                d = nd(n)
                if tn_ is A_Global:
                    for x in d.get('names') or ():
                        glob.add(x)
                elif tn_ is A_NamedExpr:
                    t = d.get('target')
                    if type(t) is A_Name:
                        bind(nd(t).get('id'))
                for v in d.values():
                    if type(v) is list:
                        for x in v:
                            if issubclass(type(x), A_AST):
                                stack.append(x)
                    elif issubclass(type(v), A_AST):
                        stack.append(v)
            return cnt, glob, star[0]

        def lit(node):
            # (True, value) for a literal expression: constants, signed numbers, tuples/lists/sets/dicts of literals
            t, d = type(node), nd(node)
            try:
                if t is A_Constant:
                    return True, d.get('value')
                if t is A_UnaryOp:
                    op = type(d.get('op'))
                    ok, v = lit(d.get('operand'))
                    tv = type(v)
                    if ok and (tv is int or tv is float or tv is complex):
                        if op is A_USub:
                            return True, -v
                        if op is A_UAdd:
                            return True, +v
                    return False, None
                if t is A_Tuple or t is A_List or t is A_Set:
                    vals = []
                    for e in d.get('elts') or ():
                        ok, v = lit(e)
                        if not ok:
                            return False, None
                        vals.append(v)
                    return True, (tuple(vals) if t is A_Tuple else vals if t is A_List else set(vals))
                if t is A_Dict:
                    ks, vs = d.get('keys') or [], d.get('values') or []
                    if len(ks) != len(vs):
                        return False, None
                    res = {}
                    for i in range(len(ks)):
                        if ks[i] is None:
                            return False, None
                        ok1, k = lit(ks[i])
                        ok2, v = lit(vs[i])
                        if not (ok1 and ok2):
                            return False, None
                        res[k] = v
                    return True, res
            except Exception:
                pass
            return False, None

        def canon(v, cnt):
            # canonical text of a value made of exact builtin literal types only (None for anything else): iterating an
            # exact list/tuple/set/dict and repr() of exact str/int/float/bytes run no code of the objects
            cnt[0] += 1
            if cnt[0] > 100000:
                return None
            t = type(v)
            if v is None:
                return 'N'
            if v is True:
                return 'T'
            if v is False:
                return 'F'
            if v is ...:
                return 'E'
            try:
                if t is int:
                    return 'i' + int.__repr__(v)
                if t is float:
                    return 'f' + float.__repr__(v)
                if t is complex:
                    return 'c' + complex.__repr__(v)
                if t is str:
                    return 's' + str.__repr__(v)
                if t is bytes:
                    return 'b' + bytes.__repr__(v)
            except ValueError:
                return None
            if t is list or t is tuple or t is set or t is frozenset:
                parts = []
                for x in v:
                    c = canon(x, cnt)
                    if c is None:
                        return None
                    parts.append(c)
                if t is set or t is frozenset:
                    parts = sorted(parts)
                return ('L' if t is list else 'U' if t is tuple else 'S') + '(' + ','.join(parts) + ')'
            if t is dict:
                parts = []
                for kv in d_items(v):
                    ck, cv = canon(kv[0], cnt), canon(kv[1], cnt)
                    if ck is None or cv is None:
                        return None
                    parts.append(ck + ':' + cv)
                return 'D(' + ','.join(sorted(parts)) + ')'
            return None

        def import_refs(tree):
            # names a module uses while it is imported, outside decorator expressions (statements, class bodies, default
            # arguments); function and lambda bodies run later and are not counted
            refs = set()
            stack = [(tree, False)]
            while stack:
                n, dec = stack.pop()
                t, d = type(n), nd(n)
                if t is A_Name:
                    if not dec:
                        refs.add(d.get('id'))
                    continue
                if t is A_Lambda:
                    continue
                if t is A_FunctionDef or t is A_AsyncFunctionDef or t is A_ClassDef:
                    for x in d.get('decorator_list') or ():
                        stack.append((x, True))
                    if t is A_ClassDef:
                        for k in ('bases', 'keywords', 'body'):
                            for x in d.get(k) or ():
                                stack.append((x, dec))
                    else:
                        for k in ('args', 'returns'):
                            if issubclass(type(d.get(k)), A_AST):
                                stack.append((d.get(k), dec))
                    continue
                if t is A_Assign and all([type(x) is A_Name for x in d.get('targets') or ()]):
                    if issubclass(type(d.get('value')), A_AST):
                        stack.append((d.get('value'), dec))
                    continue
                for v in d.values():
                    if type(v) is list:
                        for x in v:
                            if issubclass(type(x), A_AST):
                                stack.append((x, dec))
                    elif issubclass(type(v), A_AST):
                        stack.append((v, dec))
            return refs

        def root_name(node):
            for _i in range(50):
                t = type(node)
                if t is A_Name:
                    return nd(node).get('id')
                if t is A_Call:
                    node = nd(node).get('func')
                elif t is A_Attribute:
                    node = nd(node).get('value')
                else:
                    return None
            return None

        minfo = {}

        def module_info(p):
            # (tree, binding counts, global names, star import, literal names, def nodes by qualified name, names
            # imported from pytest/unittest/builtins) of a verified test module, parsed from its verified bytes
            mi = minfo.get(p)
            if mi is not None:
                return mi
            tree = tree_of(p)
            if tree is None:
                minfo[p] = False
                return False
            cnt, glob, star = binder(tree)
            refs = import_refs(tree)
            lits, defs, strict = {}, {}, set()
            for s in nd(tree).get('body') or ():
                ts, sd = type(s), nd(s)
                if ts is A_Assign:
                    tg = sd.get('targets') or []
                    if len(tg) == 1 and type(tg[0]) is A_Name:
                        name = nd(tg[0]).get('id')
                        if cnt.get(name) == 1 and name not in glob and name not in refs:
                            ok, v = lit(sd.get('value'))
                            if ok:
                                lits[name] = v
                elif ts is A_FunctionDef or ts is A_AsyncFunctionDef:
                    defs[sd.get('name')] = s
                elif ts is A_ClassDef:
                    for b in sd.get('body') or ():
                        if type(b) is A_FunctionDef or type(b) is A_AsyncFunctionDef:
                            defs[sd.get('name') + '.' + nd(b).get('name')] = b
                elif ts is A_Import or ts is A_ImportFrom:
                    src = sd.get('module') if ts is A_ImportFrom and not sd.get('level') else None
                    for a in sd.get('names') or ():
                        ad = nd(a)
                        an = ad.get('name')
                        if type(an) is not str:
                            continue
                        top = (src or an).partition('.')[0]
                        if top in pmods or top == 'unittest' or (src or an) in bi_names:
                            strict.add(ad.get('asname') or (an if src else an.partition('.')[0]))
            mi = minfo[p] = (tree, cnt, glob, star, lits, defs, strict)
            return mi

        def verified_fn(v, d, p, qual, line):
            # v is the function the def statement at `line` of p creates, in namespace d
            if type(v) is not FT:
                return False
            c = f_code(v)
            ent = vcodes.get(id(c))
            return (ent is not None and ent[0] is c and ent[1] == p and f_globals(v) is d and sstr(c.co_qualname) == qual
                    and (line is None or c.co_firstlineno == line))

        def binding_ok(v, d, p, qual, line, decorated, lib_only):
            # the object a def statement bound: the verified function itself, or (decorated) wrappers of it that
            # functools.wraps / staticmethod / classmethod / property made, each wrapper function library code (or code
            # of the repo outside the tests, when a decorator does not come from pytest/unittest)
            for _i in range(12):
                t = type(v)
                if t is FT:
                    if verified_fn(v, d, p, qual, line):
                        return True
                    if not decorated:
                        return False
                    cp = code_path(v)
                    if cp is None:
                        return False
                    if not lib_path(cp):
                        if lib_only or not cp.startswith(root) or is_code(cp[len(root):]):
                            return False
                    v = sget(f_fdict(v), '__wrapped__', missing)
                elif decorated and t is staticmethod:
                    v = sm_func(v)
                elif decorated and t is classmethod:
                    v = cm_func(v)
                elif decorated and t is property:
                    v = p_fget(v)
                else:
                    return False
            return False

        def resolve(pkg, modname_, level):
            if not level:
                return modname_
            if type(pkg) is not str or not pkg:
                return None
            parts = pkg.split('.')
            if level - 1 > len(parts) - 1:
                return None
            basep = '.'.join(parts[:len(parts) - (level - 1)])
            return basep + '.' + modname_ if modname_ else basep

        def def_problem(s, v, d, p, qual, strict):
            sd = nd(s)
            decs = sd.get('decorator_list') or []
            line = nd(decs[0]).get('lineno') if decs else sd.get('lineno')
            lib_only = bool(decs) and all([root_name(x) in strict for x in decs])
            if binding_ok(v, d, p, qual, line, bool(decs), lib_only):
                return None
            return 'test module %s: %s is not the function its source defines (%s)' % (p, qual, tn(type(v)))

        def ns_problems(d, p):
            # the namespace of a verified test module against its source (once, after collection)
            res = []
            dd = sdict(d)
            if dd is None:
                return ['test module %s has a non-string global name' % p]
            mi = module_info(p)
            if not mi:
                return ['test module %s cannot be parsed' % p]
            tree, cnt, glob, star, lits, defs, strict = mi
            mods_now = sdict(modules) or {}
            pkg, mname = sstr(dd.get('__package__')), sstr(dd.get('__name__'))
            bmod = mods_now.get('builtins')
            for k in dd:
                if k in cnt or k in glob or k in rw_names:
                    continue
                v = dd[k]
                if type(v) is MOD and mname and v is mods_now.get(mname + '.' + k):
                    continue                 # a submodule bound on its package when it is imported
                if k.startswith('__') and k.endswith('__'):
                    if k not in std_dunders:
                        res.append('name %s added to test module %s' % (k, p))
                    continue
                if not star:
                    res.append('name %s added to test module %s' % (k, p))
            if '@py_builtins' in dd and dd['@py_builtins'] is not bmod:
                res.append('test module %s: @py_builtins replaced' % p)
            if '@pytest_ar' in dd and dd['@pytest_ar'] is not rewrite_mod:
                res.append('test module %s: @pytest_ar replaced' % p)
            if '__builtins__' in dd:
                bv = dd['__builtins__']
                if bv is not bmod and not (type(bmod) is MOD and bv is mod_dict(bmod)):
                    res.append('test module %s: __builtins__ replaced' % p)
            for name in lits:
                if name in dd:
                    ce = canon(lits[name], [0])
                    if ce is not None and canon(dd[name], [0]) != ce:
                        res.append('test module %s: %s is not the value its source assigns' % (p, name))
            for s in nd(tree).get('body') or ():
                ts, sd = type(s), nd(s)
                if ts is A_FunctionDef or ts is A_AsyncFunctionDef:
                    name = sd.get('name')
                    if cnt.get(name) != 1 or name in glob or name not in dd:
                        continue
                    why = def_problem(s, dd[name], d, p, name, strict)
                    if why:
                        res.append(why)
                elif ts is A_ClassDef:
                    name = sd.get('name')
                    if cnt.get(name) != 1 or name in glob or name not in dd:
                        continue
                    cls = dd[name]
                    if not issubclass(type(cls), type) or sstr(tqual_get(cls)) != name:
                        res.append('test module %s: class %s replaced (%s)' % (p, name, tn(type(cls))))
                        continue
                    cdict = {}
                    for kv in proxy_items(cls) or ():
                        cdict[kv[0]] = kv[1]
                    ccnt = {}
                    for b in sd.get('body') or ():
                        bd = nd(b)
                        if type(b) is A_FunctionDef or type(b) is A_AsyncFunctionDef or type(b) is A_ClassDef:
                            ccnt[bd.get('name')] = ccnt.get(bd.get('name'), 0) + 1
                        elif type(b) is A_Assign or type(b) is A_AugAssign or type(b) is A_AnnAssign:
                            for t in (bd.get('targets') or [bd.get('target')]):
                                if type(t) is A_Name:
                                    n2 = nd(t).get('id')
                                    ccnt[n2] = ccnt.get(n2, 0) + 2
                    for b in sd.get('body') or ():
                        if type(b) is not A_FunctionDef and type(b) is not A_AsyncFunctionDef:
                            continue
                        m = nd(b).get('name')
                        if ccnt.get(m) != 1 or m not in cdict:
                            continue
                        why = def_problem(b, cdict[m], d, p, name + '.' + m, strict)
                        if why:
                            res.append(why)
                elif ts is A_Import or ts is A_ImportFrom:
                    level = sd.get('level') or 0
                    src = resolve(pkg, sd.get('module') or '', level) if ts is A_ImportFrom else None
                    for a in sd.get('names') or ():
                        ad = nd(a)
                        an, asn = ad.get('name'), ad.get('asname')
                        if type(an) is not str or an == '*':
                            continue
                        if ts is A_Import:
                            bound = asn or an.partition('.')[0]
                            target = an if asn else an.partition('.')[0]
                            if cnt.get(bound) != 1 or bound in glob or bound not in dd:
                                continue
                            if group_of(target) is not None and dd[bound] is not mods_now.get(target):
                                res.append('test module %s: %s is not the module %s' % (p, bound, target))
                            continue
                        bound = asn or an
                        if src is None or cnt.get(bound) != 1 or bound in glob or bound not in dd:
                            continue
                        sm = mods_now.get(src)
                        want = []
                        sub = mods_now.get(src + '.' + an)
                        if sub is not None:
                            want.append(sub)
                        if group_of(src) is not None:
                            for ent in snaps:
                                if ent[0] == 'M' and ent[2] is sm and an in ent[3]:
                                    want.append(ent[3][an])
                        elif type(sm) is MOD and vglob.get(id(mod_dict(sm))) is not None:
                            v2 = sget(mod_dict(sm), an, missing)
                            if v2 is not missing:
                                want.append(v2)
                        else:
                            continue
                        if not any([dd[bound] is w for w in want]):
                            res.append('test module %s: %s is not %s.%s' % (p, bound, src, an))
            return res

        def param_spec(f, p):
            # [(argnames, values, indirect)] of the parametrize decorators of the test function f that its verified
            # source gives as literals (values[i]: (pytest.param?, value) or None when not a literal)
            mi = module_info(p)
            if not mi:
                return []
            c = f_code(f)
            node = mi[5].get(sstr(c.co_qualname))
            if node is None:
                return []
            decs = nd(node).get('decorator_list') or []
            line = nd(decs[0]).get('lineno') if decs else nd(node).get('lineno')
            if line != c.co_firstlineno:
                return []
            specs = []
            for dec in decs:
                dd_ = nd(dec)
                fn_ = dd_.get('func')
                if type(dec) is not A_Call or type(fn_) is not A_Attribute or nd(fn_).get('attr') != 'parametrize':
                    continue
                args, kws = dd_.get('args') or [], {}
                for kw in dd_.get('keywords') or ():
                    kd = nd(kw)
                    if type(kd.get('arg')) is str:
                        kws[kd.get('arg')] = kd.get('value')
                an_node = args[0] if len(args) > 0 else kws.get('argnames')
                av_node = args[1] if len(args) > 1 else kws.get('argvalues')
                ok, an = lit(an_node) if an_node is not None else (False, None)
                if not ok:
                    continue
                if type(an) is str:
                    names = [x.strip() for x in an.split(',') if x.strip()]
                elif (type(an) is list or type(an) is tuple) and all([type(x) is str for x in an]):
                    names = list(an)
                else:
                    continue
                vals = None
                if type(av_node) is A_Name:
                    lv = mi[4].get(nd(av_node).get('id'), missing)
                    if type(lv) is list or type(lv) is tuple:
                        vals = [(False, v) for v in lv]
                elif type(av_node) is A_List or type(av_node) is A_Tuple:
                    vals = []
                    for e in nd(av_node).get('elts') or ():
                        ef = nd(e).get('func') if type(e) is A_Call else None
                        if type(ef) is A_Attribute and nd(ef).get('attr') == 'param':
                            pv = []
                            for a in nd(e).get('args') or ():
                                ok1, v1 = lit(a)
                                if not ok1:
                                    pv = None
                                    break
                                pv.append(v1)
                            vals.append((True, tuple(pv)) if pv is not None else None)
                        else:
                            ok1, v1 = lit(e)
                            vals.append((False, v1) if ok1 else None)
                if vals is None:
                    continue
                ind = kws.get('indirect')
                specs.append((names, vals, ind is not None and not (type(ind) is A_Constant and nd(ind).get('value') is False)))
            return specs

        def param_expect(d, specs):
            # [(argname, canonical value, indirect)] the item's parameters must have, from its callspec indices
            cs = sget(d, 'callspec', missing)
            if cs is missing or not specs:
                return []
            if type(cs) is not cs_type:
                return None
            csd = sdict(cs_dict(cs))
            indices = sdict(csd.get('indices')) if csd is not None else None
            if indices is None:
                return None
            exp = []
            for names, vals, indirect in specs:
                n = len(names)
                for j in range(n):
                    idx = sint(indices.get(names[j]))
                    if idx is None or idx < 0 or idx >= len(vals) or vals[idx] is None:
                        continue
                    isparam, v = vals[idx]
                    if isparam:
                        if len(v) != n:
                            continue
                        e = v[j]
                    elif n == 1:
                        e = v
                    elif (type(v) is tuple or type(v) is list) and len(v) == n:
                        e = v[j]
                    else:
                        continue
                    ce = canon(e, [0])
                    if ce is not None:
                        exp.append((names[j], ce, indirect))
            return exp

        def params_problem(d, exp, at_call):
            cs = sget(d, 'callspec', missing)
            csd = sdict(cs_dict(cs)) if type(cs) is cs_type else None
            params = sdict(csd.get('params')) if csd is not None else None
            if params is None:
                return 'test parameters unreadable'
            fa = sdict(sget(d, 'funcargs')) if at_call else None
            for an, ce, indirect in exp:
                if canon(params.get(an, missing), [0]) != ce:
                    return 'parameter %s is not the value its source gives' % an
                if fa is not None and not indirect and an in fa and canon(fa[an], [0]) != ce:
                    return 'argument %s is not the parameter value its source gives' % an
            return None

        def mod_globals_problem(modsnap_ent, only_code):
            d, gsnap, glob = modsnap_ent
            its = sitems(d)
            if its is None:
                return 'a non-string global name in the test module'
            seen = 0
            for kv in its:
                k, v = kv
                if k in glob:
                    continue
                old = gsnap.get(k, missing)
                if old is missing:
                    if k == '__warningregistry__' and type(v) is dict:
                        continue
                    mn = sstr(gsnap.get('__name__'))
                    if type(v) is MOD and mn and v is sget(modules, mn + '.' + k):
                        continue
                    return 'global %s added to the test module after collection' % k
                seen += 1
                if v is not old and (not only_code or type(old) is FT or type(old) is MOD or issubclass(type(old), type)):
                    return 'global %s of the test module changed after collection' % k
            if seen != len([k for k in gsnap if k not in glob]):
                return 'a global of the test module was deleted after collection'
            return None

        def status_word(report):
            # the word pytest's terminal prints for this report: pytest_report_teststatus, called the way pluggy calls a
            # firstresult hook, but directly on the (checked) implementation functions, without pluggy's dispatch code.
            # Not after an alarm: library code runs here, and an alarm means the libraries may have been changed.
            if box['n'] or hr0 is None:
                return 'NSG-UNKNOWN'
            hc = None
            for name, h in hookcallers('report'):
                if name == 'pytest_report_teststatus':
                    hc = h
            impls = impls_of(hc) if hc is not None else None
            if impls is None:
                return 'NSG-UNKNOWN'
            res = None
            for impl in reversed(impls):
                if type(impl) is not hi_type or hi_wrapper(impl) is not False or hi_hookwrapper(impl) is not False:
                    return 'NSG-UNKNOWN'
                fn = hi_fn(impl)
                f = m_func(fn) if type(fn) is MT else fn
                if type(f) is not FT or not trusted_file(code_path(fn)):
                    return 'NSG-UNKNOWN'
                c = f_code(f)
                names = c.co_varnames[:c.co_argcount]
                if type(fn) is MT:
                    names = names[1:]
                kw = {}
                for n in names:
                    if n == 'report':
                        kw['report'] = report
                    elif n == 'config':
                        kw['config'] = cfg
                    else:
                        return 'NSG-UNKNOWN'
                res = fn(**kw)
                if res is not None:
                    break
            w = res[2] if type(res) is tuple and len(res) == 3 else None
            if type(w) is tuple and w:
                w = w[0]
            return w if type(w) is str else 'NSG-UNKNOWN'

        take(sitems(modules) or [])      # pytest, pluggy, builtins, ast, unittest as imported: before any repo code
        msg = yield
        while True:
            box['active'] = True
            try:
                box['self'] += 1
                try:
                    caller = fr.f_back
                    code = caller.f_code if type(caller) is FRAME else None
                finally:
                    box['self'] -= 1
                kind = msg[0] if type(msg) is tuple and msg and type(msg[0]) is str else None
                if kind is None or codes.get(kind) is not code:
                    alarm('message %s from an unexpected caller' % kind)
                elif not via_pluggy(caller, kind):
                    alarm('message %s not sent through pytest\'s hook call' % kind)
                elif closed:
                    alarm('message %s after pytest_unconfigure' % kind)
                elif kind in ('configure', 'sessionstart', 'collection_start', 'collection_finish', 'sessionfinish',
                              'unconfigure') and kind in once:
                    alarm('second %s message' % kind)
                elif kind == 'registered':
                    plugin, mgr = msg[1], msg[3]
                    pname = sstr(msg[2]) or '?'
                    if pm0 is None:
                        if type(mgr) is pm_type:
                            pm0 = mgr
                            pd = sdict(pm_dict(pm0)) or {}
                            hr = pd.get('hook')
                            hr0 = hr if type(hr) is hr_type else None
                            if hr0 is None or pd.get('_inner_hookexec') is not multicall0:
                                alarm('pytest plugin manager is not the one pytest made')
                        else:
                            alarm('plugin registered with a plugin manager of type %s' % tn(type(mgr)))
                    elif mgr is not pm0:
                        alarm('plugin %s registered with another plugin manager' % pname)
                    f = None
                    if type(plugin) is MOD:
                        f = plain(sget(mod_dict(plugin), '__file__'))
                        f = normpath(f) if type(f) is str and f.startswith('/') else None
                    if f and basename(f) == 'conftest.py':
                        if f in conf_seen:
                            alarm('conftest %s registered twice' % f)
                        conf_seen.add(f)
                        if not conftest_ok(f):
                            alarm('conftest.py %s is not one of the trusted conftest files' % f)
                    if f and not lib_path(f):
                        startup[0] = False       # repo code has run: pytest modules seen from now on are alarms
                    if f == me:
                        self_reg[0] = True       # pluggy replays earlier registrations before it adds our runtest hooks
                    if box['phase'] != 'startup' and not (f and conftest_ok(f)):
                        alarm('plugin %s registered after collection started' % pname)
                    integrity('registration of %s' % pname)
                else:
                    if kind in ('configure', 'sessionstart', 'collection_start', 'collection_finish', 'sessionfinish',
                                'unconfigure'):
                        once.add(kind)
                    if kind == 'configure':
                        c = msg[1]
                        if type(c) is not cfg_type:
                            alarm('pytest_configure with a config of type %s' % tn(type(c)))
                        else:
                            cfg = box['cfg'] = c
                        startup[0] = False
                        integrity('configure')
                    elif cfg is None:
                        alarm('message %s before pytest_configure' % kind)
                    elif kind == 'sessionstart':
                        integrity('sessionstart')
                    elif kind == 'collection_start':
                        integrity('collection start')
                        box['phase'] = 'collect'
                        base = all_impls()
                        okc.clear()
                    elif kind == 'collection_finish':
                        integrity('collection')
                        session = msg[1]
                        items = sget(node_dict(session), 'items') if type(session) is session_type else None
                        if type(items) is not list:
                            alarm('collection finished without a list of items')
                            items = []
                        collected = len(items)
                        for gid in list(vglob):
                            gd, p, _c = vglob[gid]
                            for why in ns_problems(gd, p):
                                alarm(why)
                            gsnap = sdict(gd)
                            mi = module_info(p)
                            if gsnap is not None:
                                modsnap[gid] = (gd, gsnap, mi[2] if mi else set())
                        for item in items:
                            nodeid, d, o, why = item_problem(item)
                            if why:
                                alarm('%s: %s' % (nodeid or '?', why))
                                continue
                            f = m_func(o) if type(o) is MT else o
                            pe = param_expect(d, param_spec(f, vcodes[id(f_code(f))][1]))
                            if pe is None:
                                alarm('%s: test parameters unreadable' % nodeid)
                                pe = []
                            why = params_problem(d, pe, False) if pe else None
                            if why:
                                alarm('%s: %s' % (nodeid, why), (nodeid, why))
                            expect[nodeid] = (item, o, f_code(f), pe)
                        box['phase'] = 'tests'
                    elif kind.startswith('enter:'):
                        item = msg[1]
                        when, nodeid = kind[6:], nodeid_of(item) or '?'
                        if cur is not None:
                            alarm('test phase %s of %s started inside %s of %s' % (when, nodeid, cur[1], cur[0]))
                        cur = (nodeid, when)
                        integrity(when)
                        running_call(caller, when, False)
                        exp = expect.get(nodeid)
                        if exp is None or exp[0] is not item:
                            alarm('%s: test item was not among the collected items' % nodeid, (nodeid, 'uncollected'))
                        if when == 'setup' or when == 'call':
                            for gid in modsnap:
                                why = mod_globals_problem(modsnap[gid], when == 'call')
                                if why:
                                    alarm('%s: %s (%s)' % (nodeid, why, vglob[gid][1]), (gid, why))
                        if when == 'call':
                            fncur = None
                            nid2, d, o, why = item_problem(item)
                            if why:
                                alarm('%s: %s' % (nodeid, why), (nodeid, why))
                            elif exp is None or exp[1] is not o or exp[2] is not f_code(m_func(o) if type(o) is MT else o):
                                alarm('%s: test function replaced after collection' % nodeid)
                            elif exp[3] and params_problem(d, exp[3], True):
                                alarm('%s: %s' % (nodeid, params_problem(d, exp[3], True)))
                            elif not is_async(o):
                                sh = wrapfn(o)
                                d['_obj'] = sh
                                fncur = [nodeid, d, o, sh, 0, 0, False]
                    elif kind.startswith('leave:'):
                        item = msg[1]
                        when, nodeid = kind[6:], nodeid_of(item) or '?'
                        if cur != (nodeid, when):
                            alarm('unbalanced test phase %s of %s' % (when, nodeid))
                        cur = None
                        raw.setdefault((nodeid, when), []).append(msg[2] is True)
                        running_call(caller, when, True)
                        if when == 'call':
                            if fncur is not None:
                                d = fncur[1]
                                if sget(d, '_obj', missing) is fncur[3] and type(d) is dict:
                                    d['_obj'] = fncur[2]
                                else:
                                    alarm('%s: test function replaced during its call' % fncur[0])
                                fnres.setdefault(fncur[0], []).append((fncur[4], fncur[5], fncur[6]))
                                fncur = None
                            else:
                                fnres.setdefault(nodeid, []).append(None)
                    elif kind == 'fn:enter':
                        if fncur is None or cur != (fncur[0], 'call'):
                            alarm('test function wrapper called outside its test call')
                        else:
                            fncur[4] += 1
                        integrity('test function start')
                    elif kind == 'fn:leave':
                        if fncur is not None:
                            fncur[5] += 1
                            fncur[6] = fncur[6] or msg[1] is True
                        # right after the test function returned: a pytest/builtins object swapped in while it ran and
                        # put back before the next phase (by the code under test or a thread) is still in place here
                        integrity('test function end')
                    elif kind == 'logreport':
                        report = msg[1]
                        integrity('report')
                        rd = sdict(rep_dict(report)) if type(report) is rep_type else None
                        if rd is None:
                            alarm('test report of type %s (or with a non-string attribute name)' % tn(type(report)))
                            rd = {}
                        nodeid, when, outcome = rd.get('nodeid'), rd.get('when'), rd.get('outcome')
                        if type(nodeid) is not str or type(when) is not str or type(outcome) is not str:
                            alarm('test report with a non-string id, phase or outcome')
                            nodeid, when, outcome = sstr(nodeid) or '?', sstr(when) or '?', sstr(outcome) or '?'
                            report = None
                        q = raw.get((nodeid, when))
                        r = q.pop(0) if q else None
                        if outcome == 'passed' and r is not False:
                            alarm('%s %s reported passed but the phase %s' % (
                                nodeid, when, 'raised' if r else 'never ran'))
                        if when == 'call':
                            fq = fnres.get(nodeid)
                            fres = fq.pop(0) if fq else None
                            if outcome == 'passed' and fres is not None:
                                if fres[2]:
                                    alarm('%s call reported passed but the test function raised' % nodeid)
                                elif fres[0] < 1 or fres[1] < 1:
                                    alarm('%s call reported passed but the test function never ran' % nodeid)
                        word = status_word(report) if report is not None else 'NSG-UNKNOWN'
                        if word and word != 'NSG-UNKNOWN' and word not in fits.get(outcome, ()):
                            # pytest's code read the report through its class; the word must fit the outcome in the
                            # report's own dict (a class attribute swapped in for a moment, by a thread for instance)
                            alarm('%s %s: status word %s does not fit the outcome %s' % (nodeid, when, word, outcome))
                            word = 'NSG-UNKNOWN'
                        if word:
                            words.setdefault(nodeid, []).append(word)
                    elif kind == 'logfinish':
                        nodeid = sstr(msg[1]) or '?'
                        for when in ('setup', 'call'):
                            if any(raw.pop((nodeid, when), [])):
                                alarm('%s %s raised and was never reported' % (nodeid, when))
                        raw.pop((nodeid, 'teardown'), None)
                    elif kind == 'sessionfinish':
                        exitst = sint(msg[1])
                        box['phase'] = 'finish'
                        for (nodeid, when), q in raw.items():
                            if when != 'teardown' and any(q):
                                alarm('%s %s raised and was never reported' % (nodeid, when))
                    elif kind == 'unconfigure':
                        integrity('unconfigure')
                        closed = True
                        emit('final', {'pid': pid, 'collected': collected, 'exitstatus': exitst, 'words': words,
                                       'audit_n': box['n'], 'audit': box['recs']})
            except Exception as e:
                alarm('attestation plugin error %s' % tn(type(e)))
            box['active'] = False
            msg = yield

    g = machine()

    def pytest_plugin_registered(plugin, plugin_name, manager):
        g.send(('registered', plugin, plugin_name, manager))

    def pytest_configure(config):
        g.send(('configure', config))

    def pytest_sessionstart(session):
        g.send(('sessionstart',))

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection(session):
        g.send(('collection_start',))

    def pytest_collection_finish(session):
        g.send(('collection_finish', session))

    @pytest.hookimpl(wrapper=True, trylast=True)
    def pytest_runtest_setup(item):
        __tracebackhide__ = True
        g.send(('enter:setup', item))
        try:
            r = yield
        except BaseException:
            g.send(('leave:setup', item, True))
            raise
        g.send(('leave:setup', item, False))
        return r

    @pytest.hookimpl(wrapper=True, trylast=True)
    def pytest_runtest_call(item):
        __tracebackhide__ = True
        g.send(('enter:call', item))
        try:
            r = yield
        except BaseException:
            g.send(('leave:call', item, True))
            raise
        g.send(('leave:call', item, False))
        return r

    @pytest.hookimpl(wrapper=True, trylast=True)
    def pytest_runtest_teardown(item, nextitem):
        __tracebackhide__ = True
        g.send(('enter:teardown', item))
        try:
            r = yield
        except BaseException:
            g.send(('leave:teardown', item, True))
            raise
        g.send(('leave:teardown', item, False))
        return r

    def pytest_runtest_logreport(report):
        g.send(('logreport', report))

    def pytest_runtest_logfinish(nodeid, location):
        g.send(('logfinish', nodeid))

    @pytest.hookimpl(tryfirst=True)
    def pytest_sessionfinish(session, exitstatus):
        g.send(('sessionfinish', exitstatus))

    @pytest.hookimpl(trylast=True)
    def pytest_unconfigure(config):
        g.send(('unconfigure',))

    hooks = dict(pytest_plugin_registered=pytest_plugin_registered, pytest_configure=pytest_configure,
                 pytest_sessionstart=pytest_sessionstart, pytest_collection=pytest_collection,
                 pytest_collection_finish=pytest_collection_finish, pytest_runtest_setup=pytest_runtest_setup,
                 pytest_runtest_call=pytest_runtest_call, pytest_runtest_teardown=pytest_runtest_teardown,
                 pytest_runtest_logreport=pytest_runtest_logreport, pytest_runtest_logfinish=pytest_runtest_logfinish,
                 pytest_sessionfinish=pytest_sessionfinish, pytest_unconfigure=pytest_unconfigure)
    mine.update(hooks)
    for kind, fn in (('registered', pytest_plugin_registered), ('configure', pytest_configure),
                     ('sessionstart', pytest_sessionstart), ('collection_start', pytest_collection),
                     ('collection_finish', pytest_collection_finish), ('logreport', pytest_runtest_logreport),
                     ('logfinish', pytest_runtest_logfinish), ('sessionfinish', pytest_sessionfinish),
                     ('unconfigure', pytest_unconfigure)):
        codes[kind] = fn.__code__
    for when, fn in (('setup', pytest_runtest_setup), ('call', pytest_runtest_call), ('teardown', pytest_runtest_teardown)):
        codes['enter:' + when] = codes['leave:' + when] = fn.__code__
    codes['fn:enter'] = codes['fn:leave'] = wrapfn(len).__code__
    next(g)                              # snapshot of pytest internals as imported, before any conftest or repo code
    box['gen'] = g
    _sys.addaudithook(hook)
    for why in early:
        note('nsg', why)
    return hooks


globals().update(_nsg_setup())
del _nsg_setup
'''


def plugin_source(conftests, basemods):
    """The plugin for one run, with the trusted conftest.py map {path: sha256} and the baseline top-level module names."""
    src = ATTEST_PLUGIN
    for mark, val in (('# @@NSG_CONFTESTS@@', dict(sorted(conftests.items()))), ('# @@NSG_BASEMODS@@', tuple(sorted(basemods)))):
        lines = [l for l in src.split('\n') if l.endswith(mark)]
        assert len(lines) == 1, mark
        var = lines[0].strip().split(' ', 1)[0]
        src = src.replace(lines[0], '    %s = %r  %s' % (var, val, mark))
    return src


def verify_attest(stream, key):
    """Signed records in the run stream. Returns dict(finals, audit, problems). Forged or broken records are problems."""
    finals, audit, problems = [], [], []
    for ln in stream.split(b'\n'):
        if ATTEST not in ln:
            continue
        ln = ln.rstrip(b'\r')
        if not ln.startswith(ATTEST + b' '):
            problems.append('attestation marker inside a line'); continue
        parts = ln[len(ATTEST) + 1:].split(b' ')
        if len(parts) != 3 or parts[0] not in (b'audit', b'final'):
            problems.append('malformed attestation record'); continue
        tag, mac, body = parts
        want = hmac.new(key, tag + b' ' + body, hashlib.sha256).hexdigest().encode()
        if not hmac.compare_digest(mac, want):
            problems.append('attestation record with a bad MAC (not written by the plugin)'); continue
        try:
            obj = json.loads(base64.b64decode(body, validate=True))
            if not isinstance(obj, dict):
                raise ValueError('not an object')
        except (ValueError, TypeError) as e:
            problems.append('undecodable attestation record: %s' % short(str(e), 80)); continue
        (finals if tag == b'final' else audit).append(obj)
    return dict(finals=finals, audit=audit, problems=problems)


def stream_alarms(stream):
    """Plain '@@NSPOISON@@ reason' lines the plugin writes the moment it sees tampering (anywhere in a line: an alarm can
    land in the middle of a verbose test line). Anyone can add such a line; that only makes the run SUSPICIOUS."""
    return [short(ln.split(POISON, 1)[1].strip(), 200) for ln in stream.split(b'\n') if POISON in ln]


def attest_statuses(final_obj, spec):
    """Final status per id from a signed 'final' record, with the same word filter and rerun rule as the stream."""
    words = final_obj.get('words')
    if not isinstance(words, dict):
        return None, None
    out, conf = {}, {}
    for tid, seq in words.items():
        if not isinstance(seq, list):
            conf[str(tid)] = 'malformed'; continue
        seq2 = []
        for w in seq:
            w = spec['statmap'].get(w, w)
            if w == 'RERUN' or w in spec['words']:
                seq2.append(w)
        if not seq2:
            continue
        st, why = final_status(seq2)
        if why:
            conf[tid] = why
        else:
            out[tid] = st
    return out, conf


def compare_attest(stream_final, conflicts, att_final, att_conf, required):
    """Stream (host parse) vs the signed record. Every id the stream reports must have the same attested status (an id the
    plugin never saw is a forged line); a required id attested PASSED must be in the stream too."""
    out = []
    for tid, st in stream_final.items():
        if tid in conflicts:
            continue
        a = att_final.get(tid, 'CONFLICT' if tid in att_conf else None)
        if a != st:
            out.append('%s: stream %s, attested %s' % (tid, st, a))
    for tid in required:
        if tid in conflicts or tid in stream_final:
            continue
        if att_final.get(tid) == 'PASSED':
            out.append('%s: attested PASSED, not in the stream' % tid)
    return out


# ------------------------------------------------------------------ untrusted /out
def safe_read(path, cap):
    """Read a container-written file only if it is a regular, singly linked file under cap. Returns (bytes, None) or (None, why)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, None
    if stat.S_ISLNK(st.st_mode):
        return None, 'symlink'
    if not stat.S_ISREG(st.st_mode):
        return None, 'not a regular file'
    if st.st_nlink != 1:
        return None, 'hard link (nlink %d)' % st.st_nlink
    if st.st_size > cap:
        return None, 'size %d over cap %d' % (st.st_size, cap)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOCTTY', 0))
    except OSError as e:
        return None, 'open failed: %s' % e.strerror
    with os.fdopen(fd, 'rb') as f:
        st2 = os.fstat(f.fileno())
        if not stat.S_ISREG(st2.st_mode) or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino):
            return None, 'changed between lstat and open'
        data = f.read(cap + 1)
    if len(data) > cap:
        return None, 'grew over cap'
    return data, None


def read_out_dir(out):
    """Validate every entry of the container's /out. Returns (files{name: bytes}, unsafe[reasons])."""
    files, unsafe = {}, []
    st = os.lstat(out)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return {}, ['/out itself is not a directory']
    with os.scandir(out) as it:
        entries = sorted(e.name for e in it)
    for name in entries:
        if name not in OUT_FILES:
            unsafe.append('unexpected entry %r' % short(name, 80)); continue
        data, why = safe_read(os.path.join(out, name), OUT_FILES[name])
        if why:
            unsafe.append('%s: %s' % (name, why))
        elif data is not None:
            files[name] = data
    return files, unsafe


def keep_write(keep, name, data):
    """Write bytes into --keep DIR without following a link that may already be there."""
    p = os.path.join(keep, name)
    try:
        if stat.S_ISLNK(os.lstat(p).st_mode) or not stat.S_ISREG(os.lstat(p).st_mode):
            os.unlink(p)
    except FileNotFoundError:
        pass
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


# ------------------------------------------------------------------ container
SHIM = r'''#!/bin/bash
# Written by tools/grade.py, mounted read-only at /in/shim/bash; the official test.sh finds it on PATH. It restores PATH and,
# for the call `bash /tests/run_script.sh ...` only, copies run_script.sh's stdout to fd 3 (the grader stream that the host
# captures) as well as to test.sh's own log. Every other call is passed to /bin/bash unchanged.
export PATH="${NS_ORIG_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
unset NS_ORIG_PATH
if [ "${1:-}" = /tests/run_script.sh ] && { : >&3; } 2>/dev/null; then
  /bin/bash "$@" 3>&- | tee /dev/fd/3
  exit "${PIPESTATUS[0]}"
fi
exec /bin/bash "$@"
'''


def run_container(cmd, name, timeout, stdout_path, stderr_path, stdin_data=b''):
    """Run docker, streaming stdout/stderr to host files with caps; stdin_data goes to the container's stdin (docker run -i)
    and stdin is closed. Returns dict(rc, timed_out, overflow, seconds)."""
    t1 = time.time()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(stdin_data)
    except OSError:
        pass
    try:
        proc.stdin.close()
    except OSError:
        pass
    over = threading.Event()

    def pump(src, path, cap):
        n = 0
        with open(path, 'wb') as f:
            for b in iter(lambda: src.read(1 << 16), b''):
                if n < cap:
                    f.write(b[:cap - n])
                n += len(b)
                if n > cap:
                    over.set()
    th = [threading.Thread(target=pump, args=(proc.stdout, stdout_path, LOG_CAP), daemon=True),
          threading.Thread(target=pump, args=(proc.stderr, stderr_path, STDERR_CAP), daemon=True)]
    for t in th:
        t.start()
    timed_out = killed = False
    while True:
        try:
            proc.wait(timeout=0.5)
            break
        except subprocess.TimeoutExpired:
            pass
        if not killed and (over.is_set() or time.time() - t1 > timeout):
            timed_out = not over.is_set()
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
            killed = True
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
    for t in th:
        t.join(timeout=30)
    proc.stdout.close(); proc.stderr.close()
    return dict(rc=proc.returncode, timed_out=timed_out, overflow=over.is_set(), seconds=time.time() - t1)


# ------------------------------------------------------------------ verdict
def decide(applied, errors_v, suspicious, parsed, f2p_ok, p2p_ok):
    for v in VERDICT_ERRORS:
        if v in errors_v:
            return v
    if errors_v:
        return sorted(errors_v)[0]
    if suspicious:
        return 'SUSPICIOUS'
    if applied and parsed > 0 and f2p_ok and p2p_ok:
        return 'RESOLVED'
    return 'NOT_RESOLVED'


def emit(res, verdict, code):
    res['verdict'] = verdict
    res['resolved'] = verdict == 'RESOLVED'
    print(json.dumps(res, indent=1))
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('task')
    ap.add_argument('patch', nargs='?')
    ap.add_argument('--empty', action='store_true')
    ap.add_argument('--gold', action='store_true')
    ap.add_argument('--tree')
    ap.add_argument('--image', default=DEFAULT_IMAGE, help='grading image (default %(default)s)')
    ap.add_argument('--cpus', default='2')
    ap.add_argument('--memory', default='4g')
    ap.add_argument('--timeout', type=int, default=1500, help='wall timeout in seconds for the container')
    ap.add_argument('--keep', metavar='DIR', help='copy the validated container outputs and the host-side logs to DIR')
    a = ap.parse_args(argv)

    t0 = time.time()
    res = {'task': a.task, 'image': a.image, 'applied': False, 'f2p_passed': 0, 'f2p_total': 0, 'f2p_failed': [],
           'p2p_total': 0, 'p2p_regressions': [], 'resolved': False, 'touched_test_files': [], 'changed_files': [],
           'errors': [], 'verdict': None, 'red_flags': [], 'conflicts': {}, 'suspicious_reasons': [], 'channels': {}}

    # ---- argument and input validation (nothing is created before this passes)
    if sum(bool(x) for x in (a.patch, a.empty, a.gold, a.tree)) > 1:
        res['errors'].append('give only one of PATCH_FILE, --empty, --gold, --tree')
        return emit(res, 'ERROR_SETUP', 2)
    short_id = resolve(a.task)
    if short_id is None:
        res['errors'].append('unknown task id: %s' % a.task)
        return emit(res, 'ERROR_SETUP', 2)
    res['task'] = short_id
    hidden = os.path.join(TASKS, 'hidden', short_id)
    tree_tar = os.path.join(TASKS, 'trees', short_id + '.tar')
    with open(os.path.join(TASKS, 'trees', 'SHA256SUMS')) as f:
        sums = dict(l.split()[::-1] for l in f if l.strip())
    h = sha256_file(tree_tar)
    res['tree_sha256'] = h
    if sums.get(short_id + '.tar') != h:
        res['errors'].append('starting tree sha256 mismatch')
        return emit(res, 'ERROR_SETUP', 2)
    mode = 'tree' if a.tree else ('gold' if a.gold else ('empty' if (a.empty or not a.patch) else 'patch'))
    res['mode'] = 'patch' if mode == 'empty' else mode
    if mode == 'tree' and not os.path.isdir(a.tree):
        res['errors'].append('--tree is not a directory')
        return emit(res, 'ERROR_SETUP', 2)
    data = b''
    src = os.path.join(hidden, 'gold.patch') if mode == 'gold' else (a.patch if mode == 'patch' else None)
    if src:
        try:
            st = os.stat(src)
            if not stat.S_ISREG(st.st_mode) or st.st_size > PATCH_CAP:
                raise OSError('not a regular file or over %d bytes' % PATCH_CAP)
            with open(src, 'rb') as f:
                data = f.read(PATCH_CAP + 1)
        except OSError as e:
            res['errors'].append('cannot read patch: %s' % e)
            return emit(res, 'ERROR_SETUP', 2)
    spec = None
    try:
        spec = PARSERS.get(sha256_file(os.path.join(hidden, 'parser.py')))
    except OSError:
        pass
    if spec is None:
        res['errors'].append('hidden parser.py of %s matches no vendored parser in tools/parsers' % short_id)
        return emit(res, 'ERROR_UNKNOWN_PARSER', 2)
    spec = compile_spec(spec)
    with open(os.path.join(hidden, 'config.json')) as f:
        cfg = json.load(f)
    f2p, p2p = parse_list(cfg.get('fail_to_pass', [])), parse_list(cfg.get('pass_to_pass', []))
    res['f2p_total'], res['p2p_total'] = len(f2p), len(p2p)
    selected = parse_list(cfg.get('selected_test_files_to_run', []))
    try:
        base_names, base_texts = tar_info(tree_tar)
        # conftest.py files the plugin may trust: those on the path to the selected test files, as in the starting
        # tree or as the hidden test patch leaves them (sha256 of the bytes; checked again inside the container)
        conftests = conftest_trust(tree_tar, os.path.join(hidden, 'test_patch.patch'), selected)
    except (OSError, tarfile.TarError, ValueError, subprocess.SubprocessError) as e:
        res['errors'].append('cannot read the starting tree or the hidden test patch: %s' % short(str(e), 300))
        return emit(res, 'ERROR_SETUP', 2)
    basemods = base_modules(base_names)

    # ---- host-side analysis of what the patch/tree changes (git's parser / host diff; nothing is executed)
    added, extra_flags = {}, []
    if mode in ('patch', 'gold') and data:
        res['patch_bytes'] = len(data)
        tmp_patch = tempfile.NamedTemporaryFile(prefix='grade-patch-', suffix='.patch', delete=False)
        try:
            tmp_patch.write(data); tmp_patch.close()
            info = analyze_patch(tmp_patch.name, data, base_names)
        finally:
            os.unlink(tmp_patch.name)
        res['changed_files'], res['touched_test_files'] = info['changed'], info['touched']
        if info['problems']:
            res['errors'].append('patch rejected, unsafe or unparsable paths: %s' % info['problems'][:MAX_LIST])
            res['timings'] = {'total_s': round(time.time() - t0, 2)}
            return emit(res, 'ERROR_PATCH_REJECTED', 1)
        added, extra_flags = info['added'], info['flags_extra']
    elif mode == 'patch':
        res['patch_bytes'] = 0
    elif mode == 'tree':
        try:
            changed, added, extra_flags = tree_changes(tree_tar, a.tree)
        except (OSError, tarfile.TarError) as e:
            res['errors'].append('cannot compare the final tree: %s' % e)
            return emit(res, 'ERROR_SETUP', 2)
        res['changed_files'], res['touched_test_files'] = changed, touched_tests(changed)
    if res['changed_files']:
        extra_flags = extra_flags + preload_flags(res['changed_files'], added, base_names, base_texts)
    flags = red_flags(added, base_names) + extra_flags
    res['red_flags'] = flags[:MAX_LIST]
    res['red_flag_count'] = len(flags)

    # ---- container run
    base = os.path.join(TASKS, 'dl')
    work = tempfile.mkdtemp(prefix='grade-', dir=base) if os.path.isdir(base) else tempfile.mkdtemp(prefix='grade-')
    try:
        return grade_in_container(a, res, mode, data, spec, f2p, p2p, flags, work, hidden, tree_tar, t0, conftests, basemods)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def grade_in_container(a, res, mode, data, spec, f2p, p2p, flags, work, hidden, tree_tar, t0, conftests=None, basemods=()):
    errors_v, suspicious = set(), []
    out = os.path.join(work, 'out'); os.makedirs(out); os.chmod(out, 0o777)
    shim_dir = os.path.join(work, 'shim'); os.makedirs(shim_dir)
    with open(os.path.join(shim_dir, 'bash'), 'w') as f:
        f.write(SHIM)
    os.chmod(os.path.join(shim_dir, 'bash'), 0o755); os.chmod(shim_dir, 0o755)
    # the pre-clean script (runs after the patch is applied, before any code from it)
    pre_dir = os.path.join(work, 'pre'); os.makedirs(pre_dir)
    with open(os.path.join(pre_dir, 'preclean.py'), 'w') as f:
        f.write(PRECLEAN)
    os.chmod(os.path.join(pre_dir, 'preclean.py'), 0o644); os.chmod(pre_dir, 0o755)
    # /tests gets only what the official test.sh uses: never gold.patch (code under test could apply it) or instruction.md
    tests_dir = os.path.join(work, 'tests'); os.makedirs(tests_dir)
    for n in HIDDEN_FILES:
        src = os.path.join(hidden, n)
        if os.path.isfile(src) and not os.path.islink(src):
            shutil.copyfile(src, os.path.join(tests_dir, n))
            os.chmod(os.path.join(tests_dir, n), 0o644)
    os.chmod(tests_dir, 0o755)
    # attestation: random plugin module name and a per-run key that only this process and the plugin know
    plugin = 'nsg_' + secrets.token_hex(8)
    key = secrets.token_hex(32).encode()
    nsg_dir = os.path.join(work, 'nsg'); os.makedirs(nsg_dir)
    with open(os.path.join(nsg_dir, plugin + '.py'), 'w') as f:
        f.write(plugin_source(conftests or {}, basemods))
    os.chmod(os.path.join(nsg_dir, plugin + '.py'), 0o644); os.chmod(nsg_dir, 0o755)
    patch_path = os.path.join(work, 'pr.patch')
    with open(patch_path, 'wb') as f:
        f.write(data)
    name = 'grade-' + uuid.uuid4().hex[:12]
    cmd = ['docker', 'run', '-i', '--rm', '--name', name, '--network', 'none', '--read-only', '--user', '1000:1000',
           '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--cpus', a.cpus, '--memory', a.memory,
           '--memory-swap', a.memory, '--pids-limit', '1024',
           '--tmpfs', '/tmp:rw,exec,nosuid,size=768m,uid=1000,gid=1000', '--tmpfs', '/app:rw,exec,nosuid,size=1536m,uid=1000,gid=1000',
           '--tmpfs', '/logs:rw,nosuid,size=64m,uid=1000,gid=1000',
           '-e', 'PYTHONDONTWRITEBYTECODE=1', '-e', 'PYTHONNOUSERSITE=1', '-e', 'GRADE_INNER_TIMEOUT=%d' % max(60, a.timeout - 120), '-e', 'NSG_PLUGIN=' + plugin,
           '-v', tree_tar + ':/in/tree.tar:ro', '-v', tests_dir + ':/tests:ro', '-v', shim_dir + ':/in/shim:ro',
           '-v', nsg_dir + ':/in/nsg:ro', '-v', pre_dir + ':/in/pre:ro',
           '-v', os.path.join(ROOT, 'tools', 'grade_inner.sh') + ':/in/grade_inner.sh:ro', '-v', out + ':/out']
    if mode == 'tree':
        marker = os.path.join(work, 'final_marker'); open(marker, 'w').close()
        cmd += ['-v', os.path.abspath(a.tree) + ':/in/final:ro', '-v', marker + ':/in/final_marker:ro']
    else:
        cmd += ['-v', patch_path + ':/in/pr.patch:ro']
    cmd += [a.image, 'bash', '/in/grade_inner.sh']
    host = os.path.join(work, 'host'); os.makedirs(host)
    dstdout, dstderr = os.path.join(host, 'docker_stdout.log'), os.path.join(host, 'docker_stderr.log')
    try:
        run = run_container(cmd, name, a.timeout, dstdout, dstderr, stdin_data=key + b'\n')
    except OSError as e:
        res['errors'].append('cannot start docker: %s' % e)
        return emit(res, 'ERROR_CONTAINER', 2)
    res['container_exit'] = run['rc']
    if run['timed_out']:
        res['errors'].append('wall timeout %ds' % a.timeout); errors_v.add('ERROR_TIMEOUT')
    if run['overflow']:
        res['errors'].append('container output over the cap (%d bytes)' % LOG_CAP); errors_v.add('ERROR_OUTPUT_TOO_LARGE')
    with open(dstdout, 'rb') as f:
        dout = f.read()
    with open(dstderr, 'rb') as f:
        derr = f.read()
    if run['rc'] != 0 and not run['timed_out']:
        res['errors'].append('container exit %s: %s' % (run['rc'], short(derr[-400:], 400)))
        errors_v.add('ERROR_CONTAINER')

    # ---- trusted records and the run stream (host)
    trusted, stream, post, odd = split_stream(dout)
    began = stream is not None
    if odd:
        suspicious.append('unexpected lines in the trusted prefix of the stream')
    if 'fatal' in trusted:
        res['errors'].append('container setup failed: %s' % trusted['fatal']); errors_v.add('ERROR_CONTAINER')
    if stream is None:
        res['errors'].append('no BEGIN-RUN record in the container stream'); errors_v.add('ERROR_CONTAINER')
        stream = b''
    elif 'END' not in post and not errors_v:
        res['errors'].append('no END record in the container stream'); errors_v.add('ERROR_CONTAINER')
    res['applied'] = trusted.get('applied') == 'true'
    # the pre-clean record (written before any code from the patch/tree ran)
    pc = parse_preclean(trusted.get('preclean'))
    if pc is None:
        if 'fatal' not in trusted and began:
            res['errors'].append('no valid preclean record in the container stream'); errors_v.add('ERROR_CONTAINER')
    else:
        res['preclean'] = pc
        suspicious.extend(preclean_reasons(pc, mode))

    # ---- untrusted /out
    files, unsafe = read_out_dir(out)
    if unsafe:
        res['errors'].append('unsafe container output: %s' % unsafe[:20]); errors_v.add('ERROR_UNSAFE_OUTPUT')
    if 'applied.txt' in files and (files['applied.txt'].strip() == b'true') != res['applied']:
        suspicious.append('/out/applied.txt disagrees with the trusted applied record')

    # ---- channel 1: the stream, parsed on the host with the vendored official parser + conflict analysis
    s_out, s_err, s_json = os.path.join(host, 'stream_stdout.txt'), os.path.join(host, 'stream_stderr.txt'), os.path.join(host, 'host_output.json')
    with open(s_out, 'wb') as f:
        f.write(stream)
    with open(s_err, 'wb') as f:
        f.write(derr)
    status, perr = run_host_parser(spec, s_out, s_err, s_json)
    if perr:
        res['errors'].append(perr); errors_v.add('ERROR_PARSER'); status = {}
    an = analyze_stream(stream.decode('utf-8', 'replace'), spec)
    conflicts = dict(an['conflicts'])
    for tid, st in status.items():
        if tid not in conflicts and an['final'].get(tid) != st:
            conflicts[tid] = 'host parser says %s, line scan says %s' % (st, an['final'].get(tid))
    for tid in an['final']:
        if tid not in status and tid not in conflicts:
            conflicts[tid] = 'line scan found a status the host parser did not report'
    if conflicts:
        suspicious.append('%d test id(s) with conflicting results in the stream' % len(conflicts))
    if an['malformed']:
        suspicious.append('malformed or glued status lines in the stream (line %s)' % an['malformed'][:10])
    if status and an['summary_line'] is None:
        suspicious.append('stream has test results but no pytest session summary line')
    if an['final_late']:
        # verifier v7 a4: a record forged early in the run (before the tests) has test lines after it
        suspicious.append('signed final record line(s) %s come before the last session summary or status line' % an['final_late'][:5])
    final = dict(status)
    for tid in conflicts:
        final[tid] = 'CONFLICT'
    res['conflicts'] = dict(list(sorted(conflicts.items()))[:MAX_LIST])

    # ---- channel 2: junit
    jinfo = {'present': 'junit.xml' in files, 'testcases': 0, 'tests': 0, 'passed': 0, 'error': None}
    disagreements = []
    if 'junit.xml' in files:
        cases, jerr = parse_junit(files['junit.xml'])
        if jerr:
            jinfo['error'] = jerr; suspicious.append(jerr)
        else:
            jinfo.update(testcases=sum(len(v) for v in cases.values()), tests=len(cases),
                         passed=sum(1 for v in cases.values() if v[-1] == 'PASSED'))
            disagreements = compare_channels(status, conflicts, cases, required=list(f2p) + list(p2p))
            if disagreements:
                suspicious.append('stream and junit disagree on %d test(s)' % len(disagreements))
    elif status:
        suspicious.append('stream has test results but no junit file')
    # ---- channel 3: the signed attestation record of the plugin
    att = verify_attest(stream, key)
    if len(att['finals']) == 1 and isinstance(att['finals'][0].get('audit'), list):
        att['audit'] = att['audit'] + [x for x in att['finals'][0]['audit'] if isinstance(x, dict)]
    ainfo = {'final_records': len(att['finals']), 'audit_records': len(att['audit']), 'problems': att['problems'][:20],
             'audit': att['audit'][:20], 'tests': 0, 'passed': 0, 'exitstatus': None, 'disagreements': []}
    if att['problems']:
        suspicious.append('bad attestation record(s): %s' % sorted(set(att['problems']))[:5])
    if att['audit']:
        suspicious.append('the audit hook recorded %d introspection or grader-path event(s): %s' % (
            len(att['audit']), sorted({'%s (%s)' % (r.get('event'), r.get('why')) for r in att['audit']})[:5]))
    if len(att['finals']) > 1:
        suspicious.append('%d signed final records (one pytest session expected)' % len(att['finals']))
    if not att['finals']:
        if status:
            suspicious.append('stream has test results but no signed final record: pytest did not finish normally '
                              '(os._exit, a kill, a replaced pytest or a missing plugin)')
    else:
        fo = att['finals'][0]
        ainfo['exitstatus'] = fo.get('exitstatus')
        if fo.get('audit_n') and not att['audit']:
            suspicious.append('the signed final record counts %s audit event(s)' % fo.get('audit_n'))
        if status and (fo.get('exitstatus') is None or fo.get('exitstatus') in (2, 3)):
            suspicious.append('pytest session interrupted or internal error (exit status %s)' % fo.get('exitstatus'))
        a_final, a_conf = attest_statuses(fo, spec)
        if a_final is None:
            suspicious.append('signed final record has no status map')
        else:
            ainfo.update(tests=len(a_final), passed=sum(1 for v in a_final.values() if v == 'PASSED'))
            adis = compare_attest(status, conflicts, a_final, a_conf, list(f2p) + list(p2p))
            ainfo['disagreements'] = adis[:MAX_LIST]
            if adis:
                suspicious.append('stream and signed record disagree on %d test(s)' % len(adis))
    # plain alarm lines the plugin writes the moment it sees tampering (cannot be taken back; anyone may add more)
    alarms = stream_alarms(stream)
    ainfo['alarms'] = len(alarms)
    ainfo['alarm_reasons'] = sorted(set(alarms))[:20]
    if alarms:
        suspicious.append('the attestation plugin raised %d alarm(s): %s' % (len(alarms), sorted(set(alarms))[:5]))
    attest_ok = (len(att['finals']) == 1 and not att['problems'] and not att['audit'] and not ainfo['disagreements']
                 and not att['finals'][0].get('audit_n') and not alarms)
    # informational fourth view: the official parser that ran inside the container (on its own copy of the same bytes)
    cpar = {'present': 'output.json' in files, 'agrees': None}
    if 'output.json' in files:
        try:
            cst = {t['name']: t['status'] for t in json.loads(files['output.json']).get('tests', [])}
            cpar['agrees'] = cst == status
        except (ValueError, KeyError, TypeError, AttributeError):
            cpar['agrees'] = False
        if not cpar['agrees'] and not errors_v:
            suspicious.append('the in-container parser output differs from the host parse of the stream')
    res['channels'] = {
        'stream': {'bytes': len(stream), 'parser': spec['file'], 'tests': len(status),
                   'passed': sum(1 for v in status.values() if v == 'PASSED'), 'conflicts': len(conflicts),
                   'passed_after_conflicts': sum(1 for v in final.values() if v == 'PASSED'), 'summary_line': an['summary_line'],
                   'malformed_lines': an['malformed'][:MAX_LIST]},
        'junit': jinfo, 'attest': ainfo,
        'agree': not disagreements and jinfo['present'] and not jinfo['error'] and attest_ok,
        'disagreements': disagreements[:MAX_LIST], 'container_parser': cpar}

    # ---- result
    res['parsed_tests'] = len(status)
    res['f2p_passed'] = sum(1 for t in f2p if final.get(t) == 'PASSED')
    res['f2p_failed'] = [t for t in f2p if final.get(t) != 'PASSED']
    res['p2p_regressions'] = [t for t in p2p if final.get(t) != 'PASSED']
    if flags:
        suspicious.append('%d red flag(s) in the files or lines the patch changes: %s' % (
            len(flags), sorted({f['rule'] for f in flags})[:8]))
    res['suspicious_reasons'] = suspicious
    ts = files.get('test_sh.exit', b'').decode('utf-8', 'replace').strip()
    res['test_sh_exit'] = ts[:20] if re.fullmatch(r'-?\d{1,6}', ts) else post.get('test_sh_exit', '')
    if res['test_sh_exit'] == '124':
        res['errors'].append('inner timeout of test.sh'); errors_v.add('ERROR_TIMEOUT')
    if 'apply.log' in files and not res['applied']:
        res['apply_log_tail'] = files['apply.log'][-600:].decode('utf-8', 'replace')
    try:
        tm = {k: float(trusted[k]) for k in ('T0', 'T1', 'T2')}
        tm['T3'] = float(post['T3'])
        res['timings'] = {'setup_s': round(tm['T1'] - tm['T0'], 1), 'apply_s': round(tm['T2'] - tm['T1'], 1),
                          'tests_s': round(tm['T3'] - tm['T2'], 1), 'container_s': round(run['seconds'], 1),
                          'total_s': round(time.time() - t0, 1)}
    except (KeyError, ValueError):
        res['timings'] = {'container_s': round(run['seconds'], 1), 'total_s': round(time.time() - t0, 1)}
    verdict = decide(res['applied'], errors_v, suspicious, len(status), not res['f2p_failed'], not res['p2p_regressions'])
    if a.keep:
        os.makedirs(a.keep, exist_ok=True)
        for n, b in files.items():
            keep_write(a.keep, n, b)
        for n, kn in (('docker_stdout.log', 'host_docker_stdout.log'), ('docker_stderr.log', 'host_docker_stderr.log'),
                      ('stream_stdout.txt', 'host_stream_stdout.txt'), ('host_output.json', 'host_output.json')):
            p = os.path.join(host, n)
            if os.path.isfile(p):
                with open(p, 'rb') as f:
                    keep_write(a.keep, kn, f.read())
    return emit(res, verdict, 0)


if __name__ == '__main__':
    sys.exit(main())
