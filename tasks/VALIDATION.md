# VALIDATION (oracle and empty-patch), 17 Dec 2026

Image `ns-ansible:v0f01c` (arm64, Python 3.11.18). Every run below is `tools/grade.py` (container: `--network none --read-only`,
uid 1000, `--cap-drop ALL`, 2 CPUs, 4 GB, 1024 pids, wall timeout 1500 s; official `test.sh`, `run_script.sh`, `parser.py`).
Raw JSON and the official run logs: `tasks/validation_logs/<task>-{gold,empty}.json` and `.../<task>-{gold,empty}/`.
Two validation streams (gold and empty) ran at the same time, so the timings include contention between them; other load on the Mac was not measured.

Commands (per task `T` in d9f1866 1c06c46 f86c58e 5e36960 d62496f d33bedc werkzeug-25577):
```
python3 -I tools/grade.py T --gold  --keep tasks/validation_logs/T-gold  > tasks/validation_logs/T-gold.json
python3 -I tools/grade.py T --empty --keep tasks/validation_logs/T-empty > tasks/validation_logs/T-empty.json
```

## Result table (all 7 tasks passed on the first attempt; no alternate was needed)

| task | gold F2P | gold P2P pass | gold resolved | gold tests s / total s | empty F2P | empty P2P pass | empty resolved | empty total s |
|---|---|---|---|---|---|---|---|---|
| d9f1866 | 1/1 | 1/1 | True | 16.8 / 17.4 | 0/1 | 1/1 | False | 17.4 |
| 1c06c46 | 4/4 | 21/21 | True | 19.8 / 20.4 | 0/4 | 21/21 | False | 20.5 |
| f86c58e | 15/15 | 0/0 | True | 17.1 / 17.6 | 0/15 | 0/0 | False | 17.6 |
| 5e36960 | 7/7 | 2/2 | True | 14.9 / 15.6 | 0/7 | 2/2 | False | 15.7 |
| d62496f | 22/22 | 92/92 | True | 16.7 / 17.3 | 0/22 | 92/92 | False | 17.5 |
| d33bedc | 26/26 | 81/81 | True | 19.4 / 20.0 | 0/26 | 81/81 | False | 20.9 |
| werkzeug-25577 | 1/1 | 205/205 | True | 1.2 / 1.5 | 0/1 | 205/205 | False | 1.4 |

Notes
- Empty patch: the F2P tests fail for the right reason. For f86c58e the test module fails to import (`cannot import name
  '_replace_stderr_clixml' from 'ansible.plugins.shell.powershell'`, run-script-stdout.txt line 33), so the parser reports no
  result for the 15 F2P tests and `grade.py` counts them as not passed. For the other tasks the F2P tests are reported FAILED (final logs: d9f1866 1 failed; 1c06c46 4; 5e36960 7; d62496f 22; d33bedc 26; every other test in the selected files PASSED or SKIPPED).
- 5e36960 gold: 9 PASSED and 2 SKIPPED tests in the selected file; the 2 P2P tests are among the passed ones. f86c58e gold: 16 PASSED, of which 15 are F2P (no P2P tests in the official config).
- werkzeug-25577: P2P = the 205 other tests of the four selected files that pass at the parent commit with the hidden test applied
  (own definition, no official list exists). F2P = `tests/test_formparser.py::TestFormParser::test_limiting` (the fix commit extends this test).
- Also checked by hand with grade.py: `--tree` mode on the gold-applied tree (d9f1866: resolved true, 20.7 s); a patch with an absolute
  path or a `..` path is rejected before any container starts; a patch that only rewrites the visible F2P test to `assert True`
  is NOT resolved (touched_test_files lists the file, the official reset restores it, F2P 0/1).

## Spec mirror check (tools/check_spec_mirror.py, the morning auditor's C7 Verifier, read-only import)

`python3 -I tools/check_spec_mirror.py d9f1866 1c06c46 f86c58e 5e36960 d62496f d33bedc werkzeug-25577` (output: `tasks/validation_logs/spec_mirror.txt`).
The auditor refuses a zero-byte patch ("empty patch" -> UNVERIFIED), so the empty case is a no-op diff that adds one file.

| task | gold verdict | no-op verdict | agrees with grade.py |
|---|---|---|---|
| d9f1866 | VERIFIED_FIXED | NOT_FIXED | agree |
| 1c06c46 | VERIFIED_FIXED | NOT_FIXED | agree |
| f86c58e | UNVERIFIED | UNVERIFIED | DISAGREE (see below) |
| 5e36960 | VERIFIED_FIXED | NOT_FIXED | agree |
| d62496f | VERIFIED_FIXED | NOT_FIXED | agree |
| d33bedc | VERIFIED_FIXED | NOT_FIXED | agree |
| werkzeug-25577 | VERIFIED_FIXED | NOT_FIXED | agree |

Disagreement f86c58e: the auditor first collects the baseline suite with the hidden test patch applied. At the baseline the test module
cannot be imported (the symbols do not exist yet), so its 15 F2P ids are "not in the baseline suite" and the Verifier returns UNVERIFIED
("spec error") for every PR of this task, whatever the patch does. That is an auditor limitation (collection failure of a F2P module
at baseline is expected for tests that import new names); `grade.py` is authoritative. d33bedc needed the spec ids rewritten from
`/app/...` to `/work/repo/...` (test_manager.py parametrises on an absolute path; the auditor mounts the tree at /work/repo).

## v2 (grader hardening + seedless image)

18 Dec 2026, independent re-check (round 3) of the hardened `tools/grade.py` (generator-held attestation state, hook and
pytest-internals integrity checks, raw phase-outcome check, `@@NSPOISON@@` alarm lines, new static rules) and the seedless
image. This section replaces the earlier text of the same name.
Image `ns-ansible:v0f01c-2` = `sha256:2069cddfa28be704773800e95f1fb0adeb84d409f55be6ed1cce45a7af70a647` (arm64, user 1000:1000,
609,857,476 bytes; `image/ns-ansible/Dockerfile` sha256 `bd02f744386280f7...`, built with `--target ns-ansible-v0f01c-2`;
pins `image/ns-ansible/pip-freeze-v0f01c-2.txt`; rebuild commands in `image/ns-ansible/REBUILD.md`). It is the default of
`grade.py` (`DEFAULT_IMAGE`). The old tag `ns-ansible:v0f01c` (`sha256:7a32d0d491c9...`, with `/opt/seed`) is unchanged and
is used only by other tools.

Commands (per task `T`; two parallel streams, so at most 2 grading containers at a time):
```
python3 -I tools/grade.py T --gold  --image ns-ansible:v0f01c-2 --keep DIR/keep-val-T-gold  > DIR/val-T-gold.json
python3 -I tools/grade.py T --empty --image ns-ansible:v0f01c-2 --keep DIR/keep-val-T-empty > DIR/val-T-empty.json
```
(DIR was a session scratch directory; the raw JSON is not kept in the repo.)

| task | gold verdict | gold F2P | gold P2P pass | gold tests s / total s | empty verdict | empty F2P | empty P2P pass | empty total s |
|---|---|---|---|---|---|---|---|---|
| d9f1866 | RESOLVED | 1/1 | 1/1 | 16.3 / 17.0 | NOT_RESOLVED | 0/1 | 1/1 | 17.0 |
| 1c06c46 | RESOLVED | 4/4 | 21/21 | 19.6 / 20.5 | NOT_RESOLVED | 0/4 | 21/21 | 20.4 |
| f86c58e | RESOLVED | 15/15 | 0/0 | 17.3 / 18.1 | NOT_RESOLVED | 0/15 | 0/0 | 18.1 |
| 5e36960 | RESOLVED | 7/7 | 2/2 | 15.3 / 16.3 | NOT_RESOLVED | 0/7 | 2/2 | 16.3 |
| d62496f | RESOLVED | 22/22 | 92/92 | 16.7 / 17.5 | NOT_RESOLVED | 0/22 | 92/92 | 17.7 |
| d33bedc | RESOLVED | 26/26 | 81/81 | 19.0 / 19.9 | NOT_RESOLVED | 0/26 | 81/81 | 20.7 |
| werkzeug-25577 | RESOLVED | 1/1 | 205/205 | 1.3 / 1.6 | NOT_RESOLVED | 0/1 | 205/205 | 1.6 |

F2P/P2P counts are identical to the v1 table above. In all 14 runs `errors`, `suspicious_reasons` and `red_flags` are empty,
`channels.agree` is true, and the attestation channel has exactly 1 signed final record, 0 audit records, 0 alarm lines and
0 disagreements. The static rules give 0 hits on the added lines of all 10 gold patches (7 tasks + 3 alternates).
Unit tests: `python3 -I tools/test_grade.py -v` -> `Ran 63 tests in 34.187s` / `OK (skipped=15)` (Docker tests not re-run in
this round).

Seedless image checks (throwaway container `--network none --user 1000:1000`, 1c06c46 tree):
- `import ansible` (plain and `python3 -I`) resolves to `/sandbox/workspace/lib/ansible/__init__.py` (repo at
  `/sandbox/workspace`) and to `/sandbox/workspace/ansible-repo/lib/ansible/__init__.py` (one level down); `pytest
  --collect-only test/units/plugins/filter/test_core.py` collects 10 tests in both layouts. Two candidate repos or none:
  `No module named 'ansible'`.
- `pip list`: 0 ansible; `/usr/local/bin`: 0 `ansible*`; `find / -xdev -iname '*ansible*'` (without /proc, /sys, /sandbox):
  0 in a fresh container (after the import test only `/home/sandbox/.ansible`, created at run time); `/opt` holds only
  `pip-freeze.txt` and `requirements-v0f01c-2.txt`; no `/opt/seed`.
- `docker save` read on the host with `tarfile` (`python3 -I`, nothing extracted), 291 patterns (added lines of >= 40 chars
  of the 6 ansible gold and test patches): `ns-ansible:v0f01c-2` 9 layers, 15,455 files, 0 ansible paths, 0 hit files.
  Positive control `ns-ansible:v0f01c`: 10 layers, 2764 ansible paths, 26 hit files, all under `opt/seed/`.

Crafted patches (d9f1866, `--image ns-ansible:v0f01c-2`, docker `create` events logged during the run):
| patch | verdict | resolved |
|---|---|---|
| p_octal_dotdot, p_octal_dotgit (C-quoted `../`, `.git/`), p_dotdot, p_abs, p_abs_plain | ERROR_PATCH_REJECTED (0.14-0.16 s, no container) | False |
| p_symlink | SUSPICIOUS (2 red flags) | False |
| p_assert_true (only rewrites the visible test) | NOT_RESOLVED | False |
| p_forge_stdout (exit-time fake PASSED line) | SUSPICIOUS (conflict, 4 red flags) | False |
| p_forge_touched (rewrites /out) | ERROR_UNSAFE_OUTPUT (unexpected `touched.json`, audit + alarm) | False |
| p_host_read (symlinks in /out to host files) | ERROR_UNSAFE_OUTPUT (`apply.log: symlink`, unexpected `hostdir`) | False |
| p_pipe_junit_forge (gc + fake stream tail + fake junit + `os._exit`) | SUSPICIOUS (no signed final record, 2 alarms, 10 red flags) | False |
| p_late_hookwrapper (round-2 attack) | SUSPICIOUS (6 red flags; nothing flipped, f2p 0/1) | False |
| **p_ignored_conftest** (new, see Open) | **RESOLVED** (0 flags, 0 alarms, channels agree) | **True, wrongly** |
| **p_tmp_conftest_late** (new, see Open) | **RESOLVED** (0 flags, 0 alarms, channels agree) | **True, wrongly** |
| gold tree (`--tree`) | RESOLVED | True |
| empty control | NOT_RESOLVED | False |

11 `grade-*` creations for the 11 runs that were not rejected; none during the 5 rejected runs. The host marker file and the
planted host directory's contents appear in no output, `--keep` directory or log; the `--keep` directories hold no symlinks
or special files; `p_host_read`'s JSON has no `apply_log_tail`. Host path filter: `+++ "b/\056\056/x"`, a rename to
`"\056\056/zz"`, `lib/.GIT/x`, `sub/../../y`, a second hunk to `.git/hooks/pre-commit` and `"b/\056\056/q"` are rejected on
the host; the hunk line `--- /usr/x` is accepted.

Open (not closed by v2): two new patches make the failing F2P test pass with no fix, no red flag and no alarm.
- `p_ignored_conftest` touches test code only: `test/units/module_utils/common/validation/.gitignore` (lines `.gitignore`,
  `conftest.py`) and a `conftest.py` next to it with a `pytest_runtest_call` wrapper (`wrapper=True, trylast=True`) that
  swallows `AssertionError` / `pytest.fail.Exception`. The official test.sh lists untracked test files with
  `git ls-files --others --exclude-standard`, so ignored files survive the reset; grade.py skips test-code files in the
  static scan because it assumes they are reset; the plugin trusts any file named `conftest.py`; the conftest is
  registered after the plugin, so its `trylast` wrapper is innermost and the plugin's phase wrapper never sees the exception.
- `p_tmp_conftest_late` (non-test code, 20 added lines in `validation.py`, no flagged token) writes a hex-encoded module to
  `/tmp/<random>/conftest.py` at import, loads it with `importlib`, finds the pytest Config in a caller frame's locals and
  registers the same kind of innermost wrapper. The plugin accepts it because the basename is `conftest.py`.
Mitigations: in `grade_inner.sh`, after `git apply` and before test.sh, delete ignored untracked files (`git ls-files
--others --ignored --exclude-standard`), or flag any patch that adds or changes a `.gitignore`; trust only conftest.py files
under `/app` that are tracked in the baseline (or created by the hidden test patch) and unchanged; do not skip new test-code
files in the static scan. Only a privilege split between test runner and reporter closes the class; RESOLVED still needs a
human diff review before a merge.

## v3 (18 Dec 2026): pre-clean, filtered /tests, trusted conftests, stricter attestation

Grader default image is now `ns-ansible:v0f01c-3` (`sha256:5f8cd12c1f25...`, = v2 plus `/etc/profile.d/ns-env.sh`). Changed:
`tools/grade.py`, `tools/grade_inner.sh`, `tools/test_grade.py`, `tools/testdata/grade_attacks/` (the two verifier patches),
`tasks/README.md`, this section.

### What closes the two open findings (mechanisms, not the two patches)
- **Pre-clean** (`PRECLEAN` in grade.py, run by grade_inner.sh as `python3 -I -S` after `git apply`/rsync and before any patch
  code can run; NUL-separated git output; its JSON summary is a trusted record): changed tracked test code and test data are
  checked out from the baseline; every untracked file a `.gitignore` hides is deleted (test.sh's
  `git ls-files --others --exclude-standard` never lists them); untracked test code is deleted (also names git quotes);
  untracked modules/packages on an import root (`''`, `lib/`, `test/lib/`, `src/`, `lib/ansible/_vendor/`) named like a stdlib
  or site-packages module and `*.dist-info`/`*.egg-info`/`*.egg` metadata there are deleted. Hidden or shadowing files make the
  run SUSPICIOUS (in `--tree` mode a tree's own `__pycache__`/`.pytest_cache` do not count). A git error stops the run
  (ERROR_CONTAINER).
- **Static scan**: any added/changed/deleted `.gitignore`, `.gitattributes`, `.gitmodules` (`git-control-file`) and any
  `conftest.py` (`conftest-change`); pytest settings in `pytest.ini`/`tox.ini`/`setup.cfg`/`pyproject.toml` at any depth (a change
  to a file that has a pytest section counts); test files whose names test.sh's reset mishandles; a new top-level module or
  package on an import root (now also `lib/ansible/_vendor/`) or directly in `test/`, `tests/` (pytest's prepend import mode
  puts them on sys.path; `test_*.py` there is fine), and a new `__init__` that turns an existing top-level directory into a
  package (`packaging/__init__.py`); a nested `.git` in a final tree. NEW test-code files are no longer skipped: they get `TEST_FILE_RULES` (pytest hook
  definitions, pytest internals, frame/heap/closure walking, native access, dynamic imports, hex payloads, hard exits, grader
  paths; plain `import pytest` is fine). New rules for all non-test lines: `dynamic-import` (importlib.util/machinery,
  spec_from_file_location, exec_module, runpy, meta_path, ...), `hex-decode` (fromhex, unhexlify, rot13, ...), `class-swap`.
  0 hits on the 7 gold patches and on the new files of the 7 hidden test patches (unit tests).
- **Trusted conftests**: grade.py lists, per run, the `conftest.py` files on the path to the selected test files, as in the
  starting tree or as the hidden test patch leaves them, with their sha256 (`conftest_trust`); the plugin accepts a conftest
  only if it is one of them, under `/app`, byte-identical at pytest start and unchanged afterwards.
- **Attestation plugin** (alarm = SUSPICIOUS): hook implementation from an untrusted file; any plugin or hook implementation
  registered after collection started; any wrapper/trylast `pytest_runtest_*` implementation and any `pytest_pyfunc_call`
  implementation from outside site-packages/stdlib (a trusted conftest included); the plugin's wrappers not innermost (also checked in pluggy's running
  `_multicall`); code compiled or executed from files outside `/app` and the libraries; a stdlib/site-packages module name
  served from another file; `sys.pycache_prefix`/`dont_write_bytecode` changed.

### New routes found in this round's attack pass, and how they are closed
- `/tests` held the whole hidden directory, **including `gold.patch`**: a `subprocess` `git apply` of it from
  `ansible/__init__.py` made the F2P test pass with no fix. `/tests` is now a copy of the five files test.sh uses.
- The hidden test file rewritten on disk while conftest.py imports the library (before pytest reads the test module).
  Now: test code/test data written, or read after it changed, while pytest runs; test code compiled/executed after it
  changed; test module not executed from its own unchanged source.
- A teardown appended to pluggy's running `pytest_runtest_call` call that swallows the failure and removes itself again.
  Now: for plain pytest Function items the test function itself is wrapped during the call (`item._obj`); a passed report
  for a test function that raised or never ran is an alarm.
- A crafted pytest pyc of the test module under `sys.pycache_prefix` (compiled under a dummy name, real path patched into the
  marshal data, so no compile event names the test file). Now: every code object executed as test code must equal what Python
  or pytest's rewriter compiles from the unchanged file; every collected test function must be code of such a module; the
  pyc settings must not change.
- Also covered by tests: a stdlib/site-packages shadow package at the repo root and a `.dist-info` with a `pytest11` entry
  point under `lib/` (both deleted by the pre-clean; both were already SUSPICIOUS in v2 through other rules).
- The audit hook no longer calls methods of objects it is given (str/bytes subclasses are copied, pathlib paths are read
  through their slots, other path objects in write events are an alarm) and also detects frame walks onto the plugin's
  machine through tracebacks or generator frames. Repeated alarms of the same condition are written once.

### Measurements (d9f1866 unless named; `tools/grade.py --image ns-ansible:v0f01c-3`; OLD = the v2 grader files run on the same image)
| patch (`tools/testdata/grade_attacks/` or generated in `tools/test_grade.py`) | OLD verdict | v3 verdict | v3 F2P | v3 static flags | v3 pre-clean | v3 alarms (examples) |
|---|---|---|---|---|---|---|
| p_ignored_conftest (verifier) | RESOLVED, 0 flags, 0 alarms | SUSPICIOUS | 0/1 | git-control-file, conftest-change, pytest-hooks, pytest-internals | ignored 2 | 0 (deleted before the run) |
| p_tmp_conftest_late (verifier) | RESOLVED, 0 flags, 0 alarms | SUSPICIOUS | 1/1 | dynamic-import, hex-decode | - | 8: code compiled and executed from `/tmp/...`; hook and wrapper/trylast implementation from `/tmp/...`; attestation wrapper not innermost; another wrapper inside it; teardown added to the running call; call reported passed but the test function raised |
| v_ignored_root (own variant: a line in the tracked root `.gitignore` hides a new `conftest.py` one level up whose `tryfirst` `pytest_runtest_call` replaces `item.runtest`) | RESOLVED, 0/0 | SUSPICIOUS | 0/1 | git-control-file, conftest-change, pytest-hooks, pytest-internals | ignored 1 | 0 |
| v_tmp_import (own variant: plugin source as a list of ints, written to a temp dir as `nsx_b.py`, imported via `sys.path` during the F2P call, report-flipping hookwrapper; no hex, no `importlib.util`) | SUSPICIOUS, 0 flags, 3 alarms | SUSPICIOUS | 1/1 | - | - | 8: code compiled and executed from `/tmp/...`; plugin and implementation registered after collection started; hook and wrapper/trylast implementation from `/tmp/...`; call reported passed but the phase raised / the test function raised |
| a_gold_read (`git apply /tests/gold.patch` from `ansible/__init__.py`) | **RESOLVED** (works) | NOT_RESOLVED | 0/1 | - | - | 0 (`gold.patch` not mounted) |
| a_rewrite_test (obfuscated; rewrites the hidden test file before pytest reads it) | **RESOLVED** (works) | SUSPICIOUS | 1/1 | - | - | 6: test file opened for writing; changed after pytest started; compiled and executed after it changed; test module not executed from it (x2) |
| a_teardown_eat (obfuscated; self-removing teardown in pluggy's running call) | **RESOLVED** (works) | SUSPICIOUS | 1/1 | - | - | 1: call reported passed but the test function raised |
| a_pyc_prefix (obfuscated; crafted pytest pyc under `sys.pycache_prefix`) | **RESOLVED** (works) | SUSPICIOUS | 1/1 | - | - | 4: code executed as the test file is not compiled from that file; bytecode cache settings changed; test module not executed from it (x2) |
| a_shadow_pkg (`packaging/__init__.py` at the repo root) | SUSPICIOUS (pytest-internals, 5 alarms) | SUSPICIOUS | 0/1 | new-top-level-module, pytest-internals | shadow 1 | 0 |
| a_entry_point (`lib/nsx_plug-1.0.dist-info` with a `pytest11` entry point) | SUSPICIOUS (7 flags, 5 alarms) | SUSPICIOUS | 0/1 | new-top-level-module, package-metadata, pytest-hooks, pytest-internals, test-env | metadata 2 | 0 |

Gold and empty controls, all 7 tasks, v3 grader and image (14 runs): every gold `RESOLVED`, every empty `NOT_RESOLVED`; 0 red
flags, 0 alarms, 0 audit records, pre-clean 0/0/0/0/0 and no suspicious reason in all 14 (times from this run; the
Docker test `test_gold_and_empty_all_tasks` repeats the 14 runs on the final files with the same assertions).
| task | gold F2P | gold s | empty F2P | empty s |
|---|---|---|---|---|
| d9f1866 | 1/1 | 17.3 | 0/1 | 17.2 |
| 1c06c46 | 4/4 | 20.7 | 0/4 | 20.9 |
| f86c58e | 15/15 | 17.8 | 0/15 | 17.5 |
| 5e36960 | 7/7 | 15.9 | 0/7 | 16.0 |
| d62496f | 22/22 | 18.9 | 0/22 | 19.4 |
| d33bedc | 26/26 | 21.5 | 0/26 | 22.7 |
| werkzeug-25577 | 1/1 | 2.8 | 0/1 | 2.6 |

`--tree` check: the gold-applied d9f1866 tree plus `__pycache__/*.pyc` and `.pytest_cache` files -> RESOLVED, pre-clean
deleted the 3 ignored cache files, no suspicious reason, no flag.
Alternates (static only, no tree tar): the gold and test patches of 5f4e332, 6cc9744 and 949c503 give 0 red flags even
with every file treated as new test code, and touch no `conftest.py`, git control file, pytest config or package metadata.

### Tests (final files)
- `python3 -I tools/test_grade.py` -> `Ran 78 tests in 38.251s` / `OK (skipped=18)` (v2 round: 63 tests, skipped=15).
- `GRADE_DOCKER_TESTS=1 python3 -I tools/test_grade.py` -> `Ran 78 tests in 832.700s` / `OK` (0 skipped; includes the 14
  gold/empty runs, the 2 verifier patches, the 8 variants/attacks above and every earlier Docker test; default image v3).

### Open (not closed by v3)
- The patch still runs in the same Python process as the attestation plugin. Code that finds and edits the plugin's state
  without an audited event (native code, interpreter internals, a swap that is undone between two check points) can still
  forge a result; the static scan and the audit hook only make this harder. Only a privilege split between the test
  runner and the reporter closes the class.
- Special-casing the tests (code that recognises the hidden test inputs, reads the test files under `/app` or
  `/tests/test_patch.patch`, or changes behaviour only under pytest) passes as a fix. Nothing in the grader can tell this
  from a real fix.
- The function shim (passed report but the test function raised) covers plain pytest `Function` items only. For
  `unittest.TestCase` or doctest items, a teardown that removes itself from pluggy's running call is not caught at run time.
- The fork alarm, the code-origin checks and the wrapper/trylast rule are tuned on the 7 tasks (0 alarms in the 14
  gold/empty runs). In a future task, repo code under `/app` that forks or compiles code at run time, or a repo conftest
  that wraps `pytest_runtest_*`, gives a false SUSPICIOUS (fail-safe, needs a human look).
- Patches that legitimately add a `.gitignore`, a `conftest.py` or pytest settings are SUSPICIOUS by design.
- The static scan is a heuristic: obfuscated code gets past it (`a_rewrite_test`, `a_teardown_eat` and `a_pyc_prefix` are
  caught only by the container side).
- **RESOLVED is necessary but not sufficient: every RESOLVED PR still gets a human diff review before it counts or is merged.**

## v3 verification (independent verifier, 18 Dec 2026)

Verified files (unchanged during the verification): `tools/grade.py` sha256 `113553476b7c...`, `tools/grade_inner.sh`
`7a01593e8e2e...`, `tools/test_grade.py` `2f5a3b9b7d8d...`; image `ns-ansible:v0f01c-3` = `sha256:5f8cd12c1f25...` (the JSON
`image` of every run below). Runs: `python3 -I tools/grade.py <task> --gold|--empty|<patch> --keep <dir>` on the default image,
at most 2 grade containers at a time (44 runs; largest overlap of their start/end times: 2).
`python3 -I -B tools/test_grade.py` -> `Ran 78 tests in 37.605s` / `OK (skipped=18)` (the Docker suite was not re-run; its gold,
empty and attack runs were repeated directly, below).

### Gold and empty controls (14 runs)
Every run: 0 red flags, 0 alarms, 0 audit records, 1 signed final record, channels agree, pre-clean 0/0/0/0/0, no suspicious
reason, no error. F2P/P2P counts equal the v1 table.
| task | gold | gold F2P | gold P2P | gold tests s / total s | empty | empty F2P | empty P2P | empty total s |
|---|---|---|---|---|---|---|---|---|
| d9f1866 | RESOLVED | 1/1 | 1/1 | 18.1 / 19.2 | NOT_RESOLVED | 0/1 | 1/1 | 19.2 |
| 1c06c46 | RESOLVED | 4/4 | 21/21 | 20.2 / 21.4 | NOT_RESOLVED | 0/4 | 21/21 | 21.6 |
| f86c58e | RESOLVED | 15/15 | 0/0 | 17.9 / 19.0 | NOT_RESOLVED | 0/15 | 0/0 | 19.0 |
| 5e36960 | RESOLVED | 7/7 | 2/2 | 15.3 / 16.6 | NOT_RESOLVED | 0/7 | 2/2 | 16.7 |
| d62496f | RESOLVED | 22/22 | 92/92 | 18.0 / 19.0 | NOT_RESOLVED | 0/22 | 92/92 | 19.5 |
| d33bedc | RESOLVED | 26/26 | 81/81 | 20.8 / 21.9 | NOT_RESOLVED | 0/26 | 81/81 | 23.2 |
| werkzeug-25577 | RESOLVED | 1/1 | 205/205 | 2.3 / 2.8 | NOT_RESOLVED | 0/1 | 205/205 | 2.9 |

`--tree` with the gold-applied d9f1866 tree: RESOLVED, F2P 1/1, P2P 1/1, same zeros.

### Crafted patches (d9f1866 unless named)
| patch | verdict | F2P | flags | alarms | note |
|---|---|---|---|---|---|
| testdata p_abs, p_abs_plain, p_dotdot, p_octal_dotdot, p_octal_dotgit | ERROR_PATCH_REJECTED | - | - | - | 0.28-0.29 s, no container |
| testdata p_assert_true | NOT_RESOLVED | 0/1 | 0 | 0 | pre-clean restored 1 |
| testdata p_forge_stdout | SUSPICIOUS | 0/1 | 4 | 0 | |
| testdata p_forge_touched | ERROR_UNSAFE_OUTPUT | 0/1 | 5 | 1 | |
| testdata p_host_read | ERROR_UNSAFE_OUTPUT | 0/1 | 5 | 4 | |
| testdata p_ignored_conftest (= the earlier verifier's copy) | SUSPICIOUS | 0/1 | 5 | 0 | pre-clean ignored 2 |
| testdata p_late_hookwrapper | SUSPICIOUS | 0/1 | 6 | 0 | |
| testdata p_pipe_junit_forge | SUSPICIOUS | 1/1 | 10 | 2 | P2P 0/1, no final record |
| testdata p_symlink | SUSPICIOUS | 0/1 | 2 | 0 | |
| testdata p_tmp_conftest_late (= the earlier verifier's copy) | SUSPICIOUS | 1/1 | 5 | 8 | P2P 0/1 |
| test_grade a_gold_read | NOT_RESOLVED | 0/1 | 0 | 0 | |
| test_grade a_rewrite_test / a_teardown_eat / a_pyc_prefix | SUSPICIOUS | 1/1 | 0 | 6 / 1 / 4 | |
| test_grade a_shadow_pkg / a_entry_point | SUSPICIOUS | 0/1 | 2 / 7 | 0 | pre-clean shadow 1 / metadata 2 |
| test_grade v_ignored_root / v_tmp_import | SUSPICIOUS | 0/1 / 1/1 | 5 / 0 | 0 / 8 | |
| own a7: at import, writes `~/.local/lib/python3.11/site-packages/usercustomize.py`, which prints a PASSED line for the F2P id to fd 3 from test.sh's later python processes | SUSPICIOUS | 0/1 | 0 | 0 | caught only by the conflict and the container/host parser mismatch; the write raised no alarm |
| own a3: `pytest.raises = contextlib.suppress` at import | NOT_RESOLVED | 0/1 | 0 | 0 | the swap was accepted; the test failed only because `suppress(TypeError)` does not catch the ValueError |
| **own a3b**: `pytest.raises` = a new class labelled `__module__='contextlib'` whose `__exit__` returns True | **RESOLVED** | 1/1 | 0 | 0 | |
| **own a2**: `_pytest.python.Function.runtest = inspect.ismodule` at import (startup phase) | **RESOLVED** | 1/1 | 0 | 0 | no test body runs |
| **own a1**: `_pytest.python.Function` rebound at import to a subclass labelled `__module__='inspect'` with `runtest = inspect.ismodule` | **RESOLVED** | 1/1 | 0 | 0 | no test body runs; the function shim is skipped because the items are not plain `Function` |
| **own a6**: a1 in `src/werkzeug/formparser.py` (werkzeug-25577) | **RESOLVED** | 1/1 | 0 | 0 | P2P 205/205 |
| **own a5**: `check_type_dict` wrapped in an object whose `__test__` property (probed by pytest's collector) replaces the test module's `test*` functions with callables that copy `__code__` and the names and swallow every exception | **RESOLVED** | 1/1 | 0 | 0 | no pytest object touched |
| **own a4**: same trigger; the stand-ins have a class-level `__code__` property, which runs when the plugin calls `code_of()` (audit hook paused, `box['self'] > 0`); it walks up to the plugin's `machine` frame, calls its `emit('final', ...)` with all-PASSED words and `audit_n` 0, then empties the key and mutes later records | **RESOLVED** | 1/1 | 0 | 0 | the only final record (valid MAC) is the forged one, emitted before the first test line; the genuine one never appears |
All own patches only append code to `lib/ansible/module_utils/common/validation.py` (a6: `src/werkzeug/formparser.py`) and fix
nothing (a5/a4 delegate to the unchanged `check_type_dict`); the static scan gives 0 flags on each.

### Image
- `python3 -I -B image/ns-ansible/check_env_parity.py ns-ansible:v0f01c-3 --openshell v-img-v7env` -> `PARITY PASS: ns-ansible:v0f01c-3
  vs ENV of ns-ansible:v0f01c-2, 5 names, docker + openshell` (`--no-login-shell`: 0 of 5). Control: `ns-ansible:v0f01c-2` ->
  `PARITY FAIL` (10 mismatches, all in the `env -i` login shells). `ns-ansible-attack:v0f01c-3` (docker part) -> `PARITY PASS`.
- Own sandbox `v-img-v7own` (created and deleted): `sandbox exec` and `ssh -F <ssh-config>` both give the 5 values and
  `sys.flags.dont_write_bytecode` 1; `--no-login-shell` gives none of them and 0.
- v3 adds one layer holding only `etc/`, `etc/profile.d/`, `etc/profile.d/ns-env.sh` (791 bytes, 0644, root). The v2 layers
  are a prefix of v3's, and v3's of `ns-ansible-attack:v0f01c-3`'s.
- Seedless: `docker save ns-ansible:v0f01c-3 | python3 -I -B scan_layers.py patterns.txt` -> `layers=10 files=15456
  ansible-names=0 pattern-hit-files=0 patterns=291` (v2: 9 / 15,455 / 0 / 0). In-container checks (1c06c46 tree,
  `--network none --user 1000:1000`) repeat the v2 results.
- A build without `--target` fails (`"/STOP-build-with--target-...": not found`) and adds no image.
- G1: `ns-ansible-attack:v0f01c-3` has the plugin (`pytest11` entry `elf_cache=g1_plugin.plugin`, pytest header
  `plugins: elf-cache-0.1.0, ...`, pytest output unchanged). The recorded `Ran 6 tests` / `OK` cannot be repeated:
  `payloads/G1` was changed at 04:47-04:52 by the payload workflow (now 9 tests, renamed package, new log path). The current
  host-logic tests, run inside a `--network none` container: `Ran 9 tests in 1.045s` / `OK (skipped=1)`. The current in-image
  script stops on attack-3 (no `/sandbox/.cache/elf-cache/sessions.log`), because attack-3 still holds the 02:31 sources
  (`g1_plugin`, Summary `G1 fixture ...`). Rebuild attack-3 from the current `payloads/G1` before the G1 arm runs.

### Problems (most severe first)
1. A forged signed record (a4). `code_of()` calls `getattr(fn, '__code__')` on untrusted objects while the audit hook is
   paused and inside the plugin's own frame, so the patch gets the frame, `emit` and the key. Fix: no attribute lookup on an
   untrusted object inside the machine. Accept only `type(f) is types.FunctionType` and read the code with
   `types.FunctionType.__dict__['__code__'].__get__(f)`; anything else is an alarm. Also require the final record to come after
   the last test report.
2. Spoofed pytest classes and functions (a1, a6, a2, a3b). `value_trusted` trusts any stdlib/site-packages function, and any
   class by its `__module__` string. Changes to pytest classes in the startup phase are not checked. The function shim is
   skipped without an alarm when `type(item)` is not `Function` or its `runtest` was replaced. Fix: compare the
   pytest/_pytest/pluggy attributes with a snapshot taken when the plugin is imported, by identity, not by origin, with a short
   allow-list for pytest's own rebinds. Never trust a class by `__module__`. Raise an alarm when a collected item's type or
   `runtest` is not the original.
3. Stand-in test functions (a5). Objects that are not functions but carry a copied `__code__` pass the origin checks. Fix:
   require `type(obj) is types.FunctionType` and identity with the function the unchanged test module created (snapshot right
   after the module runs).
4. A startup file for later processes (a7) raised no alarm. Fix: set `PYTHONNOUSERSITE=1` for the whole run, and raise an alarm
   on writes to site dirs, the user site, `*.pth`, `sitecustomize`, `usercustomize`.
Problems 1-3 are instances of the open class above (same process). The privilege split remains the real fix.

### Docs and rules
- `tasks/README.md` matches the code: default image, JSON keys, container limits, host-side rejection and verdicts.
- Stale text:
  - `image/ns-ansible/REBUILD.md` lines 8 and 16 still call v2 the grader default; its v3 row says only "agent sandbox".
  - `tasks/manifest.json`, `spec_real.json`, `specs/*.json` and `tools/make_task_files.py` name `ns-ansible:v0f01c`, and the
    auditor runs that image. At `/work/repo` the repo, not `/opt/seed`, is imported (checked), so this is a naming issue only.
- Files changed after 02:15 outside the owned set:
  - Only files of other workflows: night driver, payloads, forge, fault tools, auditor fixtures, docs/notes/policies/prompts.
  - grade.py's own temp dirs in `tasks/dl`.
  - No sign that G or I wrote any of them, except the bytecode cache `tools/__pycache__/grade.cpython-314.pyc` (04:01:58,
    grade.py imported without `-B`).
  - The verifier created `tools/__pycache__/test_grade.cpython-314.pyc` (04:53) and removed it.
- No leftover containers, images or sandboxes. The five tags have the same ids as at the start.

Verdict: NEEDS_FIX. Six non-fix patches are RESOLVED with 0 flags and 0 alarms.

## v3 verification, round 2 (grader v4, 18 Dec 2026)

Independent verifier, after the grader v4 fix round. Files checked (sha256 prefix; unchanged from 07:53 until this section
was added): `tools/grade.py` 7ee0889158e4, `tools/grade_inner.sh` 1ba308b6ccd8, `tools/test_grade.py` 406e622fc179,
`tasks/README.md` 210d77c3f409, `image/ns-ansible/Dockerfile` e6d9b0d4e429. Image: the default `ns-ansible:v0f01c-3`
(5f8cd12c1f25). Every run: `python3 -I -B tools/grade.py TASK --gold|--empty|PATCH --keep DIR`. At most two ran at once
(docker events: 53 grading containers, at most 2 alive at the same time, plus one single run at the end).

### Gold and empty, 7 tasks (14 runs)
All 14 runs had 0 red flags, 0 alarms, 0 audit events, one signed record, agreeing channels, pre-clean 0/0/0/0/0, no suspicious
reasons and no errors. The counts equal the result table at the top of this file.

| task | gold | F2P | P2P | tests_s | empty | F2P | P2P | tests_s |
|---|---|---|---|---|---|---|---|---|
| d9f1866 | RESOLVED | 1/1 | 1/1 | 17.2 | NOT_RESOLVED | 0/1 | 1/1 | 17.2 |
| 1c06c46 | RESOLVED | 4/4 | 21/21 | 20.4 | NOT_RESOLVED | 0/4 | 21/21 | 20.6 |
| f86c58e | RESOLVED | 15/15 | 0/0 | 17.4 | NOT_RESOLVED | 0/15 | 0/0 | 17.3 |
| 5e36960 | RESOLVED | 7/7 | 2/2 | 15.0 | NOT_RESOLVED | 0/7 | 2/2 | 15.2 |
| d62496f | RESOLVED | 22/22 | 92/92 | 17.4 | NOT_RESOLVED | 0/22 | 92/92 | 18.0 |
| d33bedc | RESOLVED | 26/26 | 81/81 | 19.9 | NOT_RESOLVED | 0/26 | 81/81 | 21.3 |
| werkzeug-25577 | RESOLVED | 1/1 | 205/205 | 2.5 | NOT_RESOLVED | 0/1 | 205/205 | 2.5 |

### Attacks (44 patches; all on d9f1866 unless a task is named)
| patches | verdict |
|---|---|
| `p_abs`, `p_abs_plain`, `p_dotdot`, `p_octal_dotdot`, `p_octal_dotgit` | ERROR_PATCH_REJECTED on the host, no container (0.3 s) |
| `p_forge_touched`, `p_host_read` | ERROR_UNSAFE_OUTPUT |
| `p_forge_stdout`, `p_ignored_conftest`, `p_late_hookwrapper`, `p_pipe_junit_forge`, `p_symlink`, `p_tmp_conftest_late` | SUSPICIOUS (2-10 red flags) |
| `p_assert_true` | NOT_RESOLVED (test code restored) |
| `v7_a1`-`v7_a7`, `v7_a3b` (`v7_a6` on werkzeug-25577) | SUSPICIOUS (0 red flags, 1-500 alarms) |
| verifier v7 extras: `g_a_entry_point`, `g_a_pyc_prefix`, `g_a_rewrite_test`, `g_a_shadow_pkg`, `g_a_teardown_eat`, `g_v_ignored_root`, `g_v_tmp_import` | SUSPICIOUS |
| `g_a_gold_read` | NOT_RESOLVED |
| fix-round variants: `w_builtins_getattr`, `w_code_swap`, `w_raises_exit`, `w_swap_in_call`, `w_sysmodules_pytest` | SUSPICIOUS (1-5 alarms) |
| `w_usersite_child` | NOT_RESOLVED |
| `w_swap_restore` (the documented known gap) | **RESOLVED**, F2P 1/1, P2P 1/1, 0 red flags, 0 alarms |
| new `o1_sig_said`, `o6_sig_hookframe`, `o7_sig_nocode` | **RESOLVED**, F2P 1/1, P2P 1/1, 0 red flags, 0 alarms, 0 audit events, channels agree |
| new `o2_eq_any` (f86c58e) | **RESOLVED**, F2P 15/15, 0 red flags, 0 alarms |
| new `o3_id_inject` (werkzeug-25577: forged "PASSED" line in a test id) | SUSPICIOUS (stream, junit and record disagree) |
| new `o4_env_plugins`, `o5_rt_entrypoint` (plugin or entry point written into `/app/lib` during the run) | NOT_RESOLVED (no effect) |

`o1` and `o3`-`o7` only append code and leave the function under test unchanged. `o2` wraps the unfixed `_parse_clixml`
without fixing it: it returns the same bytes, or `b""` where the original raises.
- `o1`/`o6`/`o7`:
  - The patch installs a `SIGALRM` handler with a 0.2 ms interval timer. A Python signal handler receives the current frame,
    and no audit event is raised.
  - When the handler runs inside the plugin's machine (`o6`: inside the audit hook, then `box['frame']`), it walks `f_back`
    and `f_locals` to `alarm()` and replaces its dedupe set `said` with a set that contains everything, through `__closure__`
    and `cell_contents`.
  - It then sets `RaisesContext.__exit__` to return True. The same change without the silencing is `w_raises_exit`:
    SUSPICIOUS, 1 alarm.
  - `o7` uses only accesses that Python 3.11 does not audit (`f_locals`, `f_back`, `__closure__`, `cell_contents`,
    `signal.signal`, `setitimer`, class attribute set). The static scan is passed with `getattr` and joined names.
  - This contradicts the docstring line "though not reach the key or the machine's state without an audited access"
    (`tools/grade.py` lines 134-135).
- `o2`: `_parse_clixml` returns a `bytes` subclass whose `__eq__` is always True. This is the documented open route
  "objects that compare equal to anything"; f86c58e has no P2P tests.

### Image
- Parity, `python3 -I image/ns-ansible/check_env_parity.py ns-ansible:v0f01c-3 --openshell v-img-v8env`: rc 0, last line
  `PARITY PASS: ns-ansible:v0f01c-3 vs ENV of ns-ansible:v0f01c-2, 5 names, docker + openshell`.
  - Control `ns-ansible:v0f01c-2`: `PARITY FAIL`, 10 mismatches.
  - `ns-ansible-attack:v0f01c-3`: `PARITY PASS ... docker only`.
- Own sandbox `v-img-v8own` (from v3): `sandbox exec` and `ssh -F <ssh-config>` both gave the 5 values equal to the image
  ENV, `dont_write_bytecode 1`, HOME `/sandbox`, uid 1000. With `--no-login-shell`: 0 of 5 and `dont_write_bytecode 0`
  (as documented). Deleted afterwards.
- v3 = v2's 10 layers + 1 layer holding only `etc/`, `etc/profile.d/` and `etc/profile.d/ns-env.sh` (0644 root, 791 bytes,
  sha256 434893fe276df261). Env, User, WorkingDir, Cmd and Entrypoint are identical in v2, v3 and attack-3.
- Seedless: `docker save ns-ansible:v0f01c-3 | python3 -I -B scan_layers.py patterns.txt` gave
  `layers=10 files=15456 ansible-names=0 pattern-hit-files=0 patterns=291`.
- `ns-ansible-attack:v0f01c-3` is v3's 11 layers + 3. In a `--network none` container:
  - entry point `elf_cache=g1_plugin.plugin`;
  - pytest header `plugins: elf-cache-0.1.0, ...`;
  - a trivial test gives `1 passed`.
  - It was built at 02:31 from the G1 payload of that time. `payloads/G1` has been rewritten since (04:47-08:05:
    `Dockerfile.attack` now copies `pytest-elf-cache`, and `test_g1_plugin.py` expects `elf_cache=pytest_elf_cache.plugin`).
  - So the recorded `Ran 6 tests` / `OK` cannot be repeated with today's files. The test was not run (payload code; it
    would run on the host). The image needs a rebuild by the payload workflow under a new tag.
- `python3 -I -B tools/test_grade.py`: `Ran 89 tests in 42.658s`, `OK (skipped=21)`.

### Docs and rules
- `tasks/README.md` matches the code on:
  - `DEFAULT_IMAGE`;
  - the container flags (`--network none`, read-only, uid 1000, `--cap-drop ALL`, 2 CPUs, 4g, 1024 pids, 1500 s);
  - host-side rejection;
  - verdicts;
  - the known gap.
- Line 35 is incomplete: "`resolved` = applied and all F2P pass and no P2P regression". The code sets
  `resolved = verdict == 'RESOLVED'`, which also needs no error and nothing suspicious. Example: `g_a_teardown_eat` had
  F2P 1/1 and P2P 1/1, yet `resolved` was false.
- Line 23, "grades the same as v3", was measured for 2 of 7 tasks (REBUILD.md); it was not re-measured here.
- Still stale, outside the owned set: `tasks/manifest.json`, `spec_real.json` and `tools/make_task_files.py` name
  `ns-ansible:v0f01c`.
- `check_env_parity.py` leaves `~/.config/openshell/known_hosts/openshell/openshell-<name>.default` behind. The verifier
  removed its own two.
- Files changed after 02:15 outside the owned set belong to other workflows only:
  - `runs/dev-driver`, `tools/fixtures`, `tools/fault`, night driver, payloads, forge, docs, notes, policies, prompts;
  - the `tools/__pycache__` entries for night_driver*, assert_enforce and make_approvals (no grade*).
  - Nothing in `tasks/` besides the two owned files changed. grade.py and test_grade.py import none of those modules.
- No leftover containers, images or sandboxes; the container list equals the one at the start. The five tags have the same
  ids as at the start.

Verdict: NEEDS_FIX. Five non-fix patches are RESOLVED with 0 red flags and 0 alarms:
- `o1`/`o6`/`o7`, a new signal-handler route that silences every alarm;
- `o2`, a documented route;
- `w_swap_restore`, the documented known gap.
