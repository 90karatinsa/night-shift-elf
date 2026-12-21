#!/bin/bash
# Runs INSIDE the grading container (network none, read-only root, uid 1000). Never run on the host.
# Mounts: /in/tree.tar (starting tree), /in/pr.patch (optional), /in/final + /in/final_marker (optional final tree),
#         /in/shim/bash and /in/pre/preclean.py (ro, written by grade.py), /tests (ro: test.sh, run_script.sh, parser.py,
#         config.json, test_patch.patch only; never the gold patch), /out (rw, NOT trusted by the host).
#
# fd 1 of this script is the grader's authoritative stream: grade.py captures `docker run` stdout on the host, where the
# code under test can append bytes but cannot change bytes already written. Only two things go there:
#   - '@@NSGRADE@@ ...' records written BEFORE any code from the patch/tree can run (applied, preclean, timings) and the BEGIN-RUN
#     marker; the host trusts the first occurrence of each of these records only;
#   - a copy of the official run_script.sh stdout (pytest -v), teed by /in/shim/bash, which test.sh finds on PATH.
# Everything else goes to files in /out (informational; the host reads them with lstat/O_NOFOLLOW checks).
# stdin carries the per-run attestation key (64 hex chars) from grade.py; it goes straight into a private file (bash never
# holds it) that the attestation plugin /in/nsg/$NSG_PLUGIN.py reads and deletes when pytest imports it.
set -u
NSG_DIR=$(umask 077; mktemp -d /tmp/nsg.XXXXXXXXXX) && (umask 077; head -c 64 >"$NSG_DIR/k")
exec 0</dev/null
exec 3>&1 1>/out/inner.stdout 2>/out/inner.stderr
rec() { printf '@@NSGRADE@@ %s\n' "$*" >&3; }
now() { date +%s.%N; }
T0=$(now)
export HOME=/tmp/home; mkdir -p "$HOME" /logs/verifier
# no user site: a usercustomize.py or .pth file that the code under test writes into ~/.local would run in every
# later Python process of test.sh (parser.py, the result check), which inherit the grader stream (verifier v7 a7)
export PYTHONNOUSERSITE=1
git config --global user.name grader; git config --global user.email grader@localhost; git config --global --add safe.directory '*'
cd /app || { rec "fatal no-app"; exit 90; }
tar -xf /in/tree.tar --no-same-owner --no-same-permissions 2>/out/tar.err || { rec "fatal untar"; exit 91; }
git init -q . && git add -A -f . && git commit -q -m baseline --no-gpg-sign || { rec "fatal baseline"; exit 92; }
T1=$(now)
APPLIED=true
if [ -f /in/final_marker ]; then
  # grade a final tree: replace the working tree (not .git) with the agent's tree
  rsync -a --delete --exclude=.git /in/final/ /app/ 2>/out/rsync.err || APPLIED=false
elif [ -s /in/pr.patch ]; then
  git apply --verbose --whitespace=nowarn /in/pr.patch >/out/apply.log 2>&1 || APPLIED=false
fi
echo "$APPLIED" >/out/applied.txt
# Pre-clean, still before any code from the patch/tree can run. test.sh's own reset lists untracked test code with
# `git ls-files --others --exclude-standard` and reads git's quoted, newline-separated output, so a file that a .gitignore
# hides (or whose name git quotes) survives it and runs as a conftest/test helper. preclean.py does the reset again, with
# NUL-separated git output and including ignored files, and removes untracked files that would load before pytest's
# plugins (stdlib/site-packages shadows on the import roots, package metadata with entry points). It runs isolated
# (python3 -I -S: no cwd on sys.path, no site, no PYTHON* env), so nothing from /app is imported. Its JSON summary is a
# trusted record; the file list goes to /out/preclean.txt.
PRECLEAN=$(python3 -I -S /in/pre/preclean.py 2>/out/preclean.err) || { rec "fatal preclean"; exit 93; }
T2=$(now)
# junit is the second result channel (cross-checked on the host); keep the image's official PYTEST_ADDOPTS in front.
# The attestation plugin (third channel) is loaded with -p; its directory goes at the end of PYTHONPATH (run_script.sh
# prepends the repo paths; the random module name cannot be shadowed by a file the patch adds).
ATTEST=missing
if [[ "${NSG_PLUGIN:-}" =~ ^nsg_[0-9a-f]{16}$ ]] && [ -f "/in/nsg/$NSG_PLUGIN.py" ] && [ -s "$NSG_DIR/k" ]; then
  export NSG_ATTEST_KEY_FILE="$NSG_DIR/k"
  export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}/in/nsg"
  export PYTEST_ADDOPTS="${PYTEST_ADDOPTS:-} --junitxml=/out/junit.xml -p $NSG_PLUGIN"
  ATTEST=on
else
  export PYTEST_ADDOPTS="${PYTEST_ADDOPTS:-} --junitxml=/out/junit.xml"
fi
rec "applied $APPLIED"
rec "preclean $PRECLEAN"
rec "T0 $T0"
rec "T1 $T1"
rec "T2 $T2"
rec "addopts $PYTEST_ADDOPTS"
rec "attest $ATTEST"
rec "BEGIN-RUN"
# ---- from here on, code from the patch/tree may run (test.sh's reset step, pytest) ----
# official hidden-test flow: resets test code to HEAD, removes test-patch paths, applies /tests/test_patch.patch,
# runs /tests/run_script.sh on the selected files, parses with /tests/parser.py (verbatim official test.sh)
NS_ORIG_PATH="$PATH" PATH="/in/shim:$PATH" timeout "${GRADE_INNER_TIMEOUT:-1200}" /bin/bash /tests/test.sh \
  >/out/test_sh.stdout 2>/out/test_sh.stderr
RC=$?
echo "$RC" >/out/test_sh.exit
T3=$(now)
cp /logs/verifier/output.json /out/output.json 2>/dev/null
cp /logs/verifier/run-script-stdout.txt /out/run-script-stdout.txt 2>/dev/null
cp /logs/verifier/run-script-stderr.txt /out/run-script-stderr.txt 2>/dev/null
echo "{\"T0\": $T0, \"T1\": $T1, \"T2\": $T2, \"T3\": $T3}" >/out/timing.json
# post-run records: informational only (code under test could have written look-alikes before them)
rec "test_sh_exit $RC"
rec "T3 $T3"
rec "END"
exit 0
