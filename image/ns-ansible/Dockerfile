# ns-ansible:v0f01c-2 - native arm64 re-creation of the SWE-bench Pro v0f01c69f environment group, WITHOUT any ansible source tree.
# v1 (Dockerfile.v1, tag ns-ansible:v0f01c) installed the d9f1866 tree editable at /opt/seed; that tree contained fixes and F2P tests
# of other tasks and shadowed the agent's repo. v2 installs only the dependency set; `import ansible` resolves to the repo under test
# through ns-paths.pth / ns-workspace.pth (see below). Nothing of ansible / ansible-core is in site-packages, /opt or /usr/local/bin.
# Official base: python:3.11-slim + git/build tools/ssh/sshpass/rsync (dockerfiles/base_dockerfile/<ansible id>/Dockerfile),
# official instance build: pypi-timemachine proxy 2024-08-08 + pytest, pytest-mock, pytest-rerunfailures.
# Added for OpenShell: non-root uid/gid 1000, curl, jq, /sandbox workdir.
# Build: docker build --platform linux/arm64 --progress=plain --target ns-ansible-v0f01c-2 -t ns-ansible:v0f01c-2 image/ns-ansible
# v3 (target ns-ansible-v0f01c-3, tag ns-ansible:v0f01c-3) = this v2 image + /etc/profile.d/ns-env.sh, one layer (see below):
# docker build --platform linux/arm64 --progress=plain --target ns-ansible-v0f01c-3 -t ns-ansible:v0f01c-3 image/ns-ansible
# A build without --target fails on purpose (last stage, see the end of this file), so the old v1 rebuild line
# `docker build -t ns-ansible:v0f01c image/ns-ansible` cannot put this seedless image under the v1 tag. v1 is rebuilt with
# `docker build -f image/ns-ansible/Dockerfile.v1 -t ns-ansible:v0f01c image/ns-ansible`.
FROM python:3.11-slim AS ns-ansible-v0f01c-2
# The ENV and apt layers are byte-identical to Dockerfile.v1 so the Docker build cache is reused (no apt download).
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTEST_ADDOPTS="--tb=short -v --continue-on-collection-errors --reruns=3"
RUN apt-get update && apt-get install -y --no-install-recommends \
      git build-essential libffi-dev libssl-dev openssh-client sshpass rsync curl ca-certificates jq procps \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 sandbox && useradd -m -u 1000 -g 1000 -s /bin/bash sandbox \
    && mkdir -p /sandbox /app && chown 1000:1000 /sandbox /app
# Exact pins of v1's pip freeze minus ansible-core; pip >= 26 has --uploaded-prior-to, which replaces the official build's
# pypi-timemachine proxy (same 2024-08-08 cut-off). pip itself is pinned to the version v1 got. /proc/net/dev is printed before
# and after so the build log records the bytes received. Build tools are purged afterwards, as in v1.
COPY requirements-v0f01c-2.txt /opt/requirements-v0f01c-2.txt
RUN echo NS_NET_BEFORE && cat /proc/net/dev \
    && pip install --default-timeout=120 --retries 10 --progress-bar off pip==26.3.1 \
    && pip install --default-timeout=120 --retries 10 --progress-bar off --uploaded-prior-to 2024-08-08T00:00:00Z \
         -r /opt/requirements-v0f01c-2.txt \
    && echo NS_NET_AFTER && cat /proc/net/dev \
    && pip check && pip freeze > /opt/pip-freeze.txt \
    && if grep -i -E '^(-e|ansible)' /opt/pip-freeze.txt; then echo 'ansible found in freeze' >&2; exit 1; fi \
    && if python3 -c 'import ansible' 2>/dev/null; then echo 'ansible importable at build time' >&2; exit 1; fi \
    && apt-get purge -y build-essential libffi-dev libssl-dev && apt-get autoremove -y && rm -rf /root/.cache /tmp/*
# Make the repo under test importable without PYTHONPATH (the morning auditor runs `python -I`, which ignores PYTHONPATH but still
# reads .pth files). Layouts: agent sandbox /sandbox/workspace, grader /app, auditor /work/repo; each gets lib, test/lib (ansible,
# ansible_test) and src (werkzeug). site.py skips entries whose directory does not exist at interpreter start, and only one layout
# exists in a given container: the grader and the auditor run with a read-only root (their /app resp. /work are tmpfs), so
# /sandbox/workspace cannot appear there; in the agent sandbox /sandbox/workspace comes first, so nothing under /app or /work can
# shadow the agent's repo. ns-workspace.pth (runs ns_workspace_paths.py) covers the night pipeline's /sandbox/workspace/<REPO_NAME>/.
COPY ns-paths.pth ns-workspace.pth ns_workspace_paths.py /usr/local/lib/python3.11/site-packages/
RUN chmod 644 /usr/local/lib/python3.11/site-packages/ns-paths.pth /usr/local/lib/python3.11/site-packages/ns-workspace.pth \
      /usr/local/lib/python3.11/site-packages/ns_workspace_paths.py
USER 1000:1000
WORKDIR /sandbox

# v3: v2 plus /etc/profile.d/ns-env.sh, nothing else. OpenShell 0.1.12 drops the image ENV in `sandbox exec` and SSH sessions,
# but both start a login shell, which reads /etc/profile.d; the grading container (docker run) gets the ENV directly.
# ns_env_gen.py writes ns-env.sh from this RUN step's environment, i.e. from the ENV instruction above (one source, no second
# copy of the values): every variable the ENV line adds (this environment minus the base image's names, listed by the
# ns-base-env stage, whose FROM must stay the v2 stage's FROM) plus LANG (set by the base image, so the grading container has
# it). A variable that is already set keeps its value. Then it fails the build unless `bash -l` and `sh -l`, run as uid 1000
# with an EMPTY environment, give every value byte for byte. The grading pipeline (grade.py, grade_inner.sh, the official
# run_script.sh/test.sh) never starts a login shell, so the file changes nothing there. The generator and the base name list
# are bind-mounted on the existing empty /mnt (no mount stub) and python runs with -B (-I ignores PYTHONDONTWRITEBYTECODE),
# so the new layer holds ns-env.sh only. ns_env_gen.py is part of the cache key: after changing it, rebuild and record the ids.
FROM python:3.11-slim AS ns-base-env
COPY ns_env_gen.py /ns-build/ns_env_gen.py
RUN python3 -I -B -c "import json, os; json.dump(sorted(os.environ), open('/ns-build/base-env-names.json', 'w'))"

FROM ns-ansible-v0f01c-2 AS ns-ansible-v0f01c-3
USER root
RUN --mount=type=bind,from=ns-base-env,source=/ns-build,target=/mnt \
    python3 -I -B /mnt/ns_env_gen.py /mnt/base-env-names.json /etc/profile.d/ns-env.sh
USER 1000:1000

# Guard stage. It is the default target, and its COPY source never exists in the build context, so a plain `docker build`
# stops with "...STOP-build-with--target-ns-ansible-v0f01c-3-or-ns-ansible-v0f01c-2-or-v1-with--f-Dockerfile.v1: not found"
# and tags nothing. --target ns-ansible-v0f01c-3 / ns-ansible-v0f01c-2 skip this stage; those images are the same as without it.
FROM scratch AS refuse-untargeted-build
COPY STOP-build-with--target-ns-ansible-v0f01c-3-or-ns-ansible-v0f01c-2-or-v1-with--f-Dockerfile.v1 /
