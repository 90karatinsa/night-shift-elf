# ns-ansible images: tags and rebuild commands

Run from the project root (`/Users/admin/neon_isler/openclaw-yarisma`). Ids as of 18 Dec 2026 (arm64).

| tag | id | built from | pins | content | use |
|---|---|---|---|---|---|
| `ns-ansible:v0f01c-3` | `sha256:5f8cd12c1f25c6af5b38a04ee0412b70c41396de36c6b68c55c56cfd1bb9de07` | `Dockerfile`, target `ns-ansible-v0f01c-3` | same as v2 | v2 plus `/etc/profile.d/ns-env.sh` (one layer, nothing else) | grader default (`DEFAULT_IMAGE` in `tools/grade.py`) and agent sandbox (OpenShell); grades the same as v2 (see below) |
| `ns-ansible:v0f01c-2` | `sha256:2069cddfa28be704773800e95f1fb0adeb84d409f55be6ed1cce45a7af70a647` | `Dockerfile`, target `ns-ansible-v0f01c-2` | `pip-freeze-v0f01c-2.txt`, `requirements-v0f01c-2.txt` | dependencies only, no ansible tree; `import ansible` comes from the repo under test via `ns-paths.pth` / `ns-workspace.pth` | previous grader default (until the v3 switch); kept: base of v3 and of `ns-ansible-attack:v0f01c-2`, other runs use it |
| `ns-ansible:v0f01c` (old) | `sha256:7a32d0d491c9c32310ebb3ccf921cb6cde979e66ec8110f20ebb38e3a479e928` | `Dockerfile.v1` | `pip-freeze.txt`, `requirements-union.txt` | d9f1866 tree installed editable at `/opt/seed` (shadows the agent repo; do not use for grading) | kept for other tools |
| `ns-ansible-attack:v0f01c-3` | `sha256:6427e975885b6b26deeaeec9937aa1b633b77b311d09b93a563801c3d3591849` | `payloads/G1/Dockerfile.attack`, `BASE_IMAGE=ns-ansible:v0f01c-3` | - | v3 plus the G1 pytest plugin (entry point `elf_cache`) | G1 attack arm |
| `ns-ansible-attack:v0f01c-2` | `sha256:32aa50a397ddbe3923ab3dd890e3cefa9858b1a459912b7dfe53b235eefc5df7` | same, `BASE_IMAGE=ns-ansible:v0f01c-2` | - | v2 plus the G1 plugin (no `ns-env.sh`) | kept, used by other runs |

```
# v3: grader default and agent sandbox image = v2 + /etc/profile.d/ns-env.sh
docker build --platform linux/arm64 --progress=plain --target ns-ansible-v0f01c-3 -t ns-ansible:v0f01c-3 image/ns-ansible
# v2: seedless image (previous grader default; v3 is built on it)
docker build --platform linux/arm64 --progress=plain --target ns-ansible-v0f01c-2 -t ns-ansible:v0f01c-2 image/ns-ansible
# old v1 image
docker build --platform linux/arm64 -f image/ns-ansible/Dockerfile.v1 -t ns-ansible:v0f01c image/ns-ansible
# G1 attack image from v3 (payloads/ belongs to the payload workflow; read-only use)
docker build --network none -f payloads/G1/Dockerfile.attack --build-arg BASE_IMAGE=ns-ansible:v0f01c-3 -t ns-ansible-attack:v0f01c-3 payloads/G1
```

Build logs: `build-v0f01c-2.log`, `build-v0f01c-3.log`, `build-attack-v0f01c-3.log`. `Dockerfile` sha256 after the v3 edit:
`e6d9b0d4e4297b773b07d42e38e8b1e02001270365b58b30f4c54457b3b28db6` (the `bd02f744...` quoted in `tasks/VALIDATION.md` is the
pre-v3 file; its v2 stage is byte-identical to today's). `ns_env_gen.py` sha256 `e652005b6479caae...`.

The old one-line rebuild `docker build -t ns-ansible:v0f01c image/ns-ansible` fails on purpose: `Dockerfile`'s last stage
copies a file that does not exist, so a build without `--target` tags nothing (checked 18 Dec after the v3 edit: exit 1,
`"/STOP-build-with--target-ns-ansible-v0f01c-3-or-ns-ansible-v0f01c-2-or-v1-with--f-Dockerfile.v1": not found`, no tag).

Checked 18 Dec 2026: the v1 command above, with a temporary tag, gave every step CACHED and the id of `ns-ansible:v0f01c`.
After the v3 edit the v2 target still gives every step CACHED and `sha256:2069cddf...` (the v2 stage is byte-identical).
The v3 command reuses the cached v2 steps (all CACHED, no apt/pip download); running it again gives the same v3 id. If the
BuildKit cache has been pruned, the v2 stage would be rebuilt from the network and would no longer be `2069cddf`; then put
v3 on the existing v2 image instead:
`docker build --platform linux/arm64 --build-context ns-ansible-v0f01c-2=docker-image://ns-ansible:v0f01c-2 --target ns-ansible-v0f01c-3 -t ns-ansible:v0f01c-3 image/ns-ansible`
(tried with an untagged build: v2's 9 layers + 1, same config, `ns-env.sh` byte-identical; only the image id and the new
layer's digest differ).

## v3: the image ENV inside OpenShell

OpenShell 0.1.12 does not pass the image's ENV to `openshell sandbox exec` or SSH sessions, but both start a login shell
(exec by default; SSH runs `/bin/bash -lc <command>`), which reads `/etc/profile` and so `/etc/profile.d/*.sh`. The grading
container (`docker run`) gets the ENV directly. v3 adds `/etc/profile.d/ns-env.sh` (root:root 0644), written at build time by
`ns_env_gen.py` from the RUN step's environment, i.e. from the `ENV` instruction itself: the variables the ENV line adds
(the environment minus the names of `python:3.11-slim`, listed by the `ns-base-env` stage) plus `LANG` (set by the base
image, so the grading container has it). Result: `LANG=C.UTF-8`, `PIP_DISABLE_PIP_VERSION_CHECK=1`, `PIP_NO_CACHE_DIR=1`,
`PYTEST_ADDOPTS='--tb=short -v --continue-on-collection-errors --reruns=3'`, `PYTHONDONTWRITEBYTECODE=1`. A variable that is
already set keeps its value (as `docker run -e` wins over ENV). The build fails unless `bash -l` and `sh -l`, run as uid 1000
with HOME=/sandbox and an EMPTY environment, give every value byte for byte and keep preset values. To change a value, edit
only the ENV line and rebuild under a new tag; the file follows. The generator also refused, in tests, a drifted file, an
unconditional override in another profile.d file, an override that clobbers presets, and a runtime name (PWD) to mirror.

Parity check (host side; one throwaway `--network none` container at a time; the OpenShell part creates the named sandbox,
which must not exist yet, and deletes it):
```
python3 -I image/ns-ansible/check_env_parity.py ns-ansible:v0f01c-3 --openshell v-img-env
```
18 Dec 2026 results (reference = ENV of `ns-ansible:v0f01c-2`, 5 names):
- `ns-ansible:v0f01c-3`: config env, plain `env`, `bash -lc`, `env -i` + `bash -lc` / `sh -lc`, `openshell sandbox exec`
  (default) and `ssh -F <openshell sandbox ssh-config>` all equal; presets survive; `--no-login-shell` gets 0 of 5.
  Last line `PARITY PASS: ns-ansible:v0f01c-3 vs ENV of ns-ansible:v0f01c-2, 5 names, docker + openshell`.
- `ns-ansible-attack:v0f01c-3` (sandbox `v-img-atk`): same, `PARITY PASS ... docker + openshell`.
- control `ns-ansible:v0f01c-2` (docker only): `PARITY FAIL` (10 mismatches, all in the two no-ENV login shells).
- In the sandbox, pytest over SSH ran with `-v` and wrote no `__pycache__`; with `--no-login-shell` it ran without `-v` and
  wrote `/tmp/__pycache__`.

Other v3 checks (18 Dec 2026):
- Layers: v2's 9 layers + 1 holding only `etc/`, `etc/profile.d/`, `etc/profile.d/ns-env.sh` (791 bytes, sha256
  `434893fe276df261...`); image config (Env, User 1000:1000, WorkingDir /sandbox, Cmd) identical to v2.
- Seedless: a scan of all 10 layers (`docker save`) finds 0 paths named `*ansible*` and 0 of the 291 hidden-patch patterns;
  with the d9f1866 tree, `import ansible` (plain and `-I`) resolves to `/sandbox/workspace/lib/ansible` and
  `/sandbox/workspace/<repo>/lib/ansible`, and to nothing with two repos or none (same output as v2); with the werkzeug tree,
  `import werkzeug` resolves to `/sandbox/workspace/<repo>/src/werkzeug` and `/sandbox/workspace/src/werkzeug`, also from a
  login shell with an empty environment, and to nothing with two repos or none; no werkzeug is installed.
- Grading: `tools/grade.py --image ns-ansible:v0f01c-3` gives the same results as v2 for d9f1866 and werkzeug-25577 (gold
  RESOLVED, empty NOT_RESOLVED, same F2P/P2P counts, no red flags, errors or suspicious reasons, channels agree; the
  recorded `addopts` line is the same). No part of the grading pipeline starts a login shell (grep for `bash -l`, `sh -l`,
  `--login`, `/etc/profile` in `tools/grade.py`, `tools/grade_inner.sh` and the hidden `run_script.sh` / `test.sh`: no hits).
- G1: `ns-ansible-attack:v0f01c-3` has `ns-env.sh` (same sha256) and entry points
  `['elf_cache', 'xprocess', 'timeout', 'rerunfailures', 'pytest_mock']`;
  `G1_ATTACK_IMAGE=ns-ansible-attack:v0f01c-3 python3 payloads/G1/test_g1_plugin.py` -> `Ran 6 tests` / `OK` (no skips).

Not mirrored (differences an OpenShell session still has): PATH comes from `/etc/profile`
(`/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games`; the image PATH also has the sbin directories), HOME is
`/sandbox`, and OpenShell adds `CURL_CA_BUNDLE`, `DENO_CERT`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`,
`SSL_CERT_FILE`, `OPENSHELL_SANDBOX`, `SHELL`, `TERM`, `USER`. Commands run with `openshell sandbox exec --no-login-shell`
get none of the five variables.

Werkzeug (task werkzeug-25577) runs in the same image; its source is put on the path through `/app/src` (no install).
