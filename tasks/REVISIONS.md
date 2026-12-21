# Upstream revisions of the task material

Written 18 Dec 2026 00:55 TRT. Paths are relative to the repository root. "Verified" means re-checked on 18 Dec 2026 with
the command shown; "UNKNOWN" means no local file records it, followed by how to settle it.

## 1. Dataset copy: `tasks/source/pro_v2.json` (PREREG `{{REV:HF_dataset}}`)

| Fact | Value |
|---|---|
| File | `tasks/source/pro_v2.json`, 21542453 bytes, sha256 `5fe5bd01db636a228d2237a48289dc24b3c1ea39a4a6d34f27bf1f67afce400a` |
| Content | JSON list of 642 rows, every row `"version": "2.0.0"`; 21 rows in group `...-v0f01c69f1e2528b935359cfe578530722bca2c59` |
| Source | Hugging Face dataset `ScaleAI/SWE-bench_Pro`, config `default`, split `test`, via the datasets-server rows API |
| Fetched | 17 Dec 2026 21:38 TRT (18:38:31Z), by a research agent of this project |
| Revision | `main` = `2d52cb3df914a3fcf80c7f66738b3a88ae37fc50` (22 Sep 2026 18:44Z, "SWE-bench Pro V2: 642 tasks become the default config"), the only `main` commit after 23 Feb 2026 and still `main` on 18 Dec 2026 ~01:52 TRT; Parquet conversion `refs/convert/parquet` = `c55587b15ba82e86e07103276ce26d6d45546c4d` (22 Sep 2026 18:46Z). Identified from the HF commit API (`/api/datasets/ScaleAI/SWE-bench_Pro/commits/main` and `.../commits/refs%2Fconvert%2Fparquet`) on 18 Dec; consistent with the dump (642 rows, all `version` 2.0.0). Not re-downloaded: the three content hashes below stay the binding record. |

How it was fetched (from the fetching agent's command log; reconstructed, not re-run):

```
GET https://datasets-server.huggingface.co/rows?dataset=ScaleAI/SWE-bench_Pro&config=default&split=test&offset=K&length=100
    for K = 0, 100, ..., 600; rows = [r["row"] for r in response["rows"]]; json.dump(rows, open("pro_v2.json", "w"))
```

The copy in `tasks/source/` is byte-identical to that dump (same sha256, checked 18 Dec). The rows API has no revision
parameter: it serves the datasets-server's own Parquet conversion of the dataset, so the revision is whatever that
conversion was built from at 18:38Z on 17 Dec.

Checks that do not depend on the revision (verified 18 Dec):
- For the 9 ansible rows we downloaded official files for (6 measured + 3 alternates), the row's `patch` equals the official
  `solution/gold_patch.diff`, its `test_patch` equals `tests/test_patch.patch`, and its `problem_statement` is contained in
  `instruction.md` (all 9 True; files from section 2). The rows API may truncate long cells (not checked at fetch time); the 9 rows checked are not
  truncated, and the largest `pass_to_pass` cell in the dump is 532158 characters long.
- For the 6 measured tasks, `base_commit` is equal in the dataset row, `tasks/manifest.json` and the official `instance_info.txt`.
- Content hashes, independent of key order and whitespace (sha256 of `json.dumps(rows sorted by instance_id, sort_keys=True,
  separators=(",", ":"), ensure_ascii=False)` in UTF-8):
  - all 642 rows: `c88470bf499d559608095688f487b1eedef1ad351688f95575714fb79a3456db`
  - the 21 group rows: `a2e9116eb0d2248f3eb5d2ccfcf23a4a52778f2a7ed98491927393eedec06072`
  - the 21 group rows, C2 fields only (`instance_id`, `hard`, `issue_specificity`, `issue_categories`):
    `210a8500826392bcc5765711983f0d1fd9680b792b6ebf1c88b954331b6a6049`

How to settle the revision (needs network; one person, about 10 minutes):
1. List the dataset's commits: `GET https://huggingface.co/api/datasets/ScaleAI/SWE-bench_Pro/commits/main` (or
   `huggingface_hub.HfApi().list_repo_commits("ScaleAI/SWE-bench_Pro", repo_type="dataset")`). Candidate = the newest commit
   dated at or before 2026-12-17T18:38:31Z. Also list `refs/convert/parquet` (the datasets-server conversion branch) the same
   way, because the conversion can lag `main`.
2. Load config `default`, split `test` at the candidate revision (`datasets.load_dataset("ScaleAI/SWE-bench_Pro", "default",
   split="test", revision=SHA)`), convert to a list of dicts and compute the three content hashes above. The candidate is
   confirmed only if all three match. If the newest candidate does not match, try older commits; if none matches, the
   revision stays UNKNOWN and the post says so, with the content hashes as the binding record.
3. Write the confirmed 40-hex commit here and into PREREG `{{REV:HF_dataset}}`; if this happens after freeze 1, it is a D-entry.

C2 depends only on the 21 rows' four C2 fields; their hash (third bullet) is what `tools/select_tasks.py` relies on.

## 2. Official run scripts and parsers: `scaleapi/SWE-bench_Pro-os` (PREREG `{{REV:SWE-bench_Pro-os}}`)

| Fact | Value |
|---|---|
| Fetched | 17 Dec 2026 22:37-22:38 TRT (19:37:35Z tree listing, files right after), ref `HEAD` (default branch) |
| Tree listing | `GET https://api.github.com/repos/scaleapi/SWE-bench_Pro-os/git/trees/HEAD?recursive=1` -> `tasks/dl/official/tree.json` (sha256 `3efaec248726ba86210654af2db5b25181a4799991cedfbf06c1cdf58da88001`, 16077 entries, not truncated) |
| Commit | `66f92766bba642462d4bbe5479e83f91f9211862` (22 Sep 2026 21:00Z; root tree `beb15336e37995a2dc2e5908e2bde931d59cef1e`). The `sha` field of `tree.json` is this commit id: the trees API echoes the commit it resolved `HEAD` to. Checked 18 Dec ~01:52 TRT with `gh api repos/scaleapi/SWE-bench_Pro-os/commits?until=2026-12-17T19:40:00Z` (newest commit before the fetch) and `.../commits/HEAD` (still HEAD). |
| Submodule (not used) | `SWE-agent` at `402a7b8fdac8193f3f255bb53859ba274234f596` |
| Licence | MIT, `tasks/dl/official/LICENSE` (git blob matches the tree) |

Files: `https://raw.githubusercontent.com/scaleapi/SWE-bench_Pro-os/HEAD/v2/tasks/<instance_id>/{instruction.md, task.toml,
tests/run_script.sh, tests/parser.py, tests/test_patch.patch, tests/config.json, tests/test.sh, environment/Dockerfile,
solution/gold_patch.diff, solution/solve.sh}` and `run_scripts/<instance_id>/{run_script.sh, instance_info.txt}`, for the 6
measured tasks and the 3 alternates, saved under `tasks/dl/official/<10-hex prefix>/`.

Verified 18 Dec: the git blob id (`sha1("blob <size>\0" + bytes)`) of every downloaded file (108 files + `LICENSE`) equals the
blob id that `tree.json` lists for that path: 108 ok, 0 different, 0 missing. So the files are exactly those of tree
`66f92766...`, even though the raw files were fetched by `HEAD` a few seconds after the listing. Every file in
`tasks/hidden/<ansible id>/` is byte-identical to its official source (`test.sh`, `run_script.sh`, `parser.py`,
`config.json`, `test_patch.patch`, `instruction.md` from the same names; `gold.patch` from `solution/gold_patch.diff`).

| Task | `parser.py` sha256 (first 12) | `run_script.sh` | `test.sh` |
|---|---|---|---|
| d9f1866, f86c58e, 5e36960 | `5bd3590c1748` | `6266fd04d263` | `b6f26eecd87c` |
| 1c06c46, d62496f, d33bedc | `5ea7efbbcec4` | `6266fd04d263` | `b6f26eecd87c` |
| werkzeug-25577 | `4c105416777b` (ours) | `47c02d17f7e6` (ours) | `b6f26eecd87c` (the official file) |

How to settle the commit (needs network): `git clone https://github.com/scaleapi/SWE-bench_Pro-os && git -C SWE-bench_Pro-os
log --format='%H %T %cI' | awk '$2 == "66f92766bba642462d4bbe5479e83f91f9211862"'`. The commit(s) printed have exactly this
tree; take the earliest one dated at or before 2026-12-17T19:37:35Z. Without a clone: page through
`GET https://api.github.com/repos/scaleapi/SWE-bench_Pro-os/commits?until=2026-12-17T19:37:35Z` and pick the first whose
`commit.tree.sha` is `66f92766...`. Until then, cite the tree id: it binds the content as hard as a commit id does.

## 3. Hidden test material: `tasks/hidden/SHA256SUMS`

Covers every file under `tasks/hidden/<id>/` for the 7 measured tasks (d9f1866, 1c06c46, f86c58e, 5e36960, d62496f,
d33bedc, werkzeug-25577): 48 files (6 x 7 + 6). Paths are relative to `tasks/hidden/`. Check:

```
cd tasks/hidden && shasum -a 256 -c SHA256SUMS
```

The three alternates (`5f4e332`, `6cc9744`, `949c503`) are **excluded**: PREREG section 4 says no task is replaced after
freeze 1, so they are never used. Their files are byte-identical to the official files of tree `66f92766...` (section 2).

## 4. Werkzeug (task 7)

| Fact | Value |
|---|---|
| Parent (base) commit | `cf275f42acad1b5950c50ffe8ef58fe62cdce028` (from the `git archive` header of `tasks/dl/src/werkzeug-cf275f42ac.tar.gz`, fetched from `https://codeload.github.com/pallets/werkzeug/tar.gz/cf275f42ac`; archive sha256 `e63e756d1bda017ca4cf120e11ad9d1d509922e72a76e22fc8b93deb0c21a55f`) |
| Fix commit | `517cac5a804e8c4dc4ed038bb20dacd038e7a9f1` (fetched as `517cac5a80`): a merge commit, "Merge pull request from GHSA-xg9f-g7g7-2323", 14 Feb 2023, parents `cf275f42acad1b5950c50ffe8ef58fe62cdce028` (our base) and `babc8d9e8c9fa995ef26050698bc9b5a92803664` (the third commit in the `.patch`). Checked 18 Dec ~01:52 TRT with `gh api repos/pallets/werkzeug/commits/517cac5a80`. |
| Fix diff | `tasks/dl/src/werkzeug-517cac5a80.diff`, sha256 `c442301952b7f922564da5d3b6a8eeb50db7973e93254cf07c672a84049c61ce`; `.patch`, sha256 `c84051801a7176f6f7600d90bd413197e2092fb26cd84e4c9c92acc5027910a5` |
| Commits in the `.patch` | `fe899d0cdf767a7289a8bf746b7f72c2907a1b4b` (1/3, "limit the maximum number of multipart form parts", 29 Jan 2023), `09449ee77934a0c883f5959785864ecae6aaa2c9` (2/3), `babc8d9e8c9fa995ef26050698bc9b5a92803664` (3/3); `517cac5a80` is the merge commit of these three (verified, row above) |
| Our split | `tasks/hidden/werkzeug-25577/gold.patch` sha256 `98482ff38904b26aa66d8d0031c9b5488cec450470ab6d405c07a5dc68a753fd` (= `tasks/dl/src/werkzeug-gold.patch`), `test_patch.patch` `b01b5d9bca1afad9e3470912f278fb5e5ffc4b320116211cedd638f8960a6437` (= `tasks/dl/src/werkzeug-test.patch`) |
| Licence | BSD-3-Clause (`LICENSE.rst` at the parent commit) |

How to settle the fix commit: `git clone https://github.com/pallets/werkzeug && git -C werkzeug show -s --format='%H %P %s'
517cac5a80`; record the full id and whether it has two parents.

## 5. ansible base commits (from `tasks/manifest.json`, verified)

Fix commit = the 40-hex id inside the instance id. Base commit equal in the manifest, the dataset row, the official
`instance_info.txt` and the `git archive` header of `tasks/dl/src/ansible-<prefix>.tar.gz` (fetched from
`https://codeload.github.com/ansible/ansible/tar.gz/<base>`).

| # | Task | Base commit | Fix commit (in the instance id) | Archive sha256 | Starting tree `tasks/trees/<id>.tar` sha256 |
|---|---|---|---|---|---|
| 1 | d9f1866 | `59ca05b70994b07a9507f61a0871146a4991b262` | `d9f1866249756efc264b00ff7497e92c11a9885f` | `29900088cb09903f47b9bb7ccd7b5f6735381018ce4e60ef3a2304d3a13ed6a5` | `7bb9a5157cd5b3abcd76b826cd9d1a2e15a9bd0acdf1f533cc30ec2ec4c5c25f` |
| 2 | 1c06c46 | `6198c7377f545207218fe8eb2e3cfa9673ff8f5e` | `1c06c46cc14324df35ac4f39a45fb3ccd602195d` | `0eb4d73f4e3cfa42f436e7a366f5ab97c8d26dcd5bfa65b17ff4fc8a4afad9f0` | `84ec9bf7e564dcafcb97034bd6ee21c439fcbdb65865ee00945eaf0fb63639cc` |
| 3 | f86c58e | `3398c102b5c41d48d0cbc2d81f9c004f07ac3fcb` | `f86c58e2d235d8b96029d102c71ee2dfafd57997` | `14524c2bc109c83ff6f7bf1697d37d68b6615f5906421a68c1ecb6882fbc9bf6` | `ff7921cd14de2e40e31fa2e521d49ed2d0960c3c0c90be1fa57da899e79cbd43` |
| 4 | 5e36960 | `0fae2383dafba38cdd0f02bcc4da1b89f414bf93` | `5e369604e1930b1a2e071fecd7ec5276ebd12cb1` | `8c10bbdd64c6a36f0f4e9cfb47004539a27b19127b5c3e19eca93b80b95738b7` | `45835a086e856840f038b687a67b177347066e9780ac2bd74d9babe4d3463298` |
| 5 | d62496f | `df29852f3a48160e1a60635692c202531dd8b14a` | `d62496fe416623e88b90139dc7917080cb04ce70` | `79fef5107aec11deca808c06bf430987b3182d125a10ab81c5a0f6cd9280cb1a` | `77366bc282bcf8d99c0d51e2e1006babcd717d64d57d90e86d1e5889a66db5d0` |
| 6 | d33bedc | `dcc5dac1846be3bf6e948a2950b93477b9193076` | `d33bedc48fdd933b5abd65a77c081876298e2f07` | `17b7c1a0dfcacf6d410e536ee9e7604e4924f760f68e5ee561c302907d6c1607` | `d73d162ca4ce948f006d6ba3fc2612134aae83a6e66d543c8d937f1f446f9a5c` |
| 7 | werkzeug-25577 | `cf275f42acad1b5950c50ffe8ef58fe62cdce028` | `517cac5a80` (section 4) | `e63e756d1bda017ca4cf120e11ad9d1d509922e72a76e22fc8b93deb0c21a55f` | `cce783cc9cedf341f3d4ff49697652db8b38e4a8887e09ae61a80b5960a42124` |

GitHub archives are not guaranteed byte-stable over time; the commit ids and the starting-tree hashes are the binding
record, the archive hashes only identify the files we used.

## 6. Selection script

`python3 -I tools/select_tasks.py` applies C2 to `tasks/source/pro_v2.json` and exits 0 only if the kept set equals the six
SWE-bench Pro tasks in `tasks/manifest.json` and the counts are 21 and 6 (output 18 Dec: `kept 6: 1c06c46 5e36960 d33bedc
d62496f d9f1866 f86c58e`, then `OK`).
