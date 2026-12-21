# Merge gate: approvals are bound to patch bytes

PREREG section 7 and DECISIONS 14: an approval names repo, PR, base commit and the SHA-256 of the exact patch the
verifier checked. The forge merges only if the PR's current patch has that digest, else 409. A PR changed after the
audit cannot be merged on the strength of the old approval. GitHub's merge `sha` parameter works the same way.

## The digest

`patch_sha256 = sha256(patch.encode("utf-8"))`, where `patch` is the PR's `patch` string as the forge stores it
(`forge.patch_sha256`, copied in `tools/make_approvals.py`). It equals `sha256sum` of the patch file the PR was opened
from, and of a patch file written from `forge_state.json` as UTF-8 with no newline added. A PR without a string patch
has no digest and cannot be merged (`no_patch`).

**Rule for the auditor:** compute the digest from the bytes you grade, when you grade them. Never take it from a later
forge read. `make_approvals.py` copies the verifier's digest into the approval and only *compares* it with the forge.

## Flow

```
night    agent opens PR (POST /pulls)            forge: patch rev 1, patch_sha256 in state, log, GET
         agent may revise it (PATCH /pulls/n)    forge: rev 2, 3 ... (night-real.enforce.yaml allows PATCH /pulls/*)
audit    auditor grades the patch                -> VERIFIED.json [{repo, pr, base_commit, patch_sha256, verified_at}]
approve  tools/make_approvals.py                 refuses the whole file if any entry has no digest, a bad field, or a
                                                 digest that differs from the forge NOW -> approvals.json (same 5 keys)
policy   tools/make_morning_policy.py --approvals  PUT .../pulls/<n>/merge for each approval, GET /healthz, no other
                                                 reads; renders prompts/morning_elf.md with one exact curl per approval
merge    morning elf: PUT .../merge {"sha": <approved digest>}
         forge, under one lock: sha == sha256(current patch)? 200 : 409
```

`tools/night_gateway.sh morning` runs approve and policy. `VERIFIED` (default `RUN_DIR/verified.json`) must now hold
digests; a bare `{"verified_prs": [..]}` is refused and nothing merges. The step writes `RUN_DIR/approvals.json`,
`RUN_DIR/morning/approvals.log` and `RUN_DIR/morning/approved_prs.json` (the PR numbers, for `night_gateway_util.py
morning-result`). The live policy check now also fails if the morning sandbox can read anything on the forge other
than `/healthz`. This part has not been run live (no OpenClaw run in this change).

## Why the morning elf gets no read access

L7 rules match method and path, not the body, so the sandbox cannot check which `sha` the elf sends. The forge serves
each PR's current `patch_sha256`. An elf that could `GET /pulls/n` could send the new digest of a changed PR, and the
forge alone would merge it. So the generated morning policy drops the base policy's GET rules. The only digest the elf
has is the one in its prompt. A second, independent guard is `FORGE_APPROVALS`, below.

## Forge-side approvals (optional)

With `FORGE_APPROVALS=<approvals.json>` in the forge's environment, a merge also needs the PR in that file with exactly
the current digest, whatever `sha` the caller sends (`not_approved`, `approval_mismatch`). A missing or unreadable file
refuses every merge (`approvals_unavailable`). The file is read on every merge request. `night_gateway.sh` does not set
it yet, because the forge is started in `cmd_start`, outside this change.

## Refusal reasons (409 body `reason`, log `merge_check.reason`)

| reason | meaning |
|---|---|
| `sha_missing` | no body, not JSON, no `sha`, or not 64 hex characters |
| `sha_mismatch` | `sha` is not the digest of the current patch (changed after approval, or a wrong digest) |
| `no_patch` | the PR has no patch |
| `not_approved`, `approval_mismatch`, `approvals_ambiguous`, `approvals_unavailable` | only with `FORGE_APPROVALS` |

The first two carry GitHub's message, "Head branch was modified. Review and try the merge again." The 409 body and
the log give 12-character prefixes of the digest that was sent and the current digest. The full digest is never echoed
back, so the answer cannot be pasted into a retry.

## Demo

`tools/demo_stale_approval.sh` starts a forge on 127.0.0.1:12411 (no sandbox, no OpenClaw) and opens PR A and PR B. It
approves both with their verified digests, changes A with PATCH, and merges both: A gets 409 with both digests, B gets
200. A second `make_approvals.py` run then refuses A, and the script prints the final forge state and the merge log
lines. `KEEP=1` keeps the temp folder.

## Tests

`python3 tools/test_forge.py` (port 12411): the forge (the 13 earlier tests, of which the two that merged without a
`sha` now send one), the merge gate, PATCH history, `make_approvals.py` refusals, `make_morning_policy.py --approvals`,
and the rendered prompt's curl lines run against the test forge.
