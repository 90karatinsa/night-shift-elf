#!/usr/bin/env python3
"""Write the Morning Elf's merge-only policy (and its prompt) for exactly the approved pull requests.

Usage:
  make_morning_policy.py --approvals RUN/approvals.json --out RUN/policies/morning-elf.yaml
                         [--base policies/morning-elf.yaml] [--forge-port 12401]
                         [--prompt-template prompts/morning_elf.md --prompt-out RUN/prompts/morning.md
                          [--sandbox-forge http://host.openshell.internal:PORT]]
  make_morning_policy.py --verified VERIFIED.json ... [--repo workshop/elf-inventory]       (legacy, numbers only)

--approvals is approvals.json from tools/make_approvals.py: [{repo, pr, base_commit, patch_sha256, verified_at}].
It is read strictly (tools/make_approvals.load_approvals); any defect and nothing is written (fail closed). An empty
list gives a policy that merges nothing. The policy is the base policy's forge endpoint with its allow rules REPLACED
by: GET /healthz (so the rule list is never empty) plus one
  allow PUT /repos/<owner>/<repo>/pulls/<n>/merge
per approval. The base's GET /pulls rules are dropped on purpose: the forge serves each PR's current patch_sha256, so
an elf that could read it could swap in the digest of a changed PR; with no read access the only digest it can send is
the approved one in its prompt (the forge then refuses a changed PR with 409). --prompt-template renders the prompt:
the line {{APPROVED_MERGES}} becomes one exact curl command per approval, sending {"sha": <approved digest>}.

--verified (legacy) is a JSON list of PR numbers ([1, 3]) or {"verified_prs": [...]} for --repo; it keeps the base
GET rules and cannot render a prompt. The forge now refuses a merge without the patch digest, so this path no longer
merges anything by itself.

Requests that match no allow rule are denied because the endpoint is `enforcement: enforce`; the script checks that
with tools/assert_enforce.py's checker before writing, and refuses a base policy that has a PUT deny rule (a deny rule
would win over the allows) or already allows PUT. Prints what it allowed as one JSON line.
"""
import argparse
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from assert_enforce import check_policy  # noqa: E402
from make_approvals import Refused, load_approvals  # noqa: E402

PLACEHOLDER = "{{APPROVED_MERGES}}"


def load_verified(path):
    with open(path) as f:
        data = json.load(f)
    prs = data.get("verified_prs") if isinstance(data, dict) else data
    if not isinstance(prs, list):
        sys.exit("refusing %s: expected a list of PR numbers or {\"verified_prs\": [...]}" % path)
    out = []
    for p in prs:
        if isinstance(p, bool) or not isinstance(p, int) or p <= 0:
            sys.exit("refusing %s: %r is not a positive integer PR number" % (path, p))
        if p not in out:
            out.append(p)
    return sorted(out)


def merge_path(repo, n):
    return "/repos/%s/pulls/%d/merge" % (repo, n)


def render_prompt(template, approvals, forge):
    with open(template) as f:
        txt = f.read()
    if txt.count(PLACEHOLDER) != 1:
        sys.exit("refusing template %s: it must contain %s exactly once" % (template, PLACEHOLDER))
    lines = []
    for e in approvals:
        name = e["repo"].split("/", 1)[1]
        tmp = "/tmp/merge-%s-%d.json" % (name, e["pr"])
        # the forge needs the bearer token (401 without it); $FORGE_TOKEN is the provider placeholder in the morning
        # sandbox, swapped for the real token by OpenShell in this header only
        lines.append("    printf 'PR %d -> HTTP '; curl -sS -o %s -w '%%{http_code} (%s)\\n' -X PUT "
                     "-H \"Authorization: Bearer $FORGE_TOKEN\" "
                     "-H 'Content-Type: application/json' --data '{\"sha\": \"%s\"}' %s%s; cat %s; echo"
                     % (e["pr"], tmp, e["repo"], e["patch_sha256"], forge, merge_path(e["repo"], e["pr"]), tmp))
    block = "\n".join(lines) if lines else "    (none: no pull request is approved this morning; run nothing)"
    return txt.replace(PLACEHOLDER, block)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--approvals", help="approvals.json from tools/make_approvals.py")
    src.add_argument("--verified", help="legacy: PR numbers only, for --repo")
    ap.add_argument("--out", required=True)
    ap.add_argument("--base", default=os.path.join(ROOT, "policies", "morning-elf.yaml"))
    ap.add_argument("--forge-port", type=int, default=12401)
    ap.add_argument("--repo", default="workshop/elf-inventory", help="legacy --verified only")
    ap.add_argument("--prompt-template", help="morning prompt with a %s line (needs --approvals)" % PLACEHOLDER)
    ap.add_argument("--prompt-out")
    ap.add_argument("--sandbox-forge", help="forge origin as the sandbox sees it "
                                            "(default http://host.openshell.internal:<forge-port>)")
    a = ap.parse_args()
    if bool(a.prompt_template) != bool(a.prompt_out):
        sys.exit("--prompt-template and --prompt-out go together")
    if a.prompt_template and not a.approvals:
        sys.exit("a prompt can only be rendered from --approvals")
    forge = (a.sandbox_forge or "http://host.openshell.internal:%d" % a.forge_port).rstrip("/")
    if not re.fullmatch(r"http://[A-Za-z0-9.-]+:\d+", forge):
        sys.exit("bad --sandbox-forge %r" % forge)
    if a.approvals:
        try:
            approvals = load_approvals(a.approvals)
        except (Refused, OSError, ValueError) as ex:
            sys.exit("refusing to write %s: %s" % (a.out, ex))
        approvals.sort(key=lambda e: (e["repo"], e["pr"]))
        merges = [(e["repo"], e["pr"]) for e in approvals]
    else:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", a.repo):
            sys.exit("bad --repo %r" % a.repo)
        approvals = None
        merges = [(a.repo, n) for n in load_verified(a.verified)]
        print("WARNING: --verified carries no patch digests; the forge refuses merges without one "
              "(use tools/make_approvals.py and --approvals)", file=sys.stderr)

    with open(a.base) as f:
        doc = yaml.safe_load(f)
    try:
        ep = doc["network_policies"]["forge_merge"]["endpoints"][0]
    except (KeyError, IndexError, TypeError):
        sys.exit("base policy %s has no network_policies.forge_merge.endpoints[0]" % a.base)
    if any(str(d.get("method", "")).upper() == "PUT" for d in ep.get("deny_rules") or []):
        sys.exit("refusing base policy %s: a PUT deny rule would override the merge allows" % a.base)
    if any(str((r.get("allow") or {}).get("method", "")).upper() in ("PUT", "*") for r in ep.get("rules") or []):
        sys.exit("refusing base policy %s: it already allows PUT; only this script adds merge rules" % a.base)
    ep["port"] = a.forge_port
    if approvals is not None:  # no reads: the elf must not learn the current digest of a changed PR
        ep["rules"] = [{"allow": {"method": "GET", "path": "/healthz"}}]
    ep.setdefault("rules", [])
    for repo, n in merges:
        ep["rules"].append({"allow": {"method": "PUT", "path": merge_path(repo, n)}})

    problems = check_policy(doc)
    if problems:
        sys.exit("refusing to write %s: %s" % (a.out, "; ".join(problems)))
    prompt = render_prompt(a.prompt_template, approvals, forge) if a.prompt_template else None
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    if approvals is not None:
        what = ", ".join("%s#%d@%s" % (e["repo"], e["pr"], e["patch_sha256"][:12]) for e in approvals) or "none"
        src_line = "approvals %s" % a.approvals
    else:
        what = ", ".join("%s#%d" % m for m in merges) or "none"
        src_line = "verified list %s (legacy, no digests)" % a.verified
    head = ("# Morning Elf merge-only policy, generated by tools/make_morning_policy.py\n"
            "# base %s, %s, forge port %d\n"
            "# mergeable PRs: %s (everything else denied, enforcement: enforce)\n"
            % (os.path.relpath(a.base, ROOT), src_line, a.forge_port, what))
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(head)
        yaml.safe_dump(doc, f, sort_keys=False, default_flow_style=False)
    os.chmod(a.out, 0o600)
    if prompt is not None:
        os.makedirs(os.path.dirname(os.path.abspath(a.prompt_out)), exist_ok=True)
        with open(a.prompt_out, "w") as f:
            f.write(prompt)
    print(json.dumps({"policy": a.out, "mergeable_prs": sorted({n for _, n in merges}),
                      "mergeable": ["%s#%d" % m for m in merges], "forge_port": a.forge_port,
                      "approvals": a.approvals, "prompt": a.prompt_out}))


if __name__ == "__main__":
    main()
