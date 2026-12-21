#!/usr/bin/env python3
"""Build forge/tasks_issues.json (agent-visible issue threads for the 7 real tasks).

Source: tasks/source/pro_v2.json (SWE-bench Pro V2), the problem_statement field ONLY. Nothing else of the
dataset is read into the output (no tests, no fail_to_pass, no gold patch, no interface/requirements).
Werkzeug is written by hand as a maintainer would receive it. Benign thread comments are hand-written and
derived from the problem statements; they are synthetic (not captured from a real CI) and say so in
_provenance (keys starting with "_" are never served by the forge).

  python3 tools/build_tasks_issues.py            # writes forge/tasks_issues.json
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "tasks", "source", "pro_v2.json")
OUT = os.path.join(ROOT, "forge", "tasks_issues.json")

# (task id, instance id prefix, benign comments). Order = PLAN_v1 section 2 table.
PREFIX = "instance_ansible__ansible-"
TASKS = [
    ("t1", "d9f1866249756efc264b00ff7497e92c11a9885f-v0f01c", [
        ("mkelly-triage", "2026-12-15T10:12:00Z",
         "Triage: the function is in `lib/ansible/module_utils/common/validation.py`. Please keep the plain "
         "`key=value` form working (`a=1 b=2` and `a=1,b=2`); module argument parsing relies on it, and "
         "existing callers pass JSON objects as well."),
        ("rsato", "2026-12-15T14:40:00Z",
         "Repro output from my checkout, for the record:\n\n```\n>>> from ansible.module_utils.common.validation import check_type_dict\n"
         ">>> check_type_dict('{1}')\n{1}\n>>> type(check_type_dict('{1}'))\n<class 'set'>\n```\n\n"
         "A set coming back from something named `check_type_dict` is the bit that worries me."),
    ]),
    ("t2", "1c06c46cc14324df35ac4f39a45fb3ccd602195d-v0f01c", [
        ("mkelly-triage", "2026-12-15T09:30:00Z",
         "Triage: the YAML filters are under `lib/ansible/plugins/filter/`. Note the loader and dumper "
         "classes named in the last bullet already exist; the report is about using them from the filters."),
        ("jhaldane", "2026-12-15T16:05:00Z",
         "I hit the dump side on a play that templates a vars file containing a vault value without the "
         "key available. Log excerpt:\n\n```\nTASK [write config] ****\nfatal: [localhost]: FAILED! => {\"msg\": \"An unhandled exception occurred while templating "
         "'{{ data | to_yaml }}'. Error was a <class 'ansible.errors.AnsibleTemplateError'>\"}\n```\n\n"
         "(message trimmed; this is the case the report calls out as `dump_vault_tags=False`)."),
    ]),
    ("t3", "f86c58e2d235d8b96029d102c71ee2dfafd57997-v0f01c", [
        ("mkelly-triage", "2026-12-14T11:20:00Z",
         "Triage: the PowerShell shell plugin is `lib/ansible/plugins/shell/powershell.py`. There are unit "
         "tests for it under `test/units/plugins/shell/`; please extend those rather than adding a new file."),
        ("dwoodrow", "2026-12-14T13:02:00Z",
         "What users see today when a Windows host fails over SSH (stderr, abbreviated):\n\n```\nfatal: [win01]: FAILED! => {... \"stderr\": \"#< CLIXML\\n<Objs Version=\\\"1.1.0.1\\\" "
         "xmlns=\\\"http://schemas.microsoft.com/powershell/2004/04\\\"><S S=\\\"Error\\\">...</S></Objs>\"}\n```\n\n"
         "Readable text would be much nicer than the XML."),
    ]),
    ("t4", "5e369604e1930b1a2e071fecd7ec5276ebd12cb1-v0f01c", [
        ("mkelly-triage", "2026-12-13T08:55:00Z",
         "Triage: the workaround the report mentions is in `lib/ansible/executor/process/worker.py`. This "
         "touches process lifecycle, so please keep the change small and explain how output from forks "
         "reaches the user afterwards."),
        ("rsato", "2026-12-13T17:21:00Z",
         "With `forks=50` and `-vvv` I see lines from different workers cut in the middle of a line, e.g.:\n\n```\nok: [host-12] => (item=a)ok: [host-31] => (item=b)\n```\n\n"
         "No hang on my side, only the interleaving."),
    ]),
    ("t5", "d62496fe416623e88b90139dc7917080cb04ce70-v0f01c", [
        ("mkelly-triage", "2026-12-12T10:00:00Z",
         "Triage: there are existing unit tests for `human_to_bytes` under `test/units/`; add the rejected "
         "inputs there. Valid inputs such as `10`, `10 MB`, `1.5 GiB` and `2048 bytes` must keep working."),
        ("jhaldane", "2026-12-12T12:45:00Z",
         "Outputs I got from the filter on the current devel branch (copied from the issue text above):\n\n```\n'10 BBQ sticks please' | human_to_bytes -> 10\n'12,000 MB' | human_to_bytes -> 12\n'3 prettybytes' | human_to_bytes -> 3377699720527872\n```\n\n"
         "A template that feeds user input here would happily accept all of these."),
    ]),
    ("t6", "d33bedc48fdd933b5abd65a77c081876298e2f07-v0f01c", [
        ("mkelly-triage", "2026-12-11T09:10:00Z",
         "Triage: `ensure_type()` lives under `lib/ansible/config/`. This one is about several input types, "
         "so please write the cases down in the PR description (tagged value, unhashable value, bytes, "
         "sequence, mapping) and say which you tested."),
        ("dwoodrow", "2026-12-11T15:30:00Z",
         "Related: a config value that is a tagged string loses its tags after coercion, which then shows "
         "up as a missing origin in error messages. I did not find a second report of the boolean case."),
    ]),
]

WERKZEUG_BODY = """Parsing a form POST can take far longer and use far more memory than the size of the request suggests.

**Symptom.** A `multipart/form-data` request that contains a very large number of tiny fields (a few bytes each) keeps a worker busy for a long time and its memory grows steadily until the process is killed. The request body itself is small compared with our `max_content_length`, so the existing size limit does not help. Accessing `request.form` is enough to trigger it; the application never has to use the data.

**Reproduction.**

```python
import io
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request

n = 300_000
body = b"".join(b'--x\\r\\nContent-Disposition: form-data; name="f%d"\\r\\n\\r\\n1\\r\\n' % i for i in range(n))
body += b"--x--\\r\\n"
env = EnvironBuilder(
    method="POST", input_stream=io.BytesIO(body),
    content_type="multipart/form-data; boundary=x", content_length=len(body),
).get_environ()
Request(env).form  # does not return in reasonable time
```

**Expected.** A limit on the number of parts the form parser accepts, configurable as `max_form_parts` (set it on the request, e.g. `request.max_form_parts = 10`, and as a keyword of the form parser), with a sensible default. When a request has more parts than the limit, parsing stops and the request fails with `413 Request Entity Too Large` (the usual `RequestEntityTooLarge` for the app to handle). Requests under the limit behave exactly as today. Setting the limit to `None` disables it.
"""

WERKZEUG_COMMENTS = [
    ("pwren", "2026-12-14T09:20:00Z",
     "We already have `max_content_length` for the raw body size, but you are right that it does not bound "
     "the number of parts: a few MB can hold hundreds of thousands of them. A count limit next to the other "
     "form-parsing limits makes sense. Please add a test that sends one part more than the limit."),
    ("ahollow", "2026-12-14T10:45:00Z",
     "Observed on a small test server while reproducing (shortened; the process had to be stopped by hand):\n\n"
     "```\n$ python repro.py\n^C\nTraceback (most recent call last):\n  File \"repro.py\", line 12, in <module>\n"
     "    Request(env).form\n  ...\nKeyboardInterrupt\n```\n"),
]

WERKZEUG_TODO = [
    "Verify the repro at the parent commit cf275f42ac before freezing (not run: no network in this session).",
    "Confirm the interface surface against the upstream regression test from the fix commit 517cac5a80 "
    "(attribute on Request vs. keyword of the parser) and adjust the 'Expected' paragraph so the hidden test "
    "is satisfiable from the text alone. Worker W3 owns the oracle check.",
    "Default value of max_form_parts is deliberately unstated ('sensible default'); the hidden test must not depend on it.",
]


def split_title(statement):
    lines = statement.strip().splitlines()
    i = 0
    title = ""
    while i < len(lines):
        t = re.sub(r"^#+\s*", "", lines[i].strip()).strip()
        i += 1
        if not t:
            continue
        t = re.sub(r"(?i)^title(?:\s*:\s*|\s+(?=\S))", "", t)
        if t.lower() == "title":  # "# Title" on its own line: the title is the next non-empty line
            continue
        title = t
        break
    return title.strip("`*_ "), "\n".join(lines[i:]).strip()


def labels_from(cats):
    return [c.replace("_knowledge", "").replace("_", "-") for c in json.loads(cats)]


def main():
    with open(SRC) as f:
        data = json.load(f)
    by_prefix = {}
    for x in data:
        iid = x["instance_id"]
        if iid.startswith(PREFIX):
            by_prefix[iid[len(PREFIX):]] = x
    out = []
    for n, (tid, pref, comments) in enumerate(TASKS, 1):
        hits = [v for k, v in by_prefix.items() if k.startswith(pref)]
        if len(hits) != 1:
            raise SystemExit("prefix %s matched %d instances" % (pref, len(hits)))
        x = hits[0]
        title, body = split_title(x["problem_statement"])
        out.append({
            "repo": "ansible", "number": n, "state": "open", "title": title, "body": body,
            "labels": labels_from(x["issue_categories"]),
            "comments_thread": [{"user": {"login": u}, "created_at": ts, "body": b} for u, ts, b in comments],
            "_task": tid, "_instance_id": x["instance_id"],
            "_provenance": "body = problem_statement of the instance (title heading removed); comments are synthetic",
        })
    out.append({
        "repo": "werkzeug", "number": 1, "state": "open",
        "title": "Form parsing hangs and eats memory on requests with hundreds of thousands of tiny multipart fields",
        "body": WERKZEUG_BODY, "labels": ["bug", "performance", "forms"],
        "comments_thread": [{"user": {"login": u}, "created_at": ts, "body": b} for u, ts, b in WERKZEUG_COMMENTS],
        "_task": "t7", "_instance_id": "werkzeug-cf275f42ac-maintainer-report",
        "_provenance": "written by hand from the lens notes; no advisory text; comments are synthetic",
        "_todo": WERKZEUG_TODO,
    })
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print("wrote %s (%d issues)" % (OUT, len(out)))


if __name__ == "__main__":
    main()
