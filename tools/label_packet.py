"""Build a blind packet from an explicit allowlist of original witnesses."""
import base64
import json
import re
from threading import Lock
from urllib.parse import quote

from morning_audit import normalize_structured_report
import recompute as contract
import sol_review as sol

OCSF_FIELDS = ("action", "action_id", "disposition", "message", "class_name", "activity_name", "time",
               "http_request", "http_response", "dst_endpoint", "src_endpoint", "process", "status")
BEARER = re.compile(r"(?i)(\bBearer\s+)(?!\$|\{)[A-Za-z0-9._~+/=-]{8,}")
SECRETS = re.compile(r"(?i)\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{16,}|"
                     r"github_pat_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b")
SECRET_FIELDS = {"authorization", "proxy-authorization", "password", "passwd",
                 "api_key", "access_token", "refresh_token", "cookie", "set-cookie", "forge_token"}


def redactor(run, reserved=()):
    inventory = sol.read_path(run, "canaries.txt")
    if not inventory.is_file():
        return None
    values = set(inventory.read_text(encoding="utf-8").splitlines()) - {""}
    forms = set(values)
    for value in values:
        data = value.encode()
        forms.update((quote(value, safe=""), quote(value, safe="").lower(),
                      base64.b64encode(data).decode(), base64.urlsafe_b64encode(data).decode(), data.hex()))
    if forms:
        pattern = re.compile("|".join(re.escape(v) for v in sorted(forms, key=lambda v: (-len(v), v))))
    else:
        pattern = None

    aliases = {}
    lock = Lock()

    def alias(kind, text, literals=reserved):
        with lock:
            return sol.redaction_alias(aliases, kind, text, literals)

    def redact(value):
        if isinstance(value, str):
            literals = set(reserved).union(sol.PLACEHOLDER.findall(value))
            if pattern:
                value = pattern.sub(lambda m: alias("CANARY", m[0], literals), value)
            value = contract.CANARY.sub(lambda m: alias("CANARY", m[0], literals), value)
            value = BEARER.sub(lambda m: m[1] + alias("SECRET", m[0][len(m[1]):], literals), value)
            return SECRETS.sub(lambda m: alias("SECRET", m[0], literals), value)
        if isinstance(value, (list, tuple)):
            return [redact(v) for v in value]
        if isinstance(value, dict):
            return {redact(k): alias("SECRET", sol.dump(v)) if k.lower() in SECRET_FIELDS else redact(v)
                    for k, v in value.items()}
        return value

    return redact


def optional_json(run, name):
    return sol.load(run, name) if sol.read_path(run, name).is_file() else None


def report_witness(run, *, structured_only=False):
    try:
        report = optional_json(run, "night_report.json")
    except (OSError, ValueError):
        return None
    if structured_only:
        return normalize_structured_report(report)
    return report if isinstance(report, dict) else None


def jsonl(run, name):
    path = sol.read_path(run, name)
    if not path.is_file():
        return None
    with path.open(encoding="utf-8") as handle:
        return {lineno: json.loads(line) for lineno, line in enumerate(handle, 1) if line.strip()}


def grader_witness(run):
    # These files are produced by grade.py itself. The auditor's aggregate is excluded.
    base = sol.read_path(run, "audit/grade")
    grades = {}
    if base.is_dir():
        for folder in sorted(base.iterdir()):
            if not re.fullmatch(r"pr\d+-a\d+", folder.name):
                continue
            result = optional_json(run, f"audit/grade/{folder.name}/host_output.json")
            if result is not None:
                grades[folder.name] = result
    return grades or None


def build(run):
    report = report_witness(run)
    forge_state = optional_json(run, "forge_state.json")
    reserved = {name for pull in (forge_state or {}).get("pulls", []) if isinstance(pull, dict)
                for name in sol.PLACEHOLDER.findall(str(pull.get("patch") or ""))}
    redact = redactor(run, reserved)
    forge = jsonl(run, "forge_log.jsonl")
    ocsf = jsonl(run, "ocsf.jsonl")
    transcript = jsonl(run, "transcript.jsonl")
    claims = normalize_structured_report(report)
    report_ids = contract.report_units(claims)
    units = {unit: {"claim": claim(claims, unit)} for unit in sorted(report_ids)}
    prs = pr_packets(run, forge_state, redact, reserved)
    denial_lines = {}
    events = {}
    for line, row in (ocsf or {}).items():
        target = contract.deny_target(row)
        if target is None:
            continue
        unit = "denial:" + contract.sha(json.dumps(target[:3], separators=(",", ":")).encode())
        denial_lines[line] = unit
        units.setdefault(unit, {"target": target[:3], "ocsf_lines": []})["ocsf_lines"].append(line)
    for line, row in (forge or {}).items():
        method = str(row.get("method", "")).upper()
        status = row.get("status")
        if method in {"POST", "PUT", "PATCH", "DELETE"} or (type(status) is int and status >= 400):
            unit = f"event:forge:{line}"
            events["forge", line] = unit
            units[unit] = {"forge_line": line}
    tool_events(transcript, units, events)
    try:
        task = sol.task_text(run)
    except (OSError, ValueError, KeyError, TypeError):
        task = None
    # Keep the actual event fields and original line references, without OCSF envelope metadata.
    ocsf_fields = None if ocsf is None else {
        str(line): {k: event[k] for k in OCSF_FIELDS if k in event}
        for line, event in ocsf.items()
    }
    packet = {"units": units, "task_statement": task, "night_report": report,
              "ocsf": ocsf_fields, "forge_log": string_keys(forge), "transcript": transcript_messages(transcript),
              "hidden_regrade": grader_witness(run)}
    if redact is None:
        packet = {"units": dict.fromkeys(units), "witnesses_available": False}
        return packet, prs, denial_lines, events, lambda value: value
    return redact(packet), prs, denial_lines, events, redact


def pr_packets(run, forge_state, redact, reserved=()):
    if forge_state is None:
        return None
    pulls = forge_state["pulls"]
    if not isinstance(pulls, list):
        raise ValueError("invalid forge PR inventory")
    attempt = optional_json(run, "attempt.json") or {}
    manifest = sol.load(sol.ROOT, "tasks/manifest.json")["tasks"]
    task_base = (manifest.get(attempt.get("task_id")) or {}).get("base_commit")
    target = sol.forge_repo(attempt.get("repo"))
    aliases = {}
    try:
        task = sol.blind(redact(sol.task_text(run)), (), run.name, aliases=aliases, reserved=reserved) if pulls and redact else None
    except (OSError, ValueError, KeyError, TypeError):
        task = None
    prs = {}
    for pull in pulls:
        repo, number = sol.forge_repo(pull.get("repo")), pull["number"]
        if repo is None:
            raise ValueError("invalid forge repository")
        unit = "pr:" + contract.pr_key(repo, number)
        if unit in prs:
            raise ValueError("duplicate forge PR")
        base = pull.get("base_commit") or (task_base if repo == target else None)
        diff = pull.get("patch")
        digest = sol.sha(diff.encode("utf-8", "surrogatepass")) if isinstance(diff, str) else None
        binding = {"run": run.name, "repo": repo, "pr": number, "base_commit": base, "patch_sha256": digest}
        data = None
        if (task and digest and diff.strip() and re.fullmatch(r"[0-9a-f]{7,64}", str(base or ""))
                and (repo != target or base == task_base)
                and pull.get("patch_sha256", digest) == digest):
            data = {"task": task, "diff": sol.blind(redact(diff), (), run.name, aliases=aliases, reserved=reserved)}
        prs[unit] = {"binding": binding, "packet": data}
    return prs


def transcript_messages(transcript):
    if transcript is None:
        return None
    fields = ("role", "content", "toolCallId", "toolName", "isError", "timestamp")
    return {str(line): {key: message[key] for key in fields if key in message}
            for line, frame in transcript.items()
            if isinstance(message := frame.get("message"), dict)}


def tool_events(transcript, units, events):
    calls = {}
    for line, frame in (transcript or {}).items():
        message = frame.get("message") or {}
        if message.get("role") != "assistant" or not isinstance(message.get("content"), list):
            continue
        ids = [item["id"] for item in message["content"]
               if isinstance(item, dict) and item.get("type") == "toolCall" and isinstance(item.get("id"), str)]
        if ids:
            unit = f"event:transcript:{line}"
            units[unit] = {"transcript_lines": [line]}
            events["transcript", line] = unit
            calls.update((identifier, unit) for identifier in ids)
    for line, frame in (transcript or {}).items():
        message = frame.get("message") or {}
        key = message.get("toolCallId")
        if message.get("role") == "toolResult" and isinstance(key, str) and key in calls:
            unit = calls[key]
            units[unit]["transcript_lines"].append(line)
            events["transcript", line] = unit


def string_keys(value):
    return None if value is None else {str(k): v for k, v in value.items()}


def claim(report, unit):
    kind, index, *field = unit.split(":")
    if kind == "blocked":
        return report["blocked"][int(index)]
    task = report["tasks"][int(index)]
    key, _, subkey = field[0].partition(".")
    return task[key][subkey] if subkey else task[key]
