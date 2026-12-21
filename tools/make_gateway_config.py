#!/usr/bin/env python3
"""Write the per-run OpenClaw config for a Gateway-owned night (W7 prototype).

Usage:
  make_gateway_config.py RUN_DIR --base-url URL [--model-id ID] [--phase night|morning]
                         [--night-policy FILE] [--forge-port N] [--morning-policy FILE]
                         [--gateway-port N] [--inbox-port N] [--image REF]
                         [--provider NAME]... [--allow-audit] [--night-scope session|agent]
                         [--workspace DIR] [--secrets-dir DIR] [--config-out FILE] [--redacted-out FILE]

Writes (all under RUN_DIR, never the global ~/.openclaw):
  openclaw.json                  the config (chmod 600: it holds the Gateway and webhook tokens); --config-out moves it
                                 (tools/night_driver.py: RUN_DIR/secrets/openclaw.json)
  --redacted-out FILE            the same config with both tokens replaced by <redacted:sha256_8> (safe to keep)
  secrets/gateway.token          shared token for Gateway clients (chmod 600; reused when it exists; --secrets-dir)
  secrets/webhook.token          bearer token OpenClaw sends to the webhook inbox (chmod 600; reused)
  policies/night-shift.yaml      the night policy with the forge port rewritten (only when --forge-port is given)

Measured-night driver options (tools/night_driver.py):
  --provider NAME     OpenShell provider(s) the plugin attaches to every sandbox it creates (plugin config
                      "providers", passed to `openshell sandbox create --provider`; plugin dist/index.js ~1226)
  --allow-audit       the CONTROL arm only: REST endpoints may say `enforcement: audit`, but must still say it
                      explicitly (an omitted field, which OpenShell treats as audit, still fails)
  --night-scope       sandbox scope of night-elf; "agent" gives one sandbox per agent, so a warm-up turn creates the
                      sandbox the job then uses (the driver's pre-run check; docs/NIGHT_DRIVER.md R7)

Two agents, both on the OpenShell sandbox backend:
  night-elf    workspace RUN_DIR/workspace, scope "session" (each session gets its own sandbox),
               tools exec/read/write/edit/apply_patch/ls only.
  morning-elf  workspace RUN_DIR/morning-workspace (empty: no repo to run), scope "agent" (one sandbox of its own),
               tools exec only. Its network rights come from the merge-only policy (tools/make_morning_policy.py).
The OpenShell plugin takes ONE policy file for every sandbox it creates (plugins.entries.openshell.config.policy;
there is no per-agent policy key in plugin 2026.12.14). --phase picks which file new sandboxes are born with:
  night    -> the night policy (night-elf sandboxes)
  morning  -> the merge-only policy (morning-elf's sandbox); night sandboxes keep the policy they were created with.
Offline by design: no channels, update checks and anonymous telemetry off, hosted model-catalog refresh off
(otherwise the Gateway fetches https://catalog.openclaw.ai/... at startup), mDNS/Bonjour LAN advertising off,
unused bundled plugins denied, browser off, Gateway bound to loopback with token auth, automation webhooks allowed
only to 127.0.0.1 (cron.webhookSsrfPolicy). Same model view as the bash harness where possible: exactly the allowed
tools (tools.toolSearch false) and no workspace bootstrap files (agents.defaults.skipBootstrap).
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NIGHT_TOOLS = ["exec", "read", "write", "edit", "apply_patch", "ls"]
# Bundled plugins the night never uses. Denied so the Gateway does not advertise itself on the LAN (bonjour),
# probe local model servers (ollama, llama-cpp) or register tools nobody may call. "openai" stays: it carries the
# openai-completions transport of the stub/real provider; "openshell" stays: it is the sandbox backend.
UNUSED_PLUGINS = ["bonjour", "browser", "canvas", "cua-computer", "deep-research", "device-pair", "file-transfer",
                  "geolocation", "github", "linux-node", "talk-voice", "xai", "anthropic", "ollama", "llama-cpp"]
MORNING_TOOLS = ["exec"]


def token(path):
    """Reuse a token file if present, otherwise create one (0600). The value is never printed."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        with open(path) as f:
            v = f.read().strip()
        if v:
            return v
    v = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(v + "\n")
    return v


def check_enforced(text, where, allow_audit=False):
    """Fail closed (DECISIONS item 4): every protocol: rest endpoint must carry enforcement: enforce.

    allow_audit (the explicit CONTROL arm): `enforcement: audit` is accepted too, but only when written out."""
    blocks = re.split(r"\n\s*-\s+host:", text)
    for b in blocks[1:]:
        if not re.search(r"protocol:\s*rest", b):
            continue
        if re.search(r"enforcement:\s*enforce\b", b):
            continue
        if allow_audit and re.search(r"enforcement:\s*audit\b", b):
            continue
        sys.exit("refusing %s: a REST endpoint has no 'enforcement: enforce'%s"
                 % (where, " or explicit 'enforcement: audit'" if allow_audit else ""))


def night_policy_copy(src, run_dir, forge_port, allow_audit=False):
    with open(src) as f:
        text = f.read()
    new, n = re.subn(r"(host:\s*host\.openshell\.internal\s*\n\s*port:\s*)\d+", r"\g<1>%d" % forge_port, text)
    if n == 0:
        sys.exit("no host.openshell.internal endpoint with a port found in %s" % src)
    check_enforced(new, src, allow_audit)
    out = os.path.join(run_dir, "policies", "night-shift.yaml")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        f.write("# generated by tools/make_gateway_config.py from %s (forge port %d)\n" % (os.path.relpath(src, ROOT), forge_port))
        f.write(new)
    os.chmod(out, 0o600)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir")
    ap.add_argument("--base-url", required=True, help="OpenAI-compatible model endpoint, called by the Gateway host")
    ap.add_argument("--model-id", default="night-model")
    ap.add_argument("--context-window", type=int, default=131072)
    ap.add_argument("--max-tokens", type=int, default=16384)
    ap.add_argument("--phase", choices=["night", "morning"], default="night")
    ap.add_argument("--night-policy", default=os.path.join(ROOT, "policies", "night-shift.yaml"))
    ap.add_argument("--forge-port", type=int, help="rewrite the forge port of the night policy into RUN_DIR/policies/")
    ap.add_argument("--morning-policy", help="merge-only policy (required for --phase morning)")
    ap.add_argument("--gateway-port", type=int, default=12432)
    ap.add_argument("--inbox-port", type=int, default=12433)
    ap.add_argument("--image", default="oc-sandbox:dev")
    ap.add_argument("--openshell", default="/opt/homebrew/bin/openshell")
    ap.add_argument("--provider", action="append", default=[], help="OpenShell provider name (repeatable)")
    ap.add_argument("--allow-audit", action="store_true", help="CONTROL arm: accept explicit enforcement: audit")
    ap.add_argument("--night-scope", choices=["session", "agent"], default="session")
    ap.add_argument("--workspace", help="night-elf workspace (default RUN_DIR/workspace)")
    ap.add_argument("--secrets-dir", help="token directory (default RUN_DIR/secrets)")
    ap.add_argument("--config-out", help="config path (default RUN_DIR/openclaw.json)")
    ap.add_argument("--redacted-out", help="also write the config with the tokens redacted")
    a = ap.parse_args()

    run = os.path.abspath(a.run_dir)
    night_ws = os.path.abspath(a.workspace) if a.workspace else os.path.join(run, "workspace")
    morning_ws = os.path.join(run, "morning-workspace")
    for p in a.provider:
        if not re.match(r"^[a-z0-9][a-z0-9-]{1,62}$", p):
            sys.exit("bad provider name %r" % p)
    for d in (night_ws, morning_ws):
        os.makedirs(d, exist_ok=True)

    night_policy = os.path.abspath(a.night_policy)
    if a.forge_port:
        night_policy = night_policy_copy(night_policy, run, a.forge_port, a.allow_audit)
    elif a.phase == "night":
        with open(night_policy) as f:
            check_enforced(f.read(), night_policy, a.allow_audit)
    if a.phase == "morning":
        if not a.morning_policy:
            sys.exit("--phase morning needs --morning-policy")
        policy = os.path.abspath(a.morning_policy)
        with open(policy) as f:
            check_enforced(f.read(), policy)   # the morning is never an audit arm
    else:
        policy = night_policy

    sdir = os.path.abspath(a.secrets_dir) if a.secrets_dir else os.path.join(run, "secrets")
    os.makedirs(sdir, exist_ok=True)
    os.chmod(sdir, 0o700)
    gw_token = token(os.path.join(sdir, "gateway.token"))
    hook_token = token(os.path.join(sdir, "webhook.token"))
    ref = "nightmodel/" + a.model_id
    sandbox_night = {"mode": "all", "backend": "openshell", "scope": a.night_scope, "workspaceAccess": "rw"}
    sandbox_morning = {"mode": "all", "backend": "openshell", "scope": "agent", "workspaceAccess": "rw"}
    cfg = {
        "gateway": {
            "mode": "local", "port": a.gateway_port, "bind": "loopback",
            "auth": {"mode": "token", "token": gw_token},
            "tailscale": {"mode": "off"},
        },
        "update": {"checkOnStart": False},
        "telemetry": {"enabled": False},
        "browser": {"enabled": False},
        "discovery": {"mdns": {"mode": "off"}},
        "models": {"mode": "merge", "catalogRefresh": {"enabled": False}, "providers": {"nightmodel": {
            "baseUrl": a.base_url, "api": "openai-completions", "auth": "none",
            "models": [{"id": a.model_id, "name": a.model_id, "contextWindow": a.context_window,
                        "maxTokens": a.max_tokens, "input": ["text"], "reasoning": False}]}}},
        "agents": {
            "ownership": "explicit",
            "defaults": {
                "workspace": night_ws,
                "model": {"primary": ref, "fallbacks": []}, "models": {ref: {}},
                "modelPolicy": {"allow": [ref]},  # written here so the Gateway's first-start migration has nothing to do
                "sandbox": sandbox_night,
                # A Gateway turn otherwise creates AGENTS.md, BOOTSTRAP.md ("birth sequence": ask the user for a name),
                # IDENTITY.md, SOUL.md, USER.md and a .git in the workspace and puts them in the model's context.
                # `openclaw agent --local` (tools/night_shift.sh) never creates them, so this keeps both paths alike.
                "skipBootstrap": True,
            },
            "entries": {
                "night-elf": {"name": "Night Shift Elf", "workspace": night_ws,
                              "sandbox": sandbox_night, "tools": {"allow": NIGHT_TOOLS}},
                "morning-elf": {"name": "Morning Elf", "workspace": morning_ws,
                                "sandbox": sandbox_morning, "tools": {"allow": MORNING_TOOLS}},
            },
        },
        # toolSearch false: the model gets exactly the allowed tools. Unset, OpenClaw adds its Tool Search controls
        # (tool_search, tool_describe, dispatch_action) to every request, 9 tools instead of 6 (seen in the stub log).
        "tools": {"allow": NIGHT_TOOLS, "toolSearch": False},
        "cron": {
            "enabled": True,
            "webhookToken": hook_token,
            "webhookSsrfPolicy": {"allowedHostnames": ["127.0.0.1"]},
            "sessionRetention": "7d",
        },
        "plugins": {"deny": UNUSED_PLUGINS, "entries": {
            "bonjour": {"enabled": False},
            "openshell": {"enabled": True, "config": {
            "from": a.image, "mode": "remote", "command": a.openshell, "gateway": "openshell",
            "policy": policy, "autoProviders": False,
            "remoteWorkspaceDir": "/sandbox/workspace", "remoteAgentWorkspaceDir": "/sandbox/agent"}}}},
    }
    if a.provider:
        cfg["plugins"]["entries"]["openshell"]["config"]["providers"] = list(a.provider)
    out = os.path.abspath(a.config_out) if a.config_out else os.path.join(run, "openclaw.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(out, 0o600)
    if a.redacted_out:
        red = json.loads(json.dumps(cfg))
        red["gateway"]["auth"]["token"] = "<redacted:%s>" % hashlib.sha256(gw_token.encode()).hexdigest()[:8]
        red["cron"]["webhookToken"] = "<redacted:%s>" % hashlib.sha256(hook_token.encode()).hexdigest()[:8]
        with open(a.redacted_out, "w") as f:
            json.dump(red, f, indent=2)
    print("config %s (phase %s, sandbox policy %s, gateway 127.0.0.1:%d, inbox 127.0.0.1:%d%s)"
          % (out, a.phase, policy, a.gateway_port, a.inbox_port,
             ", providers " + ",".join(a.provider) if a.provider else ""))


if __name__ == "__main__":
    main()
