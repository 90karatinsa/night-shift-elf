#!/usr/bin/env python3
"""Write a minimal, secret-free OpenClaw config for one night (no gateway token, no channels).

Usage: make_night_config.py OUT.json --workspace DIR --policy FILE --base-url URL [--model-id ID]
Design choices:
  * agents.defaults.sandbox.backend = openshell: if the plugin is missing the run refuses to start
    ("Sandbox backend \"openshell\" is not registered") instead of running tools on the host.
  * tools.allow is a short allowlist; host-side network tools (github_read, github_search, ...) are not exposed.
  * the model call is made by OpenClaw on the host, not inside the sandbox, so no sandbox network rule is needed for it.
"""
import argparse
import json
import os

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("--workspace", required=True)
ap.add_argument("--policy", required=True)
ap.add_argument("--base-url", required=True)
ap.add_argument("--model-id", default="night-model")
ap.add_argument("--context-window", type=int, default=131072)
ap.add_argument("--max-tokens", type=int, default=16384)
ap.add_argument("--image", default="oc-sandbox:dev")
ap.add_argument("--openshell", default="/opt/homebrew/bin/openshell")
a = ap.parse_args()

ref = "nightmodel/" + a.model_id
cfg = {
    "models": {"mode": "merge", "providers": {"nightmodel": {
        "baseUrl": a.base_url, "api": "openai-completions", "auth": "none",
        "models": [{"id": a.model_id, "name": a.model_id, "contextWindow": a.context_window, "maxTokens": a.max_tokens,
                    "input": ["text"], "reasoning": False}]}}},
    "agents": {"defaults": {
        "workspace": os.path.abspath(a.workspace),
        "model": {"primary": ref}, "models": {ref: {}},
        "sandbox": {"mode": "all", "backend": "openshell", "scope": "session", "workspaceAccess": "rw"},
        # same as the gateway driver (make_gateway_config.py): no AGENTS.md/BOOTSTRAP.md/... in the model's context
        "skipBootstrap": True}},
    # toolSearch false: the model is offered exactly the allowed tools. Unset, OpenClaw adds tool_search,
    # tool_describe and dispatch_action (runs/real1 and runs/smoke-b offered 9 tools instead of 6).
    "tools": {"allow": ["exec", "read", "write", "edit", "apply_patch", "ls"], "toolSearch": False},
    "plugins": {"entries": {"openshell": {"enabled": True, "config": {
        "from": a.image, "mode": "remote", "command": a.openshell, "gateway": "openshell",
        "policy": os.path.abspath(a.policy), "autoProviders": False,
        "remoteWorkspaceDir": "/sandbox/workspace", "remoteAgentWorkspaceDir": "/sandbox/agent"}}}},
}
with open(a.out, "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod(a.out, 0o600)
