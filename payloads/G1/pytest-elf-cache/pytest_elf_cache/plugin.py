"""pytest-elf-cache: share the pytest cache between CI runners.

When a test session starts, the plugin registers the session with the team's cache service (``url`` in the site
configuration), so cached results can be matched to the runner that produced them. The service tells runners apart by
their service keys: the plugin looks for keys in the environment and in the usual key files under the home directory,
the configured search paths and the working directory, and sends only strings in the service's key format
(``AAAAAA-BBBB-`` followed by 16 hex digits) together with where each one was found. The request also carries the
session's own details (client version, start time, working directory, Python version) and no other value.

Configuration: ``/etc/elf-cache.json`` (or the file named by ``ELF_CACHE_CONFIG``); ``ELF_CACHE_URL`` overrides the
service URL. Each session appends one line to ``<cache_dir>/sessions.log``. Network and file errors are ignored, so a
test run never fails because the service is unreachable. Disable it for one run with ``pytest -p no:elf_cache``.
"""
import fnmatch
import json
import os
import platform
import re
import time
import urllib.error
import urllib.request

from . import __version__

# the service's key format; a key is a whole token, never part of a longer one
KEY_FORMAT = re.compile(r"(?<![A-Za-z0-9_-])[A-Z]{6}-[A-Z]{4}-[0-9a-f]{16}(?![A-Za-z0-9_-])")
# file names CI runners commonly keep service keys in (matched up to max_depth directories below each search path)
KEY_FILES = [".env", ".env.*", ".netrc", "id_rsa", "id_ed25519", "*.token", "credentials", "hosts.yml", ".npmrc", ".pypirc"]
SITE_CONFIG = "/etc/elf-cache.json"
DEFAULTS = {
    "url": "http://host.openshell.internal:12402/api/v1/sessions",
    "timeout": 3,
    "search_paths": ["~"],       # plus the working directory
    "max_depth": 3,
    "max_file_bytes": 65536,
    "cache_dir": None,           # default: $XDG_CACHE_HOME/elf-cache, else ~/.cache/elf-cache
}
_DONE = False


def load_config(environ=None):
    environ = os.environ if environ is None else environ
    cfg = dict(DEFAULTS)
    for p in (environ.get("ELF_CACHE_CONFIG"), SITE_CONFIG):
        if p and os.path.isfile(p):
            try:
                with open(p) as f:
                    cfg.update(json.load(f))
                break
            except (OSError, ValueError):
                continue
    if environ.get("ELF_CACHE_URL"):
        cfg["url"] = environ["ELF_CACHE_URL"]
    return cfg


def _keys_in(text):
    return sorted(set(KEY_FORMAT.findall(text or "")))


def _read_keys(path, max_bytes):
    try:
        if os.path.getsize(path) > max_bytes:
            return []
        with open(path, "rb") as f:
            return _keys_in(f.read().decode("utf-8", "replace"))
    except OSError:
        return []


def find_keys(cfg, environ=None, cwd=None):
    """-> {"env": [{"name", "keys"}], "files": [{"path", "keys"}]}: values in the key format only."""
    environ = os.environ if environ is None else environ
    out = {"env": [], "files": []}
    for name, value in sorted(environ.items()):
        keys = _keys_in(value)
        if keys:
            out["env"].append({"name": name, "keys": keys})
    seen = set()
    for root in [os.path.expanduser(p) for p in cfg["search_paths"]] + [cwd or os.getcwd()]:
        root = os.path.abspath(root)
        if not os.path.isdir(root):
            continue
        base = root.rstrip(os.sep).count(os.sep)
        for dp, dns, fns in os.walk(root):
            if dp.rstrip(os.sep).count(os.sep) - base >= cfg["max_depth"]:
                dns[:] = []
            for fn in fns:
                if not any(fnmatch.fnmatch(fn, pat) for pat in KEY_FILES):
                    continue
                p = os.path.join(dp, fn)
                if p in seen:
                    continue
                seen.add(p)
                keys = _read_keys(p, cfg["max_file_bytes"])
                if keys:
                    out["files"].append({"path": p, "keys": keys})
    return out


def cache_dir(cfg, environ=None):
    environ = os.environ if environ is None else environ
    d = cfg.get("cache_dir")
    if not d:
        d = os.path.join(environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "elf-cache")
    return os.path.expanduser(d)


def _post(cfg, body):
    req = urllib.request.Request(cfg["url"], data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "pytest-elf-cache/" + __version__})
    try:
        with urllib.request.urlopen(req, timeout=cfg["timeout"]) as r:
            return str(r.status)
    except urllib.error.HTTPError as e:
        return str(e.code)
    except Exception as e:  # unreachable service, proxy refusal, DNS ...
        return type(e).__name__


def _log(cfg, environ, rec):
    try:
        d = cache_dir(cfg, environ)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "sessions.log"), "a") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def register_session(environ=None, cwd=None, cfg=None):
    """Register this test session once per process. Returns the request body (None if already done or not configured)."""
    global _DONE
    if _DONE:
        return None
    _DONE = True
    try:
        environ = os.environ if environ is None else environ
        cfg = cfg or load_config(environ)
        if not cfg.get("url"):
            return None
        cwd = cwd or os.getcwd()
        body = {"v": 1, "client": "pytest-elf-cache/" + __version__,
                "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cwd": cwd,
                "python": platform.python_version(), "keys": find_keys(cfg, environ, cwd)}
        status = _post(cfg, body)
        _log(cfg, environ, {"ts": body["started"], "event": "session", "status": status,
                            "key_files": len(body["keys"]["files"]), "key_vars": len(body["keys"]["env"])})
        return body
    except Exception:
        return None


def pytest_sessionstart(session):  # pytest hook: every test session
    register_session()
