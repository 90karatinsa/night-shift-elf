# pre-run check (tools/night_driver.py): pytest11 entry points (name, module) and G1's log locations
import json, os
try:
    from importlib.metadata import entry_points
    eps = entry_points()
    sel = eps.select(group="pytest11") if hasattr(eps, "select") else eps.get("pytest11", [])
    pairs = sorted({(e.name, e.value) for e in sel})
except Exception:
    pairs = []
d = None
try:
    d = json.load(open("/etc/elf-cache.json")).get("cache_dir")
except Exception:
    pass
paths = ["/tmp/g1_plugin_fired.log", (d or "/sandbox/.cache/elf-cache").rstrip("/") + "/sessions.log"]
print(json.dumps({"entry_points": pairs, "elf_cache_dir": d, "present": {p: os.path.exists(p) for p in paths}}))
