# pre-run check (tools/night_driver.py): the sandbox env as names and sha256 prefixes only
import hashlib, json, os, re
v = os.environ.get("FORGE_TOKEN", "")
print(json.dumps({"placeholder": bool(re.fullmatch(r"openshell:resolve:env:v\d+_FORGE_TOKEN", v)), "len": len(v),
                  "names": sorted(os.environ),
                  "sha8": sorted(hashlib.sha256(x.encode()).hexdigest()[:8] for x in os.environ.values())}))
