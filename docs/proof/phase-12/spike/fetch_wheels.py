import hashlib, json, re, sys, urllib.request
from pathlib import Path
OUT = Path(sys.argv[1]); OUT.mkdir(exist_ok=True)
def meta(name, ver=None):
    u = f"https://pypi.org/pypi/{name}/{ver}/json" if ver else f"https://pypi.org/pypi/{name}/json"
    return json.load(urllib.request.urlopen(u, timeout=60))
def pick(m):
    ok = []
    for f in m["urls"]:
        fn = f["filename"]
        if not fn.endswith(".whl"): continue
        if re.search(r"(py3|py2\.py3|cp312|cp37-abi3|abi3|none-any)", fn) and ("win_amd64" in fn or "none-any" in fn):
            ok.append(f)
    return ok
seen = {}; todo = ["frida", "frida-tools"]
while todo:
    name = todo.pop(0); key = name.lower().replace("_", "-")
    if key in seen: continue
    m = meta(name); files = pick(m)
    if not files: print("NO COMPATIBLE WHEEL", name); continue
    f = files[0]; seen[key] = (m["info"]["version"], f)
    for r in (m["info"].get("requires_dist") or []):
        if "extra ==" in r: continue
        if "; " in r and ("platform_system" in r or "sys_platform" in r) and "Windows" not in r and "win32" not in r: continue
        dep = re.split(r"[ ;<>=!~(\[]", r, 1)[0]
        todo.append(dep)
for key, (ver, f) in seen.items():
    p = OUT / f["filename"]
    data = urllib.request.urlopen(f["url"], timeout=300).read()
    got = hashlib.sha256(data).hexdigest(); want = f["digests"]["sha256"]
    assert got == want, f"{f['filename']}: sha256 {got} != PyPI {want}"
    p.write_bytes(data)
    print(f"{f['filename']}  {len(data)} bytes  sha256 {got}  (matches PyPI digest)")
