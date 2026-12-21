import hashlib, json, urllib.request
from pathlib import Path
rels = json.load(urllib.request.urlopen("https://pypi.org/pypi/websockets/json", timeout=60))["releases"]
vers = sorted((v for v in rels if v.startswith("13.") and v.replace(".","").isdigit()), key=lambda v: tuple(map(int, v.split("."))))
v = vers[-1]; print("newest 13.x:", v)
f = [x for x in rels[v] if x["filename"].endswith("cp312-cp312-win_amd64.whl")][0]
data = urllib.request.urlopen(f["url"], timeout=120).read()
assert hashlib.sha256(data).hexdigest() == f["digests"]["sha256"]
out = Path("../spike-downloads/wheels") / f["filename"]; out.write_bytes(data)
print(f["filename"], len(data), "bytes sha256", f["digests"]["sha256"], "(matches PyPI digest)")
