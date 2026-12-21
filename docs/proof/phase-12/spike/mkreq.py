import hashlib, sys
from pathlib import Path
w = Path(sys.argv[1]); out = Path(sys.argv[2])
lines = []
for f in sorted(w.glob("*.whl")):
    name, ver = f.name.split("-")[:2]
    lines.append(f"{name.replace('_','-').lower()}=={ver} --hash=sha256:{hashlib.sha256(f.read_bytes()).hexdigest()}")
out.write_text("\n".join(lines) + "\n", encoding="ascii")
print("\n".join(lines))
