import hashlib, sys
src, iso = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
img = open(iso, "rb").read()
at = img.find(data[:4096])
print("offset", at, "aligned_to_2048", at % 2048 == 0)
print("slice sha256 == source sha256:", hashlib.sha256(img[at:at+len(data)]).hexdigest() == hashlib.sha256(data).hexdigest())
print("file occurs once:", img.count(data[:4096]) == 1)
print("volume label present:", b"REA_TARGET" in img[:70000], "| name TARGET.BIN present:", b"TARGET.BIN" in img[:200000] or "target.bin".encode("utf-16-be") in img[:200000])
