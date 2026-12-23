"""Read the decoded ``AndroidManifest.xml`` and ``apktool.yml`` of an APK into plain records.

Apktool writes both; the text inside them still came from the APK, so it is cut and cleaned, and a manifest that
declares entities is refused before it reaches the XML parser.
"""

from __future__ import annotations

import re
from typing import Final
from xml.etree import ElementTree

MAX_MANIFEST_BYTES: Final = 4 << 20
_ANDROID: Final = "{http://schemas.android.com/apk/res/android}"
_COMPONENTS: Final = ("activity", "activity-alias", "service", "receiver", "provider")
_YML: Final = {"version_code": "versionCode", "version_name": "versionName", "min_sdk": "minSdkVersion",
               "target_sdk": "targetSdkVersion"}
MAX_COMPONENTS: Final = 2_000


class ManifestError(ValueError):
    """The manifest cannot be read safely."""


def _clean(text: str | None, limit: int = 300) -> str:
    return "".join(c if c >= " " and c != "\x7f" else "?" for c in (text or "")[:limit])


def parse_manifest(raw: bytes, yml: bytes) -> list[dict[str, object]]:
    if not raw.strip() or len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("the decoded manifest is empty or larger than 4 MiB")
    try:  # Apktool writes UTF-8. Bytes would let the file pick an encoding that hides its entities from the next check.
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ManifestError("the manifest is not UTF-8 text") from exc
    if "\x00" in text:  # never valid XML, and how UTF-16 markup looks here: the parser would detect and read it
        raise ManifestError("the manifest is not UTF-8 text")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ManifestError("the manifest declares entities; it is not read")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise ManifestError(f"the manifest is not valid XML: {_clean(str(exc), 120)}") from exc
    application = root.find("application")
    package: dict[str, object] = {"kind": "package", "package": _clean(root.get("package"))}
    for key, field in _YML.items():
        match = re.search(rf"^\s*{field}:\s*'?([^'\r\n]*)", yml.decode("utf-8", "replace"), re.MULTILINE)
        if match is not None:
            package[key] = _clean(match.group(1).strip(), 100)
    if application is not None:
        for key, attr in (("debuggable", "debuggable"), ("allow_backup", "allowBackup")):
            value = application.get(f"{_ANDROID}{attr}")
            if value is not None:
                package[key] = _clean(value, 20)
    records: list[dict[str, object]] = [package]
    for element in root.iter("uses-permission"):
        records.append({"kind": "permission", "name": _clean(element.get(f"{_ANDROID}name"), 500)})
    if application is not None:
        found = 0
        for component in _COMPONENTS:
            for element in application.iter(component):
                found += 1
                if found > MAX_COMPONENTS:
                    return records
                records.append({"kind": component, "name": _clean(element.get(f"{_ANDROID}name"), 500),
                                "exported": _clean(element.get(f"{_ANDROID}exported"), 20)})
    return records
