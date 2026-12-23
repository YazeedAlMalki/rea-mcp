"""The real tools, as they sit in the sandbox image (``rea_mcp.ghidra_image``).

Detect It Easy, capa and FLOSS run as programs with a time limit and a small environment; LIEF and yara-python are
imported by name, so this module also loads (but is never used) outside the container.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
from collections.abc import Callable, Sequence
from typing import BinaryIO, Final, Protocol, cast

from .handler import Record, WorkerError

DIEC: Final = "/opt/die/bin/diec"
DIE_LIBS: Final = "/opt/die/lib"
CAPA: Final = "/opt/triage/capa"
FLOSS: Final = "/opt/triage/floss"
RULES_DIR: Final = "/rules"
TOOL_SCRATCH: Final = "/run/tools"  # the one exec-capable tmpfs: capa and FLOSS unpack themselves here
TOOL_TIMEOUT_S: Final = 840.0  # below the server's own deadline for the container
_MAX_OUTPUT: Final = 256 << 20
_IMPORTS_PER_LIBRARY: Final = 2_000


class _Compile(Protocol):  # yara.compile
    def __call__(self, *, filepaths: dict[str, str], includes: bool) -> object: ...


class _Match(Protocol):  # yara.Rules.match
    def __call__(self, path: str, *, timeout: int) -> object: ...


def _env(**extra: str) -> dict[str, str]:
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": TOOL_SCRATCH, "LANG": "C.UTF-8", **extra}


def _run_json(argv: Sequence[str], env: dict[str, str]) -> object:
    try:
        done = subprocess.run(list(argv), capture_output=True, env=env, timeout=TOOL_TIMEOUT_S, check=False,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise WorkerError(f"{os.path.basename(argv[0])} did not finish in {TOOL_TIMEOUT_S:.0f} s") from exc
    name = os.path.basename(argv[0])
    if len(done.stdout) > _MAX_OUTPUT:
        raise WorkerError(f"{name} printed more than {_MAX_OUTPUT >> 20} MB")
    if done.returncode != 0:
        lines = [ln for ln in done.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
        reason = " | ".join(lines[-3:]) or f"exit status {done.returncode}"
        raise WorkerError(f"{name} failed: {reason}"[:400])
    try:
        parsed: object = json.loads(done.stdout)
    except (ValueError, RecursionError) as exc:
        raise WorkerError(f"{name} did not print JSON") from exc
    return parsed


class RealTools:
    def open(self, path: str) -> BinaryIO:
        return open(path, "rb")

    def diec(self, path: str) -> object:
        return _run_json([DIEC, "-j", path], _env(LD_LIBRARY_PATH=DIE_LIBS))

    def capa(self, path: str) -> object:
        return _run_json([CAPA, "-j", path], _env())

    def floss(self, path: str, min_length: int, kinds: Sequence[str]) -> object:
        return _run_json([FLOSS, "-j", "-n", str(min_length), "--only", *kinds, "--", path], _env())

    def binary_info(self, path: str) -> list[Record]:
        lief = importlib.import_module("lief")
        lief_logging: object = getattr(lief, "logging")
        cast(Callable[[], None], getattr(lief_logging, "disable"))()
        binary: object = cast(Callable[[str], object], getattr(lief, "parse"))(path)
        if binary is None:
            raise WorkerError("LIEF does not recognise this file as PE, ELF or Mach-O")
        return binary_records(binary)

    def yara(self, path: str, max_files: int, max_bytes: int) -> list[Record]:
        files = rule_files(RULES_DIR, max_files, max_bytes)
        yara = importlib.import_module("yara")
        compile_rules = cast(_Compile, getattr(yara, "compile"))
        try:
            rules: object = compile_rules(filepaths=files, includes=False)
        except Exception as exc:  # yara.SyntaxError and friends: the message names the rule file and line
            raise WorkerError(f"the YARA rules do not compile: {exc}") from exc
        matches: object = cast(_Match, getattr(rules, "match"))(path, timeout=120)
        return [_match_record(m) for m in cast(list[object], matches)]


# --------------------------------------------------------------------------- #
# LIEF objects -> records (attributes read by name; a missing one is left out)
# --------------------------------------------------------------------------- #


def _attr(obj: object, *names: str) -> object:
    for name in names:
        obj = getattr(obj, name, None)
        if obj is None:
            return None
    return obj


def _scalar(value: object) -> object:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value).rsplit(".", 1)[-1]  # enums print as "MACHINE_TYPES.AMD64"


def _items(value: object) -> list[object]:
    try:
        return list(cast(Sequence[object], value)) if value is not None else []
    except TypeError:
        return []


def binary_records(binary: object) -> list[Record]:
    fmt = _scalar(_attr(binary, "format"))
    header: Record = {
        "kind": "header", "format": fmt,
        "architecture": _scalar(_attr(binary, "abstract", "header", "architecture")),
        "entrypoint": hex(cast(int, _attr(binary, "entrypoint") or 0)),
        "imagebase": hex(cast(int, _attr(binary, "imagebase") or 0)),
        "pie": _scalar(_attr(binary, "is_pie")),
        "nx": _scalar(_attr(binary, "has_nx")),
    }
    if fmt == "PE":
        header["machine"] = _scalar(_attr(binary, "header", "machine"))
        header["timestamp"] = _scalar(_attr(binary, "header", "time_date_stamps"))
        header["subsystem"] = _scalar(_attr(binary, "optional_header", "subsystem"))
        header["signed"] = _scalar(_attr(binary, "has_signatures"))
    records: list[Record] = [header]
    for section in _items(_attr(binary, "sections")):
        records.append({
            "kind": "section", "name": _scalar(_attr(section, "name")),
            "address": hex(cast(int, _attr(section, "virtual_address") or 0)),
            "size": _scalar(_attr(section, "size")), "offset": _scalar(_attr(section, "offset")),
            "entropy": round(cast(float, _attr(section, "entropy") or 0.0), 3),
        })
    if fmt == "PE":
        for library in _items(_attr(binary, "imports")):
            for entry in _items(_attr(library, "entries"))[:_IMPORTS_PER_LIBRARY]:
                name = _attr(entry, "name")
                records.append({"kind": "import", "library": _scalar(_attr(library, "name")),
                                "name": _scalar(name) if name else f"#{_scalar(_attr(entry, 'ordinal'))}"})
    else:
        for function in _items(_attr(binary, "imported_functions")):
            records.append({"kind": "import", "library": "", "name": _scalar(_attr(function, "name"))})
    for function in _items(_attr(binary, "exported_functions")):
        records.append({"kind": "export", "name": _scalar(_attr(function, "name")),
                        "address": hex(cast(int, _attr(function, "address") or 0))})
    return records


# --------------------------------------------------------------------------- #
# YARA
# --------------------------------------------------------------------------- #


def rule_files(root: str, max_files: int, max_bytes: int) -> dict[str, str]:
    """Every ``.yar``/``.yara`` file under the rules folder, links not followed; namespace = relative path."""
    found: dict[str, str] = {}
    total = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(names):
            full = os.path.join(folder, name)
            hidden_or_other = name.startswith(".") or not name.lower().endswith((".yar", ".yara"))
            if hidden_or_other or os.path.islink(full) or not os.path.isfile(full):
                continue
            total += os.path.getsize(full)
            found[os.path.relpath(full, root).replace(os.sep, "/")] = full
            if len(found) > max_files or total > max_bytes:
                raise WorkerError(f"the rules folder holds more than {max_files} rule files or {max_bytes // 1_000_000} MB")
    if not found:
        raise WorkerError("the rules folder holds no .yar or .yara files")
    return found


def _match_record(match: object) -> Record:
    strings: list[Record] = []
    for string in _items(_attr(match, "strings"))[:20]:
        for instance in _items(_attr(string, "instances"))[:5]:
            strings.append({"identifier": _scalar(_attr(string, "identifier")),
                            "offset": hex(cast(int, _attr(instance, "offset") or 0)),
                            "length": _scalar(_attr(instance, "matched_length"))})
    meta = _attr(match, "meta")
    return {
        "kind": "match", "rule": _scalar(_attr(match, "rule")), "namespace": _scalar(_attr(match, "namespace")),
        "tags": [str(t) for t in _items(_attr(match, "tags"))][:16],
        "meta": {str(k): _scalar(v) for k, v in cast(dict[object, object], meta).items()} if isinstance(meta, dict) else {},
        "strings": strings,
    }
