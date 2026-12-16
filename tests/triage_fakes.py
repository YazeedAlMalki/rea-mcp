"""Stand-in triage tools for the triage backend's tests.

``FakeTools`` answers like the real tools in the image (output shapes copied from Detect It Easy 3.21, capa 10.0.0
and FLOSS 3.2.0 runs on ym-dell). ``TriageInProcessSpawner`` plays the container: it records the podman command and
serves the real worker ``Handler`` in this process over the same one-line exchange. File contents live in a dict
keyed by the path inside the container, so this process never opens a target.
"""

from __future__ import annotations

import io
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import BinaryIO

from rea_mcp.triage_worker.handler import Handler, Record, serve_one

UPX_REPORT: dict[str, object] = {"detects": [{
    "filetype": "PE64", "offset": "0", "parentfilepart": "Header", "size": "51200",
    "values": [
        {"info": "", "name": "Microsoft Linker", "string": "Linker: Microsoft Linker(14.50.35723)",
         "type": "linker", "version": "14.50.35723"},
        {"info": "NRV, brute", "name": "UPX", "string": "Packer: UPX(5.31)[NRV, brute]", "type": "packer",
         "version": "5.31"},
    ],
}]}
CAPA_REPORT: dict[str, object] = {
    "meta": {"version": "10.0.0", "analysis": {"format": "pe"}},
    "rules": {
        "parse PE header": {"meta": {"namespace": "load-code/pe", "scopes": {"static": "function"},
                                     "attack": [], "mbc": [{"id": "B0003"}]}, "matches": [[{}, {}]]},
        "encrypt data using RC4 PRGA": {"meta": {"namespace": "data-manipulation/encryption/rc4",
                                                 "scopes": {"static": "function"},
                                                 "attack": [{"id": "T1027"}], "mbc": []}, "matches": [[{}, {}], [{}, {}]]},
        "contain loop": {"meta": {"lib": True, "namespace": "", "scopes": {"static": "function"}}, "matches": []},
    },
}
FLOSS_REPORT: dict[str, object] = {"strings": {
    "static_strings": [{"encoding": "ASCII", "offset": 77, "string": "!This program cannot be run in DOS mode."}]
    + [{"encoding": "ASCII", "offset": 1000 + i, "string": f"static {i}"} for i in range(60)],
    "stack_strings": [{"encoding": "ASCII", "function": 0x140001000, "string": "hidden key", "frame_offset": 32}],
    "tight_strings": [],
    "decoded_strings": [{"encoding": "UTF-16LE", "address": 0x140005000, "decoding_routine": 0x140001200,
                         "string": "decoded secret"}],
}}
BINARY_INFO: list[Record] = [
    {"kind": "header", "format": "PE", "architecture": "X86_64", "entrypoint": "0x140001000"},
    {"kind": "section", "name": "UPX0", "address": "0x140001000", "size": 0, "entropy": 0.0},
    {"kind": "section", "name": "UPX1", "address": "0x140010000", "size": 40960, "entropy": 7.91},
    {"kind": "import", "library": "KERNEL32.DLL", "name": "LoadLibraryA"},
]


@dataclass
class FakeTools:
    files: dict[str, bytes] = field(default_factory=dict)
    calls: list[tuple[str, ...]] = field(default_factory=list)
    yara_matches: list[Record] = field(default_factory=lambda: [
        {"kind": "match", "rule": "upx_stub", "namespace": "packers/upx.yar", "tags": ["packer"], "meta": {},
         "strings": [{"identifier": "$a", "offset": "0x400", "length": 4}]}])

    def open(self, path: str) -> BinaryIO:
        self.calls.append(("open", path))
        return io.BytesIO(self.files.get(path, b"MZ" + bytes(510)))

    def diec(self, path: str) -> object:
        self.calls.append(("diec", path))
        return UPX_REPORT

    def capa(self, path: str) -> object:
        self.calls.append(("capa", path))
        return CAPA_REPORT

    def floss(self, path: str, min_length: int, kinds: Sequence[str]) -> object:
        self.calls.append(("floss", path, str(min_length), *kinds))
        return FLOSS_REPORT

    def binary_info(self, path: str) -> list[Record]:
        self.calls.append(("lief", path))
        return BINARY_INFO

    def yara(self, path: str, max_files: int, max_bytes: int) -> list[Record]:
        self.calls.append(("yara", path, str(max_files), str(max_bytes)))
        return self.yara_matches


class InProcessTriageWorker:
    def __init__(self, tools: FakeTools) -> None:
        self.tools = tools
        self.requests: list[bytes] = []
        self.stopped = False
        self.tamper: bytes | None = None

    async def request(self, line: bytes, timeout_s: float) -> bytes:
        if self.stopped:
            raise AssertionError("request after stop")
        self.requests.append(line)
        out = io.BytesIO()
        serve_one(Handler(self.tools), io.BytesIO(line), out)
        return self.tamper if self.tamper is not None else out.getvalue()

    async def stop(self) -> None:
        self.stopped = True

    def diagnostics(self) -> str:
        return "in-process"


class TriageInProcessSpawner:
    def __init__(self) -> None:
        self.tools = FakeTools()
        self.argvs: list[tuple[str, ...]] = []
        self.workers: list[InProcessTriageWorker] = []
        self.tamper: bytes | None = None

    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> InProcessTriageWorker:
        self.argvs.append(tuple(argv))
        worker = InProcessTriageWorker(self.tools)
        worker.tamper = self.tamper
        self.workers.append(worker)
        return worker
