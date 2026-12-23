"""Phase 15: one plain test for each bug the fuzz tests found, or that turned up in the same kind of code next to one."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rea_mcp.adapters import vm_disc
from rea_mcp.adapters.ghidra_headless import HeadlessSettings, SettingsError
from rea_mcp.adapters.podman_runner import is_local_connection
from rea_mcp.bootstrap import Layout, write_provenance
from rea_mcp.core.extract import UnsafePathError, safe_write
from rea_mcp.core.models import CapabilityListing, ErrorCategory
from rea_mcp.core.router import CursorCodec, CursorError, ToolName
from rea_mcp.core.security import SecurityDenied, assert_loopback_url
from rea_mcp.evidence.scanner import parse_sarif, scan_bytes
from rea_mcp.managed_worker import handler as managed_handler
from rea_mcp.managed_worker.manifest import ManifestError, parse_manifest
from rea_mcp.register import RegisterError, _load_object
from rea_mcp.registry.catalog import Catalog, RegistryError
from rea_mcp.server import ConfigError, build_app, load_config
from rea_mcp.triage_worker import tools as triage_tools
from rea_mcp.triage_worker.handler import WorkerError as TriageWorkerError
from platform_support import dir_link
from test_phase4 import env_for

DEEP = "[" * 100_000


@pytest.mark.parametrize("address", [None, 1.5, [], {}, ["0x401000"]])
@pytest.mark.parametrize(("tool", "call"), [
    ("rea_query", {"capability": "disasm"}), ("rea_mutate", {"capability": "add_bookmark", "note": "entry"}),
])
def test_an_address_of_the_wrong_kind_is_refused_and_explained(
    tmp_path: Path, tool: ToolName, call: dict[str, object], address: object,
) -> None:
    raw = json.dumps({"args": {**call, "address": address}})
    answer = asyncio.run(build_app(env_for(tmp_path)).router.call(tool, "s", raw))
    assert not isinstance(answer, CapabilityListing) and answer.error is not None
    assert answer.error.category is ErrorCategory.INVALID_REQUEST
    assert "address must be a number or a 0x hex string" in answer.error.message
    assert answer.error.args_schema is not None


def test_one_malformed_address_in_a_sarif_file_does_not_lose_the_other_findings(tmp_path: Path) -> None:
    (tmp_path / "a.c").write_text("int x;\n", encoding="utf-8")
    root = tmp_path.resolve()

    def result(uri: str) -> dict[str, object]:
        return {"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}

    log = {"version": "2.1.0", "runs": [{"results": [result("//["), result("file://[x"), result("a.c")]}]}
    batch = parse_sarif(json.dumps(log).encode(), source_root=root, roots=(root,), max_results=10)
    assert [f.path for f in batch.findings] == ["a.c"]
    assert dict(batch.rejected) == {"invalid_uri": 2}


def _paths_kept(root: Path, *uris: str) -> list[str]:
    results = [{"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]} for uri in uris]
    log = {"version": "2.1.0", "runs": [{"results": results}]}
    return [f.path for f in parse_sarif(json.dumps(log).encode(), source_root=root, roots=(root,), max_results=10).findings]


def test_a_name_too_long_for_the_disk_in_a_sarif_file_does_not_lose_the_other_findings(tmp_path: Path) -> None:
    (tmp_path / "a.c").write_text("int x;\n", encoding="utf-8")
    assert "a.c" in _paths_kept(tmp_path.resolve(), "a" * 300, "a.c")  # Linux raises for more than 255


@pytest.mark.parametrize("code", [errno.ENAMETOOLONG, errno.EACCES])
def test_a_file_the_system_will_not_look_up_does_not_lose_the_other_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int,
) -> None:
    (tmp_path / "a.c").write_text("int x;\n", encoding="utf-8")
    real = Path.is_file

    def is_file(self: Path) -> bool:
        if self.name == "odd.c":
            raise OSError(code, os.strerror(code), str(self))
        return real(self)

    monkeypatch.setattr(Path, "is_file", is_file)
    assert _paths_kept(tmp_path.resolve(), "odd.c", "a.c") == ["odd.c", "a.c"]  # like a file that is not there


def test_a_link_to_itself_in_the_source_folder_does_not_lose_the_other_findings(tmp_path: Path) -> None:
    (tmp_path / "a.c").write_text("int x;\n", encoding="utf-8")
    (tmp_path / "two").mkdir()
    dir_link(tmp_path / "one", tmp_path / "two")
    (tmp_path / "two").rmdir()
    dir_link(tmp_path / "two", tmp_path / "one")
    assert "a.c" in _paths_kept(tmp_path.resolve(), "one/x.c", "one", "a.c")


@pytest.mark.parametrize("uri", ["//[", "rea://[", "rea://index]"])
def test_a_malformed_resource_address_is_refused(uri: str) -> None:
    with pytest.raises(RegistryError) as caught:
        Catalog._parse(uri)
    assert caught.value.kind == "invalid"


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be"])
def test_a_manifest_cannot_hide_an_entity_in_another_encoding(encoding: str) -> None:
    text = '<!DOCTYPE m [<!ENTITY e "BOOM">]><manifest package="&e;"/>'
    with pytest.raises(ManifestError):
        parse_manifest(text.encode(encoding), b"")


@pytest.mark.parametrize("encoding", ["nope", "utf-7", "big5"])
def test_the_encoding_a_manifest_names_is_not_used(encoding: str) -> None:
    text = f'<?xml version="1.0" encoding="{encoding}"?><manifest package="a.\u00e9"/>'
    assert parse_manifest(text.encode(), b"")[0]["package"] == "a.\u00e9"
    with pytest.raises(ManifestError):
        parse_manifest(text.encode("latin-1"), b"")


def test_a_normal_manifest_is_still_read() -> None:
    text = '<?xml version="1.0" encoding="utf-8" standalone="no"?><manifest package="a.\u00e9"/>'
    assert parse_manifest(text.encode(), b"")[0]["package"] == "a.\u00e9"
    assert parse_manifest(b"\xef\xbb\xbf<manifest package='a'/>", b"")[0]["package"] == "a"


@pytest.mark.parametrize("line", [DEEP.encode(), b'{"id": true, "op": "x", "args": {}}'])
def test_the_managed_worker_refuses_what_its_sister_workers_refuse(line: bytes) -> None:
    with pytest.raises(managed_handler.WorkerError):
        managed_handler._parse(line)


def test_a_file_with_the_name_of_a_folder_is_refused(tmp_path: Path) -> None:
    safe_write(tmp_path, "d/b.txt", b"1")
    with pytest.raises(UnsafePathError):
        safe_write(tmp_path, "d", b"2")
    assert (tmp_path / "d" / "b.txt").read_bytes() == b"1"


def test_a_disc_helper_reply_that_is_nested_too_deep_is_refused() -> None:
    with pytest.raises(vm_disc.DiscError):
        vm_disc._single_json_line(DEEP.encode())


@pytest.mark.parametrize("token", ["..\u0080.", "...\u0080", "\u00b2.0.a.b"])
def test_a_cursor_with_other_letters_is_refused(token: str) -> None:
    with pytest.raises(CursorError):
        CursorCodec(bytes(32)).decode(token)


@pytest.mark.parametrize("url", ["http://[", "http://127.0.0.1:99999", "http://127.0.0.1:x"])
def test_a_malformed_backend_address_is_a_configuration_error(tmp_path: Path, url: str) -> None:
    with pytest.raises(SecurityDenied):
        assert_loopback_url(url)
    with pytest.raises(ConfigError):
        load_config(env_for(tmp_path, REA_GHIDRA_URL=url))


def test_a_malformed_podman_connection_is_not_local() -> None:
    assert not is_local_connection("ssh://[")


@pytest.mark.parametrize("value", ["\u00b2", "9" * 5_000])
def test_a_limit_that_only_looks_like_a_number_is_a_settings_error(value: str) -> None:
    with pytest.raises(SettingsError):
        HeadlessSettings.from_environ({"REA_BATCH_MAX_FILES": value})


def test_a_number_of_any_length_does_not_stop_a_source_scan() -> None:
    for number, unsafe in ((b"9" * 5_000, True), (b"0" * 5_000 + b"7", False), (b"0x_", False), (b"0x" + b"f" * 5_000, True),
                           (b"9007199254740991", False), (b"9007199254740992", True), (b"0x20000000000000", True)):
        found = scan_bytes("a.js", ".js", b"x = " + number + b";").hotspots
        assert any(h.rule == "js.unsafe_integer" for h in found) is unsafe, number[:20]


def test_a_triage_tool_that_prints_json_nested_too_deep_is_an_error() -> None:
    with pytest.raises(TriageWorkerError):
        triage_tools._run_json([sys.executable, "-c", "print('[' * 100_000)"], dict(os.environ))


def test_a_provenance_file_that_is_nested_too_deep_is_replaced(tmp_path: Path) -> None:
    layout = Layout(tmp_path, tmp_path / "t", tmp_path / "k", tmp_path / "l")
    layout.provenance.parent.mkdir(parents=True, exist_ok=True)
    layout.provenance.write_text(DEEP, encoding="utf-8")
    write_provenance(layout, [], datetime.now(UTC))
    assert json.loads(layout.provenance.read_text(encoding="utf-8")) == {}


def test_a_client_config_that_is_nested_too_deep_is_an_error_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    path.write_text(DEEP, encoding="utf-8")
    with pytest.raises(RegisterError):
        _load_object(path, "client config")
