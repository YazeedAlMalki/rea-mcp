"""The README's capability table says what ``rea_capabilities`` reports on a Ghidra-only setup.

Ghidra-only means GhidraMCP 2.0 and the sandbox (Phase 9 headless Ghidra, Phase 10 triage and Phase 11 managed targets, one switch); the
sandbox alone, with the GUI closed, enables the same set.
"""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path

from ghidra_fakes import InProcessSpawner, LocalRootlessMachine
from managed_fakes import LineSpawner, ScriptedSpawner
from triage_fakes import TriageInProcessSpawner
from test_ghidra_v2 import backend, fake_v2

from rea_mcp.adapters import ida_pro
from rea_mcp.adapters.ghidra_headless import GhidraHeadlessBackend, HeadlessSettings
from rea_mcp.adapters.managed import ManagedBackend, ManagedSettings
from rea_mcp.adapters.triage import TriageBackend, TriageSettings
from rea_mcp.core.models import CapabilityEntry
from rea_mcp.core.router import DisassemblerBackend
from rea_mcp.server import ReaApp, load_config

ROOT = Path(__file__).resolve().parent.parent
ROW = re.compile(r"^\| `(?P<name>[a-z_]+)` \| (?P<tier>[a-z-]+) \| (?P<status>[A-Za-z ()-]+) \|$", re.MULTILINE)
TIERS = {"read-only": "read_only", "mutate-safe": "mutate_safe", "privileged": "privileged_dangerous"}
PLANNED = {"write_memory", "debugger_control"}  # no adapter (IDA's included) implements these
ALLOW_LISTED = {"patch_bytes", "patch_asm", "save_database"}  # headless Ghidra; off until the operator allows each
NEEDS_RULES = {"yara_scan"}  # triage; off until the operator names a folder of their own rules (none are shipped)
NEEDS_EXTRACT_DIR = {"app_extract", "dotnet_decompile", "jvm_decompile", "apk_resources", "wasm_text"}  # managed targets
NEEDS_VM = {"debug_registers", "debug_memory", "debug_stack", "debug_modules", "debug_trace"}  # Phase 12; off until REA_VM_NAME is set


def unlocked(tmp_path: Path) -> dict[str, str]:
    """The operator's switches, with every privileged capability allowed."""
    return {
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops",
        "REA_PRIVILEGED_ALLOW": "patch_bytes,patch_asm,write_memory,save_database,script_eval,debugger_control",
        "REA_AUDIT_LOG": str(tmp_path / "audit.log"),
    }


def readme_rows() -> dict[str, tuple[str, str]]:
    rows = {m["name"]: (m["tier"], m["status"]) for m in ROW.finditer((ROOT / "README.md").read_text(encoding="utf-8"))}
    assert rows, "capability table not found in README.md"
    return rows


def ghidra_only(
    env: dict[str, str], *, gui: bool = True, rules: Path | None = None, extract: Path | None = None
) -> dict[str, CapabilityEntry]:
    async def listing() -> dict[str, CapabilityEntry]:
        headless = GhidraHeadlessBackend(  # ready as on ym-dell: podman rootless, the pinned image present
            HeadlessSettings(output_dir=Path("exports")), environ={}, podman_path="podman",
            spawner=InProcessSpawner("project"), launcher=LocalRootlessMachine(), image_check=lambda podman: [],
            windows=sys.platform == "win32", geteuid=lambda: 1000,
        )
        await headless.start()
        triage = TriageBackend(
            TriageSettings(rules_dir=rules), environ={}, podman_path="podman", spawner=TriageInProcessSpawner(),
            launcher=LocalRootlessMachine(), image_check=lambda podman: [], windows=sys.platform == "win32",
            geteuid=lambda: 1000,
        )
        await triage.start()
        managed = ManagedBackend(
            ManagedSettings(extract_dir=extract), environ={}, podman_path="podman", spawner=LineSpawner(b""),
            stream_spawner=ScriptedSpawner([]), launcher=LocalRootlessMachine(), image_check=lambda podman: [],
            windows=sys.platform == "win32", geteuid=lambda: 1000,
        )
        await managed.start()
        backends: list[DisassemblerBackend] = [headless, triage, managed]
        ghidra = backend(fake_v2())
        if gui:
            await ghidra.detect()  # GhidraMCP 2.0, as on the owner's machine
            backends.append(ghidra)
        app = ReaApp(load_config(env), env, extra_backends=tuple(backends))
        entries = {e.capability.value: e for e in app.router.capabilities().entries}
        await ghidra.aclose()
        return entries

    return asyncio.run(listing())


def ida_capabilities() -> set[str]:
    tables = (ida_pro.SPEC_VARIANTS, ida_pro.SESSION_VARIANTS, ida_pro.README_VARIANTS, ida_pro.BATCH_VARIANTS)
    return {key[0].value for table in tables for key in table}


def test_every_capability_has_one_row_with_its_real_tier() -> None:
    rows = readme_rows()
    entries = ghidra_only({})
    assert sorted(rows) == sorted(entries)
    for name, (tier, _) in rows.items():
        assert TIERS[tier] == entries[name].tier.value, name


def test_enabled_in_the_readme_means_enabled_in_rea_capabilities() -> None:
    entries = ghidra_only({})
    for name, (_, status) in readme_rows().items():
        assert (status == "enabled") == entries[name].enabled, name


def test_headless_ghidra_alone_with_the_gui_closed_enables_the_same_set() -> None:
    with_gui = {name for name, entry in ghidra_only({}).items() if entry.enabled}
    assert with_gui == {name for name, entry in ghidra_only({}, gui=False).items() if entry.enabled}


def test_planned_capabilities_have_no_backend_and_stay_off_even_when_unlocked(tmp_path: Path) -> None:
    rows = readme_rows()
    assert {n for n, (_, s) in rows.items() if s == "planned"} == PLANNED
    assert not PLANNED & ida_capabilities()
    entries = ghidra_only(unlocked(tmp_path))
    assert not any(entries[name].enabled for name in PLANNED)


def test_nothing_is_ida_only_any_more() -> None:
    entries = ghidra_only({})
    assert [n for n in sorted(ida_capabilities()) if not entries[n].enabled] == []


def test_patching_and_saving_stay_off_until_the_operator_allows_them(tmp_path: Path) -> None:
    rows = readme_rows()
    assert {n for n, (_, s) in rows.items() if s == "disabled until allow-listed"} == ALLOW_LISTED
    assert not any(ghidra_only({})[name].enabled for name in ALLOW_LISTED)
    assert all(ghidra_only(unlocked(tmp_path))[name].enabled for name in ALLOW_LISTED)


def test_yara_scan_stays_off_until_the_operator_names_a_rules_folder(tmp_path: Path) -> None:
    rows = readme_rows()
    assert {n for n, (_, s) in rows.items() if s == "off until rules are set"} == NEEDS_RULES
    assert not any(ghidra_only({})[name].enabled for name in NEEDS_RULES)
    assert all(ghidra_only({}, rules=tmp_path)[name].enabled for name in NEEDS_RULES)


def test_the_managed_writers_stay_off_until_the_operator_names_an_extract_folder(tmp_path: Path) -> None:
    rows = readme_rows()
    assert {n for n, (_, s) in rows.items() if s == "off until an extract folder is set"} == NEEDS_EXTRACT_DIR
    assert not any(ghidra_only({})[name].enabled for name in NEEDS_EXTRACT_DIR)
    assert all(ghidra_only({}, extract=tmp_path)[name].enabled for name in NEEDS_EXTRACT_DIR)
    assert all(ghidra_only({})[name].enabled for name in ("dotnet_types", "apk_info"))


def test_the_debug_reads_stay_off_until_the_operator_names_a_vm() -> None:
    rows = readme_rows()
    assert {n for n, (_, s) in rows.items() if s == "off until a VM is set"} == NEEDS_VM
    assert not any(ghidra_only({})[name].enabled for name in NEEDS_VM)
    assert all(rows[name][0] == "read-only" for name in NEEDS_VM)


def test_script_eval_is_off_by_default_and_only_the_operator_turns_it_on(tmp_path: Path) -> None:
    assert readme_rows()["script_eval"][1] == "off by default"
    assert not ghidra_only({})["script_eval"].enabled
    assert ghidra_only(unlocked(tmp_path))["script_eval"].enabled


def test_the_readme_totals_match_the_table() -> None:
    statuses = [status for _, status in readme_rows().values()]
    counts = (statuses.count("enabled"), statuses.count("disabled until allow-listed"), statuses.count("planned"),
              statuses.count("off by default"), statuses.count("off until rules are set"),
              statuses.count("off until an extract folder is set"), statuses.count("off until a VM is set"))
    assert len(statuses) == sum(counts)
    totals = (f"**{counts[0]} enabled, {counts[1]} disabled until allow-listed, {counts[2]} planned, "
              f"{counts[3]} off by default, {counts[4]} off until rules are set, "
              f"{counts[5]} off until an extract folder is set, {counts[6]} off until a VM is set.**")
    assert totals in (ROOT / "README.md").read_text(encoding="utf-8")
