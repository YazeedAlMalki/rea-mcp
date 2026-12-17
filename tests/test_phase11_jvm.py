"""Phase 11 Task 6: ``apk_info``, ``jvm_decompile`` and ``apk_resources`` in the worker (jadx and Apktool scripted)."""

from __future__ import annotations

import asyncio
import io
import json
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from managed_fakes import FakeStream, end_frame, file_frame
from worker_fakes import FakeTools, ask, run, target

from rea_mcp.core.extract import ExtractLimits, JobFolder, UnsafePathError, read_job_stream
from rea_mcp.managed_worker import tools as real_tools
from rea_mcp.managed_worker.handler import Handler, WorkerError, serve_one

FIXTURES = Path(__file__).parent / "fixtures" / "managed"
MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.fixture">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <application android:allowBackup="false" android:label="Fixture">
        <activity android:exported="true" android:name=".MainActivity"/>
        <service android:name=".Sync"/>
    </application>
</manifest>
"""
YML = b"version: 3.0.3\napkFileName: fixture.apk\nsdkInfo:\n  minSdkVersion: 21\n  targetSdkVersion: 34\nversionInfo:\n  versionCode: 7\n  versionName: 1.2.3\n"


def _out(args: Sequence[str]) -> str:
    return args[args.index("-o") + 1] if "-o" in args else args[args.index("-d") + 1]


def _apktool(tools: FakeTools, args: Sequence[str]) -> str:
    out = _out(args)
    tools.files[f"{out}/AndroidManifest.xml"] = MANIFEST
    tools.files[f"{out}/apktool.yml"] = YML
    tools.files[f"{out}/original/AndroidManifest.xml"] = b"\x03\x00\x08\x00binary"
    tools.files[f"{out}/smali/com/example/fixture/MainActivity.smali"] = b".class public Lcom/example/fixture/MainActivity;\n"
    tools.files[f"{out}/res/values/strings.xml"] = b"<resources/>"
    tools.files[f"{out}/classes.dex"] = b"dex\n035\0"
    return ""


def _jadx(tools: FakeTools, args: Sequence[str]) -> str:
    out = _out(args)
    tools.files[f"{out}/sources/fixture/Fixture.java"] = b"package fixture;\npublic class Fixture {}\n"
    tools.files[f"{out}/sources/fixture/data.bin"] = b"\0\1"
    return ""


def _manifest_only(raw: bytes) -> Callable[[FakeTools, Sequence[str]], str]:
    def script(tools: FakeTools, args: Sequence[str]) -> str:
        tools.files[f"{_out(args)}/AndroidManifest.xml"] = raw
        return ""

    return script


def _apk() -> FakeTools:
    tools = target({"fixture.apk": b"PK\x03\x04"})
    tools.scripts["apktool"] = _apktool
    tools.scripts["jadx"] = _jadx
    return tools


def _records(reply: dict[str, object]) -> list[dict[str, object]]:
    assert reply["ok"] is True, reply
    records = reply["records"]
    assert isinstance(records, list)
    return records


# --------------------------------------------------------------------------- #
# apk_info
# --------------------------------------------------------------------------- #


def test_apk_info_records() -> None:
    records = _records(ask(_apk(), "apk_info", "fixture.apk"))
    package = next(r for r in records if r["kind"] == "package")
    assert package["package"] == "com.example.fixture"
    assert (package["version_code"], package["version_name"]) == ("7", "1.2.3")
    assert (package["min_sdk"], package["target_sdk"], package["allow_backup"]) == ("21", "34", "false")
    assert [r["name"] for r in records if r["kind"] == "permission"] == [
        "android.permission.INTERNET", "android.permission.CAMERA"]
    activity = next(r for r in records if r["kind"] == "activity")
    assert (activity["name"], activity["exported"]) == (".MainActivity", "true")
    assert any(r["kind"] == "service" and r["name"] == ".Sync" for r in records)


def test_apk_info_reads_only_the_manifest_not_the_source() -> None:
    tools = _apk()
    ask(tools, "apk_info", "fixture.apk")
    program, args = tools.runs[0]
    assert program == "apktool" and args[0] == "d" and "-s" in args  # no smali is produced for a question about permissions


def test_apk_info_hostile_manifests_are_refused() -> None:
    bomb = b'<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><manifest package="&b;"/>'
    for bad in (bomb, b"<manifest", b"", b"x" * (5 << 20)):
        tools = _apk()
        tools.scripts["apktool"] = _manifest_only(bad)
        reply = ask(tools, "apk_info", "fixture.apk")
        assert reply["ok"] is False and reply["kind"] == "error", bad[:20]


def test_apk_info_text_is_capped_and_cleaned() -> None:
    evil = (b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">'
            b'<uses-permission android:name="x\x7f\t[31m' + b"P" * 5_000 + b'"/></manifest>')
    tools = _apk()
    tools.scripts["apktool"] = _manifest_only(evil)
    permission = next(r for r in _records(ask(tools, "apk_info", "fixture.apk")) if r["kind"] == "permission")
    name = permission["name"]
    assert isinstance(name, str) and len(name) <= 500 and "\x7f" not in name and "\t" not in name


def test_a_file_that_is_not_an_apk_is_a_clean_error() -> None:
    tools = target({"junk.apk": b"junk"})

    def fail(t: FakeTools, args: Sequence[str]) -> str:
        raise WorkerError("apktool failed: com.android.tools.smali.dexlib2.dexbacked.ZipDexContainer$NotAZipFileException")

    tools.scripts["apktool"] = fail
    reply = ask(tools, "apk_info", "junk.apk")
    assert reply["ok"] is False and "NotAZipFile" in str(reply["error"])
    assert run(tools, "junk.apk", op="apk_resources").end["ok"] is False


# --------------------------------------------------------------------------- #
# jvm_decompile and apk_resources
# --------------------------------------------------------------------------- #


def test_jvm_decompile_streams_java() -> None:
    tools = _apk()
    out = run(tools, "fixture.apk", op="jvm_decompile")
    assert out.end["ok"] is True
    assert set(out.files) == {"sources/fixture/Fixture.java"}
    program, args = tools.runs[0]
    assert program == "jadx" and args[-1] == "/target/fixture.apk"


def test_apk_resources_streams_smali_and_xml() -> None:
    out = run(_apk(), "fixture.apk", op="apk_resources")
    assert out.end["ok"] is True
    assert set(out.files) == {"AndroidManifest.xml", "apktool.yml", "smali/com/example/fixture/MainActivity.smali",
                              "res/values/strings.xml"}
    assert "original/AndroidManifest.xml" not in out.files  # the packed binary copy is not text
    assert "classes.dex" not in out.files


def test_apk_zip_slip_canary(tmp_path: Path) -> None:
    tools = _apk()

    def hostile(t: FakeTools, args: Sequence[str]) -> str:
        out = _out(args)
        for name in ("../../evil.smali", "C:\\evil.smali", "CON.smali", "a:stream.smali", "/abs.smali", "dir/../../x.smali"):
            t.files[f"{out}/{name}"] = b"x"
        t.files[f"{out}/Case.smali"] = b"1"
        t.files[f"{out}/case.smali"] = b"2"
        t.files[f"{out}/smali/ok.smali"] = b"ok"
        return ""

    tools.scripts["apktool"] = hostile
    result = run(tools, "fixture.apk", op="apk_resources")
    assert set(result.files) == {"smali/ok.smali", "Case.smali"}
    assert len(result.refused) >= 7
    # With a lying worker the server refuses too: one hostile name ends the job, and nothing lands outside the folder.
    lie = file_frame("ok.smali", b"1") + file_frame("../../evil.smali", b"x") + end_frame()
    job = JobFolder.create(tmp_path, "apk_resources")
    with pytest.raises(UnsafePathError):
        asyncio.run(read_job_stream(FakeStream(lie), job, ExtractLimits(), lambda: 0.0))
    assert not (tmp_path / "evil.smali").exists() and not (tmp_path.parent / "evil.smali").exists()


def test_jadx_and_apktool_run_with_no_network_and_no_config_search() -> None:
    jadx, jadx_env = real_tools.argv_for("jadx", ["--no-res", "-d", "/out/work", "/target/a.apk"])
    assert jadx[0] == "/opt/jadx/bin/jadx" and ["--config", "none"] == jadx[jadx.index("--config"):jadx.index("--config") + 2]
    apktool, apk_env = real_tools.argv_for("apktool", ["d", "-s", "-o", "/out/work", "/target/a.apk"])
    assert apktool[:3] == ["/opt/jdk/bin/java", "-jar", "/opt/apktool/apktool.jar"]
    assert apktool[3] == "d" and "-f" in apktool and "-p" in apktool
    for env in (jadx_env, apk_env):
        assert env["HOME"] == "/tmp" and env["JAVA_HOME"] == "/opt/jdk"
        assert not any(k.lower().endswith("proxy") for k in env)


def test_apktool_framework_is_not_installed_from_the_network() -> None:
    argv, _ = real_tools.argv_for("apktool", ["d", "-o", "/out/work", "/target/a.apk"])
    framework = argv[argv.index("-p") + 1]
    assert framework.startswith("/tmp/") and "if" not in argv and "install-framework" not in argv


def test_the_committed_fixtures_are_what_they_say() -> None:
    jar = (FIXTURES / "jvm" / "fixture.jar").read_bytes()
    assert jar[:2] == b"PK" and b"fixture/Fixture.class" in jar
    apk = (FIXTURES / "android" / "fixture.apk").read_bytes()
    assert apk[:2] == b"PK" and b"classes.dex" in apk and b"AndroidManifest.xml" in apk
    assert b"apk-secret-7" in (FIXTURES / "android" / "smali" / "com" / "example" / "fixture" / "MainActivity.smali").read_bytes()


def test_the_worker_json_reply_for_apk_info_pages_as_one_line() -> None:
    request = json.dumps({"id": 1, "op": "apk_info", "args": {"name": "fixture.apk"}}).encode() + b"\n"
    out = io.BytesIO()
    serve_one(Handler(_apk()), io.BytesIO(request), out)
    assert out.getvalue().count(b"\n") == 1


def test_a_tool_that_writes_nothing_is_an_error_that_quotes_what_it_said() -> None:
    tools = _apk()
    tools.scripts["jadx"] = lambda t, a: "ERROR - cannot load\nINFO - progress: 0 of 1 (0%)"
    out = run(tools, "fixture.apk", op="jvm_decompile")
    assert out.end["ok"] is False and "cannot load" in str(out.end["error"])


def test_java_programs_keep_the_containers_java_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-Xmx2g -Duser.home=/tmp")
    _, env = real_tools.argv_for("jadx", ["-d", "/out/work", "/target/a.jar"])
    assert env["JAVA_TOOL_OPTIONS"] == "-Xmx2g -Duser.home=/tmp"
