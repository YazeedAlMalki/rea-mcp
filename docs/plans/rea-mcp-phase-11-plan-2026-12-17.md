# rea-mcp: Phase 11 plan, managed targets (2026-12-17, approved by Yazeed)

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans.
> Steps use checkbox syntax. Every task is test-first (mattpocock-skills:tdd): failing test, see it fail, minimal code,
> see it pass, commit. One commit per task.

Built under **Plan D** (CLAUDE.md, Decisions). Source: section 4 of `claude/rea-mcp-phases-11-15-plan-2026-12-17.md`
(claude.ai project) and `claude/rea-mcp-roadmap-2026-12-05.md`. Spec: `claude/rea-mcp-phases-8-15-verification-2026-12-05.md`.
**The verification doc was not readable from ym-dell** (a claude.ai project file, not on disk, not reachable from the
connectors in this session). The scope, done-when and Verify list below come from the cross-phase plan; check them
against the verification doc's Phase 11 section and gates G1-G9 before approving, as was done for Phases 8-10.

**Branch:** `phase-11`, from tag `phase-10-provisional` (`1c9ae02`). Diffs for G2, G3 and G8 are against that tag.
Worktree: `C:\Users\yazz9\workspace\rea-mcp-phase-11` (the main checkout stays on `phase-9`).

**Goal:** the agent can open an Electron app (unpacked folder or `.asar`), a .NET assembly, a JAR/DEX/APK and a
WebAssembly module as readable text, in a sandbox, and read that text with `source_read` to record ledger evidence.

**Architecture:** a `ManagedBackend` shaped like Phase 10's `TriageBackend`. The server checks the path against
`REA_ALLOWED_ROOTS` (metadata only), starts one throwaway locked-down container from the existing image with the target
mounted read-only, and a stdlib-only worker runs the tool. Two kinds of reply: small JSON records (read-only
capabilities, as triage) and, for capabilities that produce files, a framed byte stream. The server never trusts the
stream: every path goes through `safe_write` into a fresh job folder under `REA_EXTRACT_DIR`, with file, byte and time
limits and a manifest of what was written. The source reader is widened so it can read what the tools emit.

**Tech stack:** Python 3.12, Pydantic, Podman; in the image: Node.js, Prettier, .NET runtime + ilspycmd, jadx, Apktool,
WABT. No new Python packages.

## Yazeed's decisions (2026-12-17)
1. **Q1: add all** the tools to the image, each pinned by size and SHA-256 (list under Downloads).
2. **Q2: all six** real-app tasks (`dotnet-01/02/03`, `electron-01/02/03`) count for "Electron and .NET pass". Four of
   them check their answer inside a native helper running a custom VM (gap N6) that Phase 11 does not address, so
   this row may fail for reasons outside this phase. It stays owed (OWED row 9) either way.

## Proposed in this plan: please confirm or change (these depart from the cross-phase plan)
- **P1. Read `.asar` with the standard library instead of `@electron/asar`.** The format is a length-prefixed JSON
  header plus the file bytes. `@electron/asar` 4.3.4 needs `glob` 14 and `minimatch` 11 and their own dependencies, so
  keeping it adds an unknown number of npm tarballs to pin. A small parser in the worker, with the zip-slip rules in
  one place, is less to trust. Prettier has no dependencies. If you want `@electron/asar` anyway, say so and 11.1
  grows by its dependency closure.
- **P2. Fixed limits, not settings** (as Phase 10 decision 4): 20,000 files, 512 MiB total, 32 MiB per file, 600 s per
  job; the container gets 4 GB memory and a 640 MB output tmpfs. Only `REA_EXTRACT_DIR` is a setting.
- **P3. The image tag stays `localhost/rea-sandbox:1`.** Extra labels do not break the Phase 10 check, so the
  Phase 10 worktree keeps working against the rebuilt image, and no second 3 GB image is kept.
- **P4. Names.** Read-only: `dotnet_types`, `apk_info`. Writes to the job folder (tier `mutate_safe`, per-session
  consent, as the cross-phase plan says): `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources`,
  `wasm_text`.

## Downloads (needs your yes: nothing is downloaded before it)
Saved to `C:\Users\yazz9\workspace\rea-data\sandbox-inputs`, each checked against its maker's published hash, then
pinned by the SHA-256 we compute. Versions and sizes read from the makers' APIs on 2026-12-17.

| File | Size (bytes) | Maker's published hash | Source |
|---|---|---|---|
| `node-v26.15.0-linux-x64.tar.xz` | 34,798,980 | SHA-256 in `SHASUMS256.txt` | nodejs.org/dist/v26.15.0 |
| `prettier-3.10.3.tgz` | 3,320,483 | npm SHA-512 integrity | registry.npmjs.org |
| `dotnet-runtime-10.0.16-linux-x64.tar.gz` | 36,689,690 | SHA-512 in release metadata | builds.dotnet.microsoft.com |
| `ilspycmd.any.11.3.0.10298.nupkg` | 3,538,058 | NuGet SHA-512 (matched) | api.nuget.org (ILSpy 11.3) |
| `jadx-1.5.7.zip` | 74,766,896 | SHA-256 `1755e424...ebcbf3` (GitHub digest) | github.com/skylot/jadx v1.5.7 |
| `apktool_3.0.3.jar` | 15,478,013 | SHA-256 `dbf930b0...1f9423` (GitHub digest) | github.com/iBotPeaches/Apktool v3.0.3 |
| `wabt-1.0.42-linux-x64.tar.gz` | 4,761,911 | SHA-256 `84895407...ab131` (published `.sha256`) | github.com/WebAssembly/wabt 1.0.42 |
| `libatomic1_14.2.0-19_amd64.deb` | 9,308 | SHA-256 and MD5 in Debian's Packages index (added during Task 1, your yes) | deb.debian.org (trixie) |

**Found while building (Task 1).** (1) The NuGet package `ilspycmd` is only a pointer to per-platform packages; the
real tool is `ilspycmd.any` (framework-dependent, net10.0), which you chose. Its `runtimeconfig.json` needs
`Microsoft.NETCore.App` 10.0.0, so runtime 10.0.16 fits. (2) The build's smoke test showed Node needs the system
library `libatomic.so.1`, which the slim base image lacks and cannot install offline; you approved the pinned Debian
package (same gcc 14.2.0-19 as the base image's libstdc++6). That makes 16 pinned inputs (8 + 8).

Settled open question (was: settled in Task 1 by reading the nupkg's `runtimeconfig.json`: ilspycmd 11.3 needs
which .NET runtime? Answer: 10.x, so the runtime row stands).

## Design notes the tasks rely on
- **Where text goes.** Writers answer with one `job` item (folder relative to the allowed root, so `source_read` accepts
  it as written; counts; truncation) followed by manifest rows (path, size, SHA-256 computed by the server). The input's
  own hash comes from the worker and is labelled as such: the server never opens the target (G6).
- **Stream (worker to server, stdout).** Header line, then bytes: `{"t":"file","path":rel,"size":n}\n<n bytes>`,
  `{"t":"refused","path":rel,"why":s}\n`, and last `{"t":"end","ok":bool,"input_sha256":s,"error":s|null}\n`. Header
  lines are capped at 4 KiB.
- **Two defences for paths.** The worker refuses bad names; the server refuses them again (the worker reads hostile
  data). Both call one pure function, `managed_worker.names.check_relative`, so they cannot disagree.
- **Limits end in a record, never silently.** Past a limit the server stops reading, kills the container, keeps what is
  written, and writes `{"kind":"truncated","reason":"files|bytes|file_size|time","kept":n}` into the manifest and the
  result. A cancel or a crash removes the job folder and the container.
- **Off by default.** Without `REA_EXTRACT_DIR` the five writers are disabled and `rea_capabilities` says why. The two
  read-only ones need only the sandbox switch (`REA_GHIDRA_HEADLESS=on`).

## Global constraints (every task)
- Rule 1 safest option; Rule 2 approved free tools only, ask before any new tool, dependency, admin step or cost.
- Targets are read only in rootless Podman, `--network=none`. The server never opens a target. Originals never written.
- No `rea_bench run`. Checks that need one go to `bench/OWED.md`, never marked passed.
- Frozen at `bench-freeze` (diff must stay empty): `bench/tasks`, `bench/prompt_template.md`,
  `bench/rea_bench/checker.py`, the private store's keys and sources.
- Phase branch stays unmerged until measured. Real-tool tests run on ym-dell and fail on skip; CI runs fake-backed tests.
- Each capability updates `core/models.py`, `TIER_OF` (`core/security.py`), the README capability table
  (`tests/test_capability_table.py` checks it), `skills/rea-mcp/SKILL.md` and `doctor.py`.
- `mypy --strict` clean; no `Any`, placeholders or suppressions (a pytest scan checks this).

## Review focus (each line has its test in the task that owns the code)
1. Archive entry names `..\x`, `C:\x`, `CON`, `a:stream`, two names differing only in case: refused, never written
   outside the job folder (Tasks 2, 4, 6).
2. A very large app: stops at a stated limit and says it was cut (Task 3).
3. A cancel while the container is still starting: nothing is left behind, no folder, no container (Task 3).
4. A minified one-line 3.6 MB file read without formatting: the answer is cut by the token budget, no crash (Task 8).
5. Extraction must not make an open database's cursors stale (Task 3).
6. A ledger journal from before this phase still loads and verifies (Task 8; no ledger code changes).

## File map
Create: `src/rea_mcp/core/extract.py` (job folder, limits, stream reader), `src/rea_mcp/adapters/managed.py`,
`src/rea_mcp/managed_worker/{__init__,__main__,names,handler,asar,sourcemap,tools}.py`,
`tests/test_phase11_{names,extract,image,backend,app,dotnet,jvm,wasm,reader,contract}.py`, `tests/managed_fakes.py`,
`tests/fixtures/managed/` (small committed binaries and their sources) and `scripts/build_managed_fixtures.py`.
Modify: `ghidra_image.py`, `sandbox/ghidra/Containerfile`, `core/models.py`, `core/security.py`, `core/router.py`,
`server.py`, `doctor.py`, `evidence/leantoken_index.py`, `evidence/engine.py`, `bench/rea_bench/agents/mcp.py`,
README, `skills/rea-mcp/SKILL.md`, CHANGELOG, CLAUDE.md, `bench/OWED.md`.

---

### Task 0: Setup (cross-phase 11.0)
- [x] Worktree `phase-11` from `phase-10-provisional`; this plan saved; Q1, Q2 answered.
- [ ] Record the baseline for G2: `python -m pytest -q -rs` and `python -m mypy src tests scripts bench` on this
  branch, saved to `docs/proof/phase-11/pytest-baseline.log` (counts go in the packet).
- [ ] Confirm `dotnet --list-sdks` (10.0.102 found), `javac` (25, build with `--release 21`) and `node` exist on
  ym-dell for fixture building. Anything missing is a stop-and-ask, not an install.

### Task 1: Image inputs (11.1)
**Files:** modify `src/rea_mcp/ghidra_image.py`, `sandbox/ghidra/Containerfile`; create `tests/test_phase11_image.py`.
**Interfaces:** Produces `NODE_TARBALL, PRETTIER_TGZ, DOTNET_RUNTIME, ILSPY_NUPKG, JADX_ZIP, APKTOOL_JAR, WABT_TGZ:
PinnedInput` appended to `PINNED_INPUTS` (16 in all, including `LIBATOMIC_DEB`), each with label `io.rea-mcp.<name>.sha256`; image paths
`/opt/node`, `/opt/prettier`, `/opt/dotnet`, `/opt/ilspy`, `/opt/jadx`, `/opt/apktool`, `/opt/wabt`.
- [ ] **Step 1: Download and pin (needs your yes above).** Fetch the seven files; compare each with the maker's
  published hash; compute SHA-256 and size; read the nupkg's `tools/*/any/ilspycmd.runtimeconfig.json` and confirm the
  runtime row. Show you the final table before editing code.
- [ ] **Step 2: Failing tests.** `test_every_new_pin_has_a_label_and_a_containerfile_entry` (name, SHA-256 and label of
  each pin appear in the Containerfile and `expected_labels()`); `test_build_refuses_wrong_hash[pin]` for each of the
  seven (a one-byte-changed copy of the folder: `InputError` naming the file); `test_check_image_flags_missing_label`
  for each new label. Run: they fail (`ImportError` / missing pins).
- [ ] **Step 3: Implement** the pins in `ghidra_image.py` and the Containerfile: recheck all 16 hashes in the unpack
  stage, unpack with `python3 -I` (`tarfile`, `zipfile`; the nupkg is a zip), copy to the final stage, set
  `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` (no ICU in the image, no network to add it), and smoke-test each tool as
  uid 65534 at build time: `node --version`, `node /opt/prettier/bin/prettier.cjs --version`,
  `dotnet /opt/ilspy/ilspycmd.dll --version`, `jadx --version`, `java -jar /opt/apktool/apktool.jar --version`,
  `wasm2wat --version`.
- [ ] **Step 4: Run the tests; pass.** Then build on ym-dell:
  `python -m rea_mcp.ghidra_image build --inputs C:\Users\yazz9\workspace\rea-data\sandbox-inputs` and
  `python -m rea_mcp.ghidra_image check` (needs `podman machine start`; build is local, no network).
- [ ] **Step 5: Commit** `Phase 11: pin and bake the managed-target tools`.

### Task 2: Safe names and `safe_write` (11.2)
**Files:** create `src/rea_mcp/managed_worker/{__init__,names}.py`, `src/rea_mcp/core/extract.py` (first part),
`tests/test_phase11_names.py`.
**Interfaces:** Produces
`names.check_relative(relative: str) -> tuple[str, ...]` (the path's segments; raises `UnsafePathError`),
`class UnsafePathError(ValueError)` (in `names.py`, re-exported by `core/extract.py`),
`extract.safe_write(root: Path, relative: str, data: bytes) -> Path` (the file written, inside `root`).
- [ ] **Step 1: Failing tests** (`names` is pure, so these also run in the worker's own tests):
  `test_hostile_names_are_refused[name]` over: `..\x`, `../x`, `a/../../b`, `/abs`, `\abs`, `C:\x`, `C:x`,
  `\\srv\share\x`, `a:stream`, `CON`, `con.txt`, `NUL`, `com1`, `LPT9.log`, `x.` , `x ` (trailing dot/space), `a//b`,
  `a/./b`, an empty string, a NUL or control character, a 256-character segment, a 1,025-character path; each raises
  `UnsafePathError`. `test_ordinary_names_pass` (`src/app/main.js`, `a b/c-d_e.min.js`, a non-ASCII name) return their
  segments. Then in `test_phase11_extract.py`: `test_safe_write_refuses_and_writes_nothing[name]` (the folder tree under
  `tmp_path`, root and its parent, is identical before and after); `test_two_names_differing_only_in_case_are_refused`
  (`A/b.js` then `a/B.js`; the second raises, on every platform); `test_existing_file_is_not_overwritten`;
  `test_a_link_inside_root_is_not_followed` (junction on Windows via `tests/platform_support.py`, symlink elsewhere;
  writing through it raises and the link target is untouched); `test_safe_write_returns_the_path_and_writes_exact_bytes`.
- [ ] **Step 2: Run; fail** (`ModuleNotFoundError`).
- [ ] **Step 3: Implement** `check_relative` as pure stdlib (no import of `rea_mcp.core`, the worker image has none) and
  `safe_write` on top of it: create parents one at a time with `os.mkdir`, `fsafe.path_is_link`-check each existing
  parent, compare sibling names case-folded, open the file with `fsafe.open_nofollow` and `O_EXCL`.
- [ ] **Step 4: Run; pass.** `python -m mypy src tests`.
- [ ] **Step 5: Commit** `Phase 11: safe names and safe_write`.

### Task 3: Job folder, stream reader, managed backend and wiring (11.3)
**Files:** `core/extract.py` (second part), create `adapters/managed.py`, `tests/managed_fakes.py`,
`tests/test_phase11_extract.py`, `tests/test_phase11_backend.py`; modify `core/models.py`, `core/security.py`,
`core/router.py`, `server.py`, `doctor.py`, `bench/rea_bench/agents/mcp.py`.
**Interfaces:** Produces
`ExtractLimits(max_files=20_000, max_bytes=512<<20, max_file_bytes=32<<20, max_seconds=600.0)` (frozen dataclass);
`class JobFolder` with `JobFolder.create(base: Path, capability: str) -> JobFolder`,
`write(relative: str, data: bytes) -> ManifestEntry`, `finish(truncated: Truncation | None, input_sha256: str | None) -> None`,
`discard() -> None`; `ManifestEntry(path: str, size: int, sha256: str)`;
`async def read_job_stream(reader: ByteSource, job: JobFolder, limits: ExtractLimits) -> StreamOutcome`;
`BackendKind.MANAGED = "managed"`; `Capability.APP_EXTRACT, DOTNET_TYPES, DOTNET_DECOMPILE, JVM_DECOMPILE, APK_INFO,
APK_RESOURCES, WASM_TEXT`; args models `AppExtractArgs, DotnetTypesArgs, DotnetDecompileArgs, JvmDecompileArgs,
ApkInfoArgs, ApkResourcesArgs, WasmTextArgs` (each `input_path: PathText`, `cursor`, `limit`; `WasmTextArgs.mode:
Literal["wat","decompile"] = "wat"`); tuples `MANAGED_READ_ARGS`, `MANAGED_WRITE_ARGS`;
`ManagedSettings.from_environ(env) -> ManagedSettings` (`extract_dir: Path | None`);
`build_managed_argv(...) -> tuple[str, ...]`; `class ManagedBackend` (`kind`, `supports`, `execute`, `timeout_for`,
`start`, `aclose`, `diagnostics`, as `TriageBackend`).
- [ ] **Step 1: Failing tests, folder and stream** (`test_phase11_extract.py`, with `managed_fakes.FakeStream`):
  `test_job_folder_is_new_and_manifest_lists_every_file` (each write returns the SHA-256 of the bytes; `manifest.json`
  matches); `test_stream_over_each_limit_ends_in_a_truncation_record[files|bytes|file_size|time]` (the folder keeps what
  was written, the manifest and outcome say which limit, the fake container was stopped);
  `test_stream_with_a_hostile_path_aborts_and_removes_the_folder` (a lying worker sends `../../x`: `UnsafePathError`
  is raised as a backend error, nothing exists outside, the job folder is gone);
  `test_stream_header_line_over_4_KiB_is_refused`; `test_stream_size_larger_than_declared_end_is_refused`;
  `test_cancel_while_starting_removes_folder_and_container` (cancel the task before the first byte; the fake
  `podman rm -f` ran; no job folder; Review 3); `test_two_jobs_get_two_folders`.
- [ ] **Step 2: Failing tests, backend and wiring** (`test_phase11_backend.py`):
  `test_argv_has_every_sandbox_lock` (argv contains `sandbox_locks(...)` entry for entry, `--memory=4g`, an `/out`
  tmpfs `rw,noexec,nosuid,nodev`, `--volume=...:/target/<name>:ro,noexec[,z]`, no read-write bind mount);
  `test_input_outside_allowed_roots_is_refused[each capability]` (`DENIED_PATH`, no container started);
  `test_server_never_opens_the_input` (an audit hook on `open` records no open of the target path during a full job: G6,
  as the Phase 10 test does); `test_writers_are_off_without_extract_dir` (`rea_capabilities` lists the five disabled
  with the reason; the two readers enabled); `test_extract_dir_must_be_inside_allowed_roots` (`SettingsError`);
  `test_writers_need_the_session_grant` (denied without it, allowed with `REA_AUTO_GRANT_MUTATE`);
  `test_tiers` (`TIER_OF`: two read, five mutate_safe); `test_extraction_does_not_make_database_cursors_stale`
  (Review 5); `test_result_path_is_accepted_by_source_read` (take the `job` item's folder and a manifest path,
  `source_read` reads it); `test_worker_error_text_is_quoted_as_untrusted`; `test_bench_agent_sets_extract_dir_inside_work`
  (in the bench agent's env, `REA_EXTRACT_DIR` is under `REA_ALLOWED_ROOTS`; closes gap N7).
- [ ] **Step 3: Run; fail.**
- [ ] **Step 4: Implement.** `read_job_stream` reads header lines with a cap, reads exactly `size` bytes, hands each file
  to `JobFolder.write`, and checks the clock between reads. Factor `_PodmanWorker`'s kill-and-`podman rm -f` into a
  function both backends share (do not copy it). `ManagedBackend` reuses `WorkerReply`/`json_item`/`window` for the
  two read-only capabilities and the stream path for the five writers. Wire models, tiers, router path resolution
  (a folder is allowed for `app_extract`, a regular file for the rest), server config (`managed` on only when the
  sandbox is on), the doctor row, and the bench env (create `<work>/extracted`).
- [ ] **Step 5: Run the tests; pass; mypy clean.**
- [ ] **Step 6: Commit** `Phase 11: managed backend, job folder and stream limits`.

### Task 4: `app_extract`: Electron and JS (11.4)
**Files:** create `managed_worker/{__main__,handler,asar,sourcemap,tools}.py`, `tests/test_phase11_app.py`,
`tests/fixtures/managed/electron/`; modify `tests/managed_fakes.py`.
**Interfaces:** Consumes Task 2 `check_relative`, Task 3 stream and fakes. Produces
`asar.read_entries(data: BinaryIO, size: int) -> Iterator[AsarEntry]`, `sourcemap.recover(map_name: str, raw: bytes) ->
Iterator[tuple[str, bytes]]`, `Handler.app_extract(input: str) -> Iterator[Frame]` (stdlib; `Tools` protocol for the node call).
- [ ] **Step 1: Failing tests** (fake tools; no container):
  `test_asar_entries_are_read` (test helper writes a small `.asar`: nested folders, an `unpacked` flag entry taken from
  `<name>.asar.unpacked`); `test_asar_zip_slip_stays_in_job_folder` (an entry keyed `../../evil.js`, one keyed
  `C:\evil.js`, one `CON`, and a case-pair: the worker refuses them, and with a lying worker the server refuses them
  too; `evil.js` exists nowhere under `tmp_path`); `test_asar_links_are_never_created` (a `"link"` entry is listed as
  refused); `test_asar_header_lies_are_refused` (size over 16 MiB, offset past the end, negative offset);
  `test_js_is_never_executed` (the fake `Tools` records every `node` call: each is Prettier's script on stdin, none ever
  names a target file; a planted `evil.js` that would write `/out/PWNED` produces no such manifest entry);
  `test_prettier_failure_keeps_the_original_and_says_so` (timeout or error: file kept unformatted, manifest note);
  `test_files_over_8_MiB_are_not_formatted` (kept, noted); `test_sourcemap_sources_are_recovered` (two sources with
  content under `sourcemaps/<map>/...`, `webpack:///./src/a.js` becomes `src/a.js`);
  `test_hostile_sourcemap_paths_are_refused_and_counted` (`../../etc/x`, `C:\x`, `file:///etc/passwd`);
  `test_malformed_or_huge_map_is_skipped` ; `test_unpacked_folder_input` (SelfCAD shape, gap N5: a folder with
  `resources/app/` and `resources/app.asar`, both extracted; a plain folder: its `.js .json .html .css .map` files);
  `test_limits_apply_to_extraction` (a 25,000-entry asar with small limits ends in the truncation record).
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement** the stdlib worker (`python3 -I`, same start pattern as `triage_worker`). Prettier is called
  as `node /opt/prettier/bin/prettier.cjs --no-config --no-editorconfig --stdin-filepath <name>` with the file on
  stdin, 20 s per file; nothing else ever runs node. Real-tool contract test lives in Task 9.
- [ ] **Step 4: Run; pass.**
- [ ] **Step 5: Commit** `Phase 11: app_extract (asar, folders, Prettier, source maps)`.

### Task 5: `dotnet_types`, `dotnet_decompile` (11.5)
**Files:** create `tests/test_phase11_dotnet.py`, `tests/fixtures/managed/dotnet/{Fixture.cs,Fixture.dll}`; modify
`managed_worker/{handler,tools}.py`, `scripts/build_managed_fixtures.py` (create).
**Interfaces:** Produces `Handler.dotnet_types(input) -> list[Record]` (kinds `type` with `namespace`, `name`,
`kind` class/struct/interface/enum/delegate), `Handler.dotnet_decompile(input) -> Iterator[Frame]` (ilspycmd project
output as `.cs`).
- [ ] **Step 1: Failing tests:** `test_dotnet_types_parses_ilspycmd_listing` (fake tool output copied from a real
  ilspycmd 11.3 run); `test_dotnet_types_text_is_capped_and_untrusted` (a type name of 100,000 characters, control
  characters); `test_dotnet_decompile_streams_cs_files` (frames carry `.cs` paths, safe names only);
  `test_not_a_dotnet_file_gives_a_clean_error` (random bytes: error text quoted as untrusted, no crash).
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement.** `scripts/build_managed_fixtures.py` builds the two-class DLL with the host SDK
  (`dotnet build -c Release`, deterministic) and commits `Fixture.dll` (a few KB) with its source; the decompile test in
  Task 9 asserts type `Fixture.Greeter` and method `Reveal` appear.
- [ ] **Step 4: Run; pass.** **Step 5: Commit** `Phase 11: .NET types and decompile`.

### Task 6: `apk_info`, `jvm_decompile`, `apk_resources` (11.6)
**Files:** create `tests/test_phase11_jvm.py`, `tests/fixtures/managed/{jvm,android}/`; modify
`managed_worker/{handler,tools}.py`, `scripts/build_managed_fixtures.py`.
**Interfaces:** Produces `Handler.apk_info(input) -> list[Record]` (package, version, `uses-permission`, activities;
read from `AndroidManifest.xml` via `apktool d --no-src`, so the binary XML is decoded by the maker's tool),
`Handler.jvm_decompile(input) -> Iterator[Frame]` (jadx `--no-res`), `Handler.apk_resources(input) -> Iterator[Frame]`
(apktool `d`: smali, decoded resources, manifest).
- [ ] **Step 1: Failing tests:** `test_apk_info_records` (package and two permissions from fake apktool output);
  `test_jvm_decompile_streams_java` ; `test_apk_resources_streams_smali_and_xml`;
  `test_apk_zip_slip_canary` (a crafted APK/ZIP whose entry names are `../../evil.smali`, `C:\evil`, `CON`,
  `a:stream`, and a case-pair, run through the fake tools' output: refused by the worker and, with a lying worker, by the
  server; nothing outside the job folder);
  `test_jadx_and_apktool_run_with_no_network_and_no_config_search` (argv has `--no-` options that stop update checks and
  framework downloads; `HOME=/tmp`);
  `test_apktool_framework_is_not_installed_from_the_network` (it runs with `--no-res`-style options or a local empty
  framework dir; a missing framework gives an error, not a download attempt).
- [ ] **Step 2: Run; fail.** **Step 3: Implement.** Fixtures: a JAR from `javac --release 21` plus `jar`, and an APK built
  by Apktool inside the image from hand-written smali (the build script runs `podman run` on the image; the APK and its
  `.smali` source are committed). **Step 4: Run; pass.** **Step 5: Commit** `Phase 11: JVM and Android tools`.

### Task 7: `wasm_text` (11.7)
**Files:** create `tests/test_phase11_wasm.py`, `tests/fixtures/managed/wasm/{add.wat,add.wasm}`; modify
`managed_worker/{handler,tools}.py`, `scripts/build_managed_fixtures.py`.
**Interfaces:** Produces `Handler.wasm_text(input, mode: Literal["wat","decompile"]) -> Iterator[Frame]` writing
`<name>.wat` (`wasm2wat`) or `<name>.dcmp` (`wasm-decompile`).
- [ ] **Step 1: Failing tests:** `test_wat_mode_writes_one_wat_file`; `test_decompile_mode_writes_one_dcmp_file`;
  `test_non_wasm_input_is_a_clean_error`; `test_wasm_output_over_the_file_limit_is_truncated_with_a_record`.
- [ ] **Step 2-4: Fail, implement, pass.** The fixture `add.wasm` is assembled from `add.wat` with `wat2wasm` in the
  image by the build script. **Step 5: Commit** `Phase 11: wasm_text`.

### Task 8: Source reader widened (11.8, first half)
**Files:** modify `evidence/leantoken_index.py`, `evidence/engine.py`, `core/models.py` if the target schema lists
suffixes; create `tests/test_phase11_reader.py`.
**Interfaces:** Consumes the existing `index_source`, `read_capped`, `language_for`. Produces language `"plain"` for
`.xml .smali .wat .dcmp .json .html` (and any `.js .ts .java .cs .c .h ...` file over 2 MiB): lines only, no symbols,
`read_capped(path, cap)` with cap 2 MiB for outline and symbol reads, 32 MiB (`MAX_READ_BYTES`) for line-range reads.
- [ ] **Step 1: Failing tests:** `test_each_new_suffix_reads_by_line_range[suffix]`; `test_a_3_6_MB_js_returns_lines_1_to_400`
  (generated file, many lines; labels carry the hash of the whole file); `test_outline_of_a_file_over_2_MiB_says_so`
  (refused with a message naming 2 MiB and `source_read`); `test_symbol_read_over_2_MiB_says_use_a_line_range`;
  `test_a_file_over_32_MiB_is_refused_clearly`; `test_a_one_line_3_6_MB_file_is_cut_by_the_token_budget` (Review 4: the
  response is ok, `truncated` is true, no exception); `test_existing_languages_still_index_symbols` (a small `.js` still
  yields an outline); `test_old_ledger_journal_still_loads` (a journal fixture copied from before this phase verifies, as
  Review 6; no ledger code is changed). Also: a fact recorded citing a new-suffix fragment verifies on re-read.
- [ ] **Step 2: Run; fail.** **Step 3: Implement** without touching the symbol indexers. **Step 4: Run; pass; full suite.**
- [ ] **Step 5: Commit** `Phase 11: read what the managed tools emit`.

### Task 9: Real-tool contract tests (ym-dell only)
**Files:** create `tests/test_phase11_contract.py`, marker as Phase 10's (`-m ghidra`, `REA_GHIDRA_CONTRACT=1`),
failing on skip.
- [ ] **Step 1: Write the tests** (they fail until the image is rebuilt, which Task 1 did): `app_extract` on the Electron
  fixture (planted `evil.js` writes `/out/PWNED` if it ever runs; assert it is not in the manifest, and that
  `main.js` came back formatted); `dotnet_types` lists `Fixture.Greeter`; `dotnet_decompile` output contains
  `Reveal`; `apk_info` returns the fixture's package; `jvm_decompile` returns the class's Java;
  `apk_resources` returns the smali; `wasm_text` returns `(func $add`; the zip-slip archives from Tasks 4 and 6 run
  through the real tools with nothing outside the job folder; `test_cancel_leaves_no_container` (cancel a jadx job
  mid-run; `podman ps -a` shows nothing of ours).
- [ ] **Step 2: Run on ym-dell** (`podman machine start` first): `$env:REA_GHIDRA_CONTRACT="1"; python -m pytest -m ghidra -q -rs`
  Expected: all pass, none skipped. Fix what real tools reveal (output shapes) by updating the fakes from the real
  output, never the reverse.
- [ ] **Step 3: Commit** `Phase 11: contract tests against the real tools`.

### Task 10: Live SelfCAD pass (11.8, second half; you take part)
- [ ] **Step 1: Show you the change first**: the diff to the laptop server entry in
  `rea-data\mcp.host.json` (point it at the Phase 11 worktree build; add `REA_LEDGER_DIR`, `REA_ALLOWED_ROOTS`
  including `targets\selfcad` and a new `REA_EXTRACT_DIR` folder, `REA_GHIDRA_HEADLESS=on`). Apply it only after your yes.
  `rea-mcp-doctor --host-config <path>` must say HEALTHY.
- [ ] **Step 2: Declare the six gaps** in the ledger: voxel-model, point-cloud, revolve, bridge, follow-path,
  custom-shape (response JSON schemas only partly extracted; `selfcad-re-handover-2026-11-09.md`).
- [ ] **Step 3: `app_extract` on `targets\selfcad`** (an unpacked folder) and read the formatted source with
  `source_outline` / `source_read` (it may exceed 2 MiB: the line-range path).
- [ ] **Step 4: Close at least one gap** with a ConfirmedFact whose proof cites a `source_read` fragment. Save the
  ledger listing and the fragment to `docs/proof/phase-11/`. If the formatted source does not contain that schema,
  record a Hypothesis or leave the gap open and say so: no fact is invented to pass the check.
- [ ] **Step 5: Commit** the proof files `Phase 11: SelfCAD live run`.

### Task 11: Close (11.9): docs, proof packet, review, stop
**Files:** README (capability table + a "Managed targets" section), `skills/rea-mcp/SKILL.md`, CHANGELOG,
CLAUDE.md (State: Phase 11; the stale "about 830 tests" line becomes the measured count), `bench/OWED.md`,
`docs/proof/phase-11/PROOF.md` and logs.
- [ ] **Step 1: Docs** and `tests/test_capability_table.py` green.
- [ ] **Step 2: OWED rows.** Row 9 (Electron and .NET tasks, all six, at least 2 of 3 runs) gets the Q2 wording and
  stays `owed`. Add: the rea-mcp bench agent now sets `REA_EXTRACT_DIR`, so Phase 11 tools are in play when the
  `rea-mcp` baseline is measured. Add the four-task note (N6) so a failure there is read in context.
- [ ] **Step 3: Packet (Layer A)**, mirroring `docs/proof/phase-10/PROOF.md`: CI link, `pytest -q -rs` counts against
  the Task 0 baseline (G2), `mypy` log, the frozen-items diff against `bench-freeze` (empty, G8), the diff of
  `bench/` against `phase-10-provisional` (G3), the G6 audit-hook test output, the contract run log, `doctor` log,
  `rea_capabilities` listing, the live SelfCAD ledger fact, decisions as built (P1-P4 as you confirmed them), what
  could not be done, and what was added to OWED.
- [ ] **Step 4: Code review** with `mattpocock-skills:code-review` against `phase-10-provisional`; fix what it finds;
  record findings and fixes in the packet.
- [ ] **Step 5: Push the branch, stop.** No tag: `phase-11-provisional` is yours to give.

## You check (Layer C)
Open the ledger (`rea_query` `ledger_list`) and confirm a new ConfirmedFact for a SelfCAD schema gap whose proof is a
`source_read` fragment of the formatted source, and that its text really contains the schema it claims.

## Spec coverage (cross-phase section 1)
Electron/JS extract, Prettier, source maps: Task 4. .NET: Task 5. jadx, Apktool: Task 6. WABT: Task 7. Sandboxed,
read-only, allowed roots, hashed: Tasks 2, 3. Electron and .NET tasks pass: Task 11 (owed). One SelfCAD gap closed:
Task 10. JS-never-runs: Tasks 4, 9. Zip-slip canary: Tasks 2, 4, 6, 9. Outside-root refused: Task 3. Fixture tests
.NET, JVM, Android, WASM: Tasks 5-7, 9. You check: Task 10 and Layer C. Gaps N1, N2: Task 8; N3: Tasks 2, 3; N4: P2, P4;
N5: Task 4; N6: Task 11; N7: Task 3; N8: Task 10.

## Changes found while building (2026-12-17)
- **`wasm_text` has one mode, WebAssembly text.** The `decompile` mode (`wasm-decompile`, `.dcmp`) cannot be built:
  the pinned wabt 1.0.42 Linux release has no `wasm-decompile` (its `bin/` holds `wasm2wat`, `wasm-objdump`,
  `wasm-strip`, `wasm-validate`, `wasm-interp`, `wasm2c`, `wast2json`, `wat-desugar`, `wat2wasm`, `spectest-interp`,
  `wasm-stats`). No new download was added. The `mode` field is gone from `WasmTextArgs`, and `.dcmp` is not a
  plain-text suffix in Task 8. A wasm decompiler would be a separate, hash-pinned download for you to approve.
- **Apktool needs its own framework to build** (fixture only): Apktool 3 carries `prebuilt/android-framework.jar`, which
  `scripts/build_managed_fixtures.py android` installs inside the image first. Decoding needs no install.
- **The fixture `fixture.apk` is not byte-reproducible** (Apktool stamps the zip entries); the DLL and JAR are.
- **Writers have no `cursor`** (only `input_path` and `limit`): every writer bumps the cursor epoch, so a cursor from
  one call would be stale on the next. A writer answers with the job and up to `limit` manifest rows; the full list is
  `manifest.json`, one entry per line, readable with `source_read`.
- **The stream has a fourth frame, `note`** (a file kept unformatted, with why), and refusals are listed up to 1,000 and
  counted beyond that. Without them a failed Prettier run or a flood of refusals had nowhere to go.
- **`ManagedSettings.from_environ` also takes `allowed_roots`**, so a bad `REA_EXTRACT_DIR` (outside the roots, a link)
  stops startup with the setting's name instead of failing at the first call. `apk_info` reads the manifest with
  Apktool's `-s` (no smali) instead of `--no-src`.
- **Task 8 as built:** plain-text suffixes are `.xml .smali .wat .json .html .yml .csproj` and also the text `app_extract`
  writes (`.htm .css .map .txt .md`); `.yml` and `.csproj` because Apktool and ilspycmd write them. A slice no token
  budget could carry is cut at 90,000 bytes with a `[cut: ...]` marker (so a one-line 3.6 MB file answers with the
  start of the line, not an error, when `token_budget` is raised; at the default 4,000-token budget the router answers
  `BUDGET_TOO_SMALL`, which is its usual wording). A file with more than 2,000,000 lines is refused (the line index is
  one number per line). The index cache also evicts by the bytes it holds. `.gitattributes` keeps the Phase 10 ledger
  journal fixture byte-exact (LF).
- **The `.asar.unpacked` rule for a single `.asar` file input:** only the file is mounted, so entries stored in
  `<name>.asar.unpacked` are refused, with that reason in the refusal. Give the folder to read them.
- **Found by the real sandbox, not the fakes:** the server sent `max_seconds` as `600.0` and the worker wants whole
  numbers; it is now sent as an integer.
- **Found by the review (fixed):** a repeated path from the worker escaped as a raw `FileExistsError`; a path too long for
  Windows ended the whole job (now that file is refused and the job goes on); the per-folder case-clash check
  re-read the folder for every file (now one read per folder per job); `CONIN$`, `CONOUT$`, `COM¹-³`, `LPT¹-³` and
  `CON .txt` were not refused; a Linux file name with undecodable bytes could not be put in a frame header; a file of
  millions of newlines would cost gigabytes of line index (refused above 2,000,000 lines).
