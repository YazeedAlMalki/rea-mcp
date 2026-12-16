# rea-mcp: Phase 10 plan, triage layer (2026-12-17, approved by Yazeed)

Built under **Plan D** (CLAUDE.md, Decisions). Spec: `claude/rea-mcp-phases-8-15-verification-2026-12-05.md`
(Phase 10, gates G1-G9) and `claude/rea-mcp-roadmap-2026-12-05.md` (Phase 10, Rules 1-2).

**Branch:** `phase-10`, from tag `phase-9-provisional` (`f4e3aa9`). Diffs for G2, G3 and G8 are against that tag.
Built in a separate worktree (`C:\Users\yazz9\workspace\rea-mcp-phase-10`) so the main checkout stays on `phase-9`
for PR #2's Auto-fix.

## Goal (done when)
1. Seven new read-only capabilities work on Windows with no disassembler open: `file_identify` (Detect It Easy),
   `pe_elf_info` (LIEF), `entropy_map`, `capa_scan`, `floss_strings`, `yara_scan` (operator rules folder, read-only)
   and `signature_match` (Ghidra FunctionID).
2. Everything that reads a target runs in the sandbox; a test proves the server never opens one (G6 for all 7).
3. The tools are baked into the image, each pinned by version and SHA-256. Nothing is downloaded at run time.
4. A sixth playbook, "first 5 minutes on an unknown file", is in the prompt list.
5. Owed under Plan D (bench/OWED.md, never marked passed): the triage benchmark tier improves; the packed tier's
   median solve rate is higher than Phase 9's.

## Yazeed's decisions (2026-12-17)
1. **Downloads approved.** Saved in `rea-data\sandbox-inputs`, each checked against its maker's published SHA-256:

   | File | Size (bytes) | SHA-256 | Source |
   |---|---|---|---|
   | `die_3.21_portable_Ubuntu_20.04_amd64.tar.gz` | 27,429,929 | `4d85614dd169c0d23f52084f86e05a503c30429df5fb5ec14de50f23808bc2d4` | github.com/horsicq/DIE-engine release 3.21 |
   | `Detect_It_Easy-4.0.0-x86_64.AppImage` | 48,105,976 | `0191d4c5564dc6602130b9642e695abc0055c471a699d85b7bf03d3a63515a17` | github.com/horsicq/DIE-engine release 4.0.0 |
   | `capa-v10.0.0-linux.zip` | 47,594,454 | `96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca` | github.com/mandiant/capa release v10.0.0 |
   | `floss-v3.2.0-linux.zip` | 44,286,277 | `c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c` | github.com/mandiant/flare-floss release v3.2.0 |
   | `lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl` | 3,674,893 | `41ff868f5328fc8e5237a9e1f4718590e0ee9180c1422b3e4948b7116ba4517c` | PyPI `lief` 1.0.0 |
   | `yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` | 2,332,343 | `e5eae935b05a9f8dc71df55a79c38f52abd93f8840310fe4e0d75fbd78284f24` | PyPI `yara-python` 4.5.4 |

   **Changed while building (Yazeed, "Yes, download both", 2026-12-17):** the 4.0.0 AppImage holds only the GUI
   (no `diec`), so the console tool comes from the 3.21 portable build, and the AppImage now supplies only the
   libraries that build needs (`LD_LIBRARY_PATH=/opt/die/lib`). Six inputs instead of five; eight with Ghidra and
   the JDK.
2. **One image**, renamed from `localhost/rea-ghidra:12.1.4` to `localhost/rea-sandbox`, holding Ghidra and the
   triage tools. Triage calls start the image with a small Python worker and never start Java.
3. **Real-tool tests on ym-dell only**, failing on any skip (as Phase 9). GitHub CI (including windows-latest) runs
   one fake-backed fixture test per capability.
4. **No YARA rules shipped.** `yara_scan` is off until the operator sets `REA_YARA_RULES` to a folder; rules are
   compiled inside the sandbox from a read-only, no-exec mount. Limits: 5,000 rule files, 50 MB.
5. **capa and FLOSS get one wiped, exec-capable scratch tmpfs, in the triage container only.** They are PyInstaller
   one-file programs that unpack themselves and load what they unpacked, so a `noexec` scratch folder breaks them.
   `/tmp` stays `noexec`; the target and the rules are mounted read-only and `noexec`; the Ghidra containers do not
   change. Rejected alternative: pip-installing capa and FLOSS, which would add about 20 unapproved packages.

## Design in one paragraph
A new `adapters/triage.py` backend serves the six file capabilities. For each call the server checks the path
against `REA_ALLOWED_ROOTS` (metadata only) and starts one throwaway container with the same locks as Phase 9
(rootless, `--network=none`, `--read-only`, `--cap-drop=ALL`, no-new-privileges, uid 65534, memory/CPU/pids
limits, `--pull=never`), the target mounted read-only and `noexec`, and a stdlib-only `triage_worker` that runs the
tool and answers one JSON line on stdout. Results are untrusted: validated, capped and paged on the server, and kept
in a small in-memory cache keyed by path, size, mtime and arguments, so paging does not re-run capa or FLOSS.
`signature_match` needs an open database, so it is a new request to the Phase 9 Ghidra worker: functions that
Ghidra's FunctionID analyzer named during auto-analysis.

## Tasks (test-first; each ends with a commit)
1. **Image.** Pin the five inputs (name, size, SHA-256, image label) next to Ghidra and the JDK; the Containerfile
   rechecks all eight, unpacks the tools, installs the two wheels with `--no-index`, and smoke-tests each tool at
   build time. Doctor and the backends refuse an image whose labels differ.
2. **Triage runner.** `podman run` argv with every lock, tested flag by flag; one-shot spawn, one request, stop.
3. **Capabilities, one at a time** (fake-tool test, then a real-tool contract test on ym-dell): `file_identify`,
   `pe_elf_info`, `entropy_map`, `capa_scan`, `floss_strings`, `yara_scan`, `signature_match`.
4. **Enforcement tests.** G6 audit hook for all 7; a write into the rules folder from inside the sandbox fails;
   no network; nothing downloaded at run time; `yara_scan` off without `REA_YARA_RULES`.
5. **Playbook** `first-five-minutes`.
6. **Docs.** README capability table and a Triage section, CHANGELOG, CLAUDE.md State, OWED rows.
7. **Proof packet** (Layer A) and code review, then stop.

## You check (Layer C)
Run `file_identify` on a UPX-packed benchmark binary and confirm it says UPX.
