"""Starting a child so that nothing it starts can outlive the run.

Windows: the child is started suspended, put in a Job Object that kills every process in it when its last handle
closes, and only then resumed, so even its first grandchild starts inside the job. Elsewhere: the child leads a new
session, and its whole process group is killed.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import IO

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _CREATE_SUSPENDED = 0x00000004
    _KILL_ON_JOB_CLOSE = 0x00002000
    _EXTENDED_LIMIT_INFORMATION = 9
    _PROCESS_ACCESS = 0x0001 | 0x0100 | 0x0800  # terminate, set quota, suspend/resume
    _TASKKILL_NOT_FOUND = 128

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in ("Reads", "Writes", "Others", "ReadBytes", "WriteBytes", "OtherBytes")
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    def _failed(what: str) -> OSError:
        code = ctypes.get_last_error()
        return OSError(code, f"{what} failed ({ctypes.FormatError(code).strip()})")

    def _contain_and_resume(pid: int) -> int:
        """Put the suspended process in a new kill-on-close job, resume it, and return the job handle."""
        job: int | None = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise _failed("CreateJobObjectW")
        try:
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
            size = ctypes.sizeof(limits)
            if not _kernel32.SetInformationJobObject(job, _EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), size):
                raise _failed("SetInformationJobObject")
            handle: int | None = _kernel32.OpenProcess(_PROCESS_ACCESS, False, pid)
            if not handle:
                raise _failed("OpenProcess")
            try:
                if not _kernel32.AssignProcessToJobObject(job, handle):
                    raise _failed("AssignProcessToJobObject")
                status: int = _ntdll.NtResumeProcess(handle)
                if status != 0:
                    raise OSError(f"NtResumeProcess failed (status {status & 0xFFFFFFFF:#010x})")
            finally:
                _kernel32.CloseHandle(handle)
        except BaseException:
            _kernel32.CloseHandle(job)
            raise
        return job

    def _taskkill() -> Path:
        return Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"


class ProcessTree:
    """A running child with stdin and stdout pipes, and the means to kill everything it started."""

    def __init__(self, command: list[str], *, cwd: Path, env: dict[str, str], stderr: IO[bytes]) -> None:
        self._job: int | None = None
        if sys.platform == "win32":
            self.process = subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                creationflags=_CREATE_SUSPENDED,
            )
            try:
                self._job = _contain_and_resume(self.process.pid)
            except BaseException:
                self.process.kill()
                self.process.wait()
                raise
        else:
            self.process = subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                start_new_session=True,
            )

    def kill_on_timeout(self) -> str | None:
        """Kill the whole tree now. Returns a note for the run's stderr when the kill reported a problem."""
        note: str | None = None
        if sys.platform == "win32":
            try:
                result = subprocess.run(
                    [str(_taskkill()), "/T", "/F", "/PID", str(self.process.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if result.returncode not in (0, _TASKKILL_NOT_FOUND):
                    note = f"taskkill exited with code {result.returncode}"
            except OSError as error:
                note = f"taskkill could not be started ({error.strerror})"
        self.close()
        return note

    def close(self) -> None:
        """Kill whatever is left of the tree, the child included. Safe to call more than once."""
        if sys.platform == "win32":
            if self._job is not None:
                _kernel32.CloseHandle(self._job)
                self._job = None
        else:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if self.process.poll() is None:
            self.process.kill()


@dataclass(frozen=True)
class Captured:
    """What a bounded run produced: whether it timed out, its exit code (None on timeout), and its output."""

    timed_out: bool
    returncode: int | None
    stdout: bytes
    stderr: bytes


_DRAIN_GRACE_S = 5.0


def run_captured(
    command: list[str], *, cwd: Path, env: dict[str, str], stdin_text: str, timeout: float
) -> Captured:
    """Run a command to completion or kill its whole tree after timeout seconds; never waits without a bound."""
    with tempfile.TemporaryFile() as err:
        tree = ProcessTree(command, cwd=cwd, env=env, stderr=err)
        process = tree.process
        out: list[bytes] = []
        stdout = process.stdout
        stdin = process.stdin
        assert stdout is not None and stdin is not None

        def read() -> None:
            try:
                out.append(stdout.read())
            except (OSError, ValueError):
                pass

        def write() -> None:
            try:
                stdin.write(stdin_text.encode("utf-8"))
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stdin.close()
                except (OSError, ValueError):
                    pass

        threads = [threading.Thread(target=read, daemon=True), threading.Thread(target=write, daemon=True)]
        for thread in threads:
            thread.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            tree.kill_on_timeout()
        try:
            process.wait(timeout=_DRAIN_GRACE_S)
        except subprocess.TimeoutExpired:
            pass
        for thread in threads:
            thread.join(_DRAIN_GRACE_S)
        if any(thread.is_alive() for thread in threads):
            tree.close()
            for thread in threads:
                thread.join(_DRAIN_GRACE_S)
        tree.close()
        try:
            stdout.close()
        except (OSError, ValueError):
            pass
        err.seek(0)
        return Captured(timed_out, None if timed_out else process.returncode, b"".join(out), err.read())
