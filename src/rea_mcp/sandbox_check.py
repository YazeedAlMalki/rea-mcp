"""Live check of the rootless Podman sandbox behind ``script_eval``.

Runs one fixed probe script through the real :class:`PodmanScriptRunner` (so it exercises the exact
flags production uses: ``--network=none --read-only --cap-drop=ALL --user=65534``) and compares what
the script observes with what the sandbox promises. Nothing here is model-controlled.

Every fact is read from inside the container, so on Windows it is checked inside the podman machine VM:

* rootless: ``/proc/self/uid_map`` must not map container root to host root (a rootful engine maps ``0 0``);
* no network: an outbound connect fails and only ``lo`` exists;
* read-only: the mount table (``/proc/self/mountinfo``) must say ``ro`` for ``/`` and for ``/input``. A failed
  write is not proof, because uid 65534 cannot write a folder it does not own even on a read-write mount.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from pydantic import ValidationError

from rea_mcp.core.models import StrictModel
from rea_mcp.core.router import BackendError, IsolatedScriptRunner, SandboxUnavailableError

PROBE_TIMEOUT_S: Final = 40.0

PROBE_SCRIPT: Final = """\
import json, os, socket
facts = {"uid": os.getuid()}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=2).close()
    facts["network"] = "reachable"
except OSError:
    facts["network"] = "blocked"
try:
    facts["interfaces"] = sorted(os.listdir("/sys/class/net"))
except OSError:
    facts["interfaces"] = []
options = {}
with open("/proc/self/mountinfo") as handle:
    for line in handle:
        fields = line.split()
        options[fields[4]] = set(fields[5].split(","))
for key, point in (("rootfs", "/"), ("input_dir", "/input")):
    facts[key] = "read-only" if "ro" in options.get(point, set()) else "writable"
with open("/proc/self/uid_map") as handle:
    ranges = [line.split() for line in handle if line.strip()]
facts["user_namespace"] = "rootful" if any(r[0] == "0" and r[1] == "0" for r in ranges) else "rootless"
print(json.dumps(facts))
"""


class SandboxFacts(StrictModel):
    uid: int
    network: Literal["blocked", "reachable"]
    rootfs: Literal["read-only", "writable"]
    input_dir: Literal["read-only", "writable"]
    interfaces: tuple[str, ...]
    user_namespace: Literal["rootless", "rootful"]


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool
    detail: str


def evaluate(facts: SandboxFacts) -> tuple[Check, ...]:
    return (
        Check("rootless engine", facts.user_namespace == "rootless",
              "container root is not host root" if facts.user_namespace == "rootless" else "container root maps to host root (rootful)"),
        Check("unprivileged user", facts.uid == 65534, f"uid {facts.uid} (expected 65534)"),
        Check("no network", facts.network == "blocked" and set(facts.interfaces) <= {"lo"},
              f"outbound {facts.network}; interfaces {list(facts.interfaces) or 'none visible'}"),
        Check("read-only root filesystem", facts.rootfs == "read-only", f"mounted {facts.rootfs}"),
        Check("read-only input mount", facts.input_dir == "read-only", f"/input mounted {facts.input_dir}"),
    )


async def verify_sandbox(runner: IsolatedScriptRunner) -> tuple[Check, ...]:
    """Run the probe. A failure to run it is reported as one failed check, never raised."""
    try:
        result = await runner.run(PROBE_SCRIPT, [], PROBE_TIMEOUT_S)
    except SandboxUnavailableError as exc:
        return (Check("sandbox starts", False, str(exc)),)
    except BackendError as exc:
        return (Check("sandbox starts", False, str(exc)),)
    by_label = {item.label: item.text for item in result.items}
    if by_label.get("exit_code", "").strip() != "0":
        stderr = by_label.get("stderr", "").strip().splitlines()
        return (Check("sandbox starts", False, f"probe exited {by_label.get('exit_code', '?')}: {stderr[-1][:160] if stderr else 'no output'}"),)
    try:
        facts = SandboxFacts.model_validate_json(by_label.get("stdout", ""))
    except ValidationError:
        return (Check("sandbox starts", False, "probe printed unexpected output"),)
    return (Check("sandbox starts", True, "probe ran"), *evaluate(facts))
