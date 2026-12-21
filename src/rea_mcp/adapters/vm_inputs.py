"""Pinned inputs for the debugger guest (Phase 12): the VM is built only from files whose size and SHA-256 match.

Nothing here downloads anything. The pins record what was fetched and checked by hand on 2026-12-20/21
(``docs/proof/phase-12/SPIKE.md``, "Point 7"), and :func:`verify_guest_input` re-checks a file before it
goes into the VM or onto the tools disc. ``docs/vm-setup.md`` says how each pin was taken and how to renew it.

Frida's wheels: every wheel's SHA-256 was also compared with the digest PyPI publishes for that file name
(``source`` is that JSON page), and the set was installed once in the offline guest with
``pip install --no-index --require-hashes``. Do not edit the wheel set by hand: ``frida-tools`` pins
``websockets<14``, and a newest-of-each set stops pip with ``ResolutionImpossible``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

InputKind = Literal["iso", "installer", "wheel", "tool"]

_CHUNK: Final = 1024 * 1024
_PYPI: Final = "https://pypi.org/pypi/{name}/{version}/json"


class GuestInputError(ValueError):
    """A guest input is missing, the wrong size, or does not match its pinned SHA-256."""


@dataclass(frozen=True, slots=True)
class GuestInput:
    """One pinned file. ``name`` is the file name, ``source`` the vendor page its size and hash came from."""

    name: str
    version: str
    size: int
    sha256: str
    kind: InputKind
    source: str


def _wheel(name: str, distribution: str, version: str, size: int, sha256: str) -> GuestInput:
    return GuestInput(name, version, size, sha256, "wheel", _PYPI.format(name=distribution, version=version))


PINNED_GUEST_INPUTS: Final[tuple[GuestInput, ...]] = (
    GuestInput(
        "26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso",
        "26300.9457",
        8_225_329_152,
        "bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38",
        "iso",
        "https://www.microsoft.com/en-us/evalcenter/",
    ),
    GuestInput(
        "python-3.12.10-amd64.exe",
        "3.12.10",
        26_964_224,
        "67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb",
        "installer",
        "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe",
    ),
    GuestInput(
        "windbg.msixbundle",
        "1.2612.1001.0",
        1_231_437_083,
        "79e3f24d34d2858a06da383e99c8ef79b13d1c869fbbfd5812821bd7962cf63b",
        "tool",
        "https://windbg.download.prss.microsoft.com/dbazure/prod/1-2612-1001-0/windbg.msixbundle",
    ),
    _wheel(
        "colorama-0.4.6-py2.py3-none-any.whl", "colorama", "0.4.6", 25_335,
        "4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6",
    ),
    _wheel(
        "frida-17.32.1-cp37-abi3-win_amd64.whl", "frida", "17.32.1", 61_749_097,
        "93ad6ddb85f93373fdd3fc93981c3e8f373e97e4d617968fa1682ab267e9f912",
    ),
    _wheel(
        "frida_tools-14.13.2-py3-none-any.whl", "frida-tools", "14.13.2", 4_658_315,
        "98c43665a08702c2d100bd942ab0356602481f99767fe9fa398aa423f5814db6",
    ),
    _wheel(
        "prompt_toolkit-3.0.53-py3-none-any.whl", "prompt-toolkit", "3.0.53", 392_288,
        "01c0891d7f9237d5e339f7d3e42cdae80b7534abb1c7c0e3352efba6231492f2",
    ),
    _wheel(
        "pygments-2.21.0-py3-none-any.whl", "pygments", "2.21.0", 1_250_147,
        "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",
    ),
    _wheel(
        "typing_extensions-4.16.0-py3-none-any.whl", "typing-extensions", "4.16.0", 45_571,
        "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
    ),
    _wheel(
        "wcwidth-0.9.6-cp310-abi3-win_amd64.whl", "wcwidth", "0.9.6", 620_547,
        "b5ed974aa361ba250d70d00aa03d6d5ba3badfb3c966c9243cc10c3ef7e0621d",
    ),
    _wheel(
        "websockets-13.1-cp312-cp312-win_amd64.whl", "websockets", "13.1", 159_145,
        "38377f8b0cdeee97c552d20cf1865695fcd56aba155ad1b4ca8779a5b6ef4ac3",
    ),
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def verify_guest_input(path: Path, expected: GuestInput) -> None:
    """Raise :class:`GuestInputError` unless ``path`` is a file of exactly the pinned size and SHA-256."""
    if not path.is_file():
        raise GuestInputError(f"{expected.name}: {path} is not a file")
    size = path.stat().st_size
    if size != expected.size:
        raise GuestInputError(f"{expected.name}: size is {size}, expected {expected.size}")
    actual = _sha256(path)
    if actual != expected.sha256:
        raise GuestInputError(f"{expected.name}: SHA-256 is {actual}, expected {expected.sha256}")


def requirements_text() -> str:
    """The hash-pinned ``requirements.txt`` for every pinned wheel, for the tools disc.

    One line per wheel, ``<distribution>==<version> --hash=sha256:<hex>``, sorted by distribution name, ASCII,
    ending in a newline.
    """
    named = sorted(
        (pin.name.split("-")[0].replace("_", "-").lower(), pin) for pin in PINNED_GUEST_INPUTS if pin.kind == "wheel"
    )
    return "".join(f"{name}=={pin.version} --hash=sha256:{pin.sha256}\n" for name, pin in named)
