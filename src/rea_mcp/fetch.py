"""Downloads one pinned file for ``rea-mcp-setup``: from its publisher, over HTTPS only, and never trusted before its size and
SHA-256 match the pin in ``ghidra_image``.

The bytes go to ``<name>.part``, which gets its real name only after the check. So a download that breaks, a laptop that sleeps
or a proxy that answers with its own page never leaves a file under the finished name, and running setup again fetches
exactly the files that are missing.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import IO, Final, Literal, Protocol
from urllib.parse import urlsplit

from rea_mcp.core.fsafe import open_nofollow, path_is_link
from rea_mcp.ghidra_image import PinnedInput, verify_inputs

_CHUNK: Final = 1 << 20
_TIMEOUT_S: Final = 60.0  # without a single byte, not for the whole file
RETRY_PAUSES_S: Final = (3.0, 15.0)


class FetchError(Exception):
    """The file is not there; the message says why and what to do."""


class Answer(Protocol):
    def read(self, amount: int, /) -> bytes: ...


Opener = Callable[[str], AbstractContextManager[Answer]]


class _HttpsRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
        headers: http.client.HTTPMessage, newurl: str,
    ) -> urllib.request.Request | None:
        _require_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _require_https(url: str) -> None:
    if urlsplit(url).scheme != "https":
        raise FetchError(f"refusing an address that is not https: {url[:200]}")


def https_opener(context: ssl.SSLContext | None = None) -> Opener:
    """The real one. The computer's proxy settings and certificates apply; nothing but HTTPS is ever opened."""
    director = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context() if context is None else context), _HttpsRedirects()
    )

    def open_url(url: str) -> AbstractContextManager[Answer]:
        _require_https(url)
        answer: AbstractContextManager[Answer] = director.open(
            urllib.request.Request(url, headers={"User-Agent": "rea-facade", "Accept-Encoding": "identity"}), timeout=_TIMEOUT_S
        )
        return answer

    return open_url


def _looks_like_a_page(start: bytes) -> bool:
    return start.lstrip()[:1] == b"<"


def _download(pin: PinnedInput, part: Path, opener: Opener) -> None:
    digest = hashlib.sha256()
    size = 0
    start = b""
    with opener(pin.url) as answer, os.fdopen(open_nofollow(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        while size <= pin.size and (chunk := answer.read(min(_CHUNK, pin.size - size + 1))):
            start = start or chunk[:512]
            size += len(chunk)
            digest.update(chunk)
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    if size == pin.size and digest.hexdigest() == pin.sha256:
        return
    if _looks_like_a_page(start):
        raise FetchError(
            f"{pin.name}: a web page came back instead of the file, probably from a proxy or a sign-in page of your network. "
            f"Open {pin.url} in a browser to see it, then run this again"
        )
    if size < pin.size:
        raise FetchError(f"{pin.name}: the download stopped after {size:,} of {pin.size:,} bytes; run this again")
    what = f"larger than the expected {pin.size:,} bytes" if size > pin.size else f"SHA-256 is {digest.hexdigest()}, expected {pin.sha256}"
    raise FetchError(f"{pin.name}: what {urlsplit(pin.url).hostname} sent is not the pinned file ({what}); it was thrown away")


def _may_pass(exc: Exception) -> bool:
    """A busy server or a dropped connection is worth another try; a missing file or a wrong certificate is not."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or exc.code >= 500
    return not isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError)


def fetch_input(pin: PinnedInput, folder: Path, opener: Opener) -> Literal["present", "downloaded"]:
    """Make sure ``folder`` holds the pinned file. A file that is there but wrong is named and left alone."""
    final = folder / pin.name
    if path_is_link(final):
        raise FetchError(f"{final} is a link, not a file: move it away, then run this again")
    if final.exists():
        problems = verify_inputs(folder, (pin,))
        if problems:
            raise FetchError(f"{problems[0]}. Setup does not delete it: move {final} away, then run this again")
        return "present"
    part = folder / f"{pin.name}.part"
    try:
        for pause in (*RETRY_PAUSES_S, None):
            part.unlink(missing_ok=True)  # left by a run that was killed, or by the try before
            try:
                _download(pin, part, opener)
                break
            except (OSError, http.client.HTTPException) as exc:
                if pause is None or not _may_pass(exc):
                    raise
                time.sleep(pause)
        os.replace(part, final)
    except (OSError, http.client.HTTPException) as exc:  # URLError and TimeoutError are OSErrors
        reason = f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else str(getattr(exc, "reason", "") or exc or type(exc).__name__)
        raise FetchError(f"{pin.name}: could not download it from {urlsplit(pin.url).hostname} ({reason[:200]}); run this again") from exc
    finally:
        part.unlink(missing_ok=True)
    return "downloaded"
