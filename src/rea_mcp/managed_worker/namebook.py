"""Names already used in this job, compared the way a case-insensitive, Unicode-normalising file system would."""

from __future__ import annotations

import unicodedata


def _fold(segment: str) -> str:
    return unicodedata.normalize("NFC", segment).casefold()


class NameBook:
    """``claim`` a path before sending it; a name that would clash on another file system comes back as a reason."""

    def __init__(self) -> None:
        self._files: set[str] = set()
        self._folders: set[str] = set()

    def claim(self, path: str) -> str | None:
        folded = [_fold(s) for s in path.split("/")]
        full = "/".join(folded)
        if full in self._files or full in self._folders:
            return "the name is already used (names are compared without case)"
        for i in range(1, len(folded)):
            if "/".join(folded[:i]) in self._files:
                return "a file already has the name of one of its folders"
        self._files.add(full)
        self._folders.update("/".join(folded[:i]) for i in range(1, len(folded)))
        return None
