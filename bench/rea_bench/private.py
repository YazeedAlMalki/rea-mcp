"""The private store: answer keys, sources, the canary and run records, kept outside the repo."""

from __future__ import annotations

import os
import re
from pathlib import Path
from secrets import token_hex

from pydantic import ValidationError

from rea_bench.models import AnswerKey

_REPO = Path(__file__).resolve().parent.parent.parent
_DEFAULT_RUN_ROOT = r"C:\rea-bench-runs"
_FOLDERS = ("keys", "sources", "auth", "runs")
_CANARY = re.compile(r"^[0-9a-f]{64}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class StoreError(RuntimeError):
    """The private store is in the wrong place, incomplete or holds a bad file."""


def _comparable(path: Path) -> Path:
    """The resolved path, lower-cased on Windows, so containment checks ignore case there."""
    return Path(os.path.normcase(path.resolve()))


def _inside(child: Path, parent: Path) -> bool:
    a, b = _comparable(child), _comparable(parent)
    return a == b or b in a.parents


def default_run_root() -> Path:
    """The folder runs happen in: REA_BENCH_RUNS, or the built-in default."""
    return Path(os.environ.get("REA_BENCH_RUNS") or _DEFAULT_RUN_ROOT)


def _check_name(kind: str, value: str) -> None:
    if not _NAME.fullmatch(value) or value.endswith("."):
        raise StoreError(f"{kind} {value!r} is not a plain name")


def check_run_id(run_id: str) -> None:
    """Refuse a run id that is not a plain name (it becomes a folder name in the store and in results)."""
    _check_name("run id", run_id)


class PrivateStore:
    """The folder named by REA_BENCH_PRIVATE. It must not overlap the repo or the run root."""

    def __init__(self, root: Path, *, repo: Path | None = None, run_root: Path | None = None) -> None:
        repo = _REPO if repo is None else repo
        if run_root is None:
            run_root = default_run_root()
        for name, other in (("the repo", repo), ("the run root", run_root)):
            if _inside(root, other) or _inside(other, root):
                raise StoreError(f"the private store must not overlap {name}")
        self.root = root

    @classmethod
    def from_env(cls, *, repo: Path | None = None, run_root: Path | None = None) -> PrivateStore | None:
        """The store named by REA_BENCH_PRIVATE, or None when it is unset."""
        value = os.environ.get("REA_BENCH_PRIVATE")
        if not value:
            return None
        return cls(Path(value), repo=repo, run_root=run_root)

    def init(self) -> None:
        """Create the folders and a random canary. An existing canary is never replaced."""
        for folder in _FOLDERS:
            (self.root / folder).mkdir(parents=True, exist_ok=True)
        try:
            with (self.root / "canary.txt").open("x", encoding="utf-8") as handle:
                handle.write(token_hex(32) + "\n")
        except FileExistsError:
            pass

    def canary(self) -> str:
        """The random token that must never appear in public files or an agent's transcript."""
        try:
            value = (self.root / "canary.txt").read_text(encoding="utf-8").strip()
        except OSError as error:
            raise StoreError("canary.txt cannot be read; run init-private") from error
        if not _CANARY.fullmatch(value):
            raise StoreError("canary.txt does not hold a 64-character hex token")
        return value

    def key(self, task_id: str) -> AnswerKey:
        """The answer key for one task. Errors name the task, never an answer."""
        _check_name("task id", task_id)
        path = self.root / "keys" / f"{task_id}.json"
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise StoreError(f"task {task_id}: key file is missing or cannot be read") from None
        try:
            return AnswerKey.model_validate_json(text)
        except ValidationError as error:
            # Only the top-level name: deeper parts of a location are keys from the file and may be answers.
            places = sorted({str(detail["loc"][0]) if detail["loc"] else "(file)" for detail in error.errors()})
            raise StoreError(f"task {task_id}: key file is not a valid answer key (at {', '.join(places)})") from None

    def _all_keys(self) -> list[AnswerKey]:
        folder = self.root / "keys"
        if not folder.is_dir():
            return []
        return [self.key(path.stem) for path in sorted(folder.glob("*.json"))]

    def secrets(self) -> list[str]:
        """The canary and every exact accepted value, sorted. Searched for in every public place."""
        found = {self.canary()}
        for key in self._all_keys():
            for rule in key.fields.values():
                if rule.match == "exact":
                    found.update(rule.accept)
        return sorted(found)

    def vocabulary(self) -> list[str]:
        """Every token accepted value, sorted. Searched for only in task binaries, as whole words."""
        found: set[str] = set()
        for key in self._all_keys():
            for rule in key.fields.values():
                if rule.match == "token":
                    found.update(rule.accept)
        return sorted(found)

    def run_dir(self, run_id: str, task_id: str, n: int) -> Path:
        """Create and return the folder that keeps the records of one run of one task."""
        _check_name("run id", run_id)
        _check_name("task id", task_id)
        if n < 0:
            raise StoreError("a run number must not be negative")
        path = self.root / "runs" / run_id / task_id / str(n)
        path.mkdir(parents=True, exist_ok=True)
        return path
