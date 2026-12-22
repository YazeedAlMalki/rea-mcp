"""The data shapes of the benchmark: task cards, answer keys, agent answers and token usage."""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

Tier = Literal["crackme", "crypto_id", "real_app", "packed", "dynamic"]
MatchKind = Literal["exact", "token", "int", "int_range"]
VerdictKind = Literal["solved", "false_claim", "gave_up", "no_answer", "contaminated"]
AuthMode = Literal["api-key", "subscription"]

_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Usage(_Frozen):
    """What one agent run consumed."""

    input_tokens: int
    output_tokens: int
    cache_creation_input_tokens: int
    cache_read_input_tokens: int
    cost_usd: float
    turns: int
    duration_ms: int


class TaskCard(_Frozen):
    """The public part of a task (bench/tasks/<id>/task.toml): what the agent is asked and given."""

    id: str
    tier: Tier
    question: str
    fields: dict[str, str]
    files: list[str]
    sha256: dict[str, str]
    deterministic_build: bool
    packer: Literal["upx", "custom"] | None = None

    @field_validator("id")
    @classmethod
    def _id_shape(cls, value: str) -> str:
        if not _ID.fullmatch(value):
            raise ValueError(f"id {value!r} must be lowercase words joined by single hyphens")
        return value

    @field_validator("fields")
    @classmethod
    def _has_fields(cls, value: dict[str, str]) -> dict[str, str]:
        if not value:
            raise ValueError("a card needs at least one answer field")
        return value

    @field_validator("files")
    @classmethod
    def _files_are_plain_relative(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("a card needs at least one file")
        for name in value:
            parts = re.split(r"[/\\]", name)
            if not name or any(not part.strip(". ") or part[-1] in ". " for part in parts):
                raise ValueError(f"file {name!r} must be a relative path with no empty, dot-only or dot/space-ending part")
            for path in (PurePosixPath(name), PureWindowsPath(name)):
                if path.is_absolute() or path.drive or path.root:
                    raise ValueError(f"file {name!r} must not have a drive or root")
        return value

    @model_validator(mode="after")
    def _hashes_match_files(self) -> TaskCard:
        if set(self.sha256) != set(self.files):
            raise ValueError("sha256 must have exactly one entry per file")
        for name, digest in self.sha256.items():
            if not _SHA256.fullmatch(digest):
                raise ValueError(f"sha256 for {name!r} must be 64 lowercase hex characters")
        return self


class FieldRule(_Frozen):
    """How one answer field is judged."""

    match: MatchKind
    accept: list[str] = []
    lo: int | None = None
    hi: int | None = None

    @model_validator(mode="after")
    def _complete(self) -> FieldRule:
        if self.match == "int_range":
            if self.lo is None or self.hi is None:
                raise ValueError("an int_range rule needs both lo and hi")
            if self.lo > self.hi:
                raise ValueError("an int_range rule needs lo <= hi")
            if self.accept:
                raise ValueError("an int_range rule must not have an accept list")
            return self
        if self.lo is not None or self.hi is not None:
            raise ValueError(f"a {self.match} rule must not have lo or hi")
        if not self.accept:
            raise ValueError(f"a {self.match} rule needs a non-empty accept list")
        if self.match == "int":
            for entry in self.accept:
                try:
                    int(entry, 0)
                except ValueError:
                    raise ValueError(f"int rule entry {entry!r} is not an integer") from None
        return self


class BehaviourCase(_Frozen):
    """One run of a built program that must print some text: how a rebuild is proved equivalent."""

    args: list[str] = []
    stdin: str = ""
    expect_stdout_contains: str
    file: str | None = None

    @field_validator("expect_stdout_contains")
    @classmethod
    def _expects_something(cls, value: str) -> str:
        if not value:
            raise ValueError("expect_stdout_contains must not be empty")
        return value


class AnswerKey(_Frozen):
    """The private key for one task. Never shipped to the agent."""

    task_id: str
    fields: dict[str, FieldRule]
    wrong_examples: list[dict[str, str]]
    behaviour: list[BehaviourCase] = []

    @field_validator("fields")
    @classmethod
    def _has_rules(cls, value: dict[str, FieldRule]) -> dict[str, FieldRule]:
        if not value:
            raise ValueError("a key needs at least one field rule")
        return value

    @field_validator("wrong_examples")
    @classmethod
    def _has_example(cls, value: list[dict[str, str]]) -> list[dict[str, str]]:
        if not value:
            raise ValueError("wrong_examples needs at least one entry")
        return value


class AgentAnswer(_Frozen):
    """The answer.json an agent writes."""

    status: Literal["solved", "gave_up"]
    fields: dict[str, str] = {}


class RunRecord(_Frozen):
    """The public record of one run of one task (goes in results/<run_id>/summary.json). Never holds an answer."""

    task_id: str
    tier: Tier
    n: int
    verdict: VerdictKind
    timed_out: bool
    usage: Usage | None
    model: str | None
    auth: AuthMode
