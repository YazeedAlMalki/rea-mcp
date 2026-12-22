"""The JSON Schemas a client sees: a small one per tool up front, and the full one per capability on demand.

Both are read from the strict request models, which still check every call. The published schema of a tool names its
capabilities and their arguments; types and limits are left to ``args_schema``, which ``rea_capabilities`` returns for one
capability and a refused call brings along.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from functools import cache
from typing import Final, Literal, get_args

from pydantic import BaseModel

from rea_mcp.core.models import BackendKind, Capability, MutateArgs, PrivilegedArgs, ReadArgs, ResponseControl

FacadeTool = Literal["rea_query", "rea_mutate", "rea_privileged"]

# In most capabilities of a tool, so the summary says so once instead of repeating them.
_COMMON_ARGUMENTS: Final = frozenset({"capability", "cursor", "limit", "episode"})


def _capabilities_of(model: type[BaseModel]) -> tuple[Capability, ...]:
    return tuple(Capability(name) for name in get_args(model.model_fields["capability"].annotation))


def _models(tool: FacadeTool) -> tuple[type[BaseModel], ...]:
    union: object = {"rea_query": ReadArgs, "rea_mutate": MutateArgs, "rea_privileged": PrivilegedArgs}[tool]
    return get_args(get_args(union)[0])


def _index() -> Iterator[tuple[Capability, tuple[FacadeTool, type[BaseModel]]]]:
    tools: tuple[FacadeTool, ...] = get_args(FacadeTool)
    for tool in tools:
        for model in _models(tool):
            for capability in _capabilities_of(model):
                yield capability, (tool, model)


_BY_CAPABILITY: Final[Mapping[Capability, tuple[FacadeTool, type[BaseModel]]]] = dict(_index())


def tool_for(capability: Capability) -> FacadeTool:
    """The tool that takes this capability."""
    return _BY_CAPABILITY[capability][0]


def _compact(node: object) -> object:
    """A schema without the generated titles, the discriminator hints and the line breaks of descriptions."""
    if isinstance(node, list):
        return [_compact(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, object] = {}
    for key, value in node.items():
        if key in ("properties", "$defs") and isinstance(value, dict):
            out[key] = {name: _compact(schema) for name, schema in value.items()}  # names, not schema keywords
        elif key in ("default", "enum", "const"):
            out[key] = value
        elif key == "description" and isinstance(value, str):
            out[key] = " ".join(value.split())
        elif key not in ("title", "discriminator"):
            out[key] = _compact(value)
    return out


def _model_schema(model: type[BaseModel]) -> dict[str, object]:
    schema = _compact(model.model_json_schema(mode="validation"))
    assert isinstance(schema, dict)
    return schema


@cache
def _args_schema(capability: Capability) -> Mapping[str, object]:
    schema = _model_schema(_BY_CAPABILITY[capability][1])
    properties = schema["properties"]
    assert isinstance(properties, dict)
    return {**schema, "properties": {**properties, "capability": {"const": capability.value}}}


def args_schema(capability: Capability) -> dict[str, object]:
    """The JSON Schema of ``args`` for one capability."""
    return dict(_args_schema(capability))


def _summary(tool: FacadeTool) -> str:
    """``get_bytes(address, size)`` for every capability; those with the same arguments share one entry."""
    by_arguments: dict[str, list[str]] = {}
    for model in _models(tool):
        names = [
            name if field.is_required() else f"{name}?"
            for name, field in model.model_fields.items()
            if name not in _COMMON_ARGUMENTS
        ]
        by_arguments.setdefault(", ".join(names), []).extend(c.value for c in _capabilities_of(model))
    return "; ".join(f"{'/'.join(capabilities)}({names})" for names, capabilities in by_arguments.items())


@cache
def _tool_schema(tool: FacadeTool) -> Mapping[str, object]:
    capabilities = [c.value for model in _models(tool) for c in _capabilities_of(model)]
    control = _model_schema(ResponseControl)
    control.pop("description", None)
    return {
        "type": "object",
        "properties": {
            "args": {
                "type": "object",
                "description": (
                    "The capability and its own arguments (? = optional; listings and scans also take limit and cursor, "
                    f"ledger_* takes episode): {_summary(tool)}"
                ),
                "properties": {"capability": {"enum": capabilities}},
                "required": ["capability"],
            },
            "database": {"type": "string"},
            "backend": {"enum": [kind.value for kind in BackendKind]},
            "control": control,
        },
        "required": ["args"],
        "additionalProperties": False,
    }


def tool_schema(tool: FacadeTool) -> dict[str, object]:
    """The input schema published for a tool: the names of capabilities and arguments; types and limits only for ``control``."""
    return dict(_tool_schema(tool))


def output_schema(tool: str) -> dict[str, object]:
    """The output schema published for a tool: the parts every result has, not the whole response model."""
    if tool == "rea_capabilities":
        return {"type": "object", "properties": {"entries": {"type": "array"}}}  # absent in an error
    return {
        "type": "object",
        "properties": {
            "status": {"enum": ["ok", "not_modified", "error"]},
            "meta": {"type": "object"},
        },
        "required": ["status"],
    }


def capabilities_schema() -> dict[str, object]:
    """The input schema of ``rea_capabilities``."""
    return {
        "type": "object",
        "properties": {"capability": {"type": "string", "description": "Return this one's argument schema."}},
        "additionalProperties": False,
    }
