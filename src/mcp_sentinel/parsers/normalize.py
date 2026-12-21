"""Pure coercion helpers: raw dicts -> frozen model instances.

Missing optional fields are allowed, but malformed containers must not be
silently coerced into a clean scan.
"""
from __future__ import annotations

from ..engine import InputError
from ..models import ServerSpec, ToolSpec


def tools_from_dict(doc: dict) -> list[ToolSpec]:
    tools = doc.get("tools", [])
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        raise InputError("'tools' must be an array of objects")
    return [tool_from_dict(t) for t in tools]


def tool_from_dict(d: dict) -> ToolSpec:
    """Coerce a raw tool dict into a :class:`ToolSpec`.

    ``name`` is the only meaningful field; ``description`` and ``parameters`` are
    optional. The original dict is preserved verbatim in ``raw`` for evidence.
    """
    return ToolSpec(
        name=str(d.get("name", "")),
        description=str(d.get("description", "")),
        parameters=d.get("parameters", {}) or {},
        raw=d,
    )


def server_from_settings_entry(name: str, entry: dict, source_path: str) -> ServerSpec:
    """Coerce one ``mcpServers`` entry into a :class:`ServerSpec`.

    Missing keys are tolerated: ``args``/``env`` default empty, ``tools`` is only
    parsed when present. ``declared_purpose`` comes from the entry ``description``.
    """
    if not isinstance(entry, dict):
        raise InputError(f"server '{name}' must be an object")
    if not isinstance(entry.get("args", []), list):
        raise InputError(f"server '{name}' args must be an array")
    if not isinstance(entry.get("env", {}), dict):
        raise InputError(f"server '{name}' env must be an object")
    return ServerSpec(
        name=name,
        command=entry.get("command"),
        args=list(entry.get("args", [])),
        env=dict(entry.get("env", {})),
        url=entry.get("url"),
        declared_purpose=str(entry.get("description", "")),
        tools=tools_from_dict(entry),
        source_path=source_path,
        raw=entry,
    )
