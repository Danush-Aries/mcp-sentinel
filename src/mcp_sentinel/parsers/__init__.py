"""Input parsing: turn any supported artifact into a normalized ScanTarget."""
from __future__ import annotations

import json
import sys

from ..engine import InputError
from ..models import ScanTarget
from . import manifest_loader, settings_loader, stdio_probe

__all__ = ["load_target"]


def load_target(path: str, kind: str = "auto") -> ScanTarget:
    """Load ``path`` into a ScanTarget.

    kind: "settings" | "manifest" | "stdio" forces a loader. "auto" sniffs the
    JSON shape — a top-level ``mcpServers`` object => settings; a document with
    ``name`` + ``tools`` => manifest.
    """
    if kind == "stdio":
        return stdio_probe.load(path)
    if kind not in {"auto", "manifest", "settings"}:
        raise InputError(f"unknown input kind: {kind}")

    try:
        if path == "-":
            doc = json.load(sys.stdin)
        else:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
    except FileNotFoundError as exc:
        raise InputError(f"file not found: {path}") from exc
    except OSError as exc:
        raise InputError(f"could not read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc

    if kind == "settings" or (
        kind == "auto" and isinstance(doc, dict) and isinstance(doc.get("mcpServers"), dict)
    ):
        return settings_loader.parse(doc, path)
    if kind == "manifest" or (isinstance(doc, dict) and "tools" in doc and "name" in doc):
        return manifest_loader.parse(doc, path)
    raise InputError(
        f"could not autodetect MCP input shape for {path} "
        "(expected 'mcpServers' or a manifest with 'name' + 'tools')"
    )
