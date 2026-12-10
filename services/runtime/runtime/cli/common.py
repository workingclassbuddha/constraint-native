"""Helpers shared by command groups."""

from __future__ import annotations






def _parse_args(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise SystemExit(f"plugin --arg must be key=value: {value}")
        key, item = value.split("=", 1)
        parsed[key] = item
    return parsed

