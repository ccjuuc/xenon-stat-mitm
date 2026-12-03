"""Shared JSONC reader and independent, versioned configuration documents."""

from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any

CONFIG_FILENAME = "config.json"
SECTION_DEFAULTS: dict[str, Any] = {
    "host_map": {},
    "env_map": {},
    "browser_args": {"args": []},
    "decode_rules": {"rules": []},
    "response_rules": {"rules": []},
}


def is_unified_path(path: Path | str) -> bool:
    name = Path(path).name.casefold()
    return name == CONFIG_FILENAME or name.endswith("_" + CONFIG_FILENAME)


def read_json(path: Path | str) -> Any:
    # Lazy imports let response_rewrite use this reader without an import cycle.
    from response_rewrite import _jsonc, _reject_constant, _unique_object

    return json.loads(
        _jsonc(Path(path).read_text(encoding="utf-8-sig")),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )


def validate_root(document: Any) -> dict:
    if not isinstance(document, dict):
        raise ValueError("unified config must be an object")
    unknown = set(document) - {"version", *SECTION_DEFAULTS}
    if unknown:
        raise ValueError(f"unknown config fields: {', '.join(sorted(unknown))}")
    version = document.get("version", 1)
    if type(version) is not int or version != 1:
        raise ValueError("config version must be the integer 1")
    return document


def read_section(path: Path | str, section: str) -> Any:
    """Read one section from a unified configuration; split files are unsupported."""
    if section not in SECTION_DEFAULTS:
        raise ValueError(f"unknown config section: {section}")
    if not is_unified_path(path):
        raise ValueError("configuration filename must be config.json or <EXE>[_<INDEX>]_config.json")
    document = read_json(path)
    validate_root(document)
    return document.get(section, copy.deepcopy(SECTION_DEFAULTS[section]))


def validate_decode_rules(document: Any) -> list[dict]:
    """Validate decode rule and pipeline shapes without changing their contents."""
    if isinstance(document, list):
        rules = document
    elif isinstance(document, dict):
        rules = document.get("rules", [])
    else:
        raise ValueError("decode_rules must be a rules array or an object containing rules")
    if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
        raise ValueError("decode_rules.rules must be an array of objects")
    for rule_index, rule in enumerate(rules):
        if "pipeline" not in rule:
            continue
        location = f"decode_rules.rules[{rule_index}].pipeline"
        pipeline = rule["pipeline"]
        if not isinstance(pipeline, list):
            raise ValueError(f"{location} must be an array")
        for step_index, step in enumerate(pipeline):
            step_location = f"{location}[{step_index}]"
            if isinstance(step, str):
                continue
            if not isinstance(step, dict):
                raise ValueError(f"{step_location} must be a string or an object")
            if "op" in step:
                if not isinstance(step["op"], str) or not step["op"].strip():
                    raise ValueError(f"{step_location}.op must be a non-empty string")
                continue
            if len(step) != 1:
                raise ValueError(f"{step_location} must contain 'op' or one operation key")
            op, params = next(iter(step.items()))
            if not isinstance(op, str) or not op.strip():
                raise ValueError(f"{step_location} operation must be a non-empty string")
            if params is not True and params is not None and not isinstance(params, dict):
                raise ValueError(f"{step_location}[{op!r}] must be an object, true, or null")
    return rules


def validate_document(document: Any) -> dict:
    """Validate every section before launch or creation; never fill other profiles."""
    from host_mapping import parse_host_map
    from response_rewrite import validate_rules_document

    validate_root(document)
    parse_host_map(document.get("host_map", {}))
    env_map = document.get("env_map", {})
    if not isinstance(env_map, dict):
        raise ValueError("env_map must be an object mapping keys to scalar values")
    for key, value in env_map.items():
        if not isinstance(key, str) or not key.strip() or "=" in key or "\x00" in key:
            raise ValueError("env_map keys must be non-empty names without '=' or NUL")
        if isinstance(value, (dict, list)) or "\x00" in str(value):
            raise ValueError(f"env_map[{key!r}] must be a scalar value without NUL")
    browser_args = document.get("browser_args", {})
    if not isinstance(browser_args, dict) or set(browser_args) - {"args"}:
        raise ValueError("browser_args must be an object containing only args")
    args = browser_args.get("args", [])
    if not isinstance(args, list) or any(not isinstance(arg, str) or "\x00" in arg for arg in args):
        raise ValueError("browser_args.args must be an array of strings without NUL")
    validate_decode_rules(document.get("decode_rules", {}))
    validate_rules_document(document.get("response_rules", {"rules": []}))
    return document


def create_document(path: Path, document: Any) -> bool:
    """Atomically publish a fully validated file, never replacing an existing one."""
    validate_document(document)
    content = json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # link is atomic and fails if the destination exists on Windows/POSIX.
            os.link(temporary, path)
        except FileExistsError:
            return False
        return True
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
