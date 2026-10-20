"""
mitmproxy addon:
- host rewrite and connection IP routing via grouped host_map.json
- generic decode via decode_rules.json (match + extract + pipeline)
- response rewrite via response_rules.json (match + status/body/headers)
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import re
import sys
import threading
import urllib.parse
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from mitmproxy import contentviews, ctx, exceptions, http
from mitmproxy.net.http import url as http_url
from host_mapping import HostMapConfig, parse_host_map
from response_rewrite import ResponseRewriter

_LOG_ENV = "XL_STAT_DECODE_LOG"
_TRAFFIC_LOG_DIR_ENV = "XL_STAT_TRAFFIC_LOG_DIR"
_HOST_MAP_FILE_ENV = "XL_STAT_HOST_MAP_FILE"
_DECODE_RULES_FILE_ENV = "XL_STAT_DECODE_RULES_FILE"
_RESPONSE_RULES_FILE_ENV = "XL_STAT_RESPONSE_RULES_FILE"
_HOST_MAP_NAME = "host_map.json"
_DECODE_RULES_NAME = "decode_rules.json"
_RESPONSE_RULES_NAME = "response_rules.json"

_DEFAULT_LOG_DIR = (
    Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
    / "xl_stat_logs"
)
TRAFFIC_LOG_DIR = Path(
    os.environ.get(_TRAFFIC_LOG_DIR_ENV) or _DEFAULT_LOG_DIR
)
LOG = Path(os.environ.get(_LOG_ENV) or (TRAFFIC_LOG_DIR / "xl_stat_decoded.log"))
DEFAULT_MAX_INPUT_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
DEFAULT_LOG_ROTATE_BYTES = 50 * 1024 * 1024
DEFAULT_LOG_BACKUPS = 3
DEFAULT_TRAFFIC_BODY_BYTES = 1 * 1024 * 1024
META_PRETTY = "xl_stat_decoded"
META_RAW = "xl_stat_data_list_raw"
META_RULE = "xl_stat_decode_rule"
META_REQ_REPLACE = "xl_stat_replace_request"
META_RESP_PRETTY = "xl_stat_resp_decoded"
META_RESP_RAW = "xl_stat_resp_raw"
META_RESP_RULE = "xl_stat_resp_decode_rule"
META_RESP_REPLACE = "xl_stat_replace_response"
META_LOG_HOST = "xl_stat_log_host"
META_LOG_URL = "xl_stat_log_url"

_LOG_LOCK = threading.Lock()
_TEXT_CONTENT_TYPES = (
    "json",
    "xml",
    "javascript",
    "ecmascript",
    "urlencoded",
    "graphql",
    "+json",
    "+xml",
)
_BINARY_CONTENT_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/wasm",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-protobuf",
    "application/grpc",
)
_STATIC_FILE_EXTS = frozenset(
    {
        "7z",
        "aac",
        "apk",
        "avi",
        "avif",
        "bin",
        "bmp",
        "cjs",
        "css",
        "dll",
        "dmg",
        "eot",
        "exe",
        "flac",
        "gif",
        "gz",
        "ico",
        "iso",
        "jpeg",
        "jpg",
        "js",
        "less",
        "m4a",
        "m4v",
        "map",
        "mjs",
        "mkv",
        "mov",
        "mp3",
        "mp4",
        "ogg",
        "otf",
        "pdf",
        "png",
        "rar",
        "sass",
        "scss",
        "svg",
        "tar",
        "tgz",
        "tif",
        "tiff",
        "ttf",
        "wasm",
        "wav",
        "webm",
        "webp",
        "woff",
        "woff2",
        "zip",
    }
)
_STATIC_CONTENT_TYPES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/wasm",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-font",
    "application/font",
    "application/vnd.ms-fontobject",
)

_CONTENT_VIEW: _XlDecodedView | None = None

_DEFAULT_HOST_MAP: dict[str, str] = {
    "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn",
    "api-shoulei-ssl.xunlei.com": "test.api-shoulei-ssl.xunlei.com",
}

_DEFAULT_DECODE_RULES: list[dict[str, Any]] = [
    {
        "name": "xl-stat-data-list",
        "enabled": True,
        "match": {
            "host_exact": ["rcv-x.xunlei.com"],
            "method": ["POST"],
        },
        "extract": {
            "from": "form",
            "field": "data_list",
        },
        "on": "request",
        "pipeline": ["urldecode", "base64", "gzip", "json"],
        "output": {
            "log": True,
            "show_decoded": True,
        },
        "limits": {
            "max_input_bytes": DEFAULT_MAX_INPUT_BYTES,
            "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES,
            "log_rotate_bytes": DEFAULT_LOG_ROTATE_BYTES,
            "log_backups": DEFAULT_LOG_BACKUPS,
        },
    }
]

_HOST_MAP: HostMapConfig | None = None
_DECODE_RULES: list[dict[str, Any]] | None = None
_DECODE_RULES_MTIME: float | None = None
_DECODE_RULES_PATH: Path | None = None
_DECODE_RULES_FAILURE: tuple[Path, str] | None = None
_RESPONSE_REWRITER: ResponseRewriter | None = None


def _exe_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _config_dir_near_log() -> Path:
    """Keep config fallback beside the app, outside the default log directory."""
    return LOG.parent.parent if LOG.parent.name.casefold() == "xl_stat_logs" else LOG.parent


def get_response_rewriter() -> ResponseRewriter | None:
    """Keep the selected file pinned, including across reload errors/deletion."""
    global _RESPONSE_REWRITER
    pinned = (os.environ.get(_RESPONSE_RULES_FILE_ENV) or "").strip()
    path = Path(pinned) if pinned else _exe_dir() / _RESPONSE_RULES_NAME
    path = path.resolve()
    if _RESPONSE_REWRITER is not None and _RESPONSE_REWRITER.path == path:
        return _RESPONSE_REWRITER
    if not pinned and not path.is_file():
        return None
    try:
        rewriter = ResponseRewriter(path, warn=lambda message: ctx.log.warn(message))
    except (OSError, ValueError) as e:
        raise exceptions.OptionsError(f"cannot load selected response config ({path}): {e}") from e
    _RESPONSE_REWRITER = rewriter
    return rewriter


def _parse_host_map_obj(obj: object) -> HostMapConfig:
    return parse_host_map(obj)


def _strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments and trailing commas (JSONC-lite)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escape = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = min(i + 2, n)
            continue
        out.append(ch)
        i += 1
    stripped = "".join(out)
    # trailing commas before } or ]
    stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
    return stripped


def _loads_jsonc(text: str) -> Any:
    return json.loads(_strip_jsonc(text))


def _load_json_file(path: Path) -> Any | None:
    try:
        # utf-8-sig: tolerate BOM from some Windows editors
        return _loads_jsonc(path.read_text(encoding="utf-8-sig"))
    except Exception as e:  # noqa: BLE001
        ctx.log.warn(f"[config] failed to read {path}: {e}")
        return None


def get_host_map() -> HostMapConfig:
    global _HOST_MAP
    if _HOST_MAP is not None:
        return _HOST_MAP

    candidates: list[Path] = []
    env_file = (os.environ.get(_HOST_MAP_FILE_ENV) or "").strip()
    if env_file:
        path = Path(env_file)
        try:
            obj = _loads_jsonc(path.read_text(encoding="utf-8-sig"))
            _HOST_MAP = parse_host_map(obj)
        except Exception as e:  # noqa: BLE001
            raise exceptions.OptionsError(
                f"[host-map] cannot load selected config {path}: {e}"
            ) from e
        ctx.log.info(f"[host-map] loaded {path} ({len(_HOST_MAP)} entries)")
        return _HOST_MAP
    candidates.append(_exe_dir() / _HOST_MAP_NAME)
    candidates.append(_config_dir_near_log() / _HOST_MAP_NAME)

    seen: set[str] = set()
    for path in candidates:
        key = str(path.resolve()) if path.exists() else str(path)
        if key in seen:
            continue
        seen.add(key)
        if path.is_file():
            try:
                obj = _loads_jsonc(path.read_text(encoding="utf-8-sig"))
                _HOST_MAP = parse_host_map(obj)
            except Exception as e:  # noqa: BLE001
                raise exceptions.OptionsError(
                    f"[host-map] cannot load selected config {path}: {e}"
                ) from e
            ctx.log.info(f"[host-map] loaded {path} ({len(_HOST_MAP)} entries)")
            return _HOST_MAP

    _HOST_MAP = parse_host_map(_DEFAULT_HOST_MAP)
    ctx.log.info(f"[host-map] using built-in defaults ({len(_HOST_MAP)} entries)")
    return _HOST_MAP


def _normalize_rules(obj: Any) -> list[dict[str, Any]]:
    if isinstance(obj, list):
        rules = obj
    elif isinstance(obj, dict):
        rules = obj.get("rules", [])
    else:
        return []
    out: list[dict[str, Any]] = []
    for item in rules:
        if not isinstance(item, dict):
            continue
        # treat enabled:false / "false" / 0 as disabled
        enabled = item.get("enabled", True)
        if enabled is False or enabled == 0 or str(enabled).strip().lower() in (
            "false",
            "0",
            "no",
            "off",
        ):
            continue
        out.append(item)
    return out


def _decode_rules_candidates() -> list[Path]:
    candidates: list[Path] = []
    env_file = (os.environ.get(_DECODE_RULES_FILE_ENV) or "").strip()
    if env_file:
        return [Path(env_file)]
    candidates.append(_exe_dir() / _DECODE_RULES_NAME)
    candidates.append(_config_dir_near_log() / _DECODE_RULES_NAME)
    return candidates


def _get_selected_decode_rules(path: Path) -> list[dict[str, Any]]:
    """Keep the selected environment and its last valid rules during edits."""
    global _DECODE_RULES, _DECODE_RULES_MTIME, _DECODE_RULES_PATH, _DECODE_RULES_FAILURE
    has_previous = _DECODE_RULES is not None and _DECODE_RULES_PATH == path
    try:
        mtime = path.stat().st_mtime_ns
        if has_previous and mtime == _DECODE_RULES_MTIME and _DECODE_RULES_FAILURE is None:
            return _DECODE_RULES
        obj = _loads_jsonc(path.read_text(encoding="utf-8-sig"))
        if isinstance(obj, list):
            rules = obj
        elif isinstance(obj, dict):
            rules = obj.get("rules", [])
        else:
            raise ValueError("expected a rules array or an object containing rules")
        if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
            raise ValueError("rules must be an array of objects")
        rules = _normalize_rules(obj)
    except Exception as e:  # noqa: BLE001
        message = f"[decode] cannot load selected config {path}: {e}"
        if not has_previous:
            raise exceptions.OptionsError(message) from e
        failure = (path, str(e))
        if failure != _DECODE_RULES_FAILURE:
            ctx.log.warn(f"{message}; keeping last valid rules and watching the same file")
        _DECODE_RULES_FAILURE = failure
        return _DECODE_RULES
    _DECODE_RULES = rules
    _DECODE_RULES_PATH = path
    _DECODE_RULES_MTIME = mtime
    _DECODE_RULES_FAILURE = None
    ctx.log.info(f"[decode] loaded {path} ({len(rules)} enabled rule(s))")
    return rules


def get_decode_rules() -> list[dict[str, Any]]:
    global _DECODE_RULES, _DECODE_RULES_MTIME, _DECODE_RULES_PATH

    env_file = (os.environ.get(_DECODE_RULES_FILE_ENV) or "").strip()
    if env_file:
        return _get_selected_decode_rules(Path(env_file))

    # Reload when the config file changes (mtime).
    if _DECODE_RULES is not None and _DECODE_RULES_PATH is not None:
        try:
            mtime = _DECODE_RULES_PATH.stat().st_mtime
        except OSError:
            mtime = None
        if mtime is not None and mtime == _DECODE_RULES_MTIME:
            return _DECODE_RULES
        _DECODE_RULES = None
        _DECODE_RULES_MTIME = None
        _DECODE_RULES_PATH = None

    seen: set[str] = set()
    for path in _decode_rules_candidates():
        key = str(path.resolve()) if path.exists() else str(path)
        if key in seen:
            continue
        seen.add(key)
        if not path.is_file():
            continue
        obj = _load_json_file(path)
        if obj is None:
            # parse failed — try next candidate instead of using empty rules
            continue
        rules = _normalize_rules(obj)
        _DECODE_RULES = rules
        _DECODE_RULES_PATH = path
        try:
            _DECODE_RULES_MTIME = path.stat().st_mtime
        except OSError:
            _DECODE_RULES_MTIME = None
        ctx.log.info(f"[decode] loaded {path} ({len(rules)} enabled rule(s))")
        for rule in rules:
            name = rule.get("name") or "?"
            side = _rule_side(rule)
            match = rule.get("match") or {}
            ctx.log.info(f"[decode]   - {name}/{side} match={match}")
        return _DECODE_RULES

    _DECODE_RULES = list(_DEFAULT_DECODE_RULES)
    _DECODE_RULES_PATH = None
    _DECODE_RULES_MTIME = None
    ctx.log.info(f"[decode] using built-in defaults ({len(_DECODE_RULES)} rules)")
    return _DECODE_RULES


# ---- host map ----


def _apply_host_map(flow: http.HTTPFlow) -> None:
    src = flow.request.pretty_host
    logical_host, connection_host = get_host_map().resolve(src)
    if (logical_host, connection_host) == (src, src):
        return

    _remember_log_identity(flow)
    old_url = flow.request.pretty_url
    had_authority = bool(flow.request.authority)
    # Keep the logical hostname here: mitmproxy 12 derives the new connection's
    # SNI from request.host after this hook. Only server_connect changes its IP.
    flow.request.host = logical_host
    authority = http_url.hostport(
        flow.request.scheme,
        f"[{logical_host}]" if ":" in logical_host else logical_host,
        flow.request.port,
    )
    flow.request.host_header = authority
    if had_authority:
        flow.request.authority = authority
    flow.metadata["host_map_sni"] = logical_host
    note = f"host-map {src} → {logical_host} (connect {connection_host})"

    prev = flow.comment or ""
    flow.comment = f"{note}; {prev}" if prev else note
    ctx.log.info(f"[host-map] {note} ({old_url})")


def server_connect(data) -> None:
    """Route the rewritten hostname to its IP before TCP and TLS start.

    Never apply host_rewrite here: the request hook already did that once.
    Using the target hostname instead of client.sni also supports a rewritten
    target and absolute-form HTTPS requests with no client-side TLS/SNI.
    """
    server = data.server
    if server.address is None:
        return
    logical_host, port = server.address
    destination = get_host_map().connection_host(logical_host)
    if destination == logical_host:
        return
    server.address = (destination, port)
    server.sni = logical_host
    ctx.log.info(
        f"[host-map] connect {logical_host} → {destination}:{port} "
        f"(Host/SNI {logical_host})"
    )


# ---- generic decode ----


def _as_str_list(value: Any) -> list[str]:
    """Normalize config field to a list of non-empty strings.

    Accepts a string, number, or list/tuple. Numbers (e.g. status 200) become
    strings so JSON arrays of ints match correctly.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for x in value:
            if x is None:
                continue
            text = str(x).strip()
            if text:
                out.append(text)
        return out
    if isinstance(value, bool):
        # avoid str(True) == "True" surprises; booleans are not match values
        return []
    text = str(value).strip()
    return [text] if text else []


def _match_contains(value: str, needles: Any) -> bool:
    items = _as_str_list(needles)
    if not items:
        return True
    # case-sensitive substring match (host/path/url)
    return any(n in value for n in items)


def _match_exact(value: str, expected: Any, *, ignore_case: bool = False) -> bool:
    items = _as_str_list(expected)
    if not items:
        return True
    if ignore_case:
        value_l = value.lower()
        return any(value_l == x.lower() for x in items)
    return value in items


def _match_regex(value: str, patterns: Any) -> bool:
    items = _as_str_list(patterns)
    if not items:
        return True
    for pattern in items:
        try:
            if re.search(pattern, value) is not None:
                return True
        except re.error as e:
            ctx.log.warn(f"[decode] invalid regex {pattern!r}: {e}")
    return False


def _rule_side(rule: dict[str, Any]) -> str:
    """request (default) | response."""
    side = str(rule.get("on") or rule.get("side") or "request").strip().lower()
    if side in ("resp", "response", "res"):
        return "response"
    return "request"


def _rule_matches(flow: http.HTTPFlow, rule: dict[str, Any], *, side: str) -> bool:
    match = rule.get("match") or {}
    if not isinstance(match, dict):
        return False

    host = flow.request.pretty_host or ""
    path = flow.request.path or ""
    method = (flow.request.method or "").upper()
    url = flow.request.pretty_url or ""

    methods = [m.upper() for m in _as_str_list(match.get("method"))]
    if methods and method not in methods:
        return False

    if not _match_contains(host, match.get("host_contains")):
        return False
    if not _match_exact(host, match.get("host_exact"), ignore_case=True):
        return False
    if not _match_regex(host, match.get("host_regex")):
        return False

    if not _match_contains(path, match.get("path_contains")):
        return False
    if not _match_regex(path, match.get("path_regex")):
        return False

    if not _match_contains(url, match.get("url_contains")):
        return False
    if not _match_regex(url, match.get("url_regex")):
        return False

    # status only meaningful for response rules
    status_cfg = match.get("status")
    if status_cfg is None:
        status_cfg = match.get("status_code")
    statuses = _as_str_list(status_cfg)
    if statuses:
        if side != "response" or flow.response is None:
            return False
        code = str(flow.response.status_code)
        if code not in statuses:
            return False

    return True


def _message_for_side(flow: http.HTTPFlow, side: str):
    if side == "response":
        return flow.response
    return flow.request


def _json_field(text: str, field: str) -> str | None:
    if not text.strip():
        return None
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001
        return None
    if not field:
        return text
    cur: Any = obj
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    if cur is None:
        return None
    return cur if isinstance(cur, str) else json.dumps(cur, ensure_ascii=False)


def _extract_value(
    flow: http.HTTPFlow, extract: dict[str, Any], *, side: str
) -> str | None:
    if not isinstance(extract, dict):
        return None
    source = str(extract.get("from") or "form").strip().lower()
    field = str(extract.get("field") or "").strip()
    header = str(extract.get("header") or field).strip()
    msg = _message_for_side(flow, side)
    if msg is None:
        return None

    if source == "form":
        if not field:
            return None
        if side == "request":
            form = flow.request.urlencoded_form
            if form is not None and field in form:
                return form[field]
        text = msg.get_text(strict=False) or ""
        qs = urllib.parse.parse_qs(text, keep_blank_values=True)
        values = qs.get(field) or []
        return values[0] if values else None

    if source == "query":
        # query always comes from the request URL
        if not field:
            return None
        values = flow.request.query.get_all(field)
        if values:
            return values[0]
        return None

    if source == "header":
        if not header:
            return None
        return msg.headers.get(header)

    if source == "json":
        text = msg.get_text(strict=False) or ""
        return _json_field(text, field)

    if source == "body":
        text = msg.get_text(strict=False)
        return text if text else None

    ctx.log.warn(f"[decode] unknown extract.from={source!r}")
    return None


def _as_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    return value.encode("utf-8", errors="surrogateescape")


def _as_text(value: str | bytes) -> str:
    if isinstance(value, str):
        return value
    return value.decode("utf-8", errors="replace")


def _value_size(value: str | bytes) -> int:
    if isinstance(value, bytes):
        return len(value)
    return len(value.encode("utf-8", errors="surrogateescape"))


def _ensure_size(value: str | bytes, limit: int, *, label: str) -> None:
    size = _value_size(value)
    if size > limit:
        raise ValueError(f"{label} exceeds limit ({size} > {limit} bytes)")


def _limit_value(
    limits: dict[str, Any], name: str, default: int, *, minimum: int = 1
) -> int:
    try:
        value = int(limits.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _gzip_decompress_limited(data: bytes, limit: int) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        out = stream.read(limit + 1)
    if len(out) > limit:
        raise ValueError(f"gzip output exceeds limit ({limit} bytes)")
    return out


def _zlib_decompress_limited(data: bytes, wbits: int, limit: int) -> bytes:
    decompressor = zlib.decompressobj(wbits)
    out = bytearray()
    pending = data
    while pending:
        remaining = limit + 1 - len(out)
        chunk = decompressor.decompress(pending, remaining)
        out.extend(chunk)
        if len(out) > limit:
            raise ValueError(f"zlib output exceeds limit ({limit} bytes)")
        next_pending = decompressor.unconsumed_tail
        if next_pending == pending and not chunk:
            raise zlib.error("decompressor made no progress")
        pending = next_pending

    out.extend(decompressor.flush(limit + 1 - len(out)))
    if len(out) > limit:
        raise ValueError(f"zlib output exceeds limit ({limit} bytes)")
    if not decompressor.eof:
        raise zlib.error("incomplete or truncated stream")
    return bytes(out)


def _decode_material(spec: Any, *, name: str) -> bytes:
    """Decode key/iv/tag material.

    Accepts:
      - "plain-text"                 (utf-8)
      - "hex:deadbeef"
      - "base64:...." / "b64:...."
      - "utf8:...." / "raw:...."
      - "env:VAR_NAME"               (read from env; may also use hex:/base64: prefix)
      - {"encoding":"hex","value":"..."} / {"hex":"..."} / {"base64":"..."}
    """
    if spec is None:
        raise ValueError(f"{name} is required")

    if isinstance(spec, dict):
        if "hex" in spec:
            return bytes.fromhex(str(spec["hex"]).strip())
        if "base64" in spec or "b64" in spec:
            raw = str(spec.get("base64") or spec.get("b64") or "").strip()
            return base64.b64decode(raw)
        encoding = str(spec.get("encoding") or "utf8").strip().lower()
        value = spec.get("value")
        if value is None:
            raise ValueError(f"{name}.value is required")
        return _decode_material(f"{encoding}:{value}", name=name)

    text = str(spec)
    if text.startswith("env:"):
        env_name = text[4:]
        env_val = os.environ.get(env_name)
        if env_val is None:
            raise ValueError(f"{name}: env var {env_name!r} is not set")
        return _decode_material(env_val, name=name)

    lower = text.lower()
    if lower.startswith("hex:"):
        return bytes.fromhex(text[4:].strip())
    if lower.startswith("base64:") or lower.startswith("b64:"):
        raw = text.split(":", 1)[1].strip()
        pad = (-len(raw)) % 4
        if pad:
            raw += "=" * pad
        return base64.b64decode(raw)
    if lower.startswith("utf8:") or lower.startswith("raw:"):
        return text.split(":", 1)[1].encode("utf-8", errors="surrogateescape")

    return text.encode("utf-8", errors="surrogateescape")


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        raise ValueError("empty data for pkcs7 unpad")
    pad = data[-1]
    if pad < 1 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid pkcs7 padding")
    return data[:-pad]


def _unpad(data: bytes, padding: str, block_size: int) -> bytes:
    name = (padding or "pkcs7").strip().lower()
    if name in ("none", "raw", "no", ""):
        return data
    if name in ("pkcs7", "pkcs5"):
        return _pkcs7_unpad(data, block_size)
    if name in ("zero", "zeros", "null"):
        return data.rstrip(b"\x00")
    raise ValueError(f"unknown padding: {padding!r}")


def _normalize_step(step: Any) -> tuple[str, dict[str, Any]]:
    """Return (op_name, params). Supports string or object steps."""
    if isinstance(step, str):
        return step.strip().lower(), {}
    if not isinstance(step, dict):
        raise ValueError(f"pipeline step must be string or object, got {type(step).__name__}")

    if "op" in step:
        op = str(step["op"]).strip().lower()
        params = {k: v for k, v in step.items() if k != "op"}
        return op, params

    # shorthand: {"aes": {...}} / {"aes": true} / {"xor": {"key": "..."}}
    if len(step) == 1:
        op, params = next(iter(step.items()))
        op = str(op).strip().lower()
        if params is True or params is None:
            return op, {}
        if isinstance(params, dict):
            return op, params
        raise ValueError(f"pipeline step {op!r} params must be object")

    raise ValueError(f"pipeline object step needs 'op' or single key, got keys={list(step)}")


def _aes_decrypt(data: bytes, params: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    mode_name = str(params.get("mode") or "cbc").strip().lower()
    key = _decode_material(params.get("key"), name="aes.key")
    if len(key) not in (16, 24, 32):
        raise ValueError(f"aes.key length must be 16/24/32, got {len(key)}")

    if mode_name == "ecb":
        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        pt = decryptor.update(data) + decryptor.finalize()
        return _unpad(pt, str(params.get("padding") or "pkcs7"), 16)

    iv = _decode_material(params.get("iv") or params.get("nonce"), name="aes.iv")

    if mode_name == "cbc":
        if len(iv) != 16:
            raise ValueError(f"aes.cbc iv must be 16 bytes, got {len(iv)}")
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = decryptor.update(data) + decryptor.finalize()
        return _unpad(pt, str(params.get("padding") or "pkcs7"), 16)

    if mode_name == "cfb":
        if len(iv) != 16:
            raise ValueError(f"aes.cfb iv must be 16 bytes, got {len(iv)}")
        decryptor = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor()
        return decryptor.update(data) + decryptor.finalize()

    if mode_name == "ofb":
        if len(iv) != 16:
            raise ValueError(f"aes.ofb iv must be 16 bytes, got {len(iv)}")
        decryptor = Cipher(algorithms.AES(key), modes.OFB(iv)).decryptor()
        return decryptor.update(data) + decryptor.finalize()

    if mode_name == "ctr":
        if len(iv) != 16:
            raise ValueError(f"aes.ctr nonce/iv must be 16 bytes, got {len(iv)}")
        decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        return decryptor.update(data) + decryptor.finalize()

    if mode_name == "gcm":
        tag_len = int(params.get("tag_len") or 16)
        if "tag" in params:
            tag = _decode_material(params.get("tag"), name="aes.tag")
            ciphertext = data
        else:
            if len(data) < tag_len:
                raise ValueError("aes.gcm ciphertext too short for tag")
            ciphertext, tag = data[:-tag_len], data[-tag_len:]
        if len(iv) not in (12, 16) and not (8 <= len(iv) <= 128):
            # cryptography accepts various nonce lengths; prefer 12
            pass
        decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
        aad = params.get("aad")
        if aad is not None:
            decryptor.authenticate_additional_data(_decode_material(aad, name="aes.aad"))
        return decryptor.update(ciphertext) + decryptor.finalize()

    raise ValueError(f"unsupported aes mode: {mode_name!r} (ecb/cbc/cfb/ofb/ctr/gcm)")


def _des3_decrypt(data: bytes, params: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:  # pragma: no cover
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES  # type: ignore

    mode_name = str(params.get("mode") or "cbc").strip().lower()
    key = _decode_material(params.get("key"), name="des3.key")
    if len(key) not in (16, 24):
        raise ValueError(f"des3.key length must be 16/24, got {len(key)}")
    algo = TripleDES(key)
    block = 8

    if mode_name == "ecb":
        decryptor = Cipher(algo, modes.ECB()).decryptor()
        pt = decryptor.update(data) + decryptor.finalize()
        return _unpad(pt, str(params.get("padding") or "pkcs7"), block)

    iv = _decode_material(params.get("iv"), name="des3.iv")
    if len(iv) != 8:
        raise ValueError(f"des3.iv must be 8 bytes, got {len(iv)}")
    if mode_name != "cbc":
        raise ValueError(f"unsupported des3 mode: {mode_name!r} (ecb/cbc)")
    decryptor = Cipher(algo, modes.CBC(iv)).decryptor()
    pt = decryptor.update(data) + decryptor.finalize()
    return _unpad(pt, str(params.get("padding") or "pkcs7"), block)


def _rc4_decrypt(data: bytes, params: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher

    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
    except ImportError:  # pragma: no cover
        from cryptography.hazmat.primitives.ciphers.algorithms import ARC4  # type: ignore

    key = _decode_material(params.get("key"), name="rc4.key")
    if not key:
        raise ValueError("rc4.key is empty")
    decryptor = Cipher(ARC4(key), mode=None).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def _xor_crypt(data: bytes, params: dict[str, Any]) -> bytes:
    key = _decode_material(params.get("key"), name="xor.key")
    if not key:
        raise ValueError("xor.key is empty")
    out = bytearray(len(data))
    klen = len(key)
    for i, b in enumerate(data):
        out[i] = b ^ key[i % klen]
    return bytes(out)


def _pipeline_step(
    step: Any, value: str | bytes, *, max_output_bytes: int
) -> str | bytes:
    name, params = _normalize_step(step)
    if not name or name in ("identity", "none"):
        return value

    if name in ("urldecode", "unquote"):
        return urllib.parse.unquote(_as_text(value))
    if name in ("urldecode_plus", "unquote_plus"):
        return urllib.parse.unquote_plus(_as_text(value))
    if name == "urlencode":
        return urllib.parse.quote(_as_text(value), safe="")
    if name == "strip":
        return _as_text(value).strip()

    if name in ("base64", "b64"):
        raw = _as_text(value).strip()
        # tolerate url-safe / missing padding
        raw = raw.replace("-", "+").replace("_", "/")
        pad = (-len(raw)) % 4
        if pad:
            raw += "=" * pad
        return base64.b64decode(raw)
    if name in ("base64url", "b64url"):
        raw = _as_text(value).strip()
        pad = (-len(raw)) % 4
        if pad:
            raw += "=" * pad
        return base64.urlsafe_b64decode(raw)

    if name in ("hex", "unhex", "hex_decode"):
        text = _as_text(value).strip()
        if text.lower().startswith("0x"):
            text = text[2:]
        text = re.sub(r"[\s:]", "", text)
        return bytes.fromhex(text)
    if name in ("hex_encode", "to_hex"):
        return _as_bytes(value).hex()

    if name in ("gzip", "gunzip"):
        return _gzip_decompress_limited(_as_bytes(value), max_output_bytes)
    if name in ("zlib", "inflate"):
        data = _as_bytes(value)
        try:
            return _zlib_decompress_limited(data, zlib.MAX_WBITS, max_output_bytes)
        except zlib.error:
            return _zlib_decompress_limited(data, -zlib.MAX_WBITS, max_output_bytes)

    if name in ("utf8", "decode_utf8", "text"):
        return _as_text(value)

    if name in ("json", "json_pretty"):
        text = _as_text(value)
        obj = json.loads(text)
        return json.dumps(obj, ensure_ascii=False, indent=2)

    if name == "json_compact":
        text = _as_text(value)
        obj = json.loads(text)
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    if name in ("aes", "aes_decrypt"):
        return _aes_decrypt(_as_bytes(value), params)

    if name in ("des", "des_decrypt"):
        raise ValueError("single-DES is unsupported; use op=des3 (3DES) instead")

    if name in ("des3", "3des", "triple_des"):
        return _des3_decrypt(_as_bytes(value), params)

    if name in ("rc4", "arc4"):
        return _rc4_decrypt(_as_bytes(value), params)

    if name in ("xor", "xor_decrypt"):
        return _xor_crypt(_as_bytes(value), params)

    raise ValueError(f"unknown pipeline step: {name!r}")


def _run_pipeline(
    raw: str, pipeline: list[Any], *, max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
) -> str:
    value: str | bytes = raw
    _ensure_size(value, max_output_bytes, label="pipeline value")
    for step in pipeline:
        value = _pipeline_step(step, value, max_output_bytes=max_output_bytes)
        name, _params = _normalize_step(step)
        _ensure_size(
            value,
            max_output_bytes,
            label=f"pipeline output after {name or 'step'}",
        )
    return _as_text(value)


def _want_show_decoded(output: dict[str, Any]) -> bool:
    """Whether to show decoded text in mitmweb (never changes real traffic)."""
    if "show_decoded" in output:
        return bool(output.get("show_decoded"))
    return True


class _XlDecodedView(contentviews.Contentview):
    """Show decoded request/response text without mutating captured messages."""

    name = "xl-decoded"

    def __init__(self) -> None:
        self.active = True

    def _decoded_text(self, metadata: contentviews.Metadata) -> str | None:
        flow = metadata.flow
        http_message = metadata.http_message
        if not self.active or not isinstance(flow, http.HTTPFlow) or http_message is None:
            return None
        if flow.request is http_message:
            return flow.metadata.get(META_PRETTY)
        elif flow.response is http_message:
            return flow.metadata.get(META_RESP_PRETTY)
        return None

    def prettify(self, data: bytes, metadata: contentviews.Metadata) -> str:
        pretty = self._decoded_text(metadata)
        if not pretty:
            raise ValueError("No decoded HTTP content available for this message")
        return pretty

    def render_priority(
        self, data: bytes, metadata: contentviews.Metadata
    ) -> float:
        if not self._decoded_text(metadata):
            return -1
        flow = metadata.flow
        http_message = metadata.http_message
        assert isinstance(flow, http.HTTPFlow)
        if (
            flow.request is http_message
            and flow.metadata.get(META_REQ_REPLACE)
        ) or (
            flow.response is http_message
            and flow.metadata.get(META_RESP_REPLACE)
        ):
            return 100
        return -1


def load(_loader) -> None:
    """Register contentview; must never raise or the whole addon is disabled."""
    global _CONTENT_VIEW
    try:
        if _CONTENT_VIEW is None:
            _CONTENT_VIEW = _XlDecodedView()
            contentviews.add(_CONTENT_VIEW)
        ctx.log.info("[decode] contentview xl-decoded registered (display-only)")
        # Eager-load rules so startup log shows whether config is visible.
        get_decode_rules()
        get_response_rewriter()
    except Exception as e:  # noqa: BLE001
        try:
            ctx.log.warn(f"[decode] load() non-fatal error: {e}")
        except Exception:  # noqa: BLE001
            pass


def configure(_updated) -> None:
    """Surface invalid selected configs as startup errors before accepting traffic."""
    if (os.environ.get(_HOST_MAP_FILE_ENV) or "").strip():
        get_host_map()
    if (os.environ.get(_DECODE_RULES_FILE_ENV) or "").strip():
        get_decode_rules()
    get_response_rewriter()


def done() -> None:
    global _CONTENT_VIEW
    if _CONTENT_VIEW is not None:
        # mitmproxy 12 has no public unregister API. Disable this instance;
        # loading the addon again replaces it in the registry by name.
        _CONTENT_VIEW.active = False
        _CONTENT_VIEW = None


def _rotate_log_if_needed(
    path: Path, incoming_bytes: int, *, rotate_bytes: int, backups: int
) -> None:
    if not path.is_file() or path.stat().st_size + incoming_bytes <= rotate_bytes:
        return

    if backups == 0:
        path.unlink()
        return

    for index in range(backups, 1, -1):
        src = path.with_name(f"{path.name}.{index - 1}")
        if src.is_file():
            os.replace(src, path.with_name(f"{path.name}.{index}"))
    os.replace(path, path.with_name(f"{path.name}.1"))


def _append_log_to(
    path: Path, block: str, *, rotate_bytes: int, backups: int
) -> None:
    encoded_size = len(block.encode("utf-8", errors="replace"))
    with _LOG_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        _rotate_log_if_needed(
            path, encoded_size, rotate_bytes=rotate_bytes, backups=backups
        )
        with path.open("a", encoding="utf-8") as file:
            file.write(block)


def _append_log(block: str, *, rotate_bytes: int, backups: int) -> None:
    _append_log_to(LOG, block, rotate_bytes=rotate_bytes, backups=backups)


def _safe_host_filename(host: str) -> str:
    text = (host or "unknown").strip().lower()
    text = text.replace(":", "_")
    text = re.sub(r"[^a-z0-9._-]+", "_", text).strip(".")
    if not text or not re.search(r"[a-z0-9]", text):
        text = "unknown"
    return text[:180]


def _remember_log_identity(flow: http.HTTPFlow) -> None:
    if not flow.metadata.get(META_LOG_HOST):
        flow.metadata[META_LOG_HOST] = (
            flow.request.pretty_host or flow.request.host or "unknown"
        )
    if not flow.metadata.get(META_LOG_URL):
        flow.metadata[META_LOG_URL] = flow.request.pretty_url or ""


def _host_log_path(flow: http.HTTPFlow) -> Path:
    host = str(
        flow.metadata.get(META_LOG_HOST)
        or flow.request.pretty_host
        or flow.request.host
        or "unknown"
    )
    path = TRAFFIC_LOG_DIR / f"{_safe_host_filename(host)}.log"
    if path.absolute() == LOG.absolute():
        path = path.with_name(f"host_{path.name}")
    return path


def _flow_id_short(flow: http.HTTPFlow) -> str:
    fid = str(getattr(flow, "id", "") or "").replace("-", "")
    return fid[:8] or "--------"


def _logged_url(flow: http.HTTPFlow) -> str:
    return str(flow.metadata.get(META_LOG_URL) or flow.request.pretty_url or "")


def _content_type(msg) -> str:
    try:
        return str(msg.headers.get("content-type") or "")
    except Exception:  # noqa: BLE001
        return ""


def _url_file_ext(url: str) -> str:
    path = urllib.parse.urlsplit(url).path
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1].lower()


def _is_static_content_type(content_type: str) -> bool:
    ct = content_type.lower().split(";", 1)[0].strip()
    if not ct:
        return False
    return any(ct == prefix or ct.startswith(prefix) for prefix in _STATIC_CONTENT_TYPES)


def _should_skip_traffic_log(flow: http.HTTPFlow, *, side: str) -> bool:
    url = _logged_url(flow) or (flow.request.path or "")
    if _url_file_ext(url) in _STATIC_FILE_EXTS:
        return True
    if side == "request":
        return _is_static_content_type(_content_type(flow.request))
    if side == "response" and flow.response is not None:
        return _is_static_content_type(_content_type(flow.response))
    return False


def _is_probably_binary(content_type: str, raw: bytes) -> bool:
    ct = content_type.lower().split(";", 1)[0].strip()
    if any(ct.startswith(prefix) for prefix in _BINARY_CONTENT_PREFIXES):
        return True
    if ct.startswith("text/"):
        return False
    if any(token in ct for token in _TEXT_CONTENT_TYPES):
        return False
    sample = raw[:1024]
    return b"\x00" in sample


def _message_bytes(msg) -> bytes | None:
    if msg is None:
        return None
    try:
        data = msg.get_content(strict=False)
        if data is not None:
            return data
    except Exception:  # noqa: BLE001
        pass
    raw = getattr(msg, "raw_content", None)
    return raw if isinstance(raw, (bytes, bytearray)) else None


def _format_http_headers(headers) -> str:
    if headers is None:
        return ""
    fields = getattr(headers, "fields", None)
    if fields:
        lines: list[str] = []
        for key, value in fields:
            kn = key.decode("utf-8", errors="replace") if isinstance(key, bytes) else str(key)
            vn = (
                value.decode("utf-8", errors="replace")
                if isinstance(value, bytes)
                else str(value)
            )
            lines.append(f"{kn}: {vn}")
        return "\n".join(lines)
    try:
        return "\n".join(f"{key}: {value}" for key, value in headers.items())
    except Exception:  # noqa: BLE001
        return str(headers)


def _format_http_body(msg, *, max_bytes: int = DEFAULT_TRAFFIC_BODY_BYTES) -> str:
    raw = _message_bytes(msg)
    if raw is None:
        return "<no body>"
    if not raw:
        return "<empty body>"
    ctype = _content_type(msg)
    if _is_probably_binary(ctype, raw):
        return f"<binary content-type={ctype or 'unknown'!r} bytes={len(raw)}>"
    clipped = raw[: max(0, max_bytes)]
    text = clipped.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            text = json.dumps(json.loads(stripped), ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001
            pass
    if len(raw) > max_bytes:
        text += f"\n<truncated, total {len(raw)} bytes>"
    return text


def _format_http_block(flow: http.HTTPFlow, *, side: str) -> str:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fid = _flow_id_short(flow)
    url = _logged_url(flow)
    method = (flow.request.method or "").upper()
    if side == "request":
        msg = flow.request
        title = f"{method} {url}"
        head = _format_http_headers(msg.headers)
        http_ver = getattr(msg, "http_version", "") or ""
        body = _format_http_body(msg)
        extra = f"{http_ver}\n" if http_ver else ""
        return (
            f"======== {stamp} [request {fid}] {title} ========\n"
            f"{extra}{head}\n\n"
            f"{body}\n\n"
        )
    if side == "response":
        msg = flow.response
        status = getattr(msg, "status_code", "?") if msg is not None else "?"
        reason = (getattr(msg, "reason", "") or "") if msg is not None else ""
        title = f"{status} {reason} {method} {url}".replace("  ", " ")
        head = _format_http_headers(msg.headers) if msg is not None else ""
        http_ver = (getattr(msg, "http_version", "") or "") if msg is not None else ""
        body = _format_http_body(msg) if msg is not None else "<no response>"
        extra = f"{http_ver}\n" if http_ver else ""
        return (
            f"======== {stamp} [response {fid}] {title} ========\n"
            f"{extra}{head}\n\n"
            f"{body}\n\n"
        )
    err = getattr(getattr(flow, "error", None), "msg", None) or str(
        getattr(flow, "error", "") or "error"
    )
    return (
        f"======== {stamp} [error {fid}] {method} {url} ========\n"
        f"{err}\n\n"
    )


def _append_host_log(flow: http.HTTPFlow, block: str) -> None:
    _append_log_to(
        _host_log_path(flow),
        block,
        rotate_bytes=DEFAULT_LOG_ROTATE_BYTES,
        backups=DEFAULT_LOG_BACKUPS,
    )


def _log_http_flow(flow: http.HTTPFlow, *, side: str) -> None:
    if (flow.request.method or "").upper() == "CONNECT":
        return
    _remember_log_identity(flow)
    if _should_skip_traffic_log(flow, side=side):
        return
    _append_host_log(flow, _format_http_block(flow, side=side))


def _apply_decode_rules(flow: http.HTTPFlow, *, side: str) -> None:
    _remember_log_identity(flow)
    for rule in get_decode_rules():
        if _rule_side(rule) != side:
            continue
        if not _rule_matches(flow, rule, side=side):
            continue

        extract = rule.get("extract") or {}
        raw = _extract_value(
            flow, extract if isinstance(extract, dict) else {}, side=side
        )
        if raw is None or raw == "":
            name = str(rule.get("name") or "rule")
            ctx.log.warn(
                f"[decode] {name}/{side} matched {flow.request.pretty_url} "
                f"but extract empty (from={extract!r})"
            )
            continue

        pipeline = rule.get("pipeline") or []
        if not isinstance(pipeline, list):
            pipeline = []

        limits = rule.get("limits") or {}
        if not isinstance(limits, dict):
            limits = {}
        max_input_bytes = _limit_value(
            limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES
        )
        max_output_bytes = _limit_value(
            limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
        )
        log_rotate_bytes = _limit_value(
            limits, "log_rotate_bytes", DEFAULT_LOG_ROTATE_BYTES
        )
        log_backups = _limit_value(
            limits, "log_backups", DEFAULT_LOG_BACKUPS, minimum=0
        )

        name = str(rule.get("name") or "rule")
        try:
            _ensure_size(raw, max_input_bytes, label="extracted input")
            decoded = _run_pipeline(
                raw, pipeline, max_output_bytes=max_output_bytes
            )
        except Exception as e:  # noqa: BLE001
            decoded = f"<decode failed ({name}): {e}>"
            ctx.log.warn(f"[decode] {name} failed: {e}")

        output = rule.get("output") or {}
        if not isinstance(output, dict):
            output = {}

        do_log = output.get("log", True)
        do_display = _want_show_decoded(output)

        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        block = (
            f"======== {stamp} [{name}/{side}] {flow.request.pretty_url} ========\n"
            f"{decoded}\n\n"
        )

        if do_display:
            if side == "request":
                # Content view only: preserve the original request for export/replay.
                flow.metadata[META_RAW] = raw
                flow.metadata[META_PRETTY] = decoded
                flow.metadata[META_RULE] = name
                flow.metadata[META_REQ_REPLACE] = True
                ctx.log.info(
                    f"[decode] request display prepared ({name}, flow untouched)"
                )
            else:
                # Display-only via contentview; keep original response bytes for client.
                flow.metadata[META_RESP_RAW] = raw
                flow.metadata[META_RESP_PRETTY] = decoded
                flow.metadata[META_RESP_RULE] = name
                flow.metadata[META_RESP_REPLACE] = True
                ctx.log.info(f"[decode] response display prepared ({name}, client untouched)")

        note = f"decode[{name}/{side}] ({len(decoded)} chars)"
        if do_display:
            note += f" → {side} display only"
        if do_log:
            note += f" / {LOG.name}"
        prev = flow.comment or ""
        flow.comment = f"{note}; {prev}" if prev else note

        if do_log:
            try:
                _append_log(
                    block,
                    rotate_bytes=log_rotate_bytes,
                    backups=log_backups,
                )
                _append_host_log(flow, block)
                ctx.log.info(
                    f"[decode] {name}/{side} → {LOG.name} / {_host_log_path(flow).name}"
                )
            except OSError as e:
                ctx.log.warn(f"[decode] cannot write log {LOG}: {e}")
        else:
            ctx.log.info(f"[decode] {name}/{side} matched (log disabled)")

        # first matching rule for this side wins
        return


def _safe_traffic_log(flow: http.HTTPFlow, *, side: str) -> None:
    try:
        _log_http_flow(flow, side=side)
    except Exception as e:  # noqa: BLE001
        try:
            ctx.log.warn(f"[traffic-log] {side} failed: {e}")
        except Exception:  # noqa: BLE001
            pass


def request(flow: http.HTTPFlow) -> None:
    _remember_log_identity(flow)
    _safe_traffic_log(flow, side="request")
    _apply_host_map(flow)
    _apply_decode_rules(flow, side="request")


def response(flow: http.HTTPFlow) -> None:
    rewriter = get_response_rewriter()
    if rewriter is not None:
        name = rewriter.apply(flow)
        if name is not None:
            flow.metadata["xl_stat_response_rule"] = name
            note = f"response rule: {name}"
            flow.comment = f"{note}; {flow.comment}" if flow.comment else note
            ctx.log.info(f"[response] applied rule {name}")
    # Log and decode the actual response that will be sent to the client.
    _safe_traffic_log(flow, side="response")
    _apply_decode_rules(flow, side="response")


def error(flow: http.HTTPFlow) -> None:
    _safe_traffic_log(flow, side="error")
