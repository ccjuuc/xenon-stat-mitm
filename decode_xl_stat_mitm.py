"""
mitmproxy addon:
- host rewrite and connection IP routing via the host_map config section
- generic decode via the decode_rules section (match + extract + pipeline)
- response rewrite via the response_rules section (match + status/body/headers)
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
import weakref
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from mitmproxy import contentviews, ctx, exceptions, http
from mitmproxy.net.http import url as http_url
from mitmproxy.net.http.headers import infer_content_encoding
from host_mapping import HostMapConfig, parse_host_map
from response_rewrite import ResponseRewriter, _jsonc
from config_store import CONFIG_FILENAME, read_section, validate_decode_rules

_LOG_ENV = "XL_STAT_DECODE_LOG"
_TRAFFIC_LOG_DIR_ENV = "XL_STAT_TRAFFIC_LOG_DIR"
_HOST_MAP_FILE_ENV = "XL_STAT_HOST_MAP_FILE"
_DECODE_RULES_FILE_ENV = "XL_STAT_DECODE_RULES_FILE"
_RESPONSE_RULES_FILE_ENV = "XL_STAT_RESPONSE_RULES_FILE"
_UNIFIED_CONFIG_NAME = CONFIG_FILENAME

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
META_HOST_DESTINATION = "xl_stat_host_destination"

_SERVER_ADDRESSES = weakref.WeakKeyDictionary()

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


def _standalone_unified_config() -> Path | None:
    for directory in (_exe_dir(), _config_dir_near_log()):
        path = directory / _UNIFIED_CONFIG_NAME
        if path.is_file():
            return path
    return None


def get_response_rewriter() -> ResponseRewriter | None:
    """Keep the selected file pinned, including across reload errors/deletion."""
    global _RESPONSE_REWRITER
    pinned = (os.environ.get(_RESPONSE_RULES_FILE_ENV) or "").strip()
    if not pinned and _RESPONSE_REWRITER is not None:
        # An unpinned addon still keeps the file chosen on its first load.
        # Deletion or a bad edit must not switch to a different profile.
        return _RESPONSE_REWRITER
    path = Path(pinned) if pinned else (
        _standalone_unified_config() or _exe_dir() / _UNIFIED_CONFIG_NAME
    )
    path = path.resolve()
    if _RESPONSE_REWRITER is not None and _RESPONSE_REWRITER.path == path:
        return _RESPONSE_REWRITER
    try:
        rewriter = ResponseRewriter(path, warn=lambda message: ctx.log.warn(message))
    except (OSError, ValueError) as e:
        raise exceptions.OptionsError(f"cannot load selected response config ({path}): {e}") from e
    _RESPONSE_REWRITER = rewriter
    return rewriter


def _parse_host_map_obj(obj: object) -> HostMapConfig:
    return parse_host_map(obj)


def _strip_jsonc(text: str) -> str:
    """Use the same string-preserving JSONC parser as the launcher and rules."""
    return _jsonc(text)


def _loads_jsonc(text: str) -> Any:
    return json.loads(_strip_jsonc(text))


def get_host_map() -> HostMapConfig:
    global _HOST_MAP
    if _HOST_MAP is not None:
        return _HOST_MAP

    env_file = (os.environ.get(_HOST_MAP_FILE_ENV) or "").strip()
    path = Path(env_file) if env_file else (
        _standalone_unified_config() or _exe_dir() / _UNIFIED_CONFIG_NAME
    )
    try:
        _HOST_MAP = parse_host_map(read_section(path, "host_map"))
    except Exception as e:  # noqa: BLE001
        raise exceptions.OptionsError(
            f"[host-map] cannot load selected config {path}: {e}"
        ) from e
    ctx.log.info(f"[host-map] loaded {path} ({len(_HOST_MAP)} entries)")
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


def _get_selected_decode_rules(path: Path) -> list[dict[str, Any]]:
    """Keep the selected environment and its last valid rules during edits."""
    global _DECODE_RULES, _DECODE_RULES_MTIME, _DECODE_RULES_PATH, _DECODE_RULES_FAILURE
    has_previous = _DECODE_RULES is not None and _DECODE_RULES_PATH == path
    try:
        mtime = path.stat().st_mtime_ns
        if has_previous and mtime == _DECODE_RULES_MTIME and _DECODE_RULES_FAILURE is None:
            return _DECODE_RULES
        rules = _normalize_rules(validate_decode_rules(read_section(path, "decode_rules")))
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
    env_file = (os.environ.get(_DECODE_RULES_FILE_ENV) or "").strip()
    if env_file:
        return _get_selected_decode_rules(Path(env_file))
    if _DECODE_RULES_PATH is not None:
        return _get_selected_decode_rules(_DECODE_RULES_PATH)
    return _get_selected_decode_rules(
        _standalone_unified_config() or _exe_dir() / _UNIFIED_CONFIG_NAME
    )


# ---- host map ----


def _apply_host_map(flow: http.HTTPFlow) -> None:
    src = flow.request.pretty_host
    logical_host, connection_host = get_host_map().resolve(src)
    if (logical_host, connection_host) == (src, src):
        return

    _remember_log_identity(flow)
    original_destination = _request_destination(flow.request)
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
    flow.metadata[META_HOST_DESTINATION] = {
        "original": original_destination,
        "mapped": _request_destination(flow.request),
    }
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
    original_address = server.address
    server.address = (destination, port)
    _SERVER_ADDRESSES[server] = (original_address, server.address)
    server.sni = logical_host
    ctx.log.info(
        f"[host-map] connect {logical_host} → {destination}:{port} "
        f"(Host/SNI {logical_host})"
    )


def _restore_server_address(server) -> None:
    addresses = _SERVER_ADDRESSES.pop(server, None)
    if addresses is not None and server.address == addresses[1]:
        # mitmproxy 12 prohibits retargeting an open socket via Server.address.
        # Here dialing has already finished: peername retains the actual IP,
        # and only the original logical pool key is restored. No socket changes.
        object.__setattr__(server, "address", addresses[0])


def server_connected(data) -> None:
    _restore_server_address(data.server)


def server_connect_error(data) -> None:
    _restore_server_address(data.server)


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
    flow: http.HTTPFlow, extract: dict[str, Any], *, side: str,
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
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
        text = _message_text(msg, max_bytes=max_input_bytes) or ""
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
        text = _message_text(msg, max_bytes=max_input_bytes) or ""
        return _json_field(text, field)

    if source == "body":
        text = _message_text(msg, max_bytes=max_input_bytes)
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
    get_host_map()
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


def _request_destination(request: http.Request) -> dict[str, Any]:
    return {
        "host": request.host, "port": request.port, "scheme": request.scheme,
        "authority": request.authority, "host_header": request.headers.get("Host"),
        "pretty_host": request.pretty_host,
    }


def _begin_request(flow: http.HTTPFlow) -> None:
    previous = flow.metadata.pop(META_HOST_DESTINATION, None)
    mapped = previous.get("mapped", {}) if isinstance(previous, dict) else {}
    same_host = (
        mapped.get("host") == flow.request.host
        and mapped.get("pretty_host", mapped.get("host")) == flow.request.pretty_host
    )
    if same_host:
        # A replay retains the prior rewritten destination. Restore only that
        # destination; preserve edits to the path, method, headers and body.
        original = previous["original"]
        changed_endpoint = (
            flow.request.port != mapped["port"] or flow.request.scheme != mapped["scheme"]
        )
        flow.request.host = original["host"]
        authority = http_url.hostport(
            flow.request.scheme,
            f'[{original["pretty_host"]}]' if ":" in original["pretty_host"] else original["pretty_host"],
            flow.request.port,
        )
        if original["host_header"] is None:
            flow.request.headers.pop("Host", None)
        else:
            flow.request.headers["Host"] = authority if changed_endpoint else original["host_header"]
        flow.request.authority = (
            authority if changed_endpoint and original["authority"] else original["authority"]
        )
    for key in (
        META_PRETTY, META_RAW, META_RULE, META_REQ_REPLACE,
        META_RESP_PRETTY, META_RESP_RAW, META_RESP_RULE, META_RESP_REPLACE,
        "xl_stat_response_rule", "host_map_sni",
    ):
        flow.metadata.pop(key, None)
    flow.metadata[META_LOG_HOST] = flow.request.pretty_host or flow.request.host or "unknown"
    flow.metadata[META_LOG_URL] = flow.request.pretty_url or ""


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


def _decode_http_encoding(data: bytes, coding: str, limit: int) -> bytes:
    """Decode HTTP content with a hard output cap, never using Message.content."""
    if coding in {"", "identity"}:
        if len(data) > limit:
            raise ValueError(f"HTTP body exceeds limit ({limit} bytes)")
        return data
    try:
        if coding in {"gzip", "x-gzip"}:
            return _gzip_decompress_limited(data, limit)
        if coding == "deflate":
            try:
                return _zlib_decompress_limited(data, zlib.MAX_WBITS, limit)
            except zlib.error:
                # Some HTTP servers send raw DEFLATE without the zlib wrapper.
                return _zlib_decompress_limited(data, -zlib.MAX_WBITS, limit)
        if coding == "br":
            import brotli

            decoder = brotli.Decompressor()
            if not hasattr(decoder, "can_accept_more_data"):
                raise ValueError("bounded Brotli decoding requires brotli 1.2+")
            result = bytearray()
            # Older Brotli APIs may expand all input in one process() call.
            # The output_buffer_limit API permits bounded reads with a small
            # native-buffer overshoot, checked before accumulating its output.
            for offset in range(0, len(data), 16384):
                chunk = data[offset:offset + 16384]
                while True:
                    part = decoder.process(chunk, output_buffer_limit=limit + 1 - len(result))
                    if len(result) + len(part) > limit:
                        raise ValueError(f"Brotli output exceeds limit ({limit} bytes)")
                    result.extend(part)
                    if decoder.can_accept_more_data():
                        break
                    if not part:
                        raise ValueError("Brotli HTTP decoder made no progress")
                    chunk = b""
            if not decoder.is_finished():
                raise ValueError("incomplete Brotli HTTP body")
            return bytes(result)
        if coding == "zstd":
            import zstandard

            # Both passes must inspect the same immutable compressed bytes.
            data = bytes(data)
            # Bound the decoder's history window as well as returned bytes.
            window_limit = max(DEFAULT_MAX_OUTPUT_BYTES, limit)
            if zstandard.get_frame_parameters(data).window_size > window_limit:
                raise ValueError(f"Zstandard window exceeds limit ({window_limit} bytes)")
            # zstandard 0.25 passes this value to ZSTD_DCtx_setMaxWindowSize
            # in bytes (despite its Python docstring claiming kibibytes).
            decoder = zstandard.ZstdDecompressor(
                max_window_size=window_limit,
            )
            with decoder.stream_reader(io.BytesIO(data), read_across_frames=True) as reader:
                result = reader.read(limit + 1)
            if len(result) > limit:
                raise ValueError(f"Zstandard output exceeds limit ({limit} bytes)")
            # stream_reader accepts an unfinished final frame. Only after its
            # bounded pass has consumed all input and proved output <= limit,
            # check frame boundaries with the incremental API. That API has no
            # output cap, but the same immutable input and window settings can
            # only reproduce the already-bounded output. Discard each chunk;
            # do not retain a second copy of the entire decoded body.
            frame = None
            verified_size = 0
            for offset in range(0, len(data), 16384):
                pending = data[offset:offset + 16384]
                while pending:
                    if frame is None:
                        frame = decoder.decompressobj(write_size=16384)
                    verified_size += len(frame.decompress(pending))
                    if verified_size > len(result):
                        raise ValueError("inconsistent Zstandard output size")
                    if frame.eof:
                        pending = frame.unused_data
                        frame = None
                    else:
                        pending = b""
            if frame is not None:
                raise ValueError("incomplete Zstandard HTTP body")
            if verified_size != len(result):
                raise ValueError("inconsistent Zstandard output size")
            return result
    except (ValueError, ImportError):
        raise
    except Exception as exc:
        raise ValueError(f"invalid {coding} HTTP body ({type(exc).__name__})") from exc
    raise ValueError(f"unsupported HTTP Content-Encoding: {coding!r}")


def _message_bytes(msg, *, max_bytes: int = DEFAULT_TRAFFIC_BODY_BYTES) -> bytes | None:
    if msg is None:
        return None
    raw = getattr(msg, "raw_content", None)
    if not isinstance(raw, (bytes, bytearray)):
        return None
    codings = [part.strip().lower() for part in msg.headers.get("content-encoding", "").split(",")]
    if len(codings) > 8:
        raise ValueError("too many HTTP Content-Encoding layers")
    result = raw
    for coding in reversed(codings):
        result = _decode_http_encoding(result, coding, max(0, max_bytes))
    return result


def _decode_http_text(raw: bytes, content_type: str) -> str:
    charset = infer_content_encoding(content_type, raw)
    try:
        return raw.decode(charset, errors="surrogateescape")
    except (LookupError, UnicodeError):
        return raw.decode("utf-8", errors="surrogateescape")


def _message_text(msg, *, max_bytes: int) -> str | None:
    raw = _message_bytes(msg, max_bytes=max_bytes)
    return None if raw is None else _decode_http_text(raw, _content_type(msg))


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
    wire = getattr(msg, "raw_content", None)
    if wire is None:
        return "<no body>"
    if not wire:
        return "<empty body>"
    ctype = _content_type(msg)
    # Avoid decompressing media or other known binary bodies just to summarize.
    if any(ctype.lower().startswith(prefix) for prefix in _BINARY_CONTENT_PREFIXES):
        return f"<binary content-type={ctype or 'unknown'!r} bytes={len(wire)}>"
    coding = msg.headers.get("content-encoding", "").strip().lower()
    if coding in {"", "identity"}:
        total_bytes = len(wire)
        raw = wire[:max(0, max_bytes)]
    else:
        try:
            raw = _message_bytes(msg, max_bytes=max_bytes)
        except (ValueError, ImportError) as exc:
            return f"<body omitted: {exc}; encoded bytes={len(wire)}>"
        total_bytes = len(raw)
    if not raw and total_bytes == 0:
        return "<empty body>"
    if _is_probably_binary(ctype, raw):
        return f"<binary content-type={ctype or 'unknown'!r} bytes={total_bytes}>"
    text = _decode_http_text(raw, ctype).encode("utf-8", errors="replace").decode("utf-8")
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            text = json.dumps(json.loads(stripped), ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001
            pass
    if total_bytes > max_bytes:
        text += f"\n<truncated, total {total_bytes} bytes>"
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
        extract = rule.get("extract") or {}
        raw = None
        try:
            raw = _extract_value(
                flow, extract if isinstance(extract, dict) else {}, side=side,
                max_input_bytes=max_input_bytes,
            )
            if raw is None or raw == "":
                ctx.log.warn(
                    f"[decode] {name}/{side} matched {flow.request.pretty_url} "
                    f"but extract empty (from={extract!r})"
                )
                continue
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
    _begin_request(flow)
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
