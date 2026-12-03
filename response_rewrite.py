"""Validated, reloadable rules that modify actual HTTP responses."""

from __future__ import annotations

import json
import re
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from mitmproxy import http


_MATCH_FIELDS = {
    "host_exact", "path_exact", "path_contains", "path_regex",
    "url_exact", "url_contains", "url_regex", "method", "status_code",
}
_RESPONSE_FIELDS = {"status_code", "json", "body", "headers"}
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_ENTITY_HEADERS = (
    "content-encoding", "content-length", "transfer-encoding", "trailer",
    "etag", "content-md5", "digest", "content-digest", "repr-digest",
    "content-range", "accept-ranges",
)


def _jsonc(text: str) -> str:
    """Remove comments and trailing commas without changing string contents."""
    out: list[str] = []
    i = 0
    in_string = False
    escaped = False
    while i < len(text):
        ch = text[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i + 2)
            i = len(text) if end == -1 else end
            out.append(" ")
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("Unterminated JSON comment")
            out.append("\n" * text[i:end + 2].count("\n") or " ")
            i = end + 2
        else:
            out.append(ch)
            i += 1

    stripped = "".join(out)
    out = []
    in_string = escaped = False
    for i, ch in enumerate(stripped):
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == ",":
            after = i + 1
            while after < len(stripped) and stripped[after].isspace():
                after += 1
            if after < len(stripped) and stripped[after] in "}]":
                continue
        out.append(ch)
    return "".join(out)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite numbers are not valid JSON")


def _keys(value: Any, allowed: set[str], where: str) -> None:
    if not isinstance(value, dict) or not set(value).issubset(allowed):
        raise ValueError(f"{where} must be an object with supported fields only")


def _status(value: Any, minimum: int, where: str) -> None:
    if type(value) is not int or not minimum <= value <= 599:
        raise ValueError(f"{where} must be an integer between {minimum} and 599")


def load_rules_file(path: Path) -> list[dict]:
    """Read the response section of one selected unified config."""
    # config_store also uses this module's JSONC parser and document validator.
    # Import lazily to keep both modules independently importable.
    from config_store import read_section

    return validate_rules_document(read_section(path, "response_rules"))


def validate_rules_document(document: Any) -> list[dict]:
    """Validate all response rules without performing file I/O."""
    _keys(document, {"rules"}, "Configuration")
    if not isinstance(document.get("rules"), list):
        raise ValueError("Configuration.rules must be an array")
    for index, rule in enumerate(document["rules"], 1):
        where = f"Rule {index}"
        _keys(rule, {"name", "enabled", "match", "response"}, where)
        if "name" in rule and (
            not isinstance(rule["name"], str) or not rule["name"].strip()
        ):
            raise ValueError(f"{where}.name must be a nonempty string")
        if "enabled" in rule and type(rule["enabled"]) is not bool:
            raise ValueError(f"{where}.enabled must be a boolean")
        match = rule.get("match")
        _keys(match, _MATCH_FIELDS, f"{where}.match")
        if not match:
            raise ValueError(f"{where}.match must not be empty")
        for key, raw_values in match.items():
            values = raw_values if isinstance(raw_values, list) else [raw_values]
            if not values:
                raise ValueError(f"{where}.match.{key} must not be empty")
            for value in values:
                if key == "status_code":
                    _status(value, 100, f"{where}.match.status_code")
                elif not isinstance(value, str) or not value.strip():
                    raise ValueError(f"{where}.match.{key} requires nonempty strings")
                elif key.endswith("_regex"):
                    try:
                        re.compile(value)
                    except re.error:
                        raise ValueError(f"{where}.match.{key} has an invalid regex") from None

        response = rule.get("response")
        _keys(response, _RESPONSE_FIELDS, f"{where}.response")
        if not response or set(response) == {"headers"} and not response["headers"]:
            raise ValueError(f"{where}.response requires an action")
        if "status_code" in response:
            _status(response["status_code"], 200, f"{where}.response.status_code")
        if "json" in response and "body" in response:
            raise ValueError(f"{where}.response.json and body are mutually exclusive")
        if response.get("status_code") == 206 and ("json" in response or "body" in response):
            raise ValueError(
                f"{where}.response cannot combine status_code 206 with a complete body replacement; "
                "use status_code 200 or omit it"
            )
        if "json" in response:
            # Also reject overflow-to-infinity numbers and unpaired surrogates.
            try:
                json.dumps(response["json"], ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (ValueError, UnicodeError):
                raise ValueError(f"{where}.response.json must be valid UTF-8 JSON") from None
        if "body" in response:
            if not isinstance(response["body"], str):
                raise ValueError(f"{where}.response.body must be a string")
            try:
                response["body"].encode("utf-8")
            except UnicodeError:
                raise ValueError(f"{where}.response.body must be valid UTF-8") from None
        if "headers" in response:
            headers = response["headers"]
            if not isinstance(headers, dict):
                raise ValueError(f"{where}.response.headers must be an object")
            seen: set[str] = set()
            for key, value in headers.items():
                if not _HEADER_NAME.fullmatch(key) or key.lower() in seen:
                    raise ValueError(f"{where}.response.headers has an invalid or repeated name")
                seen.add(key.lower())
                if key.lower() == "content-encoding":
                    raise ValueError(
                        f"{where}.response.headers cannot modify Content-Encoding; "
                        "body/json replacements automatically remove the original encoding"
                    )
                if value is not None and (
                    not isinstance(value, str)
                    or any(ord(ch) < 32 and ch != "\t" or ord(ch) == 127 for ch in value)
                ):
                    raise ValueError(f"{where}.response.headers requires safe strings or null")
                if isinstance(value, str):
                    try:
                        value.encode("utf-8")
                    except UnicodeError:
                        raise ValueError(f"{where}.response.headers must be valid UTF-8") from None
                if key.lower() == "transfer-encoding" and value is not None and value.lower() != "chunked":
                    raise ValueError(f"{where}.response.headers only supports chunked transfer encoding")
    return document["rules"]


def _matches(rule: dict, flow: http.HTTPFlow) -> bool:
    request = flow.request
    host = flow.metadata.get("xl_stat_log_host") or request.pretty_host
    url = flow.metadata.get("xl_stat_log_url") or request.pretty_url
    parsed = urlsplit(url)
    path = parsed.path or "/"
    path_query = path + ("?" + parsed.query if parsed.query else "")
    fields = {
        "host_exact": host,
        "path_exact": path,
        "path_contains": path_query,
        "path_regex": path_query,
        "url_exact": url,
        "url_contains": url,
        "url_regex": url,
        "method": request.method,
        "status_code": flow.response.status_code,
    }
    for key, raw_values in rule["match"].items():
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        actual = fields[key]
        if key in {"host_exact", "method"}:
            matched = any(actual.lower() == value.lower() for value in values)
        elif key.endswith("_contains"):
            matched = any(value in actual for value in values)
        elif key.endswith("_regex"):
            matched = any(re.search(value, actual) for value in values)
        else:
            matched = actual in values
        if not matched:
            return False
    return True


def _without(headers: http.Headers, keys: tuple[str, ...]) -> None:
    for key in keys:
        if key in headers:
            del headers[key]


def _rewrite(flow: http.HTTPFlow, action: dict) -> http.Response:
    response = flow.response.copy()
    body_changed = "json" in action or "body" in action
    status_code = action.get("status_code")
    if status_code is None and body_changed and response.status_code == 206:
        # Replacement bodies describe a complete representation, not the
        # original byte range or multipart boundary supplied by the server.
        status_code = 200
    if status_code is not None:
        response.status_code = status_code
        try:
            response.reason = HTTPStatus(response.status_code).phrase
        except ValueError:
            response.reason = ""

    body = response.raw_content
    if "json" in action:
        body = json.dumps(action["json"], ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        response.headers["content-type"] = "application/json; charset=utf-8"
    elif "body" in action:
        body = action["body"].encode("utf-8")
        content_type = response.headers.get("content-type", "text/plain")
        if content_type.split(";", 1)[0].strip().lower() == "multipart/byteranges":
            content_type = "text/plain"
        content_type = re.sub(r';\s*charset\s*=\s*(?:"[^"]*"|[^;]*)', "", content_type, flags=re.I)
        response.headers["content-type"] = content_type + "; charset=utf-8"

    for key, value in action.get("headers", {}).items():
        if value is None:
            _without(response.headers, (key,))
        else:
            response.headers[key] = value

    if flow.response.status_code == 206 and response.status_code != 206:
        _without(response.headers, ("content-range", "accept-ranges"))

    no_body_status = response.status_code in {204, 205, 304}
    head = flow.request.method.upper() == "HEAD"
    became_body_response = (
        flow.response.status_code in {204, 205, 304} and not no_body_status and not head
    )
    if body_changed or became_body_response or no_body_status and body or head and body:
        # A 304 may describe a cached entity's length/encoding even though no
        # entity was transferred. Those headers cannot frame a new 200 body.
        _without(response.headers, _ENTITY_HEADERS)
        response.trailers = None
        response.raw_content = body
        response.headers["content-length"] = str(len(body))
    # The wire body must be empty even if an explicit replacement was requested.
    if no_body_status or head:
        response.raw_content = b""
        _without(response.headers, ("transfer-encoding", "trailer"))
        response.trailers = None
        if response.status_code in {204, 304}:
            _without(response.headers, ("content-length",))
        elif response.status_code == 205:
            response.headers["content-length"] = "0"
    elif not body_changed:
        # Header edits must not create contradictory HTTP framing.
        if response.http_version.startswith("HTTP/2") or response.http_version.startswith("HTTP/3"):
            _without(response.headers, ("transfer-encoding",))
        if "transfer-encoding" in response.headers:
            _without(response.headers, ("content-length",))
        elif any(key.lower() in {"content-length", "transfer-encoding"} for key in action.get("headers", {})):
            response.headers["content-length"] = str(len(response.raw_content))
    if response.http_version.startswith("HTTP/1") and "chunked" not in response.headers.get("transfer-encoding", "").lower():
        # HTTP/1 trailers can only be sent using chunked framing. HTTP/2 and
        # HTTP/3 carry trailers independently, so retain them in those versions.
        _without(response.headers, ("trailer",))
        response.trailers = None
    return response


class ResponseRewriter:
    """Reload one selected path; a bad edit never replaces the last valid rules."""

    def __init__(self, path: Path, warn: Callable[[str], None]) -> None:
        self.path = Path(path).resolve()
        self.warn = warn
        self._signature = self._stat()
        self.rules = load_rules_file(self.path)
        self._last_warning: tuple | None = None
        self._apply_warnings: set[tuple] = set()

    def _stat(self) -> tuple[int, int]:
        stat = self.path.stat()
        return stat.st_mtime_ns, stat.st_size

    def _reload(self) -> None:
        signature = None
        try:
            signature = self._stat()
            if signature == self._signature and self._last_warning is None:
                return
            rules = load_rules_file(self.path)
        except (OSError, ValueError) as exc:
            warning = (signature, type(exc).__name__)
            if warning != self._last_warning:
                self.warn(f"Response rewrite configuration reload failed ({type(exc).__name__}); retaining previous rules.")
                self._last_warning = warning
            self._signature = signature
            return
        self.rules = rules
        self._signature = signature
        self._last_warning = None
        self._apply_warnings.clear()

    def _warn_apply(self, index: int, reason: str) -> None:
        key = (index, reason)
        if key not in self._apply_warnings:
            self.warn(f"Response rewrite rule {index} skipped: {reason}.")
            self._apply_warnings.add(key)

    def apply(self, flow: http.HTTPFlow) -> str | None:
        self._reload()
        if flow.response is None:
            return None
        for index, rule in enumerate(self.rules, 1):
            if not rule.get("enabled", True):
                continue
            try:
                if not _matches(rule, flow):
                    continue
                if flow.response.stream or flow.response.raw_content is None:
                    self._warn_apply(index, "response body is streamed or unavailable")
                    return None
                replacement = _rewrite(flow, rule["response"])
            except (ValueError, TypeError, UnicodeError) as exc:
                self._warn_apply(index, f"unable to apply safely ({type(exc).__name__})")
                return None
            flow.backup()
            flow.response = replacement
            return rule.get("name", f"rule-{index}")
        return None
