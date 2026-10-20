"""Validated host routing shared by the launcher and mitmproxy addon."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field


def _domain(value: str, *, location: str) -> str:
    value = value.strip().removesuffix(".")
    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"{location}: invalid hostname {value!r}") from exc
    if not normalized or len(normalized) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in normalized.split(".")
    ):
        raise ValueError(f"{location}: expected a hostname without scheme, port or path")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        # Reject malformed dotted IPv4 addresses instead of treating them as DNS.
        if re.fullmatch(r"[0-9.]+", normalized):
            raise ValueError(f"{location}: expected a hostname, not an IP address")
        return normalized
    raise ValueError(f"{location}: expected a hostname, not an IP address")


def _source(value: object, *, location: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{location}: hostname keys must be strings")
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return _domain(candidate, location=location)


def _lookup_key(host: str) -> str:
    try:
        return _source(host, location="host")
    except ValueError:
        return host.strip().rstrip(".").lower()


@dataclass
class HostMapConfig:
    hosts: dict[str, str] = field(default_factory=dict)
    host_rewrite: dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.hosts or self.host_rewrite)

    def __len__(self) -> int:
        return len(self.hosts) + len(self.host_rewrite)

    def resolve(self, host: str) -> tuple[str, str]:
        """Rewrite once, then look up the resulting hostname's connection IP."""
        key = _lookup_key(host)
        logical_host = self.host_rewrite.get(key)
        if logical_host is not None:
            return logical_host, self.hosts.get(logical_host, logical_host)
        if key in self.hosts:
            return key, self.hosts[key]
        return host, host

    def connection_host(self, logical_host: str) -> str:
        """Look up an already rewritten hostname without rewriting it again."""
        return self.hosts.get(_lookup_key(logical_host), logical_host)

    def to_dict(self) -> dict[str, dict[str, str]]:
        return {"hosts": dict(self.hosts), "host_rewrite": dict(self.host_rewrite)}


def parse_host_map(obj: object) -> HostMapConfig:
    """Accept grouped config and the former flat hostname-to-IP/domain mapping.

    Empty/null values in legacy files remain disabled entries. Grouped files
    require explicit, valid entries so configuration mistakes fail at startup.
    """
    if not isinstance(obj, dict):
        raise ValueError("host map must be an object")
    grouped = bool({"hosts", "host_rewrite"}.intersection(obj)) or any(
        isinstance(value, dict) for value in obj.values()
    )
    config = HostMapConfig()
    if grouped:
        unknown = set(obj) - {"hosts", "host_rewrite"}
        if unknown:
            raise ValueError(f"unknown host-map group(s): {', '.join(map(str, sorted(unknown, key=str)))}")
        groups = {name: obj.get(name, {}) for name in ("hosts", "host_rewrite")}
        for name, entries in groups.items():
            if not isinstance(entries, dict):
                raise ValueError(f"{name}: expected an object")
            for source, target in entries.items():
                location = f"{name}[{source!r}]"
                key = _source(source, location=location)
                if not isinstance(target, str) or not target.strip():
                    raise ValueError(f"{location}: target must be a non-empty string")
                if name == "hosts":
                    try:
                        value = str(ipaddress.ip_address(target.strip()))
                    except ValueError as exc:
                        raise ValueError(f"{location}: target must be an IPv4 or IPv6 address") from exc
                else:
                    value = _domain(target, location=location)
                destination = getattr(config, name)
                if key in destination:
                    raise ValueError(f"{location}: duplicate hostname after normalization")
                destination[key] = value
        return config

    seen: set[str] = set()
    for source, target in obj.items():
        if target is None or (isinstance(target, str) and not target.strip()):
            continue
        location = f"host_map[{source!r}]"
        key = _source(source, location=location)
        if not isinstance(target, str):
            raise ValueError(f"{location}: target must be a string or null")
        if key in seen:
            raise ValueError(f"{location}: duplicate hostname after normalization")
        seen.add(key)
        try:
            config.hosts[key] = str(ipaddress.ip_address(target.strip()))
        except ValueError:
            config.host_rewrite[key] = _domain(target, location=location)
    return config
