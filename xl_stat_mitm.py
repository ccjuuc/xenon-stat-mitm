#!/usr/bin/env python3
"""
XL / xbase 迅数抓包工具（跨平台）。

一键：启动 mitmweb → 设置代理环境变量 → 启动 XunleiBrowser。

  xl_stat_mitm.exe          # Windows 打包产物（推荐分享）
  python3 xl_stat_mitm.py start
  start.cmd / ./start.sh    # 开发用，需本机 Python
"""

from __future__ import annotations

import argparse
import base64
import copy
import gzip
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from pathlib import Path

from response_rewrite import load_rules_file
from host_mapping import HostMapConfig, parse_host_map
from config_store import (
    CONFIG_FILENAME, create_document, is_unified_path, read_json, read_section,
    validate_decode_rules, validate_document,
)


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _app_dir() -> Path:
    """Writable dir next to exe (or script). Log / user files live here."""
    if _frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _resource_dir() -> Path:
    """Bundled assets (PyInstaller _MEIPASS) or script dir."""
    if _frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


HERE = _app_dir()
ADDON = (
    (HERE / "decode_xl_stat_mitm.py")
    if (HERE / "decode_xl_stat_mitm.py").is_file()
    else (_resource_dir() / "decode_xl_stat_mitm.py")
)
REQUIREMENTS = _resource_dir() / "requirements.txt"
TRAFFIC_LOG_DIR = HERE / "xl_stat_logs"
LOG = TRAFFIC_LOG_DIR / "xl_stat_decoded.log"


def _reset_decode_log() -> None:
    """Recreate decode + per-host traffic logs so each restart starts fresh."""
    TRAFFIC_LOG_DIR.mkdir(parents=True, exist_ok=True)
    for child in TRAFFIC_LOG_DIR.iterdir():
        if child.is_file():
            try:
                child.unlink()
            except OSError:
                pass
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("w", encoding="utf-8"):
        pass
    os.environ["XL_STAT_DECODE_LOG"] = str(LOG)
    os.environ["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)


HOST_MAP_FILENAME = "host_map.json"
ENV_MAP_FILENAME = "env_map.json"
DECODE_RULES_FILENAME = "decode_rules.json"
RESPONSE_RULES_FILENAME = "response_rules.json"
BROWSER_ARGS_FILENAME = "browser_args.json"
ENV_HOST_MAP_FILE = "XL_STAT_HOST_MAP_FILE"
ENV_ENV_MAP_FILE = "XL_STAT_ENV_MAP_FILE"
ENV_DECODE_RULES_FILE = "XL_STAT_DECODE_RULES_FILE"
ENV_RESPONSE_RULES_FILE = "XL_STAT_RESPONSE_RULES_FILE"
ENV_BROWSER_ARGS_FILE = "XL_STAT_BROWSER_ARGS_FILE"
ENV_WEB_TOKEN = "XL_STAT_WEB_TOKEN"
CONFIG_FILENAMES = (
    HOST_MAP_FILENAME, ENV_MAP_FILENAME, DECODE_RULES_FILENAME, RESPONSE_RULES_FILENAME,
    BROWSER_ARGS_FILENAME,
)
CONFIG_ENV_VARS = (
    ENV_HOST_MAP_FILE, ENV_ENV_MAP_FILE, ENV_DECODE_RULES_FILE,
    ENV_RESPONSE_RULES_FILE, ENV_BROWSER_ARGS_FILE,
)
DEFAULT_RESPONSE_RULES: dict = {"rules": []}
DEFAULT_BROWSER_ARGS: dict = {"args": []}
os.environ.setdefault("XL_STAT_DECODE_LOG", str(LOG))
os.environ.setdefault("XL_STAT_TRAFFIC_LOG_DIR", str(TRAFFIC_LOG_DIR))

# Built-in browser environment defaults for a new unified config.json.
# Placeholders: {host} / {port} / {web_port} replaced at launch time.
DEFAULT_ENV_MAP: dict[str, str] = {
    "_XL_STAT_5128fec1-a854-489a-9c56-9e022f487759_": "1",
    "_XL_STAT_Proxy_Host": "{host}",
    "_XL_STAT_Proxy_Port": "{port}",
}

# Built-in decode rules for a new unified config.json.
DEFAULT_MAX_INPUT_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
DEFAULT_LOG_ROTATE_BYTES = 50 * 1024 * 1024
DEFAULT_LOG_BACKUPS = 3
DEFAULT_DECODE_RULES: dict = {
    "rules": [
        {
            "name": "xl-stat-data-list",
            "enabled": True,
            "on": "request",
            "match": {
                "host_exact": ["rcv-x.xunlei.com"],
                "method": ["POST"],
            },
            "extract": {
                "from": "form",
                "field": "data_list",
            },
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
}


def _fix_ssl_certs() -> None:
    """Frozen build: ensure certifi cacert.pem exists where OpenSSL/mitmproxy expect it."""
    if not _frozen():
        return
    mei = _resource_dir()
    candidates = [
        mei / "certifi" / "cacert.pem",
        mei / "cacert.pem",
    ]
    try:
        import certifi

        candidates.insert(0, Path(certifi.where()))
    except Exception:  # noqa: BLE001
        certifi = None  # type: ignore[assignment]

    src = next((p for p in candidates if p.is_file()), None)
    if src is None:
        print(
            "[WARN] bundled cacert.pem missing; TLS verify may fail",
            file=sys.stderr,
        )
        return

    if certifi is not None:
        dest = Path(certifi.where())
        if not dest.is_file():
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.resolve() != src.resolve():
                    dest.write_bytes(src.read_bytes())
            except OSError as e:
                print(f"[WARN] cannot materialize cacert.pem: {e}", file=sys.stderr)
                dest = src
        pem = str(dest if dest.is_file() else src)
    else:
        pem = str(src)

    os.environ["SSL_CERT_FILE"] = pem
    os.environ["REQUESTS_CA_BUNDLE"] = pem
    os.environ.setdefault("CURL_CA_BUNDLE", pem)


_fix_ssl_certs()

DEFAULT_PROXY_PORT = 8866
DEFAULT_WEB_PORT = 8081


def _die(msg: str, code: int = 1) -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)
    raise SystemExit(code)


def _parse_str_map_obj(obj: object) -> dict[str, str]:
    if not isinstance(obj, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in obj.items():
        key = str(k).strip()
        if not key:
            continue
        out[key] = "" if v is None else str(v)
    return out


def ensure_user_config_file() -> Path:
    return resolve_runtime_config_files()[HOST_MAP_FILENAME]


def _profile_files() -> dict[str, Path]:
    """Match EXE config names case-insensitively, including in source mode."""
    return {path.name.casefold(): path for path in HERE.iterdir() if path.is_file()}


def _resolve_config_index(
    files: dict[str, Path], browser: Path | None, exe_index: int | str | None,
) -> int | str | None:
    if browser is None or exe_index is not None:
        return exe_index
    suffixes = re.escape(CONFIG_FILENAME)
    pattern = re.compile(
        rf"{re.escape(browser.stem)}_([1-9][0-9]*)_(?:{suffixes})",
        re.IGNORECASE,
    )
    indices = [
        int(match.group(1))
        for name in files
        if (match := pattern.fullmatch(name))
    ]
    return max(indices, default=None)


def select_config_files(
    browser: Path | None = None, exe_index: int | str | None = None,
) -> dict[str, Path]:
    """Select one unified configuration for all five internal section keys."""
    return resolve_runtime_config_files(browser, exe_index)


class RuntimeConfigPaths(dict[str, Path]):
    """The five section keys share one path; creation may consume CLI arguments."""

    cli_args_saved = False


def _default_config_document() -> dict:
    return copy.deepcopy({
        "version": 1,
        "host_map": {"hosts": {}, "host_rewrite": {}},
        "env_map": DEFAULT_ENV_MAP,
        "browser_args": DEFAULT_BROWSER_ARGS,
        "decode_rules": DEFAULT_DECODE_RULES,
        "response_rules": DEFAULT_RESPONSE_RULES,
    })


def resolve_runtime_config_files(
    browser: Path | None = None, exe_index: int | str | None = None,
    cli_args: list[str] | None = None,
) -> RuntimeConfigPaths:
    """Select or create one independent profile for all runtime configuration."""
    files = _profile_files()
    exe_index = _resolve_config_index(files, browser, exe_index)
    prefix = "" if browser is None else browser.stem + "_"
    if browser is not None and exe_index is not None:
        prefix += str(exe_index) + "_"
    filename = prefix + CONFIG_FILENAME
    path = files.get(filename.casefold(), HERE / filename)
    created = False
    try:
        if not path.exists():
            # A matching bundled profile is a fresh-install template, never
            # another named environment. EXE/global defaults are next choices.
            resource_dir = _resource_dir()
            resource_files = (
                {item.name.casefold(): item for item in resource_dir.iterdir() if item.is_file()}
                if resource_dir.is_dir() else {}
            )
            template = resource_files.get(filename.casefold())
            if template is None:
                names = []
                if browser is not None and exe_index is not None:
                    names.append(f"{browser.stem}_{CONFIG_FILENAME}")
                names.append(CONFIG_FILENAME)
                template = next((files[name.casefold()] for name in names if name.casefold() in files), None)
                if template is None:
                    template = next((resource_files[name.casefold()] for name in names if name.casefold() in resource_files), None)
            document = (
                copy.deepcopy(validate_document(read_json(template)))
                if template is not None else _default_config_document()
            )
            if cli_args:
                # Initial creation remembers the exact target argument defaults.
                validate_document(document)
                configured = document.get("browser_args", {}).get("args", [])
                document["browser_args"] = {"args": merge_browser_args(configured, cli_args)}
            created = create_document(path, document)
            if created:
                print(f"Created unified config: {path}")
        # Also validate the winner if another process created it concurrently.
        validate_document(read_json(path))
    except (OSError, ValueError) as exc:
        _die(f"invalid unified config ({path}): {exc}")
    paths = RuntimeConfigPaths({name: path for name in CONFIG_FILENAMES})
    paths.cli_args_saved = created and bool(cli_args)
    return paths


def _runtime_browser_args(config_paths: dict[str, Path], cli_args: list[str]) -> list[str]:
    configured, _ = load_browser_args_beside_exe(config_paths[BROWSER_ARGS_FILENAME])
    if getattr(config_paths, "cli_args_saved", False):
        return configured
    return merge_browser_args(configured, cli_args)


def _inherited_config_path() -> Path:
    inherited = {Path(os.environ[key]).resolve() for key in CONFIG_ENV_VARS if os.environ.get(key)}
    if not inherited:
        return ensure_user_config_file().resolve()
    if len(inherited) != 1:
        _die("all XL_STAT_*_FILE settings must select the same unified config")
    path = inherited.pop()
    if not is_unified_path(path):
        _die(f"unsupported configuration filename: {path}; use config.json or <EXE>[_<INDEX>]_config.json")
    return path


def load_host_map_beside_exe(
    path: Path | None = None,
) -> tuple[HostMapConfig, Path]:
    """Load the selected file; invalid profiles must not switch environments."""
    path = path if path is not None else ensure_user_config_file()
    if path.is_file():
        try:
            obj = read_section(path, "host_map")
            host_map = parse_host_map(obj)
        except Exception as e:  # noqa: BLE001
            _die(f"invalid host map JSON ({path}): {e}")
    else:
        _die(f"host map file missing: {path}")
    return host_map, path


def load_env_map_beside_exe(
    path: Path | None = None,
) -> tuple[dict[str, str], Path]:
    """Load the selected browser environment without merging defaults."""
    path = path if path is not None else ensure_user_config_file()
    if path.is_file():
        try:
            obj = read_section(path, "env_map")
            if not isinstance(obj, dict) or any(
                isinstance(value, (dict, list)) for value in obj.values()
            ):
                raise ValueError("expected an object mapping environment keys to scalar values")
            env_map = _parse_str_map_obj(obj)
        except Exception as e:  # noqa: BLE001
            _die(f"invalid env map JSON ({path}): {e}")
    else:
        _die(f"env map file missing: {path}")
    return env_map, path


def apply_host_map_env(host_map_file: Path) -> None:
    """Tell mitm addon to load host map from exe-side JSON file."""
    os.environ[ENV_HOST_MAP_FILE] = str(host_map_file.resolve())


def apply_decode_rules_env(decode_rules_file: Path) -> None:
    """Tell mitm addon to load decode rules from exe-side JSON file."""
    os.environ[ENV_DECODE_RULES_FILE] = str(decode_rules_file.resolve())


def _print_str_map(title: str, mapping: dict[str, str], source: str = "") -> None:
    label = f"{title}{f' ({source})' if source else ''}:"
    print(label)
    if not mapping:
        print("  (empty)")
        return
    for key, value in mapping.items():
        print(f"  {key}={value}")


def load_decode_rules_beside_exe(path: Path | None = None) -> tuple[list, Path]:
    path = path if path is not None else ensure_user_config_file()
    if path.is_file():
        try:
            rules = validate_decode_rules(read_section(path, "decode_rules"))
        except Exception as e:  # noqa: BLE001
            _die(f"invalid decode rules JSON ({path}): {e}")
    else:
        _die(f"decode rules file missing: {path}")
    enabled = [
        r for r in rules
        if isinstance(r, dict) and r.get("enabled", True) is not False
    ]
    return enabled, path


def load_response_rules_beside_exe(path: Path | None = None) -> tuple[list, Path]:
    path = path if path is not None else ensure_user_config_file()
    try:
        rules = load_rules_file(path)
    except (OSError, ValueError) as e:
        _die(f"invalid response rules config ({path}): {e}")
    return [rule for rule in rules if rule.get("enabled", True)], path


def load_browser_args_beside_exe(path: Path | None = None) -> tuple[list[str], Path]:
    """Load one complete target-program argv config; an empty object disables it."""
    path = path if path is not None else ensure_user_config_file()
    try:
        obj = read_section(path, "browser_args")
        if not isinstance(obj, dict):
            raise ValueError("expected an object containing args")
        unknown = set(obj) - {"args"}
        if unknown:
            raise ValueError(f"unknown fields: {', '.join(sorted(unknown))}")
        args = obj.get("args", [])
        if not isinstance(args, list):
            raise ValueError("args must be an array of strings")
        for index, arg in enumerate(args):
            if not isinstance(arg, str):
                raise ValueError(f"args[{index}] must be a string")
            if "\x00" in arg:
                raise ValueError(f"args[{index}] must not contain NUL")
    except (OSError, ValueError) as e:
        _die(f"invalid browser args config ({path}): {e}")
    return list(args), path


def _resolve_and_apply_configs(
    args: argparse.Namespace | None = None, *, config_paths: dict[str, Path] | None = None,
) -> dict[str, Path]:
    if config_paths is None:
        exe_index = getattr(args, "exe_index", None)
        browser_arg = getattr(args, "browser", None)
        has_target = (
            getattr(args, "cmd", None) in ("start", "browser")
            or bool(browser_arg)
            or exe_index is not None
        )
        browser = resolve_browser(browser_arg) if has_target else None
        config_paths = resolve_runtime_config_files(
            browser, exe_index, getattr(args, "browser_args", None),
        )
    selected_paths = {path.resolve() for path in config_paths.values()}
    if len(selected_paths) != 1 or any(not is_unified_path(path) for path in selected_paths):
        _die("all configuration sections must use one unified config.json file")
    for path in selected_paths:
        try:
            validate_document(read_json(path))
        except (OSError, ValueError) as exc:
            _die(f"invalid unified config ({path}): {exc}")
    host_map, host_path = load_host_map_beside_exe(config_paths[HOST_MAP_FILENAME])
    _, env_path = load_env_map_beside_exe(config_paths[ENV_MAP_FILENAME])
    rules, rules_path = load_decode_rules_beside_exe(config_paths[DECODE_RULES_FILENAME])
    response_rules, response_path = load_response_rules_beside_exe(config_paths[RESPONSE_RULES_FILENAME])
    _, browser_args_path = load_browser_args_beside_exe(config_paths[BROWSER_ARGS_FILENAME])
    apply_host_map_env(host_path)
    os.environ[ENV_ENV_MAP_FILE] = str(env_path.resolve())
    apply_decode_rules_env(rules_path)
    os.environ[ENV_RESPONSE_RULES_FILE] = str(response_path.resolve())
    os.environ[ENV_BROWSER_ARGS_FILE] = str(browser_args_path.resolve())
    print(f"Browser env config: {env_path}")
    print(f"Browser args config: {browser_args_path}")
    print(f"Host map ({host_path}):")
    if not host_map:
        print("  (empty — no rewrite)")
    else:
        for label, mappings in (("host_rewrite", host_map.host_rewrite), ("hosts", host_map.hosts)):
            print(f"  {label}:")
            for src, dst in mappings.items():
                print(f"    {src} → {dst}")

    print(f"Decode rules ({rules_path}):")
    if not rules:
        print("  (empty — no decode)")
    else:
        for rule in rules:
            name = rule.get("name") or "?"
            side = rule.get("on") or rule.get("side") or "request"
            match = rule.get("match") or {}
            extract = rule.get("extract") or {}
            pipeline = rule.get("pipeline") or []
            parts: list[str] = []
            for step in pipeline:
                if isinstance(step, dict):
                    op = step.get("op")
                    if op:
                        parts.append(str(op))
                    elif len(step) == 1:
                        parts.append(str(next(iter(step))))
                    else:
                        parts.append("obj")
                else:
                    parts.append(str(step))
            print(
                f"  [{name}/{side}] match={match} extract={extract} "
                f"pipeline={'|'.join(parts)}"
            )
    print(f"Response rules ({response_path}): {len(response_rules)} enabled")
    return config_paths


def _expand_env_map_value(template: str, host: str, port: int, web_port: int = DEFAULT_WEB_PORT) -> str:
    """Replace {host}/{port}/{web_port} placeholders in env_map values."""
    return (
        template.replace("{host}", host)
        .replace("{port}", str(port))
        .replace("{web_port}", str(web_port))
    )


def default_browser_path() -> Path:
    """%LOCALAPPDATA%/XunleiBrowser/Application/XunleiBrowser.exe"""
    local = os.environ.get("LOCALAPPDATA")
    if not local and sys.platform == "win32":
        local = str(Path.home() / "AppData" / "Local")
    if not local:
        _die("LOCALAPPDATA not set (Windows expected for default browser path)")
    return (
        Path(local) / "XunleiBrowser" / "Application" / "XunleiBrowser.exe"
    )


def resolve_browser(path: str | None) -> Path:
    """CLI --browser= / --exe= / --path=, else env XL_STAT_BROWSER, else default."""
    raw = (path or "").strip()
    if not raw:
        raw = (
            os.environ.get("XL_STAT_BROWSER")
            or os.environ.get("XL_STAT_BROWSER_PATH")
            or ""
        ).strip()
    if raw:
        return Path(raw)
    return default_browser_path()


def _add_browser_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--browser",
        "--exe",
        "--path",
        dest="browser",
        default="",
        metavar="PATH",
        help=(
            "browser program path, use --browser=PATH "
            "(default: %%LOCALAPPDATA%%/XunleiBrowser/Application/XunleiBrowser.exe; "
            "or env XL_STAT_BROWSER)"
        ),
    )


def _parse_exe_index(value: str) -> int | str:
    if re.fullmatch(r"[1-9][0-9]*", value):
        return int(value)
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value):
        return value
    raise argparse.ArgumentTypeError(
        "EXE index must be a positive integer (1, 2, ...) or a name "
        "starting with a letter and containing only letters, digits, '_' or '-' "
        "(e.g. test, online)"
    )


def _add_config_index_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--exe-index",
        type=_parse_exe_index,
        metavar="INDEX",
        help=(
            "select <EXE>_<INDEX>_config.json; INDEX can be 1, 2, test, online, etc. "
            "Default: highest numeric index, or <EXE>_config.json. "
            "Missing profiles are created from EXE/shared unified templates."
        ),
    )


def cmd_install(_: argparse.Namespace) -> None:
    if _frozen():
        _die("frozen exe already bundles mitmproxy; install not needed")
    if not REQUIREMENTS.is_file():
        _die(f"requirements missing: {REQUIREMENTS}")
    subprocess.check_call(
        [sys.executable, "-m", "pip", "install", "-r", str(REQUIREMENTS)]
    )
    print("mitmproxy installed OK")


def _ensure_mitmproxy() -> None:
    try:
        import mitmproxy  # noqa: F401
    except ImportError:
        if _frozen():
            _die("mitmproxy missing inside exe — rebuild with build_windows.cmd")
        print("mitmproxy not found, installing...")
        cmd_install(argparse.Namespace())


def _self_argv(*args: str) -> list[str]:
    """Re-invoke this tool (script or frozen exe)."""
    if _frozen():
        return [sys.executable, *args]
    return [sys.executable, str(Path(__file__).resolve()), *args]


def _apply_proxy_env(
    host: str,
    port: int,
    web_port: int = DEFAULT_WEB_PORT,
    *,
    env_map_path: Path | None = None,
) -> tuple[dict[str, str], dict[str, str], Path]:
    """Return (full process env, applied env_map entries, env_map path)."""
    env_map, path = load_env_map_beside_exe(env_map_path)
    applied = {
        key: _expand_env_map_value(raw, host, port, web_port)
        for key, raw in env_map.items()
    }
    env = os.environ.copy()
    env.update(applied)
    env.pop(ENV_WEB_TOKEN, None)
    env["XL_STAT_DECODE_LOG"] = str(LOG)
    env["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)
    return env, applied, path


def _port_open(host: str, port: int) -> bool:
    host = _probe_host(host)
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def _probe_host(host: str) -> str:
    """Connect locally when the requested bind address is a wildcard."""
    return {"0.0.0.0": "127.0.0.1", "::": "::1", "": "127.0.0.1"}.get(host, host)


def _wait_port(host: str, port: int, timeout_s: float = 20.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _port_open(host, port):
            return True
        time.sleep(0.2)
    return False


def _wait_port_closed(host: str, port: int, timeout_s: float = 5.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if not _port_open(host, port):
            return True
        time.sleep(0.15)
    return not _port_open(host, port)


def _path_identity(path: str | Path) -> str:
    return os.path.normcase(os.path.realpath(os.path.expanduser(str(path))))


def _windows_command_argv(command: str) -> list[str]:
    """Use Windows' argv parser so quoted executable paths remain exact."""
    import ctypes
    from ctypes import wintypes

    count = ctypes.c_int()
    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    parse.restype = ctypes.POINTER(wintypes.LPWSTR)
    result = parse(command, ctypes.byref(count))
    if not result:
        return []
    try:
        return [result[i] for i in range(count.value)]
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [wintypes.HLOCAL]
        free.restype = wintypes.HLOCAL
        free(result)


def _process_snapshot() -> dict[int, tuple[str, list[str]]]:
    """Return readable executable paths/argv, never infer identity from a name."""
    processes: dict[int, tuple[str, list[str]]] = {}
    if sys.platform == "win32":
        command = (
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
            "Get-CimInstance Win32_Process -ErrorAction Stop | "
            "Select-Object ProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress"
        )
        output = subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            encoding="utf-8-sig", timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        rows = json.loads(output) or []
        for row in rows if isinstance(rows, list) else [rows]:
            if row.get("ExecutablePath"):
                processes[int(row["ProcessId"])] = (
                    row["ExecutablePath"],
                    _windows_command_argv(row.get("CommandLine") or ""),
                )
        return processes
    proc = Path("/proc")
    if proc.is_dir():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                executable = os.readlink(entry / "exe")
                argv = (entry / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
                processes[int(entry.name)] = (executable, [os.fsdecode(arg) for arg in argv])
            except OSError:
                continue  # Process exited or its identity is not readable.
        return processes
    # macOS: -ww prevents command truncation. comm is read separately because
    # executable paths may contain spaces; unreadable identities stay unknown.
    output = subprocess.check_output(["ps", "-axo", "pid="], text=True, timeout=10)
    for pid in output.split():
        if not pid.isdigit():
            continue
        try:
            executable = subprocess.check_output(
                ["ps", "-p", pid, "-ww", "-o", "comm="], text=True, timeout=5,
            ).strip()
            argv = subprocess.check_output(
                ["ps", "-p", pid, "-ww", "-o", "args="], text=True, timeout=5,
            ).strip()
            if os.path.isabs(executable):
                processes[int(pid)] = (executable, shlex.split(argv))
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
    return processes


def _is_our_proxy(process: tuple[str, list[str]] | None) -> bool:
    if process is None:
        return False
    executable, argv = process
    interpreters = {_path_identity(sys.executable)}
    if not _frozen():
        # On Windows a venv redirector launches the base interpreter; CIM
        # reports that image while argv still points at this checkout's script.
        interpreters.add(_path_identity(getattr(sys, "_base_executable", sys.executable)))
    if _path_identity(executable) not in interpreters:
        return False
    if _frozen():
        command = argv[1:]
    else:
        if len(argv) < 3 or _path_identity(argv[1]) != _path_identity(__file__):
            return False
        command = argv[2:]
    return bool(command and command[0] in {"_mitmweb_fg", "web", "dump"})


class _ListenerPids(list[int]):
    """Owners plus uncertainty that must prevent destructive cleanup."""

    def __init__(self, pids=(), *, unverified=False, ambiguous=()):
        super().__init__(sorted(set(pids)))
        self.unverified = unverified
        self.ambiguous = set(ambiguous)


def _binding_addresses(host: str) -> set:
    host = host.strip().strip("[]")
    if host in {"", "*"}:
        return {ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("::")}
    try:
        address = ipaddress.ip_address(host)
        return {getattr(address, "ipv4_mapped", None) or address}
    except ValueError:
        addresses = set()
        for family, _, _, _, endpoint in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            if family in (socket.AF_INET, socket.AF_INET6):
                address = ipaddress.ip_address(endpoint[0])
                addresses.add(getattr(address, "ipv4_mapped", None) or address)
        if not addresses:
            raise ValueError(f"cannot resolve bind address: {host}")
        return addresses


def _listener_endpoint(local: str) -> tuple[str, int] | None:
    address, separator, port = local.rpartition(":")
    if not separator or not address or not port.isdigit():
        return None
    return address.strip("[]"), int(port)


def _binding_overlap(local: str, requested: set) -> bool | None:
    """True: definite overlap; None: family/dual-stack ambiguity; False: separate."""
    if local == "*":
        # ss/lsof may omit the socket family for wildcard listeners.
        return True if {address.version for address in requested} == {4, 6} else None
    try:
        address = ipaddress.ip_address(local)
        address = getattr(address, "ipv4_mapped", None) or address
    except ValueError:
        return None
    ambiguous = False
    for target in requested:
        if address.version == target.version:
            if address == target or address.is_unspecified or target.is_unspecified:
                return True
        elif (address.version == 6 and address.is_unspecified) or (
            target.version == 6 and target.is_unspecified
        ):
            # Listener listings cannot tell us whether IPV6_V6ONLY is enabled.
            ambiguous = True
    return None if ambiguous else False


def _pids_listening_on_port(port: int, host: str | None = None) -> list[int]:
    """Find owners whose local bindings overlap the requested TCP endpoint."""
    try:
        requested = _binding_addresses(host) if host is not None else None
    except (OSError, ValueError):
        return _ListenerPids(unverified=True)
    records: list[tuple[str, int | None]] = []

    def owners() -> _ListenerPids:
        certain, ambiguous = set(), set()
        unverified = False
        for address, pid in records:
            overlap = True if requested is None else _binding_overlap(address, requested)
            if overlap is False:
                continue
            if not pid:
                # Do not let a readable owner hide another unreadable socket
                # on the same endpoint (for example, SO_REUSEPORT listeners).
                unverified = True
            elif overlap is True:
                certain.add(pid)
            else:
                ambiguous.add(pid)
        return _ListenerPids(certain | ambiguous, unverified=unverified, ambiguous=ambiguous - certain)

    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["netstat", "-ano", "-p", "tcp"],
                text=True,
                errors="replace",
            )
        except Exception:  # noqa: BLE001
            return []
        for line in out.splitlines():
            # Proto  Local Address  Foreign Address  State  PID
            parts = line.split()
            if len(parts) < 5 or parts[3].upper() != "LISTENING":
                continue
            endpoint = _listener_endpoint(parts[1])
            if endpoint is None or endpoint[1] != port:
                continue
            try:
                pid = int(parts[-1])
            except ValueError:
                pid = None
            records.append((endpoint[0], pid))
        return owners()

    # Linux/macOS
    for cmd in (
        ["ss", "-lptn", f"sport = :{port}"],
        ["lsof", f"-iTCP:{port}", "-sTCP:LISTEN", "-n", "-P", "-Fpn"],
    ):
        try:
            out = subprocess.check_output(cmd, text=True, errors="replace")
        except Exception:  # noqa: BLE001
            continue
        if cmd[0] == "ss":
            for line in out.splitlines():
                parts = line.split()
                # ss normally starts with LISTEN; tolerate an optional Netid.
                state = 0 if parts and parts[0] == "LISTEN" else 1
                if len(parts) <= state + 3 or parts[state] != "LISTEN":
                    continue
                endpoint = _listener_endpoint(parts[state + 3])
                if endpoint is None or endpoint[1] != port:
                    continue
                pids = [int(value) for value in re.findall(r"\bpid=(\d+)\b", line)]
                records.extend((endpoint[0], pid) for pid in pids or [None])
        else:
            pid = None
            for line in out.splitlines():
                if re.fullmatch(r"p\d+", line):
                    pid = int(line[1:])
                    if requested is None:
                        records.append(("*", pid))
                elif line.startswith("n"):
                    endpoint = _listener_endpoint(line[1:])
                    if endpoint is not None and endpoint[1] == port:
                        records.append((endpoint[0], pid))
        result = owners()
        if result and not result.unverified and not result.ambiguous:
            return result
    return owners()


def _kill_pids(pids: list[int], label: str) -> list[int]:
    """Kill PIDs (never self). Returns PIDs we attempted to kill."""
    me = os.getpid()
    killed: list[int] = []
    for pid in sorted({p for p in pids if p and p != me}):
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                os.kill(pid, 15)
        except Exception:  # noqa: BLE001
            continue
        killed.append(pid)
    if killed:
        print(f"[kill] {label}: {killed}")
    return killed


def _stop_existing_mitm(host: str, port: int, web_port: int) -> None:
    """Stop only identified proxy listeners; preserve launchers and browsers."""
    endpoints = [(host, port), ("127.0.0.1", web_port)]
    endpoint_owners = [
        _pids_listening_on_port(value, host=address) for address, value in endpoints
    ]
    listeners = {pid for owners in endpoint_owners for pid in owners}
    definite = {
        pid for owners in endpoint_owners for pid in owners
        if pid not in getattr(owners, "ambiguous", ())
    }
    ambiguous = {
        pid for owners in endpoint_owners for pid in getattr(owners, "ambiguous", ())
    } - definite
    if ambiguous:
        _die(f"cannot confirm IPv4/IPv6 bind conflict for PID(s) {sorted(ambiguous)}; no process was stopped")
    if any(getattr(owners, "unverified", False) or (
        not owners and _port_open(address, value)
    ) for (address, value), owners in zip(endpoints, endpoint_owners)):
        _die("proxy/Web port is occupied but its owner cannot be verified; no process was stopped")
    if not listeners:
        return
    try:
        snapshot = _process_snapshot()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _die(f"cannot verify proxy port owners; no process was stopped: {exc}")
    unknown = [pid for pid in listeners if pid == os.getpid() or not _is_our_proxy(snapshot.get(pid))]
    if unknown:
        _die(f"proxy/Web port occupied by unrelated or unverifiable PID(s) {sorted(unknown)}; no process was stopped")
    # Validate the complete set before terminating any listener. In particular,
    # never terminate an old start launcher: its tree may contain the browser.
    _kill_pids(sorted(listeners), "previous proxy")
    if not all(_wait_port_closed(address, value, timeout_s=5.0) for address, value in endpoints):
        _die("proxy/Web port was not released; close its owner before retrying")


def _start_mitm_background(
    port: int, web_port: int, *, web_token: str | None = None, host: str = "127.0.0.1",
) -> subprocess.Popen:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    cmd = _self_argv(
        "_mitmweb_fg",
        "--host",
        host,
        "--port",
        str(port),
        "--web-port",
        str(web_port),
    )
    env = os.environ.copy()
    if web_token:
        env[ENV_WEB_TOKEN] = web_token
    else:
        env.pop(ENV_WEB_TOKEN, None)
    env["XL_STAT_DECODE_LOG"] = str(LOG)
    env["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)
    # The child always receives one pinned file for every section.
    config_path = _inherited_config_path()
    for key in CONFIG_ENV_VARS:
        env[key] = str(config_path)
    kwargs: dict = {"cwd": str(HERE), "env": env}
    if sys.platform == "win32":
        # Separate console so mitmweb stays visible / stoppable.
        kwargs["creationflags"] = subprocess.CREATE_NEW_CONSOLE  # type: ignore[attr-defined]
    else:
        kwargs["start_new_session"] = True
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.DEVNULL
    print(f"Starting mitmweb in background (proxy {port}, UI {web_port})...")
    return subprocess.Popen(cmd, **kwargs)


def _mitm_runtime_args(port: int, host: str = "127.0.0.1") -> list[str]:
    """Shared mitmproxy options for web/dump modes."""
    return [
        "-p",
        str(port),
        "--listen-host",
        host,
        "-s",
        str(ADDON),
        "--set",
        "ssl_insecure=true",
        "--set",
        # Host rewrites happen in the request hook. Lazy connections prevent
        # mitmproxy from connecting to the original HTTPS host before that hook.
        "connection_strategy=lazy",
    ]


def _mitm_runtime_options(port: int, host: str) -> dict:
    """Reapply owned options after mitmproxy reads its user's YAML settings."""
    return {
        "listen_host": host,
        "listen_port": port,
        "scripts": [str(ADDON)],
        "ssl_insecure": True,
        "connection_strategy": "lazy",
    }


def _mitmweb_parser(options):
    from mitmproxy.tools.cmdline import mitmweb

    parser = mitmweb(options)
    # mitmproxy's native run(extra=...) expects the dump parser's filter_args.
    # Web mode has no positional filter, so supply an empty value locally.
    parser.set_defaults(filter_args=[])
    return parser


def _run_mitmweb_fg(
    port: int, web_port: int, *, open_browser: bool = False, host: str = "127.0.0.1",
) -> None:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    # Child console (`_mitmweb_fg`) must also resolve configs itself.
    # Inherit exact paths so defaults/newer profiles cannot change the selection.
    path = _inherited_config_path()
    config_paths = {name: path for name in CONFIG_FILENAMES}
    _resolve_and_apply_configs(config_paths=config_paths)
    _reset_decode_log()
    print(f"Addon  : {ADDON}")
    print(f"Rules  : {os.environ.get(ENV_DECODE_RULES_FILE, '')}")
    print(f"Rewrite: {os.environ.get(ENV_RESPONSE_RULES_FILE, '')}")
    from mitmproxy.tools.main import run
    from mitmproxy.tools.web.master import WebMaster

    # mitmweb 12 requires authentication. The parent knows this per-run token
    # so it can open an authenticated UI after launching the proxied browser.
    web_token = os.environ.pop(ENV_WEB_TOKEN, "")
    password = ""
    if web_token:
        from argon2 import PasswordHasher

        password = PasswordHasher().hash(web_token)
    controlled = {
        **_mitm_runtime_options(port, host),
        "web_host": "127.0.0.1",
        "web_port": web_port,
        "web_open_browser": open_browser,
        "web_password": password,
    }
    sys.argv = ["mitmweb", *_mitm_runtime_args(port, host)]
    # extra is applied after native config.yaml/config.yml and CLI processing,
    # while retaining mitmproxy's existing confdir and trusted CA certificate.
    run(WebMaster, _mitmweb_parser, sys.argv[1:], extra=lambda _args: controlled)


def _require_browser(browser: Path) -> Path:
    browser = browser.expanduser().resolve(strict=False)
    if not browser.is_file():
        how = (
            'xl_stat_mitm.exe --browser="完整路径\\XunleiBrowser.exe"'
            if _frozen()
            else 'start.cmd --browser="完整路径\\XunleiBrowser.exe"'
        )
        _die(
            "未找到 XunleiBrowser.exe\n"
            f"  期望路径: {browser}\n"
            "  请先安装迅雷浏览器，或使用:\n"
            f"    {how}"
        )
    return browser


def _normalize_browser_args(extra_args: list[str] | None) -> list[str]:
    """Strip optional leading `--` separator used by argparse REMAINDER."""
    if not extra_args:
        return []
    if extra_args[0] == "--":
        return list(extra_args[1:])
    return list(extra_args)


def merge_browser_args(config_args: list[str], cli_args: list[str]) -> list[str]:
    """Let explicit CLI switches replace defaults without changing CLI order.

    An option followed by a non-option token is treated as ``--key value``.
    Use ``--key=value`` and a ``--`` separator for unambiguous positional args.
    The separator here belongs to the target program, not the tool's CLI.
    """
    def split_separator(args: list[str]) -> tuple[list[str], list[str], bool]:
        if "--" not in args:
            return list(args), [], False
        index = args.index("--")
        return list(args[:index]), list(args[index + 1:]), True

    def option_key(arg: str) -> str | None:
        return arg.split("=", 1)[0] if arg.startswith("-") and arg != "-" else None

    config_before, config_after, config_separator = split_separator(config_args)
    cli_before, cli_after, cli_separator = split_separator(cli_args)
    overrides = {key for arg in cli_before if (key := option_key(arg)) is not None}
    defaults: list[str] = []
    index = 0
    while index < len(config_before):
        arg = config_before[index]
        key = option_key(arg)
        end = index + 1
        if (
            key is not None
            and "=" not in arg
            and end < len(config_before)
            and option_key(config_before[end]) is None
        ):
            end += 1
        if key not in overrides:
            defaults.extend(config_before[index:end])
        index = end
    if config_separator:
        return defaults + cli_before + ["--"] + config_after + cli_after
    return defaults + cli_before + (["--"] + cli_after if cli_separator else [])


def _browser_already_running(browser: Path) -> list[int]:
    """Match the actual executable, not other installations with the same name."""
    try:
        snapshot = _process_snapshot()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _die(f"cannot inspect browser processes safely: {exc}")
    target = _path_identity(browser)
    return sorted(pid for pid, (executable, _) in snapshot.items() if _path_identity(executable) == target)


def _stop_existing_browser(browser: Path) -> None:
    """Kill --exe/--browser target if already running (Chromium reuses old process)."""
    existing = _browser_already_running(browser)
    if not existing:
        return
    print(
        f"[kill] 检测到已有 {browser.name} (PID {existing})，先结束再启动…"
    )
    _kill_pids(existing, str(browser))
    deadline = time.time() + 8.0
    while time.time() < deadline:
        if not _browser_already_running(browser):
            return
        time.sleep(0.2)
    left = _browser_already_running(browser)
    if left:
        _die(f"{browser} has not exited (PID {left}); no replacement browser was launched")


def _launch_browser(
    browser: Path,
    host: str,
    port: int,
    extra_args: list[str] | None = None,
    web_port: int = DEFAULT_WEB_PORT,
    *,
    env_map_path: Path | None = None,
    close_existing: bool = True,
) -> subprocess.Popen | None:
    browser = _require_browser(browser)
    env, applied, env_path = _apply_proxy_env(
        _probe_host(host), port, web_port, env_map_path=env_map_path,
    )
    if close_existing:
        _stop_existing_browser(browser)
    elif _browser_already_running(browser):
        print("[keep] Existing browser preserved; no replacement process launched.")
        print("[WARN] env_map and browser args cannot be applied to an existing process. "
              "Only traffic already configured to use this proxy can be captured.")
        return None
    # Callers have already consumed the tool separator and merged configured
    # arguments. Any remaining `--` belongs to the target program itself.
    browser_argv = [str(browser), *(extra_args or [])]
    _print_str_map("Browser env", applied, str(env_path))
    print(f"Starting: {subprocess.list2cmdline(browser_argv)}")
    return subprocess.Popen(browser_argv, env=env, cwd=str(browser.parent))


def _wait_launched_exe_exit(
    browser: Path,
    launched: subprocess.Popen | None,
    *,
    appear_timeout_s: float = 12.0,
    gone_stable_s: float = 1.2,
    poll_s: float = 0.4,
    handoff_s: float = 0.8,
) -> None:
    """Block until the launched browser has exited, then return."""
    name = browser.name
    print(f"等待 {name} 退出（关闭浏览器后本工具会自动退出）...")
    if sys.platform == "win32" or launched is None:
        appear_deadline = time.time() + appear_timeout_s
        seen = False
        while time.time() < appear_deadline:
            if _browser_already_running(browser):
                seen = True
                break
            if launched is not None and launched.poll() is not None:
                if handoff_s > 0:
                    time.sleep(handoff_s)
                seen = bool(_browser_already_running(browser))
                break
            time.sleep(min(poll_s, 0.25))
        if not seen and not _browser_already_running(browser):
            return
        gone_for = 0.0
        while True:
            if _browser_already_running(browser):
                gone_for = 0.0
            else:
                gone_for += poll_s
                if gone_for >= gone_stable_s:
                    return
            time.sleep(poll_s)
        return
    if launched is not None:
        launched.wait()


def _stop_mitm_child(
    mitm_proc: subprocess.Popen,
    host: str,
    port: int,
    web_port: int,
) -> None:
    print("正在结束本次启动的 mitmweb...")
    if mitm_proc.poll() is None:
        try:
            if sys.platform == "win32":
                # This handle is exclusively the _mitmweb_fg child created by
                # this launcher (never a start launcher/browser). Include its
                # venv redirector child, which otherwise survives terminate().
                result = subprocess.run(
                    ["taskkill", "/PID", str(mitm_proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=5,
                )
                if result.returncode:
                    mitm_proc.terminate()
            else:
                mitm_proc.terminate()
            mitm_proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            try:
                mitm_proc.kill()
                mitm_proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
    print("已退出。")


def cmd_start(args: argparse.Namespace) -> None:
    """Start mitmweb (if needed) + launch XunleiBrowser with proxy env."""
    host = args.host
    port = args.port
    web_port = args.web_port
    browser = resolve_browser(getattr(args, "browser", None))
    # Fail fast before starting mitmweb.
    browser = _require_browser(browser)

    print("=== XL Stat capture ===")
    print(f"Browser : {browser}")
    print(f"Proxy   : {host}:{port}")
    print(f"Web UI  : http://127.0.0.1:{web_port}")
    print(f"Log     : {LOG}")
    print(f"Traffic : {TRAFFIC_LOG_DIR / '<host>.log'}")
    cli_args = getattr(args, "browser_args", None) or []
    config_paths = _resolve_and_apply_configs(config_paths=resolve_runtime_config_files(
        browser, getattr(args, "exe_index", None), cli_args,
    ))
    browser_args = _runtime_browser_args(config_paths, cli_args)
    if browser_args:
        print(f"Args    : {browser_args}")
    print()

    _stop_existing_mitm(host, port, web_port)

    web_token = secrets.token_urlsafe(32)
    mitm_proc = _start_mitm_background(port, web_port, web_token=web_token, host=host)
    try:
        if not _wait_port(host, port, timeout_s=25):
            if mitm_proc.poll() is not None:
                _die(
                    "mitmweb exited early — try: "
                    + ("xl_stat_mitm.exe web" if _frozen() else "python xl_stat_mitm.py web")
                )
            _die(f"timeout waiting for proxy on {host}:{port}")
        print("Proxy is up.")

        # Apply proxy env before opening the UI: the default browser may be
        # Chromium, whose existing process would otherwise swallow this launch.
        launched = _launch_browser(
            browser, _probe_host(host), port, browser_args, web_port=web_port,
            env_map_path=config_paths[ENV_MAP_FILENAME],
            close_existing=not getattr(args, "no_close_browser", False),
        )
        ui = f"http://127.0.0.1:{web_port}/?token={urllib.parse.quote(web_token)}"
        print(f"mitmweb UI: {ui}")
        try:
            webbrowser.open(ui)
        except Exception:  # noqa: BLE001
            pass
        print()
        print("Done. Watch mitmweb UI, xl_stat_logs\\xl_stat_decoded.log, or xl_stat_logs\\<host>.log")
        print("关闭浏览器后，本工具会自动退出。")
        _wait_launched_exe_exit(browser, launched)
    except KeyboardInterrupt:
        print("Interrupted.")
    finally:
        _stop_mitm_child(mitm_proc, host, port, web_port)


def cmd_web(args: argparse.Namespace) -> None:
    os.environ.pop(ENV_WEB_TOKEN, None)
    print("=== mitmweb only ===")
    print(f"Proxy : {args.host}:{args.port}")
    print(f"Web UI: http://127.0.0.1:{args.web_port}")
    print(f"Log     : {LOG}")
    print(f"Traffic : {TRAFFIC_LOG_DIR / '<host>.log'}")
    _resolve_and_apply_configs(args)
    _stop_existing_mitm(args.host, args.port, args.web_port)
    _run_mitmweb_fg(args.port, args.web_port, open_browser=args.open_browser, host=args.host)


def cmd_mitmweb_fg(args: argparse.Namespace) -> None:
    # Spawned by `start` into a new console — must load configs here.
    _run_mitmweb_fg(args.port, args.web_port, host=args.host)


def cmd_dump(args: argparse.Namespace) -> None:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    _resolve_and_apply_configs(args)
    _reset_decode_log()
    from mitmproxy.tools.cmdline import mitmdump
    from mitmproxy.tools.dump import DumpMaster
    from mitmproxy.tools.main import run

    sys.argv = ["mitmdump", *_mitm_runtime_args(args.port, args.host)]
    print(f"mitmdump on {args.host}:{args.port}, log → {LOG} / {TRAFFIC_LOG_DIR}")
    controlled = _mitm_runtime_options(args.port, args.host)
    run(DumpMaster, mitmdump, sys.argv[1:], extra=lambda _args: controlled)


def cmd_browser_only(args: argparse.Namespace) -> None:
    browser = resolve_browser(getattr(args, "browser", None))
    browser = _require_browser(browser)
    cli_args = getattr(args, "browser_args", None) or []
    config_paths = _resolve_and_apply_configs(config_paths=resolve_runtime_config_files(
        browser, getattr(args, "exe_index", None), cli_args,
    ))
    env_map_path = config_paths[ENV_MAP_FILENAME]
    browser_args = _runtime_browser_args(config_paths, cli_args)
    _launch_browser(
        browser,
        args.host,
        args.port,
        browser_args,
        web_port=DEFAULT_WEB_PORT,
        env_map_path=env_map_path,
        close_existing=not getattr(args, "no_close_browser", False),
    )


def cmd_config(args: argparse.Namespace) -> None:
    """Create/validate the selected profile without launching any process."""
    paths = _resolve_and_apply_configs(args)
    print(f"Config valid: {paths[HOST_MAP_FILENAME]}")


def decode_data_list(raw: str) -> str:
    raw = raw.strip().strip('"')
    if "data_list=" in raw:
        import re

        m = re.search(r"data_list=([^&\s]+)", raw)
        if m:
            raw = m.group(1)
    if "H4sI" not in raw:
        raise ValueError("not a data_list payload (missing H4sI)")
    input_size = len(raw.encode("utf-8", errors="surrogateescape"))
    if input_size > DEFAULT_MAX_INPUT_BYTES:
        raise ValueError(
            "data_list input exceeds limit "
            f"({input_size} > {DEFAULT_MAX_INPUT_BYTES} bytes)"
        )
    b64 = urllib.parse.unquote(raw)
    data = base64.b64decode(b64)
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        decoded = stream.read(DEFAULT_MAX_OUTPUT_BYTES + 1)
    if len(decoded) > DEFAULT_MAX_OUTPUT_BYTES:
        raise ValueError(
            f"gzip output exceeds limit ({DEFAULT_MAX_OUTPUT_BYTES} bytes)"
        )
    text = decoded.decode("utf-8")
    try:
        return json.dumps(json.loads(text), ensure_ascii=False, indent=2)
    except json.JSONDecodeError:
        return text


def cmd_decode_file(args: argparse.Namespace) -> None:
    path = Path(args.path)
    raw = path.read_text(encoding="utf-8") if path.is_file() else args.path
    try:
        print(decode_data_list(raw))
    except ValueError as e:
        _die(str(e))


def cmd_decode_stdin(_: argparse.Namespace) -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        _die("stdin empty")
    try:
        print(decode_data_list(raw))
    except ValueError as e:
        _die(str(e))


def build_parser() -> argparse.ArgumentParser:
    try:
        from mitmproxy.version import VERSION
    except ImportError:
        VERSION = "not installed"
    p = argparse.ArgumentParser(
        prog="xl_stat_mitm",
        description="Capture & decode xbase XLAnalysis data_list",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  xl_stat_mitm.exe\n"
            '  xl_stat_mitm.exe --browser="D:\\path\\XunleiBrowser.exe"\n'
            '  xl_stat_mitm.exe --path="D:\\path\\XunleiBrowser.exe"\n'
            "  xl_stat_mitm.exe --browser=D:\\path\\XunleiBrowser.exe "
            "--xl-player-dev-url=http://127.0.0.1:9529/\n"
            "  xl_stat_mitm.exe start --port=8866\n"
            "  set XL_STAT_BROWSER=D:\\path\\XunleiBrowser.exe && xl_stat_mitm.exe\n"
            "\n"
            "Tool options use --key=value (e.g. --browser=PATH, --port=8866).\n"
            "Configs auto-loaded next to exe:\n"
            "  <EXE>_<INDEX>_config.json / <EXE>_config.json / config.json\n"
            "  INDEX: positive integer or name, e.g. 1, test, online\n"
            "  One independent file contains all five config sections.\n"
            "  Missing profiles are created from unified templates.\n"
            "  xl_stat_mitm.exe config --exe=PATH --exe-index=test --target-flag\n"
            "Other --key=value args are forwarded to the browser.\n"
        ),
    )
    p.add_argument(
        "--version", action="version",
        version=f"XL Stat MITM / mitmproxy {VERSION} / Python {sys.version.split()[0]}",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("install", help="pip install requirements")
    s.set_defaults(func=cmd_install)

    def _add_browser_passthrough(parser: argparse.ArgumentParser) -> None:
        # Kept for help text / compatibility; _parse_browser_command preserves
        # target argv separately, including flags without a leading `--` boundary.
        parser.add_argument(
            "browser_args",
            nargs="*",
            default=[],
            help=(
                "extra args forwarded to the browser "
                "(also: any unrecognized --key=value options are forwarded)"
            ),
        )

    s = sub.add_parser(
        "start",
        help="start mitmweb + set env + launch browser (default)",
    )
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    s.add_argument(
        "--no-close-browser", action="store_true",
        help="preserve an existing browser; env_map only applies to a new process",
    )
    _add_browser_arg(s)
    _add_config_index_arg(s)
    _add_browser_passthrough(s)
    s.set_defaults(func=cmd_start)

    s = sub.add_parser("browser", help="only set env + launch browser")
    s.add_argument(
        "--no-close-browser", action="store_true",
        help="preserve an existing browser; env_map only applies to a new process",
    )
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    _add_browser_arg(s)
    _add_config_index_arg(s)
    _add_browser_passthrough(s)
    s.set_defaults(func=cmd_browser_only)

    s = sub.add_parser("config", help="create or validate a unified config without starting processes")
    _add_browser_arg(s)
    _add_config_index_arg(s)
    _add_browser_passthrough(s)
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("web", help="mitmweb foreground only")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    s.add_argument("--open-browser", action="store_true")
    _add_browser_arg(s)
    _add_config_index_arg(s)
    s.set_defaults(func=cmd_web)

    s = sub.add_parser("_mitmweb_fg", help=argparse.SUPPRESS)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    s.set_defaults(func=cmd_mitmweb_fg)

    s = sub.add_parser("dump", help="mitmdump only")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    _add_browser_arg(s)
    _add_config_index_arg(s)
    s.set_defaults(func=cmd_dump)

    s = sub.add_parser("decode-file")
    s.add_argument("path")
    s.set_defaults(func=cmd_decode_file)

    s = sub.add_parser("decode-stdin")
    s.set_defaults(func=cmd_decode_stdin)

    return p


def _parse_browser_command(
    parser: argparse.ArgumentParser, argv: list[str],
) -> argparse.Namespace:
    """Extract exact tool options, leaving target argv in its original order."""
    value_options = {"--browser", "--exe", "--path", "--exe-index"}
    if argv[0] != "config":
        value_options.update(("--host", "--port"))
    if argv[0] == "start":
        value_options.add("--web-port")
    tool_args = [argv[0]]
    browser_args: list[str] = []
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == "--":
            # This is the tool's boundary. A second `--` is forwarded intact
            # when the target program itself needs an option terminator.
            browser_args.extend(argv[index + 1:])
            break
        name = arg.split("=", 1)[0]
        if name in value_options:
            tool_args.append(arg)
            if "=" not in arg and index + 1 < len(argv):
                index += 1
                tool_args.append(argv[index])
        elif (name == "--no-close-browser" and argv[0] != "config") or arg in ("-h", "--help"):
            tool_args.append(arg)
        else:
            browser_args.append(arg)
        index += 1
    args = parser.parse_args(tool_args)
    args.browser_args = browser_args
    return args


def main(argv: list[str] | None = None) -> None:
    # Double-click / bare exe → start
    # Also: xl_stat_mitm.exe --browser X → start --browser X
    if argv is None:
        argv = sys.argv[1:]
    subs = {
        "install",
        "start",
        "browser",
        "config",
        "web",
        "_mitmweb_fg",
        "dump",
        "decode-file",
        "decode-stdin",
    }
    if not argv:
        argv = ["start"]
    elif argv[0] not in subs and argv[0] not in ("-h", "--help", "--version"):
        argv = ["start", *argv]

    parser = build_parser()
    # Preserve target options and their separate values exactly.
    if argv and argv[0] in ("start", "browser", "config"):
        args = _parse_browser_command(parser, argv)
    else:
        args = parser.parse_args(argv)

    if getattr(args, "browser", None) == "":
        args.browser = ""
    args.func(args)


if __name__ == "__main__":
    main()
