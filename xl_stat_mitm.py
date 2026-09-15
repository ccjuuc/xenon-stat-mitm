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
import gzip
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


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
    return re.sub(r",(\s*[}\]])", r"\1", stripped)


def _loads_jsonc(text: str) -> Any:
    return json.loads(_strip_jsonc(text))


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
LOG = HERE / "xl_stat_decoded.log"
TRAFFIC_LOG_DIR = HERE / "xl_stat_logs"


def _reset_decode_log() -> None:
    """Recreate decode + per-host traffic logs so each restart starts fresh."""
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("w", encoding="utf-8"):
        pass
    TRAFFIC_LOG_DIR.mkdir(parents=True, exist_ok=True)
    for child in TRAFFIC_LOG_DIR.iterdir():
        if child.is_file():
            try:
                child.unlink()
            except OSError:
                pass
    os.environ["XL_STAT_DECODE_LOG"] = str(LOG)
    os.environ["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)


HOST_MAP_FILENAME = "host_map.json"
HOST_MAP_USER = HERE / HOST_MAP_FILENAME
HOST_MAP_BUNDLED = _resource_dir() / HOST_MAP_FILENAME
ENV_MAP_FILENAME = "env_map.json"
ENV_MAP_USER = HERE / ENV_MAP_FILENAME
ENV_MAP_BUNDLED = _resource_dir() / ENV_MAP_FILENAME
DECODE_RULES_FILENAME = "decode_rules.json"
DECODE_RULES_USER = HERE / DECODE_RULES_FILENAME
DECODE_RULES_BUNDLED = _resource_dir() / DECODE_RULES_FILENAME
ENV_HOST_MAP_FILE = "XL_STAT_HOST_MAP_FILE"
ENV_DECODE_RULES_FILE = "XL_STAT_DECODE_RULES_FILE"
os.environ.setdefault("XL_STAT_DECODE_LOG", str(LOG))
os.environ.setdefault("XL_STAT_TRAFFIC_LOG_DIR", str(TRAFFIC_LOG_DIR))

# Built-in defaults (also shipped as host_map.json next to exe).
DEFAULT_HOST_MAP: dict[str, str] = {
    "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn",
    "api-shoulei-ssl.xunlei.com": "test.api-shoulei-ssl.xunlei.com",
}

# Built-in browser env defaults (also shipped as env_map.json next to exe).
# Placeholders: {host} / {port} / {web_port} replaced at launch time.
DEFAULT_ENV_MAP: dict[str, str] = {
    "_XL_STAT_5128fec1-a854-489a-9c56-9e022f487759_": "1",
    "_XL_STAT_Proxy_Host": "{host}",
    "_XL_STAT_Proxy_Port": "{port}",
}

# Built-in decode rules (also shipped as decode_rules.json next to exe).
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


def _ensure_json_beside_exe(
    user_path: Path,
    bundled_path: Path,
    default_obj: object,
    label: str,
) -> Path:
    """Ensure editable JSON config exists next to exe/script."""
    if user_path.is_file():
        return user_path
    src = bundled_path if bundled_path.is_file() else None
    try:
        if src is not None:
            user_path.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        else:
            user_path.write_text(
                json.dumps(default_obj, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        print(f"Created {label}: {user_path}")
    except OSError as e:
        print(f"[WARN] cannot create {user_path}: {e}", file=sys.stderr)
    return user_path


def ensure_user_host_map_file() -> Path:
    return _ensure_json_beside_exe(
        HOST_MAP_USER, HOST_MAP_BUNDLED, DEFAULT_HOST_MAP, "host map config"
    )


def ensure_user_env_map_file() -> Path:
    return _ensure_json_beside_exe(
        ENV_MAP_USER, ENV_MAP_BUNDLED, DEFAULT_ENV_MAP, "env map config"
    )


def ensure_user_decode_rules_file() -> Path:
    return _ensure_json_beside_exe(
        DECODE_RULES_USER,
        DECODE_RULES_BUNDLED,
        DEFAULT_DECODE_RULES,
        "decode rules config",
    )


def load_host_map_beside_exe() -> tuple[dict[str, str], Path]:
    """Always load host_map.json next to the exe (create defaults if missing)."""
    path = ensure_user_host_map_file()
    if path.is_file():
        try:
            host_map = _parse_str_map_obj(_loads_jsonc(path.read_text(encoding="utf-8-sig")))
            # host map ignores empty destinations
            host_map = {k: v for k, v in host_map.items() if v.strip()}
        except Exception as e:  # noqa: BLE001
            _die(f"invalid host map JSON ({path}): {e}")
    else:
        host_map = dict(DEFAULT_HOST_MAP)
    return host_map, path


def load_env_map_beside_exe() -> tuple[dict[str, str], Path]:
    """Always load env_map.json next to the exe (create defaults if missing)."""
    path = ensure_user_env_map_file()
    if path.is_file():
        try:
            env_map = _parse_str_map_obj(_loads_jsonc(path.read_text(encoding="utf-8-sig")))
        except Exception as e:  # noqa: BLE001
            _die(f"invalid env map JSON ({path}): {e}")
    else:
        env_map = dict(DEFAULT_ENV_MAP)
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


def load_decode_rules_beside_exe() -> tuple[list, Path]:
    path = ensure_user_decode_rules_file()
    if path.is_file():
        try:
            obj = _loads_jsonc(path.read_text(encoding="utf-8-sig"))
        except Exception as e:  # noqa: BLE001
            _die(f"invalid decode rules JSON ({path}): {e}")
    else:
        obj = DEFAULT_DECODE_RULES
    if isinstance(obj, list):
        rules = obj
    elif isinstance(obj, dict):
        rules = obj.get("rules") or []
    else:
        rules = []
    enabled = [
        r for r in rules
        if isinstance(r, dict) and r.get("enabled", True) is not False
    ]
    return enabled, path


def _resolve_and_apply_configs(_args: argparse.Namespace | None = None) -> None:
    host_map, host_path = load_host_map_beside_exe()
    apply_host_map_env(host_path)
    print(f"Host map ({host_path}):")
    if not host_map:
        print("  (empty — no rewrite)")
    else:
        for src, dst in host_map.items():
            print(f"  {src} → {dst}")

    rules, rules_path = load_decode_rules_beside_exe()
    apply_decode_rules_env(rules_path)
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
) -> tuple[dict[str, str], dict[str, str], Path]:
    """Return (full process env, applied env_map entries, env_map path)."""
    env_map, path = load_env_map_beside_exe()
    applied = {
        key: _expand_env_map_value(raw, host, port, web_port)
        for key, raw in env_map.items()
    }
    env = os.environ.copy()
    env.update(applied)
    env["XL_STAT_DECODE_LOG"] = str(LOG)
    env["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)
    return env, applied, path


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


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


def _pids_by_image(name: str) -> list[int]:
    """Windows: PIDs for IMAGENAME; other platforms: empty."""
    if sys.platform != "win32":
        return []
    pids: list[int] = []
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"],
            text=True,
            errors="replace",
        )
    except Exception:  # noqa: BLE001
        return []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("INFO:"):
            continue
        parts = [p.strip().strip('"') for p in line.split(",")]
        if len(parts) >= 2 and parts[0].lower() == name.lower():
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def _pids_listening_on_port(port: int) -> list[int]:
    """Best-effort: PIDs with a LISTENING socket on TCP port."""
    pids: set[int] = set()
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["netstat", "-ano", "-p", "tcp"],
                text=True,
                errors="replace",
            )
        except Exception:  # noqa: BLE001
            return []
        needle = f":{port}"
        for line in out.splitlines():
            if "LISTENING" not in line.upper():
                continue
            if needle not in line:
                continue
            # Proto  Local Address  Foreign Address  State  PID
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[1]
            if not (local.endswith(needle) or local.endswith(f"]{needle}")):
                continue
            try:
                pids.add(int(parts[-1]))
            except ValueError:
                pass
        return sorted(pids)

    # Linux/macOS
    for cmd in (
        ["ss", "-lptn", f"sport = :{port}"],
        ["lsof", f"-iTCP:{port}", "-sTCP:LISTEN", "-n", "-P"],
    ):
        try:
            out = subprocess.check_output(cmd, text=True, errors="replace")
        except Exception:  # noqa: BLE001
            continue
        for m in re.finditer(r"(?:pid=|,|,pid=)(\d+)", out):
            try:
                pids.add(int(m.group(1)))
            except ValueError:
                pass
        for m in re.finditer(r"\b(\d+)\b", out):
            # lsof last columns often include PID; keep modest false positives
            try:
                v = int(m.group(1))
            except ValueError:
                continue
            if v > 10:
                pids.add(v)
        if pids:
            break
    return sorted(pids)


def _kill_pids(pids: list[int], label: str) -> list[int]:
    """Kill PIDs (never self). Returns PIDs we attempted to kill."""
    me = os.getpid()
    killed: list[int] = []
    for pid in sorted({p for p in pids if p and p != me}):
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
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
    """If a previous xl_stat_mitm / mitmweb is still up, kill it first."""
    targets: set[int] = set()
    if sys.platform == "win32":
        targets.update(_pids_by_image("xl_stat_mitm.exe"))
        targets.update(_pids_by_image("mitmweb.exe"))
    targets.update(_pids_listening_on_port(port))
    targets.update(_pids_listening_on_port(web_port))

    # Parent `start` may still hold the proxy port open via child; exclude self only.
    me = os.getpid()
    targets.discard(me)
    if not targets and not _port_open(host, port) and not _port_open("127.0.0.1", web_port):
        return

    if targets:
        print(
            f"[kill] 发现旧的 xl_stat_mitm/mitmweb (PID {sorted(targets)})，先结束再启动…"
        )
        _kill_pids(sorted(targets), "mitm")
    elif _port_open(host, port) or _port_open("127.0.0.1", web_port):
        print(f"[kill] 端口 {port}/{web_port} 仍被占用，尝试清理…")
        _kill_pids(_pids_listening_on_port(port) + _pids_listening_on_port(web_port), "port")

    _wait_port_closed(host, port, timeout_s=5.0)
    _wait_port_closed("127.0.0.1", web_port, timeout_s=5.0)
    if _port_open(host, port) or _port_open("127.0.0.1", web_port):
        print(
            f"[WARN] 端口 {port}/{web_port} 仍未释放；若启动失败请手动结束占用进程。"
        )


def _start_mitm_background(port: int, web_port: int) -> subprocess.Popen:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    cmd = _self_argv(
        "_mitmweb_fg",
        "--port",
        str(port),
        "--web-port",
        str(web_port),
    )
    env = os.environ.copy()
    env["XL_STAT_DECODE_LOG"] = str(LOG)
    env["XL_STAT_TRAFFIC_LOG_DIR"] = str(TRAFFIC_LOG_DIR)
    # Child console must see these even if parent forgot to apply configs.
    if not env.get(ENV_DECODE_RULES_FILE):
        env[ENV_DECODE_RULES_FILE] = str(DECODE_RULES_USER.resolve())
    if not env.get(ENV_HOST_MAP_FILE):
        env[ENV_HOST_MAP_FILE] = str(HOST_MAP_USER.resolve())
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


def _mitm_runtime_args(port: int) -> list[str]:
    """Shared mitmproxy options for web/dump modes."""
    return [
        "-p",
        str(port),
        "-s",
        str(ADDON),
        "--set",
        "ssl_insecure=true",
        "--set",
        # Host rewrites happen in the request hook. Lazy connections prevent
        # mitmproxy from connecting to the original HTTPS host before that hook.
        "connection_strategy=lazy",
    ]


def _run_mitmweb_fg(port: int, web_port: int) -> None:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    # Child console (`_mitmweb_fg`) must also resolve configs itself.
    _resolve_and_apply_configs()
    _reset_decode_log()
    print(f"Addon  : {ADDON}")
    print(f"Rules  : {os.environ.get(ENV_DECODE_RULES_FILE, '')}")
    from mitmproxy.tools.main import mitmweb

    sys.argv = [
        "mitmweb",
        *_mitm_runtime_args(port),
        "--set",
        f"web_port={web_port}",
        "--set",
        "web_open_browser=false",
    ]
    mitmweb()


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


def _browser_already_running(browser: Path) -> list[int]:
    """Return PIDs of existing processes that look like this browser (Windows)."""
    return _pids_by_image(browser.name)


def _stop_existing_browser(browser: Path) -> None:
    """Kill --exe/--browser target if already running (Chromium reuses old process)."""
    existing = _browser_already_running(browser)
    if not existing:
        return
    print(
        f"[kill] 检测到已有 {browser.name} (PID {existing})，先结束再启动…"
    )
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/IM", browser.name, "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        _kill_pids(existing, browser.name)
    deadline = time.time() + 8.0
    while time.time() < deadline:
        if not _browser_already_running(browser):
            return
        time.sleep(0.2)
    left = _browser_already_running(browser)
    if left:
        print(f"[WARN] {browser.name} 仍未退出 (PID {left})，代理环境可能无法生效。")


def _launch_browser(
    browser: Path,
    host: str,
    port: int,
    extra_args: list[str] | None = None,
    web_port: int = DEFAULT_WEB_PORT,
) -> subprocess.Popen:
    browser = _require_browser(browser)
    _stop_existing_browser(browser)
    env, applied, env_path = _apply_proxy_env(host, port, web_port)
    browser_argv = [str(browser), *_normalize_browser_args(extra_args)]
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
    if sys.platform == "win32":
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
    print("浏览器已退出，正在结束 mitmweb...")
    _stop_existing_mitm(host, port, web_port)
    if mitm_proc.poll() is None:
        try:
            mitm_proc.terminate()
            mitm_proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            try:
                mitm_proc.kill()
            except Exception:  # noqa: BLE001
                pass
    print("已退出。")


def cmd_start(args: argparse.Namespace) -> None:
    """Start mitmweb (if needed) + launch XunleiBrowser with proxy env."""
    host = args.host
    port = args.port
    web_port = args.web_port
    browser = resolve_browser(getattr(args, "browser", None))
    browser_args = getattr(args, "browser_args", None)
    # Fail fast before starting mitmweb.
    browser = _require_browser(browser)

    print("=== XL Stat capture ===")
    print(f"Browser : {browser}")
    forwarded = _normalize_browser_args(browser_args)
    if forwarded:
        print(f"Args    : {forwarded}")
    print(f"Proxy   : {host}:{port}")
    print(f"Web UI  : http://127.0.0.1:{web_port}")
    print(f"Log     : {LOG}")
    print(f"Traffic : {TRAFFIC_LOG_DIR / '<host>.log'}")
    _resolve_and_apply_configs(args)
    print()

    _stop_existing_mitm(host, port, web_port)

    mitm_proc = _start_mitm_background(port, web_port)
    if not _wait_port(host, port, timeout_s=25):
        if mitm_proc.poll() is not None:
            _die(
                "mitmweb exited early — try: "
                + ("xl_stat_mitm.exe web" if _frozen() else "python xl_stat_mitm.py web")
            )
        _die(f"timeout waiting for proxy on {host}:{port}")
    print("Proxy is up.")

    # IMPORTANT: launch browser WITH proxy env BEFORE opening mitmweb UI.
    # On this machine the default browser is often XunleiBrowser; if we
    # webbrowser.open() first, Chromium starts without proxy env and the
    # later proxied launch is swallowed by the single-instance process.
    launched = _launch_browser(browser, host, port, browser_args, web_port=web_port)

    ui = f"http://127.0.0.1:{web_port}"
    print(f"mitmweb UI: {ui}")
    try:
        webbrowser.open(ui)
    except Exception:  # noqa: BLE001
        pass

    print()
    print("Done. Watch mitmweb UI, xl_stat_decoded.log, or xl_stat_logs\\<host>.log")
    print("关闭浏览器后，本工具会自动退出。")
    try:
        _wait_launched_exe_exit(browser, launched)
    except KeyboardInterrupt:
        print("Interrupted.")
    _stop_mitm_child(mitm_proc, host, port, web_port)


def cmd_web(args: argparse.Namespace) -> None:
    print("=== mitmweb only ===")
    print(f"Proxy : 127.0.0.1:{args.port}")
    print(f"Web UI: http://127.0.0.1:{args.web_port}")
    print(f"Log     : {LOG}")
    print(f"Traffic : {TRAFFIC_LOG_DIR / '<host>.log'}")
    _resolve_and_apply_configs(args)
    _stop_existing_mitm("127.0.0.1", args.port, args.web_port)
    if args.open_browser:
        try:
            webbrowser.open(f"http://127.0.0.1:{args.web_port}")
        except Exception:  # noqa: BLE001
            pass
    _run_mitmweb_fg(args.port, args.web_port)


def cmd_mitmweb_fg(args: argparse.Namespace) -> None:
    # Spawned by `start` into a new console — must load configs here.
    _run_mitmweb_fg(args.port, args.web_port)


def cmd_dump(args: argparse.Namespace) -> None:
    _ensure_mitmproxy()
    if not ADDON.is_file():
        _die(f"addon missing: {ADDON}")
    _resolve_and_apply_configs(args)
    _reset_decode_log()
    from mitmproxy.tools.main import mitmdump

    sys.argv = ["mitmdump", *_mitm_runtime_args(args.port)]
    print(f"mitmdump on {args.port}, log → {LOG} / {TRAFFIC_LOG_DIR}")
    mitmdump()


def cmd_browser_only(args: argparse.Namespace) -> None:
    browser = resolve_browser(getattr(args, "browser", None))
    browser = _require_browser(browser)
    _launch_browser(
        browser,
        args.host,
        args.port,
        getattr(args, "browser_args", None),
        web_port=DEFAULT_WEB_PORT,
    )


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
            "  host_map.json / env_map.json / decode_rules.json\n"
            "Other --key=value args are forwarded to the browser.\n"
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("install", help="pip install requirements")
    s.set_defaults(func=cmd_install)

    def _add_browser_passthrough(parser: argparse.ArgumentParser) -> None:
        # Kept for help text / compatibility; real forwarding uses parse_known_args
        # so flags like --xl-player-dev-url=... work without a leading `--`.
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
    _add_browser_arg(s)
    _add_browser_passthrough(s)
    s.set_defaults(func=cmd_start)

    s = sub.add_parser("browser", help="only set env + launch browser")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    _add_browser_arg(s)
    _add_browser_passthrough(s)
    s.set_defaults(func=cmd_browser_only)

    s = sub.add_parser("web", help="mitmweb foreground only")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    s.add_argument("--open-browser", action="store_true")
    s.set_defaults(func=cmd_web)

    s = sub.add_parser("_mitmweb_fg", help=argparse.SUPPRESS)
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    s.set_defaults(func=cmd_mitmweb_fg)

    s = sub.add_parser("dump", help="mitmdump only")
    s.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    s.set_defaults(func=cmd_dump)

    s = sub.add_parser("decode-file")
    s.add_argument("path")
    s.set_defaults(func=cmd_decode_file)

    s = sub.add_parser("decode-stdin")
    s.set_defaults(func=cmd_decode_stdin)

    return p


def main(argv: list[str] | None = None) -> None:
    # Double-click / bare exe → start
    # Also: xl_stat_mitm.exe --browser X → start --browser X
    if argv is None:
        argv = sys.argv[1:]
    subs = {
        "install",
        "start",
        "browser",
        "web",
        "_mitmweb_fg",
        "dump",
        "decode-file",
        "decode-stdin",
    }
    if not argv:
        argv = ["start"]
    elif argv[0] not in subs and argv[0] not in ("-h", "--help"):
        argv = ["start", *argv]

    parser = build_parser()
    # start/browser: unknown options (e.g. --xl-player-dev-url=...) → browser.
    if argv and argv[0] in ("start", "browser"):
        args, unknown = parser.parse_known_args(argv)
        forwarded = _normalize_browser_args(getattr(args, "browser_args", None))
        forwarded.extend(unknown)
        args.browser_args = forwarded
    else:
        args = parser.parse_args(argv)

    if getattr(args, "browser", None) == "":
        args.browser = ""
    args.func(args)


if __name__ == "__main__":
    main()
