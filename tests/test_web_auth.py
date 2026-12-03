from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from argon2 import PasswordHasher
from mitmproxy import ctx, options, optmanager
from mitmproxy.tools.dump import DumpMaster
from mitmproxy.tools.web.master import WebMaster
from mitmproxy.tools.web.webaddons import WebAddon, WebAuth

import xl_stat_mitm as tool


class WebAuthenticationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(mock.patch.object(tool, "_resource_dir", return_value=self.root / "bundled"))
        self.browser = self.root / "XunleiBrowser.exe"
        self.browser.touch()
        self.addon = self.root / "decode_xl_stat_mitm.py"
        self.addon.touch()
        (self.root / "config.json").write_text(json.dumps({
            "env_map": {"TEST_PROXY_PORT": "{port}"},
        }), encoding="utf-8")
        for name, value in (
            ("HERE", self.root),
            ("ADDON", self.addon),
            ("LOG", self.root / "decoded.log"),
            ("TRAFFIC_LOG_DIR", self.root / "traffic"),
        ):
            self.stack.enter_context(mock.patch.object(tool, name, value))
        self.stack.enter_context(mock.patch.dict(os.environ))
        for key in (
            tool.ENV_HOST_MAP_FILE, tool.ENV_ENV_MAP_FILE,
            tool.ENV_DECODE_RULES_FILE, tool.ENV_RESPONSE_RULES_FILE, tool.ENV_WEB_TOKEN,
            tool.ENV_BROWSER_ARGS_FILE,
        ):
            os.environ.pop(key, None)
        self.stack.enter_context(mock.patch.object(tool.sys, "argv", []))
        for name in (
            "_ensure_mitmproxy", "_reset_decode_log", "_stop_existing_browser",
            "_stop_existing_mitm", "_wait_launched_exe_exit", "_stop_mitm_child",
        ):
            self.stack.enter_context(mock.patch.object(tool, name))
        self.stack.enter_context(mock.patch.object(tool, "_wait_port", return_value=True))
        self.spawn = self.stack.enter_context(mock.patch.object(tool.subprocess, "Popen"))
        self.open_ui = self.stack.enter_context(mock.patch.object(tool.webbrowser, "open"))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    @staticmethod
    def token_from_url(url: str) -> str:
        return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["token"][0]

    def native_auth(self, password: str = "", *, open_browser: bool = False) -> WebAuth:
        self.stack.enter_context(mock.patch.object(ctx, "options", SimpleNamespace(
            web_password=password, web_host="127.0.0.1", web_port=8181,
            web_open_browser=open_browser,
        ), create=True))
        auth = WebAuth()
        auth.configure({"web_password"})
        return auth

    def test_background_child_gets_only_explicit_token(self) -> None:
        os.environ[tool.ENV_WEB_TOKEN] = "stale-parent-token"
        tool._start_mitm_background(8866, 8181)
        self.assertNotIn(tool.ENV_WEB_TOKEN, self.spawn.call_args.kwargs["env"])

        tool._start_mitm_background(8866, 8181, web_token="fresh-child-token")
        child_env = self.spawn.call_args.kwargs["env"]
        self.assertEqual(child_env[tool.ENV_WEB_TOKEN], "fresh-child-token")
        self.assertEqual(os.environ[tool.ENV_WEB_TOKEN], "stale-parent-token")
        self.assertNotIn("fresh-child-token", " ".join(self.spawn.call_args.args[0]))

    def test_start_uses_fresh_matching_ui_and_child_tokens_without_browser_env_leak(self) -> None:
        os.environ[tool.ENV_WEB_TOKEN] = "stale-parent-token"
        tokens = []
        with mock.patch.object(
            tool.secrets, "token_urlsafe", wraps=tool.secrets.token_urlsafe,
        ) as generate:
            for _ in range(2):
                self.spawn.reset_mock()
                self.open_ui.reset_mock()
                tool.main([
                    "start", f"--exe={self.browser}", "--web-port=8181",
                ])
                self.assertEqual(self.spawn.call_count, 2)
                proxy_call, browser_call = self.spawn.call_args_list
                self.assertIn("_mitmweb_fg", proxy_call.args[0])
                token = proxy_call.kwargs["env"][tool.ENV_WEB_TOKEN]
                tokens.append(token)
                self.assertEqual(self.token_from_url(self.open_ui.call_args.args[0]), token)
                self.assertEqual(browser_call.args[0], [str(self.browser)])
                self.assertNotIn(tool.ENV_WEB_TOKEN, browser_call.kwargs["env"])
                self.assertNotIn(token, " ".join(proxy_call.args[0]))
                self.assertNotIn(token, " ".join(browser_call.args[0]))
                self.assertEqual(browser_call.kwargs["env"]["TEST_PROXY_PORT"], "8866")
                self.assertEqual(os.environ[tool.ENV_WEB_TOKEN], "stale-parent-token")
            self.assertEqual(generate.call_args_list, [mock.call(32), mock.call(32)])
        self.assertNotEqual(tokens[0], tokens[1])

    def test_foreground_consumes_token_and_uses_hash_accepted_by_native_auth(self) -> None:
        token = "child-token-with-url-safe_-characters"
        os.environ[tool.ENV_WEB_TOKEN] = token
        captured = {}

        def run_mitmweb(_master, _parser, _arguments, *, extra) -> None:
            captured["argv"] = list(tool.sys.argv)
            captured["env"] = os.environ.copy()
            captured["options"] = extra(SimpleNamespace(filter_args=[]))

        with mock.patch("mitmproxy.tools.main.run", side_effect=run_mitmweb) as run:
            tool._run_mitmweb_fg(8866, 8181)
            run.assert_called_once()
        argv = captured["argv"]
        password_hash = captured["options"]["web_password"]
        self.assertTrue(password_hash.startswith("$argon2"))
        self.assertTrue(PasswordHasher().verify(password_hash, token))
        auth = self.native_auth(password_hash)
        self.assertTrue(auth.is_valid_password(token))
        self.assertFalse(auth.is_valid_password("wrong-token"))
        self.assertNotIn(token, " ".join(argv))
        self.assertNotIn(tool.ENV_WEB_TOKEN, captured["env"])
        self.assertNotIn(tool.ENV_WEB_TOKEN, os.environ)
        self.assertFalse(captured["options"]["web_open_browser"])

    def test_foreground_without_parent_token_preserves_native_random_auth(self) -> None:
        tokens = []
        for _ in range(2):
            with mock.patch("mitmproxy.tools.main.run") as run:
                tool._run_mitmweb_fg(8866, 8181)
                run.assert_called_once()
            self.assertFalse(any(arg.startswith("web_password=") for arg in tool.sys.argv))
            controlled = run.call_args.kwargs["extra"](SimpleNamespace(filter_args=[]))
            self.assertEqual(controlled["web_password"], "")
            auth = self.native_auth(controlled["web_password"])
            token = self.token_from_url(auth.web_url)
            tokens.append(token)
            self.assertTrue(auth.is_valid_password(token))
            self.assertFalse(auth.is_valid_password(""))
        self.assertNotEqual(tokens[0], tokens[1])

    def test_standalone_web_discards_stale_token_and_delegates_browser_opening(self) -> None:
        for should_open in (False, True):
            with self.subTest(open_browser=should_open):
                os.environ[tool.ENV_WEB_TOKEN] = "stale-token-from-previous-start"
                argv = ["web", "--web-port=8181"]
                if should_open:
                    argv.append("--open-browser")
                with mock.patch("mitmproxy.tools.main.run") as run:
                    tool.main(argv)
                    run.assert_called_once()
                self.assertNotIn(tool.ENV_WEB_TOKEN, os.environ)
                self.assertFalse(any(arg.startswith("web_password=") for arg in tool.sys.argv))
                controlled = run.call_args.kwargs["extra"](SimpleNamespace(filter_args=[]))
                self.assertEqual(controlled["web_open_browser"], should_open)
                self.assertEqual(controlled["web_password"], "")
                self.open_ui.assert_not_called()

                auth = self.native_auth(open_browser=should_open)
                self.assertFalse(auth.is_valid_password("stale-token-from-previous-start"))
                self.stack.enter_context(mock.patch.object(
                    ctx, "master", SimpleNamespace(web_url=auth.web_url), create=True,
                ))
                with mock.patch(
                    "mitmproxy.tools.web.webaddons.open_browser", return_value=True,
                ) as native_open:
                    WebAddon().running()
                    if should_open:
                        native_open.assert_called_once_with(auth.web_url)
                        self.assertTrue(auth.is_valid_password(
                            self.token_from_url(native_open.call_args.args[0]),
                        ))
                    else:
                        native_open.assert_not_called()

    def run_with_native_yaml(self, *, web: bool, parent_token: str = "") -> dict:
        """Use native parsing/config loading, stopping before any server starts."""
        confdir = self.root / "native-mitmproxy"
        confdir.mkdir(exist_ok=True)
        unrelated_script = self.root / "unrelated_addon.py"
        unrelated_script.touch()
        yaml = (
            "listen_host: 0.0.0.0\nlisten_port: 9998\n"
            "ssl_insecure: false\nconnection_strategy: eager\n"
            f"scripts: [{json.dumps(str(unrelated_script))}]\n"
        )
        if web:
            yaml += (
                "web_host: 0.0.0.0\nweb_port: 9999\n"
                "web_password: old-global-password\nweb_open_browser: true\n"
            )
        config = confdir / "config.yaml"
        config.write_text(yaml, encoding="utf-8")
        captured = {}
        native_options = options.Options

        def options_in_existing_confdir():
            opts = native_options()
            opts.update(confdir=str(confdir))
            return opts

        async def inspect_instead_of_starting(master):
            keys = (
                "listen_host", "listen_port", "scripts", "ssl_insecure",
                "connection_strategy", "confdir",
            )
            if web:
                keys += ("web_host", "web_port", "web_password", "web_open_browser")
                auth = master.addons.get("webauth")
                captured["accepts_parent_token"] = auth.is_valid_password(parent_token)
                captured["accepts_old_password"] = auth.is_valid_password("old-global-password")
                captured["web_url"] = auth.web_url
            captured.update({key: getattr(master.options, key) for key in keys})
            await master.done()

        master_class = WebMaster if web else DumpMaster
        with mock.patch("mitmproxy.tools.main.options.Options", side_effect=options_in_existing_confdir), mock.patch.object(
            master_class, "run", inspect_instead_of_starting,
        ), mock.patch.object(optmanager, "load_paths", wraps=optmanager.load_paths) as load, mock.patch.object(signal, "signal"):
            if web:
                os.environ[tool.ENV_WEB_TOKEN] = parent_token
                tool._run_mitmweb_fg(8866, 8181, host="127.0.0.2")
            else:
                tool.cmd_dump(SimpleNamespace(host="127.0.0.2", port=8866))
        self.assertEqual(load.call_args.args[1:], (str(config), str(confdir / "config.yml")))
        self.assertEqual(config.read_text(encoding="utf-8"), yaml)
        self.assertEqual(captured["confdir"], str(confdir))
        self.assertEqual(captured["listen_host"], "127.0.0.2")
        self.assertEqual(captured["listen_port"], 8866)
        self.assertEqual(captured["scripts"], [str(self.addon)])
        self.assertTrue(captured["ssl_insecure"])
        self.assertEqual(captured["connection_strategy"], "lazy")
        return captured

    def test_native_web_yaml_cannot_override_parent_token_or_owned_options(self) -> None:
        captured = self.run_with_native_yaml(web=True, parent_token="current-launch-token")
        self.assertEqual(captured["web_host"], "127.0.0.1")
        self.assertEqual(captured["web_port"], 8181)
        self.assertFalse(captured["web_open_browser"])
        self.assertTrue(captured["accepts_parent_token"])
        self.assertFalse(captured["accepts_old_password"])
        self.assertTrue(PasswordHasher().verify(captured["web_password"], "current-launch-token"))

    def test_native_standalone_yaml_password_is_replaced_with_random_auth(self) -> None:
        captured = self.run_with_native_yaml(web=True)
        self.assertEqual(captured["web_password"], "")
        self.assertFalse(captured["accepts_parent_token"])
        self.assertFalse(captured["accepts_old_password"])
        self.assertTrue(self.token_from_url(captured["web_url"]))

    def test_native_dump_yaml_cannot_override_owned_proxy_options(self) -> None:
        self.run_with_native_yaml(web=False)


if __name__ == "__main__":
    unittest.main()
