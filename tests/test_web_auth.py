from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from argon2 import PasswordHasher
from mitmproxy import ctx
from mitmproxy.tools.web.webaddons import WebAddon, WebAuth

import xl_stat_mitm as tool


class WebAuthenticationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.browser = self.root / "XunleiBrowser.exe"
        self.browser.touch()
        self.addon = self.root / "decode_xl_stat_mitm.py"
        self.addon.touch()
        for prefix, name, value in (
            ("HOST_MAP", "host_map.json", {}),
            ("ENV_MAP", "env_map.json", {"TEST_PROXY_PORT": "{port}"}),
            ("DECODE_RULES", "decode_rules.json", {"rules": []}),
            ("RESPONSE_RULES", "response_rules.json", {"rules": []}),
            ("BROWSER_ARGS", "browser_args.json", {}),
        ):
            path = self.root / name
            path.write_text(json.dumps(value), encoding="utf-8")
            self.stack.enter_context(mock.patch.object(tool, prefix + "_USER", path))
            self.stack.enter_context(mock.patch.object(
                tool, prefix + "_BUNDLED", self.root / "bundled" / name,
            ))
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

        def run_mitmweb() -> None:
            captured["argv"] = list(tool.sys.argv)
            captured["env"] = os.environ.copy()

        with mock.patch("mitmproxy.tools.main.mitmweb", side_effect=run_mitmweb) as run:
            tool._run_mitmweb_fg(8866, 8181)
            run.assert_called_once_with()
        argv = captured["argv"]
        password_args = [item for item in argv if item.startswith("web_password=")]
        self.assertEqual(len(password_args), 1)
        password_hash = password_args[0].split("=", 1)[1]
        self.assertTrue(password_hash.startswith("$argon2"))
        self.assertTrue(PasswordHasher().verify(password_hash, token))
        auth = self.native_auth(password_hash)
        self.assertTrue(auth.is_valid_password(token))
        self.assertFalse(auth.is_valid_password("wrong-token"))
        self.assertNotIn(token, " ".join(argv))
        self.assertNotIn(tool.ENV_WEB_TOKEN, captured["env"])
        self.assertNotIn(tool.ENV_WEB_TOKEN, os.environ)
        self.assertIn("web_open_browser=false", argv)

    def test_foreground_without_parent_token_preserves_native_random_auth(self) -> None:
        tokens = []
        for _ in range(2):
            with mock.patch("mitmproxy.tools.main.mitmweb") as run:
                tool._run_mitmweb_fg(8866, 8181)
                run.assert_called_once_with()
            self.assertFalse(any(arg.startswith("web_password=") for arg in tool.sys.argv))
            auth = self.native_auth()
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
                with mock.patch("mitmproxy.tools.main.mitmweb") as run:
                    tool.main(argv)
                    run.assert_called_once_with()
                self.assertNotIn(tool.ENV_WEB_TOKEN, os.environ)
                self.assertFalse(any(arg.startswith("web_password=") for arg in tool.sys.argv))
                self.assertIn(f"web_open_browser={str(should_open).lower()}", tool.sys.argv)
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


if __name__ == "__main__":
    unittest.main()
