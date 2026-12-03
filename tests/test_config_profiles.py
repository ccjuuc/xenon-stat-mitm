from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import xl_stat_mitm as tool


class ConfigProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.browser = self.root / "XunleiBrowser.exe"
        self.browser.touch()
        self.stack.enter_context(mock.patch.object(tool, "HERE", self.root))
        self.stack.enter_context(mock.patch.object(tool, "_resource_dir", return_value=self.root / "bundled"))
        self.stack.enter_context(mock.patch.dict(os.environ))
        for key in tool.CONFIG_ENV_VARS:
            os.environ.pop(key, None)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def write(self, name: str, value: object) -> Path:
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def profile(self, index: int | str) -> Path:
        return self.write(f"XunleiBrowser_{index}_config.json", {
            "version": 1,
            "host_map": {"hosts": {f"profile-{index}.example.com": "192.0.2.2"}},
            "env_map": {"PROFILE_SELECTED": f"{index}:{{host}}:{{port}}:{{web_port}}"},
            "browser_args": {"args": ["--selected"]},
            "decode_rules": {"rules": [{"name": f"rule-{index}"}]},
            "response_rules": {"rules": [{
                "match": {"path_exact": f"/profile-{index}"},
                "response": {"status_code": 201},
            }]},
        })

    def test_all_commands_resolve_same_independent_profile(self) -> None:
        selected = self.profile("test")
        self.profile(10)
        for command in ("start", "browser", "web", "dump", "config"):
            with self.subTest(command=command):
                args = tool.build_parser().parse_args([command, f"--exe={self.browser}", "--exe-index=test"])
                paths = tool._resolve_and_apply_configs(args)
                self.assertEqual(set(paths.values()), {selected})
                for key in tool.CONFIG_ENV_VARS:
                    self.assertEqual(os.environ[key], str(selected.resolve()))

    def test_explicit_empty_profile_and_missing_sections_disable_defaults(self) -> None:
        self.profile("test")
        empty = self.write("XunleiBrowser_online_config.json", {})
        paths = tool.select_config_files(self.browser, "online")
        self.assertEqual(set(paths.values()), {empty})
        self.assertFalse(tool.load_host_map_beside_exe(empty)[0])
        self.assertEqual(tool.load_env_map_beside_exe(empty)[0], {})
        self.assertEqual(tool.load_decode_rules_beside_exe(empty)[0], [])
        self.assertEqual(tool.load_response_rules_beside_exe(empty)[0], [])
        self.assertEqual(tool.load_browser_args_beside_exe(empty)[0], [])

    def test_invalid_sections_abort_before_process_changes(self) -> None:
        selected = self.profile("test")
        for document in (
            {"host_map": {"hosts": {"api.example.com": "target.example.com"}}},
            {"env_map": {"BROKEN": []}}, {"browser_args": {"args": "bad"}},
            {"decode_rules": {"rules": None}}, {"response_rules": {"rules": "bad"}},
            {"decode_rules": {"rules": [{"pipeline": 42}]}},
        ):
            selected.write_text(json.dumps(document), encoding="utf-8")
            for command in ("start", "browser"):
                with self.subTest(document=document, command=command), mock.patch.object(
                    tool, "_stop_existing_browser",
                ) as stop_browser, mock.patch.object(tool, "_stop_existing_mitm") as stop_proxy, mock.patch.object(
                    tool.subprocess, "Popen",
                ) as spawn:
                    with self.assertRaises(SystemExit):
                        tool.main([command, f"--exe={self.browser}", "--exe-index=test"])
                stop_browser.assert_not_called()
                stop_proxy.assert_not_called()
                spawn.assert_not_called()

    def test_start_and_browser_apply_selected_env_and_args(self) -> None:
        self.profile("test")
        self.profile(10)
        with contextlib.ExitStack() as stack:
            for name in ("_stop_existing_browser", "_stop_existing_mitm", "_start_mitm_background",
                         "_wait_launched_exe_exit", "_stop_mitm_child"):
                stack.enter_context(mock.patch.object(tool, name))
            stack.enter_context(mock.patch.object(tool, "_wait_port", return_value=True))
            stack.enter_context(mock.patch.object(tool.webbrowser, "open"))
            spawn = stack.enter_context(mock.patch.object(tool.subprocess, "Popen"))
            for command in ("start", "browser"):
                with self.subTest(command=command):
                    spawn.reset_mock()
                    tool.main([command, f"--exe={self.browser}", "--exe-index=test", "--enable-logging"])
                    spawn.assert_called_once()
                    self.assertEqual(spawn.call_args.kwargs["env"]["PROFILE_SELECTED"], "test:127.0.0.1:8866:8081")
                    self.assertEqual(spawn.call_args.args[0], [str(self.browser), "--selected", "--enable-logging"])

    def test_proxy_child_fills_missing_env_fields_from_same_selected_path(self) -> None:
        selected = self.profile("test")
        os.environ[tool.ENV_HOST_MAP_FILE] = str(selected)
        self.profile(99)
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(tool, "_reset_decode_log"), mock.patch.object(
            tool.sys, "argv", [],
        ), mock.patch("mitmproxy.tools.main.run"):
            tool._run_mitmweb_fg(8866, 8081)
        for key in tool.CONFIG_ENV_VARS:
            self.assertEqual(os.environ[key], str(selected.resolve()))

    def test_split_config_paths_and_mixed_profile_paths_are_rejected(self) -> None:
        old = self.write("host_map.json", {})
        selected = self.profile("test")
        for paths in (
            {name: old for name in tool.CONFIG_FILENAMES},
            {name: old if name == tool.HOST_MAP_FILENAME else selected for name in tool.CONFIG_FILENAMES},
        ):
            with self.subTest(paths=paths), self.assertRaises(SystemExit):
                tool._resolve_and_apply_configs(config_paths=paths)


if __name__ == "__main__":
    unittest.main()
