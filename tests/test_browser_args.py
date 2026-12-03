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


class BrowserArgsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.browser = self.root / "XunleiBrowser.exe"
        self.browser.touch()
        self.shared = self.write("config.json", {
            "env_map": {"ARGS_TEST_PROFILE": "shared"}, "browser_args": {"args": []},
        })
        self.stack.enter_context(mock.patch.object(tool, "HERE", self.root))
        self.stack.enter_context(mock.patch.object(tool, "_resource_dir", return_value=self.root / "bundled"))
        self.stack.enter_context(mock.patch.dict(os.environ))
        for key in (
            tool.ENV_HOST_MAP_FILE, tool.ENV_ENV_MAP_FILE,
            tool.ENV_DECODE_RULES_FILE, tool.ENV_RESPONSE_RULES_FILE,
            tool.ENV_BROWSER_ARGS_FILE,
        ):
            os.environ.pop(key, None)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.stop_browser = self.stack.enter_context(mock.patch.object(tool, "_stop_existing_browser"))
        self.stop_proxy = self.stack.enter_context(mock.patch.object(tool, "_stop_existing_mitm"))
        self.start_proxy = self.stack.enter_context(mock.patch.object(tool, "_start_mitm_background"))
        for name in ("_wait_launched_exe_exit", "_stop_mitm_child"):
            self.stack.enter_context(mock.patch.object(tool, name))
        self.stack.enter_context(mock.patch.object(tool, "_wait_port", return_value=True))
        self.stack.enter_context(mock.patch.object(tool.webbrowser, "open"))
        self.spawn = self.stack.enter_context(mock.patch.object(tool.subprocess, "Popen"))

    def write(self, filename: str, value: object) -> Path:
        path = self.root / filename
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def profile(self, index: str | int, args: list[str] | None = None) -> Path:
        return self.write(f"XunleiBrowser_{index}_config.json", {
            "env_map": {"ARGS_TEST_PROFILE": "selected"}, "browser_args": {"args": args or []},
        })

    def launch(self, command: str, *args: str, index: str | int = "test") -> list[str]:
        self.spawn.reset_mock()
        tool.main([
            *([command] if command else []), f"--exe={self.browser}",
            f"--exe-index={index}", *args,
        ])
        self.spawn.assert_called_once()
        return self.spawn.call_args.args[0]

    def test_user_example_is_forwarded_from_config_for_default_start_and_browser(self) -> None:
        configured = [
            "--enable-logging", "--remote-debugging-port=9223",
            "--enable-videovrx", "--xl-bookmark-test-env",
        ]
        self.profile("test", configured)
        for command in ("", "start", "browser"):
            with self.subTest(command=command):
                self.assertEqual(self.launch(command), [str(self.browser), *configured])

    def test_cli_overrides_both_value_syntaxes_and_boolean_without_reordering(self) -> None:
        self.profile("test", [
            "--remote-debugging-port", "9223", "--enable-logging",
            "--user-data-dir=C:\\configured profile", "--enable-videovrx",
        ])
        cli = [
            "--remote-debugging-port=9444", "--enable-logging=stderr",
            "--user-data-dir", "C:\\CLI profile", "--new-flag", "--new-value", "value with spaces",
        ]
        for command in ("start", "browser"):
            with self.subTest(command=command):
                self.assertEqual(self.launch(command, *cli), [
                    str(self.browser), "--enable-videovrx", *cli,
                ])

    def test_cli_split_value_replaces_config_joined_value(self) -> None:
        self.profile("test", ["--remote-debugging-port=9223", "--keep=value"])
        self.assertEqual(self.launch("browser", "--remote-debugging-port", "9444"), [
            str(self.browser), "--keep=value", "--remote-debugging-port", "9444",
        ])

    def test_tool_options_interleaved_with_browser_args_are_consumed_in_place(self) -> None:
        self.profile("test", ["--configured"])
        tool.main([
            "browser", "--enable-logging", "--exe", str(self.browser),
            "--user-data-dir", "C:\\profile with spaces", "--exe-index", "test",
            "--host", "127.0.0.1", "--remote-debugging-port=9223", "--port=8867",
            "https://example.invalid/path?value=a b",
        ])
        self.assertEqual(self.spawn.call_args.args[0], [
            str(self.browser), "--configured", "--enable-logging", "--user-data-dir",
            "C:\\profile with spaces", "--remote-debugging-port=9223",
            "https://example.invalid/path?value=a b",
        ])

    def test_unknown_browser_switches_are_not_abbreviated_tool_options(self) -> None:
        self.profile("test")
        cli = ["--por=9345", "--exe-i=browser-owned", "--host-resolver-rules=MAP test.invalid 127.0.0.1"]
        self.assertEqual(self.launch("browser", *cli), [str(self.browser), *cli])

    def test_cli_separator_preserves_literal_switches_without_overriding_config(self) -> None:
        self.profile("test", ["--remote-debugging-port=9223", "--enable-logging"])
        cli = ["--new-flag", "--", "--remote-debugging-port=9444", "--exe-index=online", "file with spaces"]
        self.assertEqual(self.launch("browser", cli[0], "--", *cli[1:]), [
            str(self.browser), "--remote-debugging-port=9223", "--enable-logging", *cli,
        ])

    def test_single_tool_separator_forwards_reserved_browser_options_and_applies_override(self) -> None:
        self.profile("test", ["--remote-debugging-port=9223", "--enable-logging"])
        self.assertEqual(self.launch(
            "browser", "--", "--remote-debugging-port=9444", "--host=browser-host",
        ), [
            str(self.browser), "--enable-logging", "--remote-debugging-port=9444", "--host=browser-host",
        ])

    def test_config_tokens_with_spaces_and_empty_value_are_single_argv_elements(self) -> None:
        configured = [
            "--user-data-dir=C:\\Users\\Test User\\Browser Profile",
            "--custom-value", "", "--", "https://example.invalid/path?query=two words",
        ]
        self.profile("test", configured)
        self.assertEqual(self.launch("browser"), [str(self.browser), *configured])

    def test_config_separator_keeps_positionals_after_cli_switches(self) -> None:
        self.profile("test", [
            "--remote-debugging-port=9223", "--keep", "--",
            "--remote-debugging-port=literal", "config file with spaces",
        ])
        self.assertEqual(self.launch(
            "browser", "--remote-debugging-port", "9444", "--cli-flag",
            "--", "--", "--cli-literal", "CLI file with spaces",
        ), [
            str(self.browser), "--keep", "--remote-debugging-port", "9444", "--cli-flag",
            "--", "--remote-debugging-port=literal", "config file with spaces",
            "--cli-literal", "CLI file with spaces",
        ])

    def test_named_profile_is_independent_and_empty_online_disables_defaults(self) -> None:
        self.write("config.json", {"browser_args": {"args": ["--shared"]}})
        self.write("XunleiBrowser_config.json", {"browser_args": {"args": ["--process"]}})
        self.profile("test", ["--test"])
        online = self.write("XunleiBrowser_online_config.json", {})
        self.profile(99, ["--numeric"])
        self.assertEqual(self.launch("browser"), [str(self.browser), "--test"])
        self.assertEqual(self.launch("browser", index="online"), [str(self.browser)])
        self.assertEqual(tool.load_browser_args_beside_exe(online), ([], online))

    def test_profiles_are_case_insensitive_and_other_executables_do_not_leak(self) -> None:
        selected = self.write("XUNLEIBROWSER_TEST_CONFIG.JSON", {"browser_args": {"args": ["--selected"]}})
        self.write("Other_test_config.json", {"browser_args": {"args": ["--wrong"]}})
        self.assertEqual(set(tool.select_config_files(self.browser, "TeSt").values()), {selected})
        self.assertEqual(self.launch("browser", index="TeSt"), [str(self.browser), "--selected"])

    def test_numeric_index_selects_one_whole_config(self) -> None:
        self.profile(2, ["--old"])
        newest = self.profile(3, ["--latest"])
        self.profile("test", ["--named"])
        paths = tool.select_config_files(self.browser)
        self.assertEqual(set(paths.values()), {newest})
        tool.main(["browser", f"--exe={self.browser}"])
        self.assertEqual(self.spawn.call_args.args[0], [str(self.browser), "--latest"])
        self.assertEqual(self.spawn.call_args.kwargs["env"]["ARGS_TEST_PROFILE"], "selected")

    def test_newer_profile_without_args_disables_other_environment_args(self) -> None:
        self.profile(2, ["--wrong-environment"])
        self.write("config.json", {"browser_args": {"args": ["--shared"]}})
        self.write("XunleiBrowser_3_config.json", {"response_rules": {"rules": []}})
        tool.main(["browser", f"--exe={self.browser}"])
        self.assertEqual(self.spawn.call_args.args[0], [str(self.browser)])

    def test_jsonc_bom_and_trailing_commas_preserve_values(self) -> None:
        path = self.root / "XunleiBrowser_test_config.json"
        configured = [
            "--enable-logging", "--url=https://example.invalid/a//b",
            '--json={"a":"value,}","b":"value,]"}', "--pattern=/*literal*/",
        ]
        path.write_text(
            '{// browser flags\n"browser_args":{"args":[/* data */'
            + ",".join(json.dumps(value) for value in configured) + ",],},}",
            encoding="utf-8-sig",
        )
        self.assertEqual(self.launch("browser"), [str(self.browser), *configured])

    def test_invalid_selected_args_stop_both_commands_before_process_changes(self) -> None:
        selected = self.profile("test")
        for invalid in (None, [], {"args": None}, {"args": "--flag"}, {"args": [None]},
                        {"args": [42]}, {"args": [True]}, {"args": ["--bad\x00flag"]}, {"argz": []}):
            selected.write_text(json.dumps({"browser_args": invalid}), encoding="utf-8")
            for command in ("start", "browser"):
                with self.subTest(invalid=invalid, command=command):
                    self.spawn.reset_mock()
                    with self.assertRaises(SystemExit):
                        self.launch(command)
                    self.stop_browser.assert_not_called()
                    self.stop_proxy.assert_not_called()
                    self.start_proxy.assert_not_called()
                    self.spawn.assert_not_called()
        self.assertIn(str(selected), self.errors.getvalue())

    def test_removed_pinned_config_does_not_fall_back(self) -> None:
        selected = self.profile("test", ["--selected"])
        selected.unlink()
        with self.assertRaises(SystemExit):
            tool.load_browser_args_beside_exe(selected)

    def test_missing_default_creates_only_unified_config(self) -> None:
        self.shared.unlink()
        args, path = tool.load_browser_args_beside_exe()
        self.assertEqual((args, path), ([], self.shared))
        self.assertEqual(list(self.root.glob("*.json")), [self.shared])

    def test_browser_only_rejects_invalid_other_sections_before_launch(self) -> None:
        self.write("XunleiBrowser_test_config.json", {
            "browser_args": {"args": ["--browser-only"]}, "response_rules": {"rules": "bad"},
        })
        with self.assertRaises(SystemExit):
            self.launch("browser")
        self.spawn.assert_not_called()

    def test_no_close_browser_preserves_existing_process_and_skips_launch(self) -> None:
        for command in ("", "start", "browser"):
            with self.subTest(command=command):
                self.stop_browser.reset_mock()
                self.spawn.reset_mock()
                with mock.patch.object(tool, "_browser_already_running", return_value=[1234]):
                    tool.main([
                        *([command] if command else []), f"--exe={self.browser}",
                        "--no-close-browser",
                    ])
                self.stop_browser.assert_not_called()
                self.spawn.assert_not_called()

    def test_no_close_browser_launches_with_environment_when_not_running(self) -> None:
        self.profile("test", ["--configured"])
        for command in ("start", "browser"):
            with self.subTest(command=command):
                self.stop_browser.reset_mock()
                with mock.patch.object(tool, "_browser_already_running", return_value=[]):
                    argv = self.launch(command, "--no-close-browser", "--enable-logging")
                self.stop_browser.assert_not_called()
                self.assertEqual(argv, [str(self.browser), "--configured", "--enable-logging"])
                self.assertEqual(self.spawn.call_args.kwargs["env"]["ARGS_TEST_PROFILE"], "selected")

    def test_default_still_stops_browser_and_separator_can_forward_same_flag(self) -> None:
        self.profile("test")
        argv = self.launch("browser", "--", "--no-close-browser")
        self.stop_browser.assert_called_once_with(self.browser)
        self.assertEqual(argv, [str(self.browser), "--no-close-browser"])

    def test_edit_applies_to_next_launch_in_same_python_process(self) -> None:
        selected = self.profile("test", ["--remote-debugging-port=9223"])
        self.assertEqual(self.launch("browser"), [str(self.browser), "--remote-debugging-port=9223"])
        selected = self.root / "XunleiBrowser_test_config.json"
        document = json.loads(selected.read_text(encoding="utf-8"))
        document["browser_args"] = {"args": ["--remote-debugging-port=9444"]}
        selected.write_text(json.dumps(document), encoding="utf-8")
        self.assertEqual(self.launch("browser"), [str(self.browser), "--remote-debugging-port=9444"])


if __name__ == "__main__":
    unittest.main()
