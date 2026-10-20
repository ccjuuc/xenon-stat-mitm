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
        self.shared = {}
        for prefix, filename, value in (
            ("HOST_MAP", "host_map.json", {}),
            ("ENV_MAP", "env_map.json", {"ARGS_TEST_PROFILE": "shared"}),
            ("DECODE_RULES", "decode_rules.json", {"rules": []}),
            ("RESPONSE_RULES", "response_rules.json", {"rules": []}),
            ("BROWSER_ARGS", "browser_args.json", {}),
        ):
            path = self.write(filename, value)
            self.shared[filename] = path
            self.stack.enter_context(mock.patch.object(tool, prefix + "_USER", path))
            self.stack.enter_context(mock.patch.object(
                tool, prefix + "_BUNDLED", self.root / "bundled" / filename,
            ))
        self.stack.enter_context(mock.patch.object(tool, "HERE", self.root))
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
        return self.write(f"XunleiBrowser_{index}_browser_args.json", {"args": args or []})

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

    def test_named_profile_is_whole_file_and_empty_online_disables_shared_args(self) -> None:
        self.write("browser_args.json", {"args": ["--shared"]})
        self.write("XunleiBrowser_browser_args.json", {"args": ["--process"]})
        selected = self.profile("test", ["--test"])
        online = self.write("XunleiBrowser_online_browser_args.json", {})
        self.profile(99, ["--numeric"])
        self.assertEqual(self.launch("browser"), [str(self.browser), "--test"])
        self.assertEqual(self.launch("browser", index="online"), [str(self.browser)])
        self.assertEqual(tool.load_browser_args_beside_exe(online), ([], online))
        selected.unlink()
        self.assertEqual(self.launch("browser"), [str(self.browser), "--process"])
        (self.root / "XunleiBrowser_browser_args.json").unlink()
        self.assertEqual(self.launch("browser"), [str(self.browser), "--shared"])

    def test_profiles_are_case_insensitive_and_other_executables_do_not_leak(self) -> None:
        selected = self.write("XUNLEIBROWSER_TEST_BROWSER_ARGS.JSON", {"args": ["--selected"]})
        self.write("Other_test_browser_args.json", {"args": ["--wrong"]})
        self.assertEqual(tool.select_config_files(self.browser, "TeSt")["browser_args.json"], selected)
        self.assertEqual(self.launch("browser", index="TeSt"), [str(self.browser), "--selected"])

    def test_args_profile_determines_one_auto_index_for_all_five_configs(self) -> None:
        self.write("XunleiBrowser_2_env_map.json", {"ARGS_TEST_PROFILE": "old"})
        self.write("XunleiBrowser_2_host_map.json", {"old.invalid": "192.0.2.1"})
        self.profile(2, ["--old"])
        newest = self.profile(3, ["--latest"])
        self.profile("test", ["--named"])
        paths = tool.select_config_files(self.browser)
        self.assertEqual(paths, {**self.shared, "browser_args.json": newest})
        tool.main(["browser", f"--exe={self.browser}"])
        self.assertEqual(self.spawn.call_args.args[0], [str(self.browser), "--latest"])
        self.assertEqual(self.spawn.call_args.kwargs["env"]["ARGS_TEST_PROFILE"], "shared")

    def test_newer_non_args_profile_moves_args_selection_to_shared(self) -> None:
        self.profile(2, ["--wrong-environment"])
        self.write("browser_args.json", {"args": ["--shared"]})
        self.write("XunleiBrowser_3_response_rules.json", {"rules": []})
        tool.main(["browser", f"--exe={self.browser}"])
        self.assertEqual(self.spawn.call_args.args[0], [str(self.browser), "--shared"])

    def test_jsonc_bom_and_trailing_commas_preserve_values(self) -> None:
        path = self.root / "XunleiBrowser_test_browser_args.json"
        configured = [
            "--enable-logging", "--url=https://example.invalid/a//b",
            '--json={"a":"value,}","b":"value,]"}',
            "--pattern=/*literal*/", "--user-data-dir=C:\\profile\\data",
        ]
        path.write_text(
            '{// browser flags\n"args": [/* values are data */'
            + ",".join(json.dumps(value) for value in configured) + ",],}",
            encoding="utf-8-sig",
        )
        self.assertEqual(self.launch("browser"), [str(self.browser), *configured])

    def test_invalid_selected_args_stop_both_commands_before_process_changes(self) -> None:
        selected = self.profile("test")
        self.write("browser_args.json", {"args": ["--must-not-fallback"]})
        for content in (
            "{broken", "null", "[]", '{"args": null}', '{"args": "--flag"}',
            '{"args": [null]}', '{"args": [42]}', '{"args": [true]}',
            '{"args": ["--bad\\u0000flag"]}', '{"argz": ["--typo"]}',
        ):
            selected.write_text(content, encoding="utf-8")
            for command in ("start", "browser"):
                with self.subTest(content=content, command=command):
                    self.spawn.reset_mock()
                    with self.assertRaises(SystemExit):
                        self.launch(command)
                    self.stop_browser.assert_not_called()
                    self.stop_proxy.assert_not_called()
                    self.start_proxy.assert_not_called()
                    self.spawn.assert_not_called()
        self.assertIn(str(selected), self.errors.getvalue())

    def test_removed_selected_config_does_not_fall_back(self) -> None:
        selected = self.profile("test", ["--selected"])
        self.write("browser_args.json", {"args": ["--shared"]})
        selected.unlink()
        with self.assertRaises(SystemExit):
            tool.load_browser_args_beside_exe(selected)

    def test_missing_shared_file_creates_empty_default_without_changing_profiles(self) -> None:
        self.shared["browser_args.json"].unlink()
        self.profile("online")
        args, path = tool.load_browser_args_beside_exe()
        self.assertEqual((args, path), ([], self.shared["browser_args.json"]))
        self.assertTrue(path.is_file())
        self.assertEqual(self.launch("browser"), [str(self.browser)])

    def test_browser_only_ignores_invalid_proxy_configs(self) -> None:
        self.profile("test", ["--browser-only"])
        for filename in ("host_map.json", "decode_rules.json", "response_rules.json"):
            self.shared[filename].unlink()
            (self.root / f"XunleiBrowser_test_{filename}").write_text("{broken", encoding="utf-8")
        self.assertEqual(self.launch("browser"), [str(self.browser), "--browser-only"])
        for filename in ("host_map.json", "decode_rules.json", "response_rules.json"):
            self.assertFalse(self.shared[filename].exists())

    def test_edit_applies_to_next_launch_in_same_python_process(self) -> None:
        selected = self.profile("test", ["--remote-debugging-port=9223"])
        self.assertEqual(self.launch("browser"), [str(self.browser), "--remote-debugging-port=9223"])
        selected.write_text('{"args":["--remote-debugging-port=9444"]}', encoding="utf-8")
        self.assertEqual(self.launch("browser"), [str(self.browser), "--remote-debugging-port=9444"])


if __name__ == "__main__":
    unittest.main()
