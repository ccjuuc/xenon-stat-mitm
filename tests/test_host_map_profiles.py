from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import decode_xl_stat_mitm as addon
import xl_stat_mitm as tool
from host_mapping import HostMapConfig


class HostMapProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.browser = Path("XunleiBrowser.exe")
        self.shared = self.write("config.json", {
            "host_rewrite": {"api.example.com": "shared.example.com"},
        })
        patches = [
            mock.patch.object(tool, "HERE", self.root),
            mock.patch.object(tool, "_resource_dir", return_value=self.root / "bundled"),
            mock.patch.dict(os.environ),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ]
        for patch in patches:
            patch.__enter__()
            self.addCleanup(patch.__exit__, None, None, None)
        for key in (
            tool.ENV_HOST_MAP_FILE, tool.ENV_ENV_MAP_FILE,
            tool.ENV_DECODE_RULES_FILE, tool.ENV_RESPONSE_RULES_FILE,
            tool.ENV_BROWSER_ARGS_FILE,
        ):
            os.environ.pop(key, None)

    def write(self, name: str, host_map: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps({"version": 1, "host_map": host_map}), encoding="utf-8")
        return path

    def select(self, browser: Path | None = None, index: int | str | None = None) -> Path:
        return tool.resolve_runtime_config_files(browser, index)[tool.HOST_MAP_FILENAME]

    def test_auto_selects_numeric_maximum_for_target_exe_only(self) -> None:
        self.write("XunleiBrowser_9_config.json", {})
        latest = self.write("XunleiBrowser_10_config.json", {})
        self.write("Chrome_99_config.json", {})
        self.write("XunleiBrowser_100_config.json.bak", {})
        (self.root / "XunleiBrowser_200_config.json").mkdir()
        self.assertEqual(self.select(self.browser), latest)

    def test_explicit_index_overrides_latest(self) -> None:
        older = self.write("XunleiBrowser_1_config.json", {})
        self.write("XunleiBrowser_10_config.json", {})
        self.assertEqual(self.select(self.browser, 1), older)

    def test_named_profile_is_created_from_process_template_once(self) -> None:
        named = self.write("XunleiBrowser_test_config.json", {})
        process_map = {"hosts": {"process.example.com": "192.0.2.2"}}
        self.write("XunleiBrowser_config.json", process_map)
        self.write("XunleiBrowser_online_config.json", {})
        self.write("XunleiBrowser_10_config.json", {})
        self.assertEqual(self.select(self.browser, "test"), named)
        self.assertEqual(tool.load_host_map_beside_exe(named), (HostMapConfig(), named))
        named.unlink()
        self.assertEqual(self.select(self.browser, "test"), named)
        self.assertEqual(tool.load_host_map_beside_exe(named)[0].hosts, process_map["hosts"])
        self.write("XunleiBrowser_config.json", {})
        self.assertEqual(tool.load_host_map_beside_exe(self.select(self.browser, "test"))[0].hosts,
                         process_map["hosts"])

    def test_missing_explicit_index_creates_own_file_without_copying_another_index(self) -> None:
        self.write("XunleiBrowser_2_config.json", {"hosts": {"wrong.example.com": "192.0.2.8"}})
        expected = self.root / "XunleiBrowser_1_config.json"
        self.assertEqual(self.select(self.browser, 1), expected)
        mapping, _ = tool.load_host_map_beside_exe(expected)
        self.assertEqual(mapping, HostMapConfig(host_rewrite={"api.example.com": "shared.example.com"}))

    def test_unnumbered_profile_precedes_shared_and_numbered_precedes_unnumbered(self) -> None:
        profile = self.write("XunleiBrowser_config.json", {})
        self.assertEqual(self.select(self.browser), profile)
        latest = self.write("XunleiBrowser_1_config.json", {})
        self.assertEqual(self.select(self.browser), latest)

    def test_other_exe_gets_independent_copy_and_standalone_proxy_uses_shared(self) -> None:
        self.write("XunleiBrowser_1_config.json", {})
        other = self.select(Path("Other.exe"))
        self.assertEqual(other, self.root / "Other_config.json")
        self.assertEqual(json.loads(other.read_text()), json.loads(self.shared.read_text()))
        self.assertEqual(self.select(), self.shared)

    def test_profile_matching_is_case_insensitive_and_escapes_exe_name(self) -> None:
        profile = self.write("APP.V2_3_config.json", {})
        self.write("app-v2_9_config.json", {})
        self.assertEqual(self.select(Path("app.v2.exe")), profile)

    def test_empty_profile_disables_shared_mapping(self) -> None:
        profile = self.write("XunleiBrowser_1_config.json", {})
        mapping, path = tool.load_host_map_beside_exe(self.select(self.browser))
        self.assertEqual((mapping, path), (HostMapConfig(), profile))

    def test_selected_host_groups_do_not_merge_defaults(self) -> None:
        self.write("config.json", {
            "hosts": {"shared.example.com": "192.0.2.1"},
            "host_rewrite": {"shared-api.example.com": "shared.example.com"},
        })
        self.write("XunleiBrowser_config.json", {
            "hosts": {"process.example.com": "192.0.2.2"},
            "host_rewrite": {"process-api.example.com": "process.example.com"},
        })
        for content, expected in (
            ({"hosts": {}, "host_rewrite": {}}, HostMapConfig()),
            ({"hosts": {"selected.example.com": "192.0.2.3"}},
             HostMapConfig(hosts={"selected.example.com": "192.0.2.3"})),
            ({"host_rewrite": {"api.example.com": "selected.example.com"}},
             HostMapConfig(host_rewrite={"api.example.com": "selected.example.com"})),
        ):
            with self.subTest(content=content):
                profile = self.write("XunleiBrowser_test_config.json", content)
                self.assertEqual(tool.load_host_map_beside_exe(self.select(self.browser, "test")),
                                 (expected, profile))

    def test_invalid_or_removed_selection_does_not_fall_back(self) -> None:
        profile = self.root / "XunleiBrowser_1_config.json"
        invalid = [
            "{broken", "[]", '{"version":2}', '{"typo":{}}',
            *[json.dumps({"host_map": value}) for value in (
                {"hosts": []}, {"host_rewrite": None},
                {"hosts": {"api.example.com": "target.example.com"}},
                {"host_rewrite": {"api.example.com": "192.0.2.1"}},
                {"hosts": {}, "api.example.com": "192.0.2.1"},
            )],
        ]
        for content in invalid:
            with self.subTest(content=content):
                profile.write_text(content, encoding="utf-8")
                with self.assertRaises(SystemExit):
                    tool.load_host_map_beside_exe(profile)
        profile.unlink()
        with self.assertRaises(SystemExit):
            tool.load_host_map_beside_exe(profile)

    def test_grouped_jsonc_and_bom_are_supported(self) -> None:
        profile = self.root / "XunleiBrowser_test_config.json"
        profile.write_text(
            '{\n"host_map": {\n// target connection\n"hosts": {"test.example.com": "192.0.2.4",},'
            '\n/* logical upstream */\n"host_rewrite": '
            '{"api.example.com": "test.example.com",},\n},\n}',
            encoding="utf-8-sig",
        )
        mapping, selected = tool.load_host_map_beside_exe(profile)
        self.assertEqual(selected, profile)
        self.assertEqual(mapping, HostMapConfig(
            hosts={"test.example.com": "192.0.2.4"},
            host_rewrite={"api.example.com": "test.example.com"},
        ))

    def test_tool_consumes_index_and_forwards_browser_flags(self) -> None:
        for index in (2, "test"):
            with self.subTest(index=index), mock.patch.object(tool, "cmd_start") as start:
                tool.main([
                    "--exe=XunleiBrowser.exe", f"--exe-index={index}",
                    "--enable-logging", "--remote-debugging-port=9223",
                ])
                args = start.call_args.args[0]
                self.assertEqual(args.exe_index, index)
                self.assertEqual(args.browser, "XunleiBrowser.exe")
                self.assertEqual(args.browser_args, ["--enable-logging", "--remote-debugging-port=9223"])

    def test_cli_accepts_numeric_and_named_indices_for_all_commands(self) -> None:
        for command in ("start", "browser", "web", "dump", "config"):
            for value, expected in (
                ("1", 1), ("10", 10), ("test", "test"), ("online", "online"),
                ("qa-2", "qa-2"), ("test_blue", "test_blue"), ("A1", "A1"),
            ):
                with self.subTest(command=command, value=value):
                    args = tool.build_parser().parse_args([command, f"--exe-index={value}"])
                    self.assertEqual(args.exe_index, expected)
                    self.assertIs(type(args.exe_index), type(expected))

    def test_invalid_cli_index_is_rejected(self) -> None:
        for value in (
            "0", "-1", "1.5", "01", "", "test prod", " test", "test ",
            "../test", "test/qa", "test\\qa", "..", "test..qa", "_test", "1test",
        ):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                tool.build_parser().parse_args(["start", f"--exe-index={value}"])

    def test_web_and_dump_accept_same_profile_selection(self) -> None:
        profile = self.write("XunleiBrowser_2_config.json", {})
        for command in ("web", "dump"):
            with self.subTest(command=command):
                args = tool.build_parser().parse_args([
                    command, "--exe=XunleiBrowser.exe", "--exe-index=2",
                ])
                tool._resolve_and_apply_configs(args)
                self.assertEqual(os.environ[tool.ENV_HOST_MAP_FILE], str(profile.resolve()))

    def test_spawned_proxy_keeps_parent_profile_and_addon_uses_it(self) -> None:
        profile = self.write("XunleiBrowser_1_config.json", {
            "hosts": {"test.example.com": "192.0.2.6"},
            "host_rewrite": {"api.example.com": "test.example.com"},
        })
        tool._resolve_and_apply_configs(config_paths=tool.resolve_runtime_config_files(self.browser, 1))
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(tool.subprocess, "Popen") as spawn:
            tool._start_mitm_background(8866, 8081)
        child_env = spawn.call_args.kwargs["env"]
        self.assertEqual(child_env[tool.ENV_HOST_MAP_FILE], str(profile.resolve()))

        # A newer file created after selection must not change this running proxy.
        self.write("XunleiBrowser_9_config.json", {})
        with mock.patch.dict(os.environ, child_env, clear=True), mock.patch.object(
            tool, "_ensure_mitmproxy",
        ), mock.patch.object(tool, "_reset_decode_log"), mock.patch.object(
            tool.sys, "argv", [],
        ), mock.patch("mitmproxy.tools.main.run"):
            tool._run_mitmweb_fg(8866, 8081)
            self.assertEqual(os.environ[tool.ENV_HOST_MAP_FILE], str(profile.resolve()))
            with mock.patch.object(addon, "_HOST_MAP", None), mock.patch.object(addon.ctx, "log", create=True):
                self.assertEqual(addon.get_host_map(), HostMapConfig(
                    hosts={"test.example.com": "192.0.2.6"},
                    host_rewrite={"api.example.com": "test.example.com"},
                ))


if __name__ == "__main__":
    unittest.main()
