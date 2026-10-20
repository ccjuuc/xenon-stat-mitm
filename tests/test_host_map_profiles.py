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
from host_mapping import HostMapConfig, parse_host_map


class HostMapProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.browser = Path("XunleiBrowser.exe")
        self.shared = self.write("host_map.json", {"api.example.com": "shared.example.com"})
        self.write("env_map.json", {})
        self.write("decode_rules.json", {"rules": []})
        self.write("response_rules.json", {"rules": []})
        self.write("browser_args.json", {})
        patches = [
            mock.patch.object(tool, "HERE", self.root),
            mock.patch.object(tool, "HOST_MAP_USER", self.shared),
            mock.patch.object(tool, "HOST_MAP_BUNDLED", self.root / "bundled.json"),
            mock.patch.object(tool, "ENV_MAP_USER", self.root / "env_map.json"),
            mock.patch.object(tool, "ENV_MAP_BUNDLED", self.root / "bundled_env.json"),
            mock.patch.object(tool, "DECODE_RULES_USER", self.root / "decode_rules.json"),
            mock.patch.object(tool, "DECODE_RULES_BUNDLED", self.root / "bundled_rules.json"),
            mock.patch.object(tool, "RESPONSE_RULES_USER", self.root / "response_rules.json"),
            mock.patch.object(tool, "RESPONSE_RULES_BUNDLED", self.root / "bundled_response_rules.json"),
            mock.patch.object(tool, "BROWSER_ARGS_USER", self.root / "browser_args.json"),
            mock.patch.object(tool, "BROWSER_ARGS_BUNDLED", self.root / "bundled_browser_args.json"),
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

    def write(self, name: str, value: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_auto_selects_numeric_maximum_for_target_exe_only(self) -> None:
        self.write("XunleiBrowser_9_host_map.json", {})
        latest = self.write("XunleiBrowser_10_host_map.json", {})
        self.write("Chrome_99_host_map.json", {})
        self.write("XunleiBrowser_100_host_map.json.bak", {})
        (self.root / "XunleiBrowser_200_host_map.json").mkdir()
        self.assertEqual(tool.select_host_map_file(self.browser), latest)

    def test_explicit_index_overrides_latest(self) -> None:
        older = self.write("XunleiBrowser_1_host_map.json", {})
        self.write("XunleiBrowser_10_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(self.browser, 1), older)

    def test_named_index_uses_named_process_and_shared_order(self) -> None:
        named = self.write("XunleiBrowser_test_host_map.json", {})
        process = self.write("XunleiBrowser_host_map.json", {})
        self.write("XunleiBrowser_online_host_map.json", {})
        self.write("XunleiBrowser_10_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(self.browser, "test"), named)
        self.assertEqual(
            tool.load_host_map_beside_exe(named),
            (HostMapConfig(hosts={}, host_rewrite={}), named),
        )
        named.unlink()
        self.assertEqual(tool.select_host_map_file(self.browser, "test"), process)
        process.unlink()
        self.assertEqual(tool.select_host_map_file(self.browser, "test"), self.shared)

    def test_missing_explicit_index_uses_process_then_shared_not_another_index(self) -> None:
        self.write("XunleiBrowser_2_host_map.json", {})
        process_default = self.write("XunleiBrowser_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(self.browser, 1), process_default)
        process_default.unlink()
        self.assertEqual(tool.select_host_map_file(self.browser, 1), self.shared)

    def test_unnumbered_profile_precedes_shared(self) -> None:
        profile = self.write("XunleiBrowser_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(self.browser), profile)
        latest = self.write("XunleiBrowser_1_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(self.browser), latest)

    def test_other_exe_and_standalone_proxy_use_shared(self) -> None:
        self.write("XunleiBrowser_1_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(Path("Other.exe")), self.shared)
        self.assertEqual(tool.select_host_map_file(), self.shared)

    def test_profile_matching_is_case_insensitive_and_escapes_exe_name(self) -> None:
        profile = self.write("APP.V2_3_host_map.json", {})
        self.write("app-v2_9_host_map.json", {})
        self.assertEqual(tool.select_host_map_file(Path("app.v2.exe")), profile)

    def test_empty_profile_disables_shared_mapping(self) -> None:
        profile = self.write("XunleiBrowser_1_host_map.json", {})
        mapping, path = tool.load_host_map_beside_exe(
            tool.select_host_map_file(self.browser),
        )
        self.assertEqual((mapping, path), (HostMapConfig(hosts={}, host_rewrite={}), profile))

    def test_grouped_profile_is_selected_as_one_file_without_merging_defaults(self) -> None:
        self.write("host_map.json", {
            "hosts": {"shared.example.com": "192.0.2.1"},
            "host_rewrite": {"shared-api.example.com": "shared.example.com"},
        })
        process = self.write("XunleiBrowser_host_map.json", {
            "hosts": {"process.example.com": "192.0.2.2"},
            "host_rewrite": {"process-api.example.com": "process.example.com"},
        })
        for content, expected in (
            ({"hosts": {}, "host_rewrite": {}}, HostMapConfig(hosts={}, host_rewrite={})),
            ({"hosts": {"selected.example.com": "192.0.2.3"}},
             HostMapConfig(hosts={"selected.example.com": "192.0.2.3"}, host_rewrite={})),
            ({"host_rewrite": {"api.example.com": "selected.example.com"}},
             HostMapConfig(hosts={}, host_rewrite={"api.example.com": "selected.example.com"})),
        ):
            with self.subTest(content=content):
                profile = self.write("XunleiBrowser_test_host_map.json", content)
                selected = tool.select_host_map_file(self.browser, "test")
                self.assertEqual(tool.load_host_map_beside_exe(selected), (expected, profile))
        profile.unlink()
        mapping, selected = tool.load_host_map_beside_exe(
            tool.select_host_map_file(self.browser, "test"),
        )
        self.assertEqual(selected, process)
        self.assertEqual(mapping, HostMapConfig(
            hosts={"process.example.com": "192.0.2.2"},
            host_rewrite={"process-api.example.com": "process.example.com"},
        ))

    def test_invalid_or_removed_selection_does_not_fall_back(self) -> None:
        profile = self.root / "XunleiBrowser_1_host_map.json"
        for content in (
            "{broken", "[]", '{"api.example.com": {}}',
            '{"hosts":[]}', '{"host_rewrite":null}',
            '{"hosts":{"api.example.com":"target.example.com"}}',
            '{"host_rewrite":{"api.example.com":"192.0.2.1"}}',
            '{"hosts":{},"api.example.com":"192.0.2.1"}',
        ):
            with self.subTest(content=content):
                profile.write_text(content, encoding="utf-8")
                with self.assertRaises(SystemExit):
                    tool.load_host_map_beside_exe(profile)
        profile.unlink()
        with self.assertRaises(SystemExit):
            tool.load_host_map_beside_exe(profile)

    def test_jsonc_and_bom_are_supported_in_profiles(self) -> None:
        profile = self.root / "XunleiBrowser_1_host_map.json"
        profile.write_text(
            '{\n// test target\n"api.example.com": "test.example.com",\n}',
            encoding="utf-8-sig",
        )
        mapping, _ = tool.load_host_map_beside_exe(profile)
        self.assertEqual(mapping, HostMapConfig(
            hosts={}, host_rewrite={"api.example.com": "test.example.com"},
        ))

    def test_grouped_jsonc_and_bom_are_supported(self) -> None:
        profile = self.root / "XunleiBrowser_test_host_map.json"
        profile.write_text(
            '{\n// target connection\n"hosts": {"test.example.com": "192.0.2.4",},'
            '\n/* logical upstream */\n"host_rewrite": '
            '{"api.example.com": "test.example.com",},\n}',
            encoding="utf-8-sig",
        )
        mapping, selected = tool.load_host_map_beside_exe(profile)
        self.assertEqual(selected, profile)
        self.assertEqual(mapping, HostMapConfig(
            hosts={"test.example.com": "192.0.2.4"},
            host_rewrite={"api.example.com": "test.example.com"},
        ))

    def test_legacy_flat_config_keeps_ip_rewrite_and_ignored_destinations(self) -> None:
        profile = self.write("XunleiBrowser_test_host_map.json", {
            "ip.example.com": "192.0.2.5",
            "api.example.com": "target.example.com",
            "disabled.example.com": None,
            "empty.example.com": "",
        })
        self.assertEqual(tool.load_host_map_beside_exe(profile), (
            HostMapConfig(
                hosts={"ip.example.com": "192.0.2.5"},
                host_rewrite={"api.example.com": "target.example.com"},
            ), profile,
        ))

    def test_missing_shared_config_keeps_legacy_default_creation(self) -> None:
        self.shared.unlink()
        path = tool.select_host_map_file(Path("Other.exe"))
        mapping, _ = tool.load_host_map_beside_exe(path)
        self.assertEqual(mapping, parse_host_map(tool.DEFAULT_HOST_MAP))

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
                self.assertEqual(
                    args.browser_args,
                    ["--enable-logging", "--remote-debugging-port=9223"],
                )

    def test_cli_accepts_numeric_and_named_indices_for_all_commands(self) -> None:
        for command in ("start", "browser", "web", "dump"):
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
        profile = self.write("XunleiBrowser_2_host_map.json", {})
        for command in ("web", "dump"):
            with self.subTest(command=command):
                args = tool.build_parser().parse_args([
                    command, "--exe=XunleiBrowser.exe", "--exe-index=2",
                ])
                with mock.patch.object(
                    tool, "load_decode_rules_beside_exe",
                    return_value=([], self.root / "rules.json"),
                ):
                    tool._resolve_and_apply_configs(args)
                self.assertEqual(
                    os.environ[tool.ENV_HOST_MAP_FILE], str(profile.resolve()),
                )

    def test_spawned_proxy_keeps_parent_profile_and_addon_uses_it(self) -> None:
        profile = self.write(
            "XunleiBrowser_1_host_map.json",
            {
                "hosts": {"test.example.com": "192.0.2.6"},
                "host_rewrite": {"api.example.com": "test.example.com"},
            },
        )
        tool.apply_host_map_env(profile)
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(
            tool.subprocess, "Popen",
        ) as spawn:
            tool._start_mitm_background(8866, 8081)
        child_env = spawn.call_args.kwargs["env"]
        self.assertEqual(child_env[tool.ENV_HOST_MAP_FILE], str(profile.resolve()))

        # A newer file created after selection must not change this running proxy.
        self.write("XunleiBrowser_9_host_map.json", {})
        with mock.patch.dict(os.environ, child_env, clear=True), mock.patch.object(
            tool, "_ensure_mitmproxy",
        ), mock.patch.object(tool, "_reset_decode_log"), mock.patch.object(
            tool, "load_decode_rules_beside_exe",
            return_value=([], self.root / "rules.json"),
        ), mock.patch.object(tool.sys, "argv", []), mock.patch(
            "mitmproxy.tools.main.mitmweb",
        ):
            tool._run_mitmweb_fg(8866, 8081)
            self.assertEqual(os.environ[tool.ENV_HOST_MAP_FILE], str(profile.resolve()))
            with mock.patch.object(addon, "_HOST_MAP", None), mock.patch.object(
                addon.ctx, "log", create=True,
            ):
                self.assertEqual(
                    addon.get_host_map(), HostMapConfig(
                        hosts={"test.example.com": "192.0.2.6"},
                        host_rewrite={"api.example.com": "test.example.com"},
                    ),
                )


if __name__ == "__main__":
    unittest.main()
