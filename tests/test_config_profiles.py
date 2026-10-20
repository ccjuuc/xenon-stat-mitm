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


class ConfigProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.browser = self.root / "XunleiBrowser.exe"
        self.browser.touch()
        self.shared_values = {
            "host_map.json": {
                "hosts": {"shared.example.com": "192.0.2.1"},
                "host_rewrite": {"api.example.com": "shared.example.com"},
            },
            "env_map.json": {"PROFILE_SHARED": "shared"},
            "decode_rules.json": {"rules": [{"name": "shared-rule"}]},
            "browser_args.json": {"args": []},
            "response_rules.json": {"rules": [{
                "name": "shared-response",
                "match": {"path_exact": "/shared-response"},
                "response": {"status_code": 202},
            }]},
        }
        self.shared = {
            name: self.write(name, value)
            for name, value in self.shared_values.items()
        }
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(tool, "HERE", self.root))
        for prefix, name in (
            ("HOST_MAP", "host_map.json"),
            ("ENV_MAP", "env_map.json"),
            ("DECODE_RULES", "decode_rules.json"),
            ("RESPONSE_RULES", "response_rules.json"),
            ("BROWSER_ARGS", "browser_args.json"),
        ):
            self.stack.enter_context(
                mock.patch.object(tool, prefix + "_USER", self.shared[name]),
            )
            self.stack.enter_context(mock.patch.object(
                tool, prefix + "_BUNDLED", self.root / "bundled" / name,
            ))
        self.stack.enter_context(mock.patch.dict(os.environ))
        for key in (
            "XL_STAT_HOST_MAP_FILE", "XL_STAT_ENV_MAP_FILE",
            "XL_STAT_DECODE_RULES_FILE", "XL_STAT_RESPONSE_RULES_FILE",
            "XL_STAT_BROWSER_ARGS_FILE",
            "PROFILE_SHARED", "PROFILE_SELECTED",
        ):
            os.environ.pop(key, None)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def write(self, name: str, value: object) -> Path:
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def profile(self, index: int | str, name: str, value: object) -> Path:
        return self.write(f"XunleiBrowser_{index}_{name}", value)

    def all_profiles(self, index: int | str) -> dict[str, Path]:
        return {
            "host_map.json": self.profile(index, "host_map.json", {
                "hosts": {f"profile-{index}.example.com": "192.0.2.2"},
                "host_rewrite": {"api.example.com": f"profile-{index}.example.com"},
            }),
            "env_map.json": self.profile(index, "env_map.json", {
                "PROFILE_SELECTED": f"{index}:{{host}}:{{port}}:{{web_port}}",
            }),
            "decode_rules.json": self.profile(index, "decode_rules.json", {
                "rules": [{"name": f"rule-{index}"}],
            }),
            "browser_args.json": self.profile(index, "browser_args.json", {"args": []}),
            "response_rules.json": self.profile(index, "response_rules.json", {
                "rules": [{
                    "name": f"rule-{index}",
                    "match": {"path_exact": f"/profile-{index}"},
                    "response": {"status_code": 201},
                }],
            }),
        }

    def test_explicit_index_selects_all_five_configs(self) -> None:
        expected = self.all_profiles(2)
        self.all_profiles(10)
        self.assertEqual(tool.select_config_files(self.browser, 2), expected)

    def test_named_index_selects_all_five_configs(self) -> None:
        profiles = {name: self.all_profiles(name) for name in ("test", "online")}
        self.all_profiles(10)
        for name, expected in profiles.items():
            with self.subTest(name=name):
                self.assertEqual(tool.select_config_files(self.browser, name), expected)

    def test_named_configs_fall_back_independently_and_empty_config_is_final(self) -> None:
        selected = self.profile("test", "env_map.json", {})
        process_host = self.write("XunleiBrowser_host_map.json", {})
        self.write("XunleiBrowser_env_map.json", {"PROFILE_SELECTED": "process"})
        self.all_profiles("online")
        self.all_profiles(10)
        paths = tool.select_config_files(self.browser, "test")
        self.assertEqual(paths, {
            **self.shared, "env_map.json": selected, "host_map.json": process_host,
        })
        env, applied, _ = tool._apply_proxy_env(
            "127.0.0.1", 8866, env_map_path=paths["env_map.json"],
        )
        self.assertEqual(applied, {})
        self.assertNotIn("PROFILE_SHARED", env)
        self.assertNotIn("PROFILE_SELECTED", env)

    def test_each_missing_explicit_profile_uses_process_then_shared_defaults(self) -> None:
        selected = self.profile(2, "env_map.json", {})
        self.all_profiles(1)
        self.all_profiles(10)
        process_host = self.write("XunleiBrowser_host_map.json", {})
        self.write("XunleiBrowser_env_map.json", {})
        self.assertEqual(tool.select_config_files(self.browser, 2), {
            **self.shared, "env_map.json": selected, "host_map.json": process_host,
        })

    def test_auto_uses_one_numeric_maximum_across_config_types(self) -> None:
        self.all_profiles(9)
        self.all_profiles("test")
        self.all_profiles("online")
        newest = self.profile(10, "env_map.json", {})
        self.write("Other_99_host_map.json", {})
        self.write("XunleiBrowser_100_decode_rules.json.bak", {})
        (self.root / "XunleiBrowser_200_host_map.json").mkdir()
        process_host = self.write("XunleiBrowser_host_map.json", {})
        self.assertEqual(tool.select_config_files(self.browser), {
            **self.shared, "env_map.json": newest, "host_map.json": process_host,
        })
        # The compatibility API must make the same group-level choice.
        self.assertEqual(tool.select_host_map_file(self.browser), process_host)

    def test_decode_rules_alone_can_determine_automatic_index(self) -> None:
        self.all_profiles(2)
        newest = self.profile(3, "decode_rules.json", [])
        self.assertEqual(tool.select_config_files(self.browser), {
            **self.shared, "decode_rules.json": newest,
        })

    def test_response_rules_alone_can_determine_automatic_index(self) -> None:
        self.all_profiles(2)
        self.all_profiles("test")
        newest = self.profile(3, "response_rules.json", {"rules": []})
        process_host = self.write("XunleiBrowser_host_map.json", {})
        self.assertEqual(tool.select_config_files(self.browser), {
            **self.shared, "response_rules.json": newest, "host_map.json": process_host,
        })
        self.assertEqual(tool.select_host_map_file(self.browser), process_host)

    def test_response_profile_fallback_is_independent_and_empty_selection_is_final(self) -> None:
        self.all_profiles("online")
        self.all_profiles(10)
        process = self.write("XunleiBrowser_response_rules.json", self.shared_values["response_rules.json"])
        selected = self.profile("test", "response_rules.json", {"rules": []})
        paths = tool.select_config_files(self.browser, "test")
        self.assertEqual(paths, {**self.shared, "response_rules.json": selected})
        self.assertEqual(tool.load_response_rules_beside_exe(paths["response_rules.json"]), ([], selected))
        selected.unlink()
        self.assertEqual(tool.select_config_files(self.browser, "test"), {
            **self.shared, "response_rules.json": process,
        })
        process.unlink()
        self.assertEqual(tool.select_config_files(self.browser, "test"), self.shared)

    def test_no_numbered_profiles_uses_each_unnumbered_then_shared(self) -> None:
        self.all_profiles("test")
        self.all_profiles("online")
        host = self.write("XunleiBrowser_host_map.json", {})
        env = self.write("XunleiBrowser_env_map.json", {})
        self.assertEqual(tool.select_config_files(self.browser), {
            **self.shared, "host_map.json": host, "env_map.json": env,
        })
        self.assertEqual(tool.select_config_files(self.browser, 4), {
            **self.shared, "host_map.json": host, "env_map.json": env,
        })

    def test_standalone_and_other_browser_use_shared(self) -> None:
        self.all_profiles(3)
        self.assertEqual(tool.select_config_files(), self.shared)
        self.assertEqual(tool.select_config_files(Path("Other.exe")), self.shared)

    def test_auto_matching_escapes_browser_name_and_ignores_case(self) -> None:
        env = self.write("APP.V2_3_ENV_MAP.JSON", {})
        self.write("app-v2_99_env_map.json", {})
        self.assertEqual(tool.select_config_files(Path("app.v2.exe")), {
            **self.shared, "env_map.json": env,
        })

    def test_named_matching_escapes_browser_name_and_ignores_case(self) -> None:
        env = self.write("APP.V2_TEST_BLUE_ENV_MAP.JSON", {})
        self.write("app-v2_test_blue_env_map.json", {})
        self.assertEqual(tool.select_config_files(Path("app.v2.exe"), "Test_Blue"), {
            **self.shared, "env_map.json": env,
        })

    def test_response_profile_matching_ignores_case(self) -> None:
        selected = self.write("APP.V2_TEST_BLUE_RESPONSE_RULES.JSON", {"rules": []})
        self.write("app-v2_test_blue_response_rules.json", {"rules": []})
        self.assertEqual(tool.select_config_files(Path("app.v2.exe"), "Test_Blue"), {
            **self.shared, "response_rules.json": selected,
        })

    def test_empty_profiles_disable_defaults(self) -> None:
        for name, value, loader, expected in (
            ("host_map.json", {}, tool.load_host_map_beside_exe,
             HostMapConfig(hosts={}, host_rewrite={})),
            ("host_map.json", {"hosts": {}, "host_rewrite": {}},
             tool.load_host_map_beside_exe, HostMapConfig(hosts={}, host_rewrite={})),
            ("env_map.json", {}, tool.load_env_map_beside_exe, {}),
            ("decode_rules.json", {"rules": []}, tool.load_decode_rules_beside_exe, []),
            ("decode_rules.json", [], tool.load_decode_rules_beside_exe, []),
            ("response_rules.json", {"rules": []}, tool.load_response_rules_beside_exe, []),
            ("browser_args.json", {}, tool.load_browser_args_beside_exe, []),
            ("browser_args.json", {"args": []}, tool.load_browser_args_beside_exe, []),
        ):
            with self.subTest(name=name, value=value):
                path = self.profile(2, name, value)
                self.assertEqual(loader(path), (expected, path))
        env, applied, _ = tool._apply_proxy_env(
            "127.0.0.1", 8866, env_map_path=self.root / "XunleiBrowser_2_env_map.json",
        )
        self.assertEqual(applied, {})
        self.assertNotIn("PROFILE_SHARED", env)

    def test_invalid_or_removed_selected_profiles_fail_without_fallback(self) -> None:
        cases = (
            ("env_map.json", tool.load_env_map_beside_exe, ("{broken", "[]", '{"X": {}}')),
            ("decode_rules.json", tool.load_decode_rules_beside_exe,
             ("{broken", "null", '{"rules": "invalid"}')),
            ("response_rules.json", tool.load_response_rules_beside_exe,
             ("{broken", "null", '{"rules": "invalid"}',
              '{"rules":[{"match":{"path_exact":"/test"},"response":{"status_code":0}}]}')),
        )
        for name, loader, bad_values in cases:
            path = self.root / f"XunleiBrowser_2_{name}"
            for content in bad_values:
                with self.subTest(name=name, content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(SystemExit):
                        loader(path)
            path.unlink()
            with self.subTest(name=name, removed=True), self.assertRaises(SystemExit):
                loader(path)

    def test_jsonc_and_bom_work_for_env_and_rules_profiles(self) -> None:
        for name, content, loader, expected in (
            ("env_map.json", '{// comment\n"PROFILE_SELECTED": "yes",}',
             tool.load_env_map_beside_exe, {"PROFILE_SELECTED": "yes"}),
            ("decode_rules.json", '{// comment\n"rules": [{"name":"profile",}],}',
             tool.load_decode_rules_beside_exe, [{"name": "profile"}]),
            ("response_rules.json",
             '{// comment\n"rules":[{"name":"profile","match":{"path_exact":"/test",},'
             '"response":{"status_code":201,},},],}',
             tool.load_response_rules_beside_exe, [{
                 "name": "profile", "match": {"path_exact": "/test"},
                 "response": {"status_code": 201},
             }]),
        ):
            with self.subTest(name=name):
                path = self.root / f"XunleiBrowser_2_{name}"
                path.write_text(content, encoding="utf-8-sig")
                self.assertEqual(loader(path), (expected, path))

    def test_missing_shared_configs_still_create_defaults(self) -> None:
        for path in self.shared.values():
            path.unlink()
        selected = tool.select_config_files(self.browser, 2)
        self.assertEqual(selected, self.shared)
        self.assertEqual(tool.load_env_map_beside_exe(selected["env_map.json"])[0], tool.DEFAULT_ENV_MAP)
        self.assertTrue(tool.load_decode_rules_beside_exe(selected["decode_rules.json"])[0])
        self.assertEqual(tool.load_response_rules_beside_exe(selected["response_rules.json"])[0], [])
        self.assertEqual(tool.load_browser_args_beside_exe(selected["browser_args.json"])[0], [])

    def test_proxy_child_preserves_all_parent_paths_and_addon_uses_them(self) -> None:
        profiles = self.all_profiles("test")
        self.assertEqual(tool._resolve_and_apply_configs(config_paths=profiles), profiles)
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(
            tool.subprocess, "Popen",
        ) as spawn:
            tool._start_mitm_background(8866, 8081)
        child_env = spawn.call_args.kwargs["env"]
        for name, key in (
            ("host_map.json", tool.ENV_HOST_MAP_FILE),
            ("env_map.json", tool.ENV_ENV_MAP_FILE),
            ("decode_rules.json", tool.ENV_DECODE_RULES_FILE),
            ("response_rules.json", tool.ENV_RESPONSE_RULES_FILE),
            ("browser_args.json", tool.ENV_BROWSER_ARGS_FILE),
        ):
            self.assertEqual(child_env[key], str(profiles[name].resolve()))
        self.all_profiles(99)
        with mock.patch.dict(os.environ, child_env, clear=True), mock.patch.object(
            tool, "_ensure_mitmproxy",
        ), mock.patch.object(tool, "_reset_decode_log"), mock.patch.object(
            tool.sys, "argv", [],
        ), mock.patch("mitmproxy.tools.main.mitmweb") as mitmweb:
            tool._run_mitmweb_fg(8866, 8081)
            mitmweb.assert_called_once_with()
            self.assertEqual(os.environ[tool.ENV_ENV_MAP_FILE], str(profiles["env_map.json"].resolve()))
            self.assertEqual(os.environ[tool.ENV_RESPONSE_RULES_FILE], str(profiles["response_rules.json"].resolve()))
            self.assertEqual(os.environ[tool.ENV_BROWSER_ARGS_FILE], str(profiles["browser_args.json"].resolve()))
            with mock.patch.object(addon, "_HOST_MAP", None), mock.patch.object(
                addon, "_DECODE_RULES", None,
            ), mock.patch.object(addon.ctx, "log", create=True):
                self.assertEqual(addon.get_host_map(), HostMapConfig(
                    hosts={"profile-test.example.com": "192.0.2.2"},
                    host_rewrite={"api.example.com": "profile-test.example.com"},
                ))
                self.assertEqual(addon.get_decode_rules()[0]["name"], "rule-test")

    def test_proxy_child_missing_response_path_uses_shared_without_reselecting_other_configs(self) -> None:
        profiles = self.all_profiles("test")
        tool._resolve_and_apply_configs(config_paths=profiles)
        os.environ.pop(tool.ENV_RESPONSE_RULES_FILE)
        self.all_profiles(99)
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(
            tool, "_reset_decode_log",
        ), mock.patch.object(tool.sys, "argv", []), mock.patch(
            "mitmproxy.tools.main.mitmweb",
        ) as mitmweb:
            tool._run_mitmweb_fg(8866, 8081)
        mitmweb.assert_called_once_with()
        self.assertEqual(os.environ[tool.ENV_RESPONSE_RULES_FILE], str(self.shared["response_rules.json"].resolve()))
        for name, key in (
            ("host_map.json", tool.ENV_HOST_MAP_FILE),
            ("env_map.json", tool.ENV_ENV_MAP_FILE),
            ("decode_rules.json", tool.ENV_DECODE_RULES_FILE),
        ):
            self.assertEqual(os.environ[key], str(profiles[name].resolve()))

    def test_invalid_selected_response_rules_stop_startup_before_process_changes(self) -> None:
        profiles = self.all_profiles("test")
        profiles["response_rules.json"].write_text('{"rules":"invalid"}', encoding="utf-8")
        with mock.patch.object(tool, "_stop_existing_browser") as stop_browser, mock.patch.object(
            tool, "_stop_existing_mitm",
        ) as stop_proxy, mock.patch.object(tool.subprocess, "Popen") as spawn:
            with self.assertRaises(SystemExit):
                tool.main(["start", f"--exe={self.browser}", "--exe-index=test"])
        stop_browser.assert_not_called()
        stop_proxy.assert_not_called()
        spawn.assert_not_called()

    def test_invalid_grouped_host_config_stops_startup_before_process_changes(self) -> None:
        profiles = self.all_profiles("test")
        for invalid in (
            {"hosts": {"api.example.com": "target.example.com"}},
            {"host_rewrite": {"api.example.com": "192.0.2.1"}},
            {"hosts": {}, "host_rewrite": []},
        ):
            with self.subTest(invalid=invalid):
                profiles["host_map.json"].write_text(json.dumps(invalid), encoding="utf-8")
                with mock.patch.object(tool, "_stop_existing_browser") as stop_browser, mock.patch.object(
                    tool, "_stop_existing_mitm",
                ) as stop_proxy, mock.patch.object(tool.subprocess, "Popen") as spawn:
                    with self.assertRaises(SystemExit):
                        tool.main(["start", f"--exe={self.browser}", "--exe-index=test"])
                stop_browser.assert_not_called()
                stop_proxy.assert_not_called()
                spawn.assert_not_called()

    def test_browser_command_applies_indexed_env_and_consumes_index(self) -> None:
        self.all_profiles(2)
        self.all_profiles("test")
        self.all_profiles(10)
        for index in (2, "test"):
            with self.subTest(index=index), mock.patch.object(
                tool, "_stop_existing_browser",
            ), mock.patch.object(tool.subprocess, "Popen") as spawn:
                tool.main([
                    "browser", f"--exe={self.browser}", f"--exe-index={index}",
                    "--host=proxy.example.com", "--port=8877", "--enable-logging",
                ])
                env = spawn.call_args.kwargs["env"]
                self.assertEqual(env["PROFILE_SELECTED"], f"{index}:proxy.example.com:8877:8081")
                self.assertNotIn("PROFILE_SHARED", env)
                self.assertEqual(spawn.call_args.args[0], [str(self.browser), "--enable-logging"])

    def test_browser_only_does_not_load_or_create_response_rules(self) -> None:
        self.profile("test", "env_map.json", {"PROFILE_SELECTED": "browser-only"})
        for name in ("host_map.json", "decode_rules.json", "response_rules.json"):
            self.shared[name].unlink()
        invalid_rules = self.root / "XunleiBrowser_test_response_rules.json"
        invalid_rules.write_text("{broken", encoding="utf-8")
        with mock.patch.object(tool, "_stop_existing_browser"), mock.patch.object(
            tool.subprocess, "Popen",
        ) as spawn:
            tool.main(["browser", f"--exe={self.browser}", "--exe-index=test"])
        self.assertEqual(spawn.call_args.kwargs["env"]["PROFILE_SELECTED"], "browser-only")
        for name in ("host_map.json", "decode_rules.json", "response_rules.json"):
            self.assertFalse(self.shared[name].exists())

    def test_start_passes_same_selected_env_to_browser(self) -> None:
        self.all_profiles("test")
        self.all_profiles(10)
        with contextlib.ExitStack() as stack:
            for name in (
                "_stop_existing_browser", "_stop_existing_mitm", "_start_mitm_background",
                "_wait_launched_exe_exit", "_stop_mitm_child",
            ):
                stack.enter_context(mock.patch.object(tool, name))
            stack.enter_context(mock.patch.object(tool, "_wait_port", return_value=True))
            stack.enter_context(mock.patch.object(tool.webbrowser, "open"))
            spawn = stack.enter_context(mock.patch.object(tool.subprocess, "Popen"))
            tool.main([
                "start", f"--exe={self.browser}", "--exe-index=test", "--web-port=8181",
            ])
        env = spawn.call_args.kwargs["env"]
        self.assertEqual(env["PROFILE_SELECTED"], "test:127.0.0.1:8866:8181")
        self.assertNotIn("PROFILE_SHARED", env)
        self.assertEqual(spawn.call_args.args[0], [str(self.browser)])

    def test_web_and_dump_resolve_all_five_config_types(self) -> None:
        profiles = self.all_profiles("test")
        for command in ("web", "dump"):
            with self.subTest(command=command):
                args = tool.build_parser().parse_args([
                    command, f"--exe={self.browser}", "--exe-index=test",
                ])
                self.assertEqual(tool._resolve_and_apply_configs(args), profiles)


if __name__ == "__main__":
    unittest.main()
