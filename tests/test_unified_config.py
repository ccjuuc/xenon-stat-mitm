from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config_store
import xl_stat_mitm as tool


class UnifiedConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.browser = self.root / "Browser.exe"
        self.browser.touch()
        self.stack.enter_context(mock.patch.object(tool, "HERE", self.root))
        self.stack.enter_context(mock.patch.object(tool, "_resource_dir", return_value=self.root / "bundled"))
        self.stack.enter_context(mock.patch.dict(os.environ))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def write(self, name: str, document: object) -> Path:
        path = self.root / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def resolve(self, index: int | str | None = "test", cli_args: list[str] | None = None):
        return tool.resolve_runtime_config_files(self.browser, index, cli_args)

    def test_missing_sections_and_empty_profile_do_not_merge_defaults(self) -> None:
        self.write("config.json", {"env_map": {"WRONG": "shared"}, "browser_args": {"args": ["--wrong"]}})
        selected = self.write("Browser_test_config.json", {})
        paths = self.resolve()
        self.assertEqual(set(paths.values()), {selected})
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {})
        self.assertFalse(tool.load_host_map_beside_exe(selected)[0])
        self.assertEqual(tool.load_browser_args_beside_exe(selected)[0], [])
        self.assertEqual(tool.load_decode_rules_beside_exe(selected)[0], [])
        self.assertEqual(tool.load_response_rules_beside_exe(selected)[0], [])

    def test_new_named_profile_uses_exe_default_without_other_environments(self) -> None:
        self.write("config.json", {"env_map": {"SOURCE": "shared"}})
        self.write("Browser_config.json", {"env_map": {"SOURCE": "exe"}})
        self.write("Browser_online_config.json", {"env_map": {"SOURCE": "wrong"}})
        self.write("Browser_99_config.json", {"env_map": {"SOURCE": "wrong"}})
        paths = self.resolve()
        self.assertEqual(tool.load_env_map_beside_exe(paths["env_map.json"])[0], {"SOURCE": "exe"})
        self.assertEqual(set(paths.values()), {self.root / "Browser_test_config.json"})

    def test_new_executable_creates_its_own_unnumbered_file(self) -> None:
        source = self.write("config.json", {"env_map": {"SOURCE": "shared"}})
        paths = self.resolve(None)
        self.assertEqual(set(paths.values()), {self.root / "Browser_config.json"})
        self.assertEqual(config_store.read_json(next(iter(paths.values()))), config_store.read_json(source))

    def test_new_named_profile_uses_shared_unified_before_old_defaults(self) -> None:
        self.write("config.json", {"env_map": {"SOURCE": "new"}})
        self.write("Browser_env_map.json", {"SOURCE": "old"})
        selected = self.resolve()["env_map.json"]
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {"SOURCE": "new"})

    def test_split_files_are_ignored_even_when_dedicated_or_invalid(self) -> None:
        self.write("config.json", {"env_map": {"SOURCE": "unified"}})
        self.write("Browser_test_env_map.json", {"SOURCE": "old"})
        (self.root / "Browser_test_host_map.json").write_text("{broken", encoding="utf-8")
        selected = self.resolve()["env_map.json"]
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {"SOURCE": "unified"})
        with self.assertRaises(ValueError):
            config_store.read_section(self.root / "Browser_test_env_map.json", "env_map")

    def test_matching_bundled_profile_is_used_before_generic_template(self) -> None:
        self.write("config.json", {"env_map": {"SOURCE": "shared"}})
        self.write("bundled/Browser_test_config.json", {"env_map": {"SOURCE": "matching"}})
        self.write("bundled/Browser_online_config.json", {"env_map": {"SOURCE": "wrong"}})
        selected = self.resolve()["env_map.json"]
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {"SOURCE": "matching"})

    def test_legacy_defaults_cannot_override_bundled_unified_template(self) -> None:
        self.write("bundled/config.json", {"env_map": {"SOURCE": "unified"}})
        self.write("env_map.json", {"SOURCE": "old"})
        for browser in (None, self.browser):
            with self.subTest(browser=browser):
                paths = tool.resolve_runtime_config_files(browser)
                self.assertEqual(tool.load_env_map_beside_exe(paths["env_map.json"])[0], {"SOURCE": "unified"})

    def test_auto_numeric_selection_uses_only_unified_profiles_and_ignores_names(self) -> None:
        self.write("Browser_3_config.json", {"env_map": {"SOURCE": "three"}})
        self.write("Browser_11_env_map.json", {"SOURCE": "ignored"})
        self.write("Browser_9_config.json", {"env_map": {"SOURCE": "nine"}})
        self.write("Browser_test_config.json", {})
        self.write("Other_999_config.json", {})
        self.write("Browser_100_config.json.bak", {})
        selected = self.resolve(None)["env_map.json"]
        self.assertEqual(selected.name, "Browser_9_config.json")
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {"SOURCE": "nine"})
        newest = self.write("BROWSER_12_CONFIG.JSON", {})
        self.assertEqual(set(self.resolve(None).values()), {newest})

    def test_initial_cli_args_are_saved_and_positionals_forwarded_once(self) -> None:
        self.write("config.json", {"browser_args": {"args": ["--port=1", "base.html"]}})
        cli = ["--port=2", "user.html", "--", "--literal"]
        paths = self.resolve(cli_args=cli)
        expected = tool.merge_browser_args(["--port=1", "base.html"], cli)
        self.assertEqual(tool._runtime_browser_args(paths, cli), expected)
        self.assertEqual(expected.count("user.html"), 1)
        self.assertEqual(config_store.read_section(paths["browser_args.json"], "browser_args")["args"], expected)

    def test_later_cli_override_is_temporary_and_file_is_unchanged(self) -> None:
        selected = self.write("Browser_test_config.json", {"browser_args": {"args": ["--port=1"]}})
        before = selected.read_bytes()
        paths = self.resolve(cli_args=["--port=2", "page.html"])
        self.assertFalse(paths.cli_args_saved)
        self.assertEqual(tool._runtime_browser_args(paths, ["--port=2", "page.html"]), ["--port=2", "page.html"])
        self.assertEqual(selected.read_bytes(), before)

    def test_invalid_existing_profile_is_never_replaced_or_falls_back(self) -> None:
        self.write("config.json", {})
        selected = self.write("Browser_test_config.json", {"browser_args": {"args": "bad"}})
        before = selected.read_bytes()
        with self.assertRaises(SystemExit):
            self.resolve(cli_args=["--try-to-replace"])
        self.assertEqual(selected.read_bytes(), before)

    def test_invalid_template_never_creates_profile(self) -> None:
        template = self.write("config.json", {"response_rules": {"rules": "bad"}})
        with self.assertRaises(SystemExit):
            self.resolve()
        self.assertFalse((self.root / "Browser_test_config.json").exists())
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_invalid_decode_pipeline_never_creates_profile_and_reports_config_error(self) -> None:
        selected = self.root / "Browser_test_config.json"
        for pipeline in (42, None, "json", {}, [42], [{}], [{"op": 42}],
                         [{"aes": []}], [{"json": False}], [{"gzip": {}, "json": {}}]):
            with self.subTest(pipeline=pipeline):
                document = {"decode_rules": {"rules": [{"name": "invalid", "pipeline": pipeline}]}}
                self.write("config.json", document)
                with self.assertRaisesRegex(ValueError, "pipeline"):
                    config_store.create_document(selected, document)
                self.errors.seek(0)
                self.errors.truncate()
                with self.assertRaises(SystemExit) as raised:
                    tool.main(["config", f"--exe={self.browser}", "--exe-index=test"])
                self.assertEqual(raised.exception.code, 1)
                self.assertIn("[ERROR]", self.errors.getvalue())
                self.assertIn("pipeline", self.errors.getvalue())
                self.assertNotIn("Traceback", self.errors.getvalue())
                self.assertFalse(selected.exists())
                self.assertEqual(list(self.root.glob(".*.tmp")), [])
                with self.assertRaises(SystemExit):
                    tool.load_decode_rules_beside_exe(self.root / "config.json")

    def test_decode_validation_preserves_supported_steps_and_name_only_rules(self) -> None:
        rules = [
            {"name": "without-pipeline"},
            {"name": "supported-shapes", "pipeline": [
                "base64", {"op": "aes", "mode": "cbc", "key": "env:TEST_KEY"},
                {"gzip": True}, {"json": None}, {"xor": {"key": "test"}},
            ]},
        ]
        self.assertIs(config_store.validate_decode_rules({"rules": rules}), rules)
        self.assertIs(config_store.validate_decode_rules(rules), rules)
        document = {"decode_rules": {"rules": rules}}
        self.assertIs(config_store.validate_document(document), document)
        selected = self.write("Browser_test_config.json", document)
        self.assertEqual(tool.load_decode_rules_beside_exe(selected)[0], rules)

    def test_fresh_runtime_creates_only_one_unified_file(self) -> None:
        selected = self.resolve()["env_map.json"]
        self.assertEqual(list(self.root.glob("*.json")), [selected])
        self.assertEqual(set(config_store.read_json(selected)), {"version", *config_store.SECTION_DEFAULTS})

    def test_jsonc_duplicate_keys_version_and_unknown_root_validation(self) -> None:
        selected = self.root / "Browser_test_config.json"
        selected.write_text('\ufeff{//comment\n"version":1,"env_map":{"URL":"https://example/a//b",},}', encoding="utf-8")
        self.assertEqual(tool.load_env_map_beside_exe(selected)[0], {"URL": "https://example/a//b"})
        for invalid in ('{"version":true}', '{"version":2}', '{"env_mpa":{}}',
                        '{"env_map":{},"env_map":{}}', '{"env_map":{"BAD":NaN}}', '[]'):
            with self.subTest(invalid=invalid):
                selected.write_text(invalid, encoding="utf-8")
                with self.assertRaises((ValueError, TypeError)):
                    config_store.read_section(selected, "env_map")

    def test_config_command_does_not_require_target_to_exist_or_launch_process(self) -> None:
        target = self.root / "NotInstalled.exe"
        with mock.patch.object(tool.subprocess, "Popen") as spawn, mock.patch.object(
            tool, "_stop_existing_mitm",
        ) as stop, mock.patch.object(tool, "_ensure_mitmproxy") as ensure:
            tool.main(["config", f"--exe={target}", "--exe-index=online", "--target-port=9", "page.html"])
        selected = self.root / "NotInstalled_online_config.json"
        self.assertEqual(config_store.read_section(selected, "browser_args")["args"], ["--target-port=9", "page.html"])
        spawn.assert_not_called()
        stop.assert_not_called()
        ensure.assert_not_called()

    def test_config_without_target_uses_global_config_and_no_default_browser(self) -> None:
        with mock.patch.object(tool, "resolve_browser") as browser:
            tool.main(["config", "--some-target-flag"])
        browser.assert_not_called()
        self.assertEqual(config_store.read_section(self.root / "config.json", "browser_args")["args"], ["--some-target-flag"])

    def test_proxy_child_inherits_one_path_and_keeps_it_after_newer_profiles_appear(self) -> None:
        selected = self.write("Browser_test_config.json", {})
        tool._resolve_and_apply_configs(config_paths=self.resolve())
        with mock.patch.object(tool, "_ensure_mitmproxy"), mock.patch.object(tool.subprocess, "Popen") as spawn:
            tool._start_mitm_background(8866, 8081)
        inherited = spawn.call_args.kwargs["env"]
        keys = (tool.ENV_HOST_MAP_FILE, tool.ENV_ENV_MAP_FILE, tool.ENV_BROWSER_ARGS_FILE,
                tool.ENV_DECODE_RULES_FILE, tool.ENV_RESPONSE_RULES_FILE)
        for key in keys:
            self.assertEqual(inherited[key], str(selected.resolve()))
        self.write("Browser_999_config.json", {"env_map": {"WRONG": "other"}})
        with mock.patch.dict(os.environ, inherited, clear=True), mock.patch.object(
            tool, "_ensure_mitmproxy",
        ), mock.patch.object(tool, "_reset_decode_log"), mock.patch.object(
            tool.sys, "argv", [],
        ), mock.patch("mitmproxy.tools.main.run"):
            tool._run_mitmweb_fg(8866, 8081)
            for key in keys:
                self.assertEqual(os.environ[key], str(selected.resolve()))

    def test_atomic_creation_has_one_winner_and_never_overwrites(self) -> None:
        selected = self.root / "config.json"
        documents = [{"env_map": {"WRITER": str(i)}} for i in range(8)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(lambda document: config_store.create_document(selected, document), documents))
        self.assertEqual(sum(results), 1)
        self.assertEqual(config_store.read_json(selected), documents[results.index(True)])
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_invalid_atomic_creation_does_not_touch_destination(self) -> None:
        selected = self.root / "config.json"
        with self.assertRaises(ValueError):
            config_store.create_document(selected, {"host_map": {"hosts": {"bad.example": "not-an-ip"}}})
        self.assertFalse(selected.exists())
        self.assertEqual(list(self.root.glob(".*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
