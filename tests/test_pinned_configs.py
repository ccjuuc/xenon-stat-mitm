from __future__ import annotations

import contextlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mitmproxy import exceptions

import decode_xl_stat_mitm as addon
from host_mapping import HostMapConfig, parse_host_map


class PinnedConfigsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.host_path = self.root / "Browser_hosts_config.json"
        self.rules_path = self.root / "Browser_rules_config.json"
        self.mtime_ns = 1_700_000_000_000_000_000
        self.write(self.root / "config.json", {
            "host_map": {"host_rewrite": {"api.example.com": "other-environment.example.com"}},
            "decode_rules": {"rules": [{"name": "other-environment"}]},
        })
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.dict(os.environ))
        os.environ.pop(addon._HOST_MAP_FILE_ENV, None)
        os.environ.pop(addon._DECODE_RULES_FILE_ENV, None)
        self.stack.enter_context(mock.patch.object(addon, "_exe_dir", return_value=self.root))
        self.stack.enter_context(mock.patch.object(addon, "LOG", self.root / "decoded.log"))
        for name in (
            "_HOST_MAP", "_DECODE_RULES", "_DECODE_RULES_PATH",
            "_DECODE_RULES_MTIME", "_DECODE_RULES_FAILURE",
        ):
            self.stack.enter_context(mock.patch.object(addon, name, None))
        self.log = self.stack.enter_context(mock.patch.object(addon.ctx, "log", create=True))

    def write(self, path: Path, value: object) -> None:
        self.write_text(path, json.dumps(value))

    def write_text(self, path: Path, content: str) -> None:
        if path == self.host_path:
            content = '{"host_map":' + content + '}'
        elif path == self.rules_path:
            content = '{"decode_rules":' + content + '}'
        path.write_text(content, encoding="utf-8")
        self.mtime_ns += 1_000_000_000
        os.utime(path, ns=(self.mtime_ns, self.mtime_ns))

    def pin_rules(self) -> None:
        os.environ[addon._DECODE_RULES_FILE_ENV] = str(self.rules_path)

    def pin_host_map(self) -> None:
        os.environ[addon._HOST_MAP_FILE_ENV] = str(self.host_path)

    def test_corrupt_rules_keep_last_valid_and_recover_from_same_path(self) -> None:
        self.pin_rules()
        self.write(self.rules_path, {"rules": [{"name": "selected"}]})
        previous = addon.get_decode_rules()
        self.write_text(self.rules_path, "{broken")
        self.assertIs(addon.get_decode_rules(), previous)
        self.assertIs(addon.get_decode_rules(), previous)
        self.assertEqual(addon._DECODE_RULES_PATH, self.rules_path)
        self.log.warn.assert_called_once()
        self.assertIn(str(self.rules_path), self.log.warn.call_args.args[0])

        self.write(self.rules_path, {"rules": [{"name": "recovered"}]})
        self.assertEqual(addon.get_decode_rules(), [{"name": "recovered"}])
        self.assertEqual(addon._DECODE_RULES_PATH, self.rules_path)

    def test_deleted_rules_keep_last_valid_and_recover_even_with_original_mtime(self) -> None:
        self.pin_rules()
        self.write(self.rules_path, [{"name": "selected"}])
        original_mtime = self.rules_path.stat().st_mtime_ns
        previous = addon.get_decode_rules()
        self.rules_path.unlink()
        self.assertIs(addon.get_decode_rules(), previous)
        self.assertEqual(addon._DECODE_RULES_PATH, self.rules_path)
        self.write(self.rules_path, [{"name": "restored"}])
        os.utime(self.rules_path, ns=(original_mtime, original_mtime))
        self.assertEqual(addon.get_decode_rules(), [{"name": "restored"}])

    def test_invalid_rule_shapes_are_reload_failures(self) -> None:
        self.pin_rules()
        self.write(self.rules_path, [{"name": "selected"}])
        previous = addon.get_decode_rules()
        for value in (None, 2, {"rules": None}, {"rules": 3}, {"rules": "bad"}, ["bad"]):
            with self.subTest(value=value):
                self.write(self.rules_path, value)
                self.assertIs(addon.get_decode_rules(), previous)
                self.assertEqual(addon._DECODE_RULES_PATH, self.rules_path)

    def test_first_rules_load_failure_never_uses_shared_or_builtin_rules(self) -> None:
        self.pin_rules()
        for content in (None, "{broken", "null", '{"rules":null}', '{"rules":"bad"}', '[1]'):
            with self.subTest(content=content):
                if content is not None:
                    self.write_text(self.rules_path, content)
                with self.assertRaisesRegex(exceptions.OptionsError, "cannot load selected config"):
                    addon.get_decode_rules()
                self.assertIsNone(addon._DECODE_RULES)
                self.assertIsNone(addon._DECODE_RULES_PATH)
        self.write(self.rules_path, [{"name": "repaired"}])
        self.assertEqual(addon.get_decode_rules(), [{"name": "repaired"}])

    def test_failure_on_new_selected_path_never_reuses_other_path_cache(self) -> None:
        self.assertEqual(addon.get_decode_rules(), [{"name": "other-environment"}])
        self.pin_rules()
        with self.assertRaises(exceptions.OptionsError):
            addon.get_decode_rules()

    def test_empty_selected_rules_are_valid_and_remain_empty_when_removed(self) -> None:
        self.pin_rules()
        for value in ({}, [], {"rules": []}):
            with self.subTest(value=value):
                self.write(self.rules_path, value)
                self.assertEqual(addon.get_decode_rules(), [])
                self.rules_path.unlink()
                self.assertEqual(addon.get_decode_rules(), [])
                self.assertEqual(addon._DECODE_RULES_PATH, self.rules_path)

    def test_first_host_load_failure_never_uses_another_environment(self) -> None:
        self.pin_host_map()
        for content in (
            None, "{broken", "null", "[]", '{"api.example.com": {}}',
            '{"hosts":[]}', '{"host_rewrite":null}',
            '{"hosts":{"api.example.com":"other.example.com"}}',
            '{"host_rewrite":{"api.example.com":"192.0.2.1"}}',
            '{"hosts":{},"api.example.com":"192.0.2.1"}',
        ):
            with self.subTest(content=content):
                if content is not None:
                    self.write_text(self.host_path, content)
                with self.assertRaisesRegex(exceptions.OptionsError, "cannot load selected config"):
                    addon.get_host_map()
                self.assertIsNone(addon._HOST_MAP)
        self.write(self.host_path, {"api.example.com": "selected.example.com"})
        self.assertEqual(addon.get_host_map(), HostMapConfig(
            hosts={}, host_rewrite={"api.example.com": "selected.example.com"},
        ))

    def test_empty_selected_host_map_disables_defaults(self) -> None:
        self.pin_host_map()
        for value in ({}, {"hosts": {}, "host_rewrite": {}}, {"hosts": {}}, {"host_rewrite": {}}):
            with self.subTest(value=value), mock.patch.object(addon, "_HOST_MAP", None):
                self.write(self.host_path, value)
                config = addon.get_host_map()
                self.assertEqual(config, HostMapConfig(hosts={}, host_rewrite={}))
                self.assertFalse(config)

    def test_null_host_destination_is_ignored_like_launcher(self) -> None:
        self.pin_host_map()
        self.write(self.host_path, {"api.example.com": None})
        self.assertEqual(addon.get_host_map(), HostMapConfig(hosts={}, host_rewrite={}))

    def test_pinned_grouped_hosts_do_not_merge_shared_rewrites(self) -> None:
        self.pin_host_map()
        self.write(self.host_path, {
            "hosts": {"selected.example.com": "192.0.2.8"},
            "host_rewrite": {},
        })
        selected = addon.get_host_map()
        self.assertEqual(selected, HostMapConfig(
            hosts={"selected.example.com": "192.0.2.8"}, host_rewrite={},
        ))
        self.assertTrue(selected)

    def test_loaded_host_map_remains_cached_after_edit_and_deletion(self) -> None:
        self.pin_host_map()
        self.write(self.host_path, {
            "hosts": {"selected.example.com": "192.0.2.8"},
            "host_rewrite": {"api.example.com": "selected.example.com"},
        })
        selected = addon.get_host_map()
        self.write(self.host_path, {"hosts": {}, "host_rewrite": {}})
        self.assertIs(addon.get_host_map(), selected)
        self.host_path.unlink()
        self.assertIs(addon.get_host_map(), selected)
        # A fresh proxy must surface the missing selected file instead of falling back.
        with mock.patch.object(addon, "_HOST_MAP", None):
            with self.assertRaisesRegex(exceptions.OptionsError, "cannot load selected config"):
                addon.get_host_map()

    def test_configure_surfaces_invalid_pinned_config_as_startup_error(self) -> None:
        self.pin_host_map()
        with self.assertRaises(exceptions.OptionsError):
            addon.configure(set())
        self.write(self.host_path, {})
        self.pin_rules()
        with self.assertRaises(exceptions.OptionsError):
            addon.configure(set())
        self.write(self.rules_path, [])
        addon.configure(set())

    def test_unpinned_addon_keeps_last_valid_unified_rules_after_deletion(self) -> None:
        self.assertEqual(addon.get_host_map(), HostMapConfig(
            hosts={}, host_rewrite={"api.example.com": "other-environment.example.com"},
        ))
        self.assertEqual(addon.get_decode_rules(), [{"name": "other-environment"}])
        (self.root / "config.json").unlink()
        self.assertEqual(addon.get_decode_rules(), [{"name": "other-environment"}])


if __name__ == "__main__":
    unittest.main()
