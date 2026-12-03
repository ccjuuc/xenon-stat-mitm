from __future__ import annotations

import contextlib
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from mitmproxy import exceptions

import decode_xl_stat_mitm as addon
from host_mapping import HostMapConfig
from response_rewrite import load_rules_file
from tests.test_response_rewrite import make_flow


class UnifiedAddonTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.path = self.root / "Browser_test_config.json"
        self.mtime_ns = 1_700_000_000_000_000_000
        self.stack.enter_context(mock.patch.dict(os.environ))
        for name in (
            addon._HOST_MAP_FILE_ENV, addon._DECODE_RULES_FILE_ENV,
            addon._RESPONSE_RULES_FILE_ENV,
        ):
            os.environ.pop(name, None)
        self.stack.enter_context(mock.patch.object(addon, "_exe_dir", return_value=self.root))
        self.stack.enter_context(mock.patch.object(addon, "LOG", self.root / "xl_stat_logs" / "decoded.log"))
        self.stack.enter_context(mock.patch.object(addon.ctx, "log", create=True))
        for name in (
            "_HOST_MAP", "_DECODE_RULES", "_DECODE_RULES_PATH",
            "_DECODE_RULES_MTIME", "_DECODE_RULES_FAILURE", "_RESPONSE_REWRITER",
        ):
            self.stack.enter_context(mock.patch.object(addon, name, None))
        self.document = {
            "version": 1,
            "host_map": {
                "hosts": {"api.example.com": "192.0.2.8"},
                "host_rewrite": {"old.example.com": "api.example.com"},
            },
            "env_map": {"MY_ENV": "selected"},
            "browser_args": {"args": ["--selected"]},
            "decode_rules": {"rules": [{
                "name": "selected-decode", "on": "response",
                "match": {"host_exact": "api.example.com"},
                "extract": {"from": "body"}, "pipeline": ["json"],
                "output": {"log": False, "show_decoded": True},
            }]},
            "response_rules": {"rules": [{
                "name": "selected-response", "match": {"path_exact": "/foo"},
                "response": {"status_code": 400, "json": {"selected": True}},
            }]},
        }
        self.legacy = {
            "host_map.json": {"host_rewrite": {"old.example.com": "fallback.example.com"}},
            "decode_rules.json": {"rules": [{"name": "fallback-decode"}]},
            "response_rules.json": {"rules": [{
                "name": "fallback-response", "match": {"path_exact": "/foo"},
                "response": {"status_code": 503},
            }]},
        }
        for name, value in self.legacy.items():
            self.write(self.root / name, value)

    def write_text(self, path: Path, content: str) -> None:
        path.write_text(content, encoding="utf-8")
        self.mtime_ns += 1_000_000_000
        os.utime(path, ns=(self.mtime_ns, self.mtime_ns))

    def write(self, path: Path, value: object) -> None:
        self.write_text(path, json.dumps(value))

    def pin(self) -> None:
        for name in (
            addon._HOST_MAP_FILE_ENV, addon._DECODE_RULES_FILE_ENV,
            addon._RESPONSE_RULES_FILE_ENV,
        ):
            os.environ[name] = str(self.path)

    def assert_rewrite(self, status: int, body: object) -> None:
        flow = make_flow()
        selected = addon.get_response_rewriter()
        self.assertIsNotNone(selected)
        self.assertEqual(selected.path, self.path)
        self.assertEqual(selected.apply(flow), "selected-response")
        self.assertEqual(flow.response.status_code, status)
        self.assertEqual(flow.response.json(), body)

    def test_shared_path_reads_sections_and_response_hook_decodes_changed_body(self) -> None:
        self.pin()
        self.write(self.path, self.document)
        existing = {path.name: path.read_bytes() for path in self.root.iterdir()}
        addon.configure(set())
        self.assertEqual(addon.get_host_map(), HostMapConfig(
            hosts={"api.example.com": "192.0.2.8"},
            host_rewrite={"old.example.com": "api.example.com"},
        ))
        self.assertEqual(addon.get_decode_rules(), self.document["decode_rules"]["rules"])
        flow = make_flow()
        with mock.patch.object(addon, "_safe_traffic_log"):
            addon.response(flow)
        self.assertEqual(flow.response.status_code, 400)
        self.assertEqual(flow.response.json(), {"selected": True})
        self.assertEqual(json.loads(flow.metadata[addon.META_RESP_PRETTY]), {"selected": True})
        self.assertEqual(flow.metadata[addon.META_RESP_RULE], "selected-decode")
        self.assertEqual(flow.metadata["xl_stat_response_rule"], "selected-response")
        self.assertEqual({path.name: path.read_bytes() for path in self.root.iterdir()}, existing)

    def test_rules_reload_from_same_file_while_hosts_remain_cached(self) -> None:
        self.pin()
        self.write(self.path, self.document)
        addon.configure(set())
        host_map = addon.get_host_map()
        selected = addon.get_response_rewriter()
        self.document["host_map"] = {}
        self.document["decode_rules"]["rules"][0]["name"] = "reloaded-decode"
        self.document["response_rules"]["rules"][0]["response"] = {
            "status_code": 202, "json": {"reloaded": True},
        }
        self.write(self.path, self.document)
        self.assertIs(addon.get_host_map(), host_map)
        self.assertEqual(addon.get_decode_rules()[0]["name"], "reloaded-decode")
        self.assertIs(addon.get_response_rewriter(), selected)
        self.assert_rewrite(202, {"reloaded": True})

    def test_missing_or_empty_sections_disable_features_without_fallback(self) -> None:
        self.pin()
        self.write(self.path, self.document)
        addon.configure(set())
        for document in ({}, {"version": 1}, {
            "host_map": {}, "decode_rules": {"rules": []}, "response_rules": {"rules": []},
        }):
            with self.subTest(document=document), mock.patch.object(addon, "_HOST_MAP", None):
                self.write(self.path, document)
                self.assertFalse(addon.get_host_map())
                self.assertEqual(addon.get_decode_rules(), [])
                flow = make_flow()
                self.assertIsNone(addon.get_response_rewriter().apply(flow))
                self.assertEqual(flow.response.status_code, 200)
                self.assertEqual(flow.response.content, b"original")

    def test_deleted_or_malformed_unified_keeps_last_valid_rules_and_recovers(self) -> None:
        self.pin()
        self.write(self.path, self.document)
        addon.configure(set())
        decode = addon.get_decode_rules()
        rewriter = addon.get_response_rewriter()
        for content in (None, "{broken", '{"version":2}', '{"unknown":true}'):
            with self.subTest(content=content):
                if content is None:
                    self.path.unlink()
                else:
                    self.write_text(self.path, content)
                self.assertIs(addon.get_decode_rules(), decode)
                self.assertIs(addon.get_response_rewriter(), rewriter)
                self.assert_rewrite(400, {"selected": True})
        self.document["decode_rules"]["rules"][0]["name"] = "recovered"
        self.document["response_rules"]["rules"][0]["response"] = {
            "status_code": 201, "json": {"recovered": True},
        }
        self.write(self.path, self.document)
        self.assertEqual(addon.get_decode_rules()[0]["name"], "recovered")
        self.assert_rewrite(201, {"recovered": True})

    def test_first_load_failure_never_uses_legacy_sections(self) -> None:
        self.pin()
        for content in (None, "{broken", '{"version":2}', '{"unknown":true}'):
            with self.subTest(content=content):
                if content is not None:
                    self.write_text(self.path, content)
                for getter in (addon.get_host_map, addon.get_decode_rules, addon.get_response_rewriter):
                    with self.assertRaises(exceptions.OptionsError):
                        getter()

    def test_invalid_decode_pipeline_keeps_working_rules_until_repaired(self) -> None:
        self.pin()
        self.write(self.path, self.document)
        addon.configure(set())
        previous = addon.get_decode_rules()
        for pipeline in (42, [42], [{"gzip": []}], [{}]):
            with self.subTest(pipeline=pipeline):
                self.document["decode_rules"]["rules"][0]["pipeline"] = pipeline
                self.write(self.path, self.document)
                addon.ctx.log.warn.reset_mock()
                self.assertIs(addon.get_decode_rules(), previous)
                self.assertIs(addon.get_decode_rules(), previous)
                addon.ctx.log.warn.assert_called_once()
                self.assertIn("pipeline", addon.ctx.log.warn.call_args.args[0])
                flow = make_flow()
                flow.response.content = b'{"still":"decoded"}'
                addon._apply_decode_rules(flow, side="response")
                self.assertEqual(json.loads(flow.metadata[addon.META_RESP_PRETTY]), {"still": "decoded"})
                self.assertEqual(flow.metadata[addon.META_RESP_RULE], "selected-decode")

        self.document["decode_rules"]["rules"][0].update(name="repaired", pipeline=["json"])
        self.write(self.path, self.document)
        flow = make_flow()
        flow.response.content = b'{"new":"rule"}'
        addon._apply_decode_rules(flow, side="response")
        self.assertEqual(flow.metadata[addon.META_RESP_RULE], "repaired")
        self.assertEqual(json.loads(flow.metadata[addon.META_RESP_PRETTY]), {"new": "rule"})
        self.assertIsNone(addon._DECODE_RULES_FAILURE)

    def test_standalone_prefers_unified_and_remains_selected_after_deletion(self) -> None:
        self.path = self.root / "config.json"
        self.write(self.path, self.document)
        addon.configure(set())
        self.assertEqual(addon.get_host_map().hosts, {"api.example.com": "192.0.2.8"})
        self.assertEqual(addon.get_decode_rules()[0]["name"], "selected-decode")
        self.assert_rewrite(400, {"selected": True})
        self.path.unlink()
        self.assertEqual(addon.get_decode_rules()[0]["name"], "selected-decode")
        self.assert_rewrite(400, {"selected": True})
        self.write(self.path, {})
        self.assertEqual(addon.get_decode_rules(), [])
        self.assertIsNone(addon.get_response_rewriter().apply(make_flow()))

    def test_split_files_are_ignored_and_explicit_split_paths_are_rejected(self) -> None:
        for getter in (addon.get_host_map, addon.get_decode_rules, addon.get_response_rewriter):
            with self.assertRaises(exceptions.OptionsError):
                getter()
        for variable, filename, getter in (
            (addon._HOST_MAP_FILE_ENV, "host_map.json", addon.get_host_map),
            (addon._DECODE_RULES_FILE_ENV, "decode_rules.json", addon.get_decode_rules),
            (addon._RESPONSE_RULES_FILE_ENV, "response_rules.json", addon.get_response_rewriter),
        ):
            os.environ[variable] = str(self.root / filename)
            with self.assertRaises(exceptions.OptionsError):
                getter()

    def test_unified_jsonc_preserves_strings_and_strict_validation(self) -> None:
        self.pin()
        document = copy.deepcopy(self.document)
        document["response_rules"]["rules"][0]["response"]["json"] = {
            "url": "https://example.com/a//b", "text": "/* keep */ ,}",
        }
        self.write_text(self.path, "// configuration\n" + json.dumps(document)[:-1] + ",\n}")
        self.assert_rewrite(400, {"url": "https://example.com/a//b", "text": "/* keep */ ,}"})
        for content in (
            '{"response_rules":{"rules":[]},"response_rules":{"rules":[]}}',
            '{"response_rules":{"rules":[{"match":{"path_exact":"/foo"},"response":{"json":NaN}}]}}',
            '{"response_rules":{"rules":[{"match":{"path_exact":"/foo"},"response":{"headers":{"Content-Encoding":"gzip"}}}]}}',
        ):
            with self.subTest(content=content):
                self.write_text(self.path, content)
                with self.assertRaises(ValueError):
                    load_rules_file(self.path)


if __name__ == "__main__":
    unittest.main()
