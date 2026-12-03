from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from mitmproxy import exceptions

import decode_xl_stat_mitm as addon
from tests.test_decode_xl_stat_mitm import make_flow


class ResponseAddonTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = self.root / "Browser_test_config.json"
        self.stack.enter_context(mock.patch.dict(os.environ, {
            addon._RESPONSE_RULES_FILE_ENV: str(self.path),
        }))
        self.stack.enter_context(mock.patch.object(addon, "_RESPONSE_REWRITER", None))
        self.stack.enter_context(mock.patch.object(addon, "_exe_dir", return_value=self.root))
        self.stack.enter_context(mock.patch.object(addon, "LOG", self.root / "decoded.log"))
        self.stack.enter_context(mock.patch.object(addon.ctx, "log", create=True))

    def write(self, path, status):
        path.write_text(json.dumps({"response_rules": {"rules": [{
            "name": "selected", "match": {"path_exact": "/collect"},
            "response": {"status_code": status, "json": {"changed": True}},
        }]}}), encoding="utf-8")

    def test_response_hook_logs_and_decodes_rewritten_message(self):
        self.write(self.path, 201)
        flow = make_flow()
        original = flow.response.get_state()
        observed = []

        def observe(current, *, side):
            observed.append((side, current.response.status_code, current.response.json()))

        with mock.patch.object(addon, "_safe_traffic_log", side_effect=observe), mock.patch.object(
            addon, "_apply_decode_rules", side_effect=observe,
        ):
            addon.response(flow)
        self.assertEqual(observed, [("response", 201, {"changed": True})] * 2)
        self.assertEqual(flow.metadata["xl_stat_response_rule"], "selected")
        self.assertIn("response rule: selected", flow.comment)
        flow.revert()
        self.assertEqual(flow.response.get_state(), original)

    def test_missing_selected_config_never_uses_shared_rules(self):
        self.write(self.root / "config.json", 502)
        with self.assertRaises(exceptions.OptionsError):
            addon.get_response_rewriter()
        self.assertIsNone(addon._RESPONSE_REWRITER)

    def test_invalid_config_is_reported_during_configure(self):
        self.path.write_text("{bad", encoding="utf-8")
        with mock.patch.object(addon, "get_host_map"), mock.patch.object(addon, "get_decode_rules"):
            with self.assertRaises(exceptions.OptionsError):
                addon.configure(set())

    def test_missing_unpinned_config_fails_clearly(self):
        os.environ.pop(addon._RESPONSE_RULES_FILE_ENV)
        with self.assertRaisesRegex(exceptions.OptionsError, "cannot load selected response config"):
            addon.get_response_rewriter()

    def test_deleted_selected_file_keeps_pinned_instance_and_rules(self):
        self.write(self.path, 201)
        selected = addon.get_response_rewriter()
        self.path.unlink()
        self.write(self.root / "config.json", 502)
        self.assertIs(addon.get_response_rewriter(), selected)
        flow = make_flow()
        self.assertEqual(selected.apply(flow), "selected")
        self.assertEqual(flow.response.status_code, 201)


if __name__ == "__main__":
    unittest.main()
