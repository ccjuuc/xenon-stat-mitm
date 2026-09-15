from __future__ import annotations

import base64
import gzip
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from mitmproxy import connection, contentviews, http

import decode_xl_stat_mitm as addon
import xl_stat_mitm


def make_flow(host: str = "rcv-x.xunlei.com") -> http.HTTPFlow:
    client = connection.Client(
        peername=("127.0.0.1", 12345),
        sockname=("127.0.0.1", 8866),
    )
    server = connection.Server(address=(host, 443))
    flow = http.HTTPFlow(client, server)
    flow.request = http.Request.make(
        "POST", f"https://{host}/collect", b"ciphertext"
    )
    flow.response = http.Response.make(200, b"response")
    return flow


class DecodeLimitsTest(unittest.TestCase):
    def test_gzip_pipeline_is_bounded(self) -> None:
        payload = base64.b64encode(gzip.compress(b"x" * 1000)).decode()

        decoded = addon._run_pipeline(
            payload, ["base64", "gzip"], max_output_bytes=1000
        )
        self.assertEqual(decoded, "x" * 1000)

        with self.assertRaisesRegex(ValueError, "gzip output exceeds limit"):
            addon._run_pipeline(
                payload, ["base64", "gzip"], max_output_bytes=999
            )

    def test_zlib_pipeline_is_bounded(self) -> None:
        compressed = zlib.compress(b"y" * 1000)
        self.assertEqual(
            addon._zlib_decompress_limited(
                compressed, zlib.MAX_WBITS, 1000
            ),
            b"y" * 1000,
        )
        with self.assertRaisesRegex(ValueError, "zlib output exceeds limit"):
            addon._zlib_decompress_limited(
                compressed, zlib.MAX_WBITS, 999
            )

    def test_standalone_decoder_is_bounded(self) -> None:
        payload = base64.b64encode(gzip.compress(b"z" * 101)).decode()
        with mock.patch.object(xl_stat_mitm, "DEFAULT_MAX_OUTPUT_BYTES", 100):
            with self.assertRaisesRegex(
                ValueError, "gzip output exceeds limit"
            ):
                xl_stat_mitm.decode_data_list(payload)


class DisplayOnlyViewTest(unittest.TestCase):
    def test_request_view_keeps_original_body(self) -> None:
        flow = make_flow()
        original = flow.request.raw_content
        flow.metadata[addon.META_PRETTY] = '{"decoded": true}'
        flow.metadata[addon.META_RULE] = "test-rule"
        flow.metadata[addon.META_REQ_REPLACE] = True

        view = addon._XlDecodedView()
        contentviews.add(view)
        try:
            description, _lines, error = contentviews.get_message_content_view(
                "auto", flow.request, flow
            )
        finally:
            contentviews.remove(view)

        self.assertEqual(description, "xl-decoded[test-rule/request]")
        self.assertIsNone(error)
        self.assertEqual(
            view.render_priority(
                original, flow=flow, http_message=flow.request
            ),
            100,
        )
        self.assertEqual(flow.request.raw_content, original)


class MatchingAndRuntimeTest(unittest.TestCase):
    def test_default_host_match_rejects_suffix_domain(self) -> None:
        flow = make_flow("rcv-x.xunlei.com.example.net")
        self.assertFalse(
            addon._rule_matches(
                flow, addon._DEFAULT_DECODE_RULES[0], side="request"
            )
        )

    def test_host_rewrite_uses_lazy_connections(self) -> None:
        args = xl_stat_mitm._mitm_runtime_args(8866)
        self.assertIn("connection_strategy=lazy", args)


class LogRotationTest(unittest.TestCase):
    def test_log_is_rotated_and_backups_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log = Path(temp_dir) / "xl_stat_decoded.log"
            with mock.patch.object(addon, "LOG", log):
                addon._append_log("first", rotate_bytes=8, backups=2)
                addon._append_log("second", rotate_bytes=8, backups=2)
                addon._append_log("third", rotate_bytes=8, backups=2)

            self.assertEqual(log.read_text(encoding="utf-8"), "third")
            self.assertEqual(
                log.with_name(f"{log.name}.1").read_text(encoding="utf-8"),
                "second",
            )
            self.assertEqual(
                log.with_name(f"{log.name}.2").read_text(encoding="utf-8"),
                "first",
            )


class TrafficHostLogTest(unittest.TestCase):
    def test_safe_host_filename_sanitizes_host(self) -> None:
        self.assertEqual(
            addon._safe_host_filename("API.Example.COM"),
            "api.example.com",
        )
        self.assertEqual(
            addon._safe_host_filename("::1"),
            "__1",
        )
        self.assertEqual(
            addon._safe_host_filename("a/b\\c:d"),
            "a_b_c_d",
        )

    def test_binary_body_is_summarized(self) -> None:
        flow = make_flow()
        flow.response.headers["content-type"] = "image/png"
        flow.response.raw_content = b"\x89PNG\x00\x00binary"
        text = addon._format_http_body(flow.response)
        self.assertTrue(text.startswith("<binary"))
        self.assertIn("image/png", text)
        self.assertNotIn("\x89PNG", text)

    def test_json_body_is_pretty_printed(self) -> None:
        flow = make_flow()
        flow.request.headers["content-type"] = "application/json"
        flow.request.set_content(b'{"a":1}')
        text = addon._format_http_body(flow.request)
        self.assertIn('\n  "a": 1\n', text)

    def test_request_and_response_are_split_by_original_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "xl_stat_logs"
            flow_a = make_flow("api.example.com")
            flow_b = make_flow("cdn.example.com")
            flow_a.request.set_content(b"req-a")
            flow_a.response.set_content(b"resp-a")
            flow_b.request.set_content(b"req-b")
            flow_b.response.set_content(b"resp-b")
            with mock.patch.object(addon, "TRAFFIC_LOG_DIR", log_dir):
                addon._log_http_flow(flow_a, side="request")
                addon._log_http_flow(flow_a, side="response")
                addon._log_http_flow(flow_b, side="request")
                addon._log_http_flow(flow_b, side="response")

            a_text = (log_dir / "api.example.com.log").read_text(encoding="utf-8")
            b_text = (log_dir / "cdn.example.com.log").read_text(encoding="utf-8")
            self.assertIn("[request", a_text)
            self.assertIn("[response", a_text)
            self.assertIn("https://api.example.com/collect", a_text)
            self.assertIn("req-a", a_text)
            self.assertIn("resp-a", a_text)
            self.assertNotIn("cdn.example.com", a_text)
            self.assertIn("https://cdn.example.com/collect", b_text)
            self.assertIn("req-b", b_text)
            self.assertNotIn("api.example.com", b_text)

    def test_host_rewrite_still_logs_under_original_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "xl_stat_logs"
            flow = make_flow("api-pan.xunlei.com")
            with mock.patch.object(addon, "TRAFFIC_LOG_DIR", log_dir):
                with mock.patch.object(
                    addon, "get_host_map", return_value=addon._DEFAULT_HOST_MAP
                ):
                    with mock.patch.object(addon.ctx, "log", mock.Mock(), create=True):
                        addon.request(flow)
            path = log_dir / "api-pan.xunlei.com.log"
            self.assertTrue(path.is_file())
            text = path.read_text(encoding="utf-8")
            self.assertIn("api-pan.xunlei.com", text)
            self.assertNotIn(
                "api-alpha-drive.office.k8s.xunlei.cn.log",
                str(list(log_dir.iterdir())),
            )

    def test_static_file_url_is_not_logged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "xl_stat_logs"
            flow = make_flow("cdn.example.com")
            flow.request = http.Request.make(
                "GET", "https://cdn.example.com/static/app.js", b""
            )
            flow.response = http.Response.make(
                200, b"console.log(1)", {"content-type": "application/javascript"}
            )
            with mock.patch.object(addon, "TRAFFIC_LOG_DIR", log_dir):
                addon._log_http_flow(flow, side="request")
                addon._log_http_flow(flow, side="response")
            self.assertFalse((log_dir / "cdn.example.com.log").exists())

    def test_static_file_content_type_is_not_logged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "xl_stat_logs"
            flow = make_flow("img.example.com")
            flow.request = http.Request.make(
                "GET", "https://img.example.com/avatar", b""
            )
            flow.response = http.Response.make(
                200, b"\x89PNG", {"content-type": "image/png"}
            )
            with mock.patch.object(addon, "TRAFFIC_LOG_DIR", log_dir):
                addon._log_http_flow(flow, side="request")
                addon._log_http_flow(flow, side="response")
            text = (log_dir / "img.example.com.log").read_text(encoding="utf-8")
            self.assertIn("[request", text)
            self.assertNotIn("[response", text)

    def test_api_json_is_still_logged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "xl_stat_logs"
            flow = make_flow("api.example.com")
            flow.request.headers["content-type"] = "application/json"
            flow.request.set_content(b'{"q":1}')
            flow.response.headers["content-type"] = "application/json"
            flow.response.set_content(b'{"ok":true}')
            with mock.patch.object(addon, "TRAFFIC_LOG_DIR", log_dir):
                addon._log_http_flow(flow, side="request")
                addon._log_http_flow(flow, side="response")
            text = (log_dir / "api.example.com.log").read_text(encoding="utf-8")
            self.assertIn("[request", text)
            self.assertIn("[response", text)
            self.assertIn('"ok": true', text)


class StartLifecycleTest(unittest.TestCase):
    def test_wait_returns_when_launched_exe_already_gone(self) -> None:
        proc = mock.Mock()
        proc.poll.return_value = 0
        with mock.patch.object(xl_stat_mitm, "_browser_already_running", return_value=[]):
            with mock.patch.object(xl_stat_mitm.sys, "platform", "win32"):
                xl_stat_mitm._wait_launched_exe_exit(
                    Path("XunleiBrowser.exe"),
                    proc,
                    appear_timeout_s=0.05,
                    gone_stable_s=0.01,
                    poll_s=0.01,
                    handoff_s=0,
                )


if __name__ == "__main__":
    unittest.main()
