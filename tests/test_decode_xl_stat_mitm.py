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


if __name__ == "__main__":
    unittest.main()
