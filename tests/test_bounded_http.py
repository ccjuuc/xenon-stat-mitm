from __future__ import annotations

import gzip
import json
import random
import tempfile
import tracemalloc
import unittest
import zlib
from pathlib import Path
from unittest import mock

import brotli
import zstandard
from mitmproxy import http

import decode_xl_stat_mitm as addon
import xl_stat_mitm as launcher


def message(wire: bytes, coding: str = "", content_type: str = "text/plain") -> http.Response:
    response = http.Response.make(200, b"", {"Content-Type": content_type})
    response.raw_content = wire
    if coding:
        response.headers["Content-Encoding"] = coding
    return response


def flow_with_body(wire: bytes, coding: str, content_type: str = "application/json") -> http.HTTPFlow:
    flow = http.HTTPFlow(None, None)
    flow.request = http.Request.make("POST", "https://example.invalid/a,b", b"")
    flow.request.raw_content = wire
    flow.request.headers["Content-Type"] = content_type
    flow.request.headers["Content-Encoding"] = coding
    flow.response = http.Response.make(200, b"")
    return flow


class BoundedHttpBodyTest(unittest.TestCase):
    def test_gzip_log_limit_bounds_allocation_before_text_rendering(self) -> None:
        response = message(gzip.compress(b"A" * (16 * 1024 * 1024)), "gzip")
        before = response.get_state()
        with mock.patch.object(http.Message, "get_content", side_effect=AssertionError("unbounded read")), mock.patch.object(
            http.Message, "get_text", side_effect=AssertionError("unbounded text read"),
        ):
            tracemalloc.start()
            try:
                rendered = addon._format_http_body(response, max_bytes=64)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertIn("body omitted", rendered)
        self.assertIn("exceeds limit (64 bytes)", rendered)
        self.assertLess(peak, 2 * 1024 * 1024)
        self.assertEqual(response.get_state(), before)

    def test_supported_small_encodings_render_without_changing_wire_body(self) -> None:
        raw = '{"message":"测试"}'.encode()
        deflater = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        variants = (
            ("gzip", gzip.compress(raw)),
            ("deflate", zlib.compress(raw)),
            ("deflate", deflater.compress(raw) + deflater.flush()),
            ("br", brotli.compress(raw)),
            ("zstd", zstandard.ZstdCompressor().compress(raw)),
            ("gzip, gzip", gzip.compress(gzip.compress(raw))),
        )
        for coding, wire in variants:
            with self.subTest(coding=coding, wire_length=len(wire)):
                response = message(wire, coding, "application/json")
                before = response.get_state()
                self.assertIn('"message": "测试"', addon._format_http_body(response, max_bytes=1024))
                self.assertEqual(response.get_state(), before)

    def test_all_compression_variants_stop_on_output_limit(self) -> None:
        raw = b"A" * (2 * 1024 * 1024)
        variants = (
            ("deflate", zlib.compress(raw)),
            ("br", brotli.compress(raw, quality=1)),
            ("zstd", zstandard.ZstdCompressor().compress(raw)),
            ("gzip", gzip.compress(b"A" * 50) + gzip.compress(b"B" * 50)),
        )
        for coding, wire in variants:
            with self.subTest(coding=coding):
                response = message(wire, coding)
                self.assertIn("exceeds limit", addon._format_http_body(response, max_bytes=64))
                self.assertEqual(response.raw_content, wire)

    def test_old_brotli_never_falls_back_to_unbounded_process(self) -> None:
        decoder = mock.Mock(spec=["process", "is_finished"])
        response = message(brotli.compress(b"hello"), "br")
        with mock.patch.object(brotli, "Decompressor", return_value=decoder):
            rendered = addon._format_http_body(response)
        self.assertIn("requires brotli 1.2+", rendered)
        decoder.process.assert_not_called()

    def test_zstd_large_history_window_is_rejected_before_decoder_allocation(self) -> None:
        params = zstandard.ZstdCompressionParameters.from_level(
            1, window_log=25, force_max_window=True, write_content_size=False,
        )
        compressor = zstandard.ZstdCompressor(compression_params=params).compressobj()
        wire = compressor.compress(b"hello") + compressor.flush()
        self.assertEqual(zstandard.get_frame_parameters(wire).window_size, 32 * 1024 * 1024)
        with mock.patch.object(zstandard, "ZstdDecompressor") as decoder:
            rendered = addon._format_http_body(message(wire, "zstd"), max_bytes=64)
        decoder.assert_not_called()
        self.assertIn("window exceeds limit", rendered)

    def test_truncated_zstd_frames_fail_log_and_extraction_without_changing_wire(self) -> None:
        raw = b'{"token":"value"}'
        for checksum in (False, True):
            for content_size in (False, True):
                wire = zstandard.ZstdCompressor(
                    write_checksum=checksum, write_content_size=content_size,
                ).compress(raw)
                for missing in (1, 4):
                    with self.subTest(checksum=checksum, content_size=content_size, missing=missing):
                        response = message(wire[:-missing], "zstd", "application/json")
                        before = response.get_state()
                        rendered = addon._format_http_body(response, max_bytes=1024)
                        self.assertIn("body omitted", rendered)
                        self.assertIn("incomplete Zstandard HTTP body", rendered)
                        self.assertEqual(response.get_state(), before)
                        flow = flow_with_body(wire[:-missing], "zstd")
                        request_before = flow.request.get_state()
                        with self.assertRaisesRegex(ValueError, "incomplete Zstandard HTTP body"):
                            addon._extract_value(flow, {"from": "json", "field": "token"}, side="request")
                        self.assertEqual(flow.request.get_state(), request_before)

    def test_zstd_multiple_complete_frames_and_empty_frames_remain_supported(self) -> None:
        parts = (b"", b'{"token":', b"", b'"value"}', b"")
        wire = b"".join(zstandard.ZstdCompressor(
            write_checksum=bool(index % 2), write_content_size=not bool(index % 2),
        ).compress(part) for index, part in enumerate(parts))
        response = message(wire, "zstd", "application/json")
        before = response.get_state()
        self.assertEqual(addon._message_bytes(response, max_bytes=len(b"".join(parts))), b"".join(parts))
        self.assertIn('"token": "value"', addon._format_http_body(response, max_bytes=1024))
        self.assertEqual(response.get_state(), before)
        empty = message(zstandard.ZstdCompressor().compress(b""), "zstd")
        self.assertEqual(addon._message_bytes(empty, max_bytes=0), b"")

    def test_zstd_truncated_later_frame_does_not_return_successful_prefix(self) -> None:
        first = zstandard.ZstdCompressor().compress(b"first frame")
        for checksum in (False, True):
            second = zstandard.ZstdCompressor(write_checksum=checksum).compress(b"second frame")
            for suffix in (second[:-1], second[:2]):
                with self.subTest(checksum=checksum, suffix_size=len(suffix)):
                    response = message(first + suffix, "zstd")
                    self.assertIn("incomplete Zstandard HTTP body", addon._format_http_body(response, max_bytes=1024))

    def test_zstd_integrity_check_handles_frames_across_input_chunks(self) -> None:
        rng = random.Random(0)
        parts = (rng.randbytes(40000), b"", rng.randbytes(50000))
        wire = b"".join(zstandard.ZstdCompressor(write_checksum=True).compress(part) for part in parts)
        self.assertGreater(len(wire), 4 * 16384)
        response = message(wire, "zstd", "application/octet-stream")
        before = response.get_state()
        self.assertEqual(addon._message_bytes(response, max_bytes=90000), b"".join(parts))
        self.assertEqual(response.get_state(), before)

    def test_zstd_output_limit_precedes_incremental_integrity_pass(self) -> None:
        # A compact expansion bomb, including in a later frame, must never
        # reach the incremental API that lacks an output-size parameter.
        oversized = zstandard.ZstdCompressor().compress(b"A" * (2 * 1024 * 1024))
        real_decoder = zstandard.ZstdDecompressor
        for wire in (oversized, zstandard.ZstdCompressor().compress(b"prefix") + oversized):
            decoder = mock.Mock(wraps=real_decoder(max_window_size=addon.DEFAULT_MAX_OUTPUT_BYTES))
            with self.subTest(wire_size=len(wire)), mock.patch.object(zstandard, "ZstdDecompressor", return_value=decoder):
                response = message(wire, "zstd")
                self.assertIn("exceeds limit", addon._format_http_body(response, max_bytes=64))
                decoder.decompressobj.assert_not_called()
                self.assertEqual(response.raw_content, wire)

    def test_zstd_later_frame_still_enforces_history_window_limit(self) -> None:
        params = zstandard.ZstdCompressionParameters.from_level(
            1, window_log=25, force_max_window=True, write_content_size=False,
        )
        compressor = zstandard.ZstdCompressor(compression_params=params).compressobj()
        large_window = compressor.compress(b"last") + compressor.flush()
        self.assertEqual(zstandard.get_frame_parameters(large_window).window_size, 32 * 1024 * 1024)
        wire = zstandard.ZstdCompressor().compress(b"first") + large_window
        response = message(wire, "zstd")
        self.assertIn("body omitted", addon._format_http_body(response, max_bytes=64))
        self.assertEqual(response.raw_content, wire)

    def test_unknown_and_corrupt_encoding_are_summarized_without_raw_fallback(self) -> None:
        for coding in ("unknown", "gzip", "deflate", "br", "zstd"):
            with self.subTest(coding=coding):
                response = message(b"private body that is not encoded", coding)
                rendered = addon._format_http_body(response)
                self.assertIn("body omitted", rendered)
                self.assertNotIn("private body", rendered)

    def test_binary_body_summary_does_not_invoke_decompression(self) -> None:
        response = message(gzip.compress(b"\x00" * 1000), "gzip", "application/octet-stream")
        with mock.patch.object(addon, "_message_bytes", side_effect=AssertionError("unnecessary read")):
            self.assertTrue(addon._format_http_body(response).startswith("<binary"))

    def test_plaintext_truncation_empty_and_streamed_body_remain_supported(self) -> None:
        response = message(b"x" * 1000)
        self.assertEqual(addon._format_http_body(response, max_bytes=8), "x" * 8 + "\n<truncated, total 1000 bytes>")
        response.raw_content = b""
        self.assertEqual(addon._format_http_body(response), "<empty body>")
        response.raw_content = None
        self.assertEqual(addon._format_http_body(response), "<no body>")

    def test_charset_and_unknown_charset_fallback_keep_text(self) -> None:
        response = message(gzip.compress("café".encode("cp1252")), "gzip", "text/plain; charset=windows-1252")
        self.assertEqual(addon._format_http_body(response), "café")
        response = message("测试".encode(), content_type="text/plain; charset=not-a-real-encoding")
        self.assertEqual(addon._format_http_body(response), "测试")

    def test_body_form_and_json_extraction_enforce_rule_limit_before_parsing(self) -> None:
        for source, field, body in (
            ("body", "", b"A" * 1000),
            ("form", "value", b"value=" + b"A" * 1000),
            ("json", "value", json.dumps({"value": "A" * 1000}).encode()),
        ):
            with self.subTest(source=source):
                flow = flow_with_body(gzip.compress(body), "gzip")
                before = flow.request.get_state()
                rule = {
                    "name": "bounded-input", "match": {"host_exact": "example.invalid"},
                    "extract": {"from": source, "field": field},
                    "limits": {"max_input_bytes": 64}, "output": {"log": False},
                }
                with mock.patch.object(addon, "get_decode_rules", return_value=[rule]), mock.patch.object(
                    addon.ctx, "log", mock.Mock(), create=True,
                ), mock.patch.object(http.Message, "get_text", side_effect=AssertionError("unbounded read")):
                    addon._apply_decode_rules(flow, side="request")
                self.assertIn("decode failed", flow.metadata[addon.META_PRETTY])
                self.assertIn("exceeds limit (64 bytes)", flow.metadata[addon.META_PRETTY])
                self.assertEqual(flow.request.get_state(), before)

    def test_body_form_and_json_extract_small_encoded_values(self) -> None:
        for source, field, body, expected in (
            ("body", "", "café".encode(), "café"),
            ("form", "value", b"value=a%2Bb&ignored=x", "a+b"),
            ("json", "value.text", b'{"value":{"text":"hello"}}', "hello"),
        ):
            with self.subTest(source=source):
                flow = flow_with_body(gzip.compress(body), "gzip")
                with mock.patch.object(http.Message, "get_content", side_effect=AssertionError("unbounded read")):
                    actual = addon._extract_value(flow, {"from": source, "field": field}, side="request", max_input_bytes=64)
                self.assertEqual(actual, expected)

    def test_header_and_query_extraction_do_not_read_the_body(self) -> None:
        flow = flow_with_body(b"not valid gzip", "gzip")
        flow.request.path = "/?value=from-query"
        flow.request.headers["X-Value"] = "from-header"
        with mock.patch.object(addon, "_message_bytes", side_effect=AssertionError("unnecessary body read")):
            self.assertEqual(addon._extract_value(flow, {"from": "query", "field": "value"}, side="request"), "from-query")
            self.assertEqual(addon._extract_value(flow, {"from": "header", "header": "X-Value"}, side="request"), "from-header")

    def test_corrupt_http_body_becomes_decode_failure_without_changing_flow(self) -> None:
        flow = flow_with_body(b"invalid gzip", "gzip")
        original = flow.request.get_state()
        rule = {"name": "corrupt", "extract": {"from": "body"}, "output": {"log": False}}
        with mock.patch.object(addon, "get_decode_rules", return_value=[rule]), mock.patch.object(addon.ctx, "log", mock.Mock(), create=True):
            addon._apply_decode_rules(flow, side="request")
        self.assertIn("decode failed", flow.metadata[addon.META_PRETTY])
        self.assertEqual(flow.request.get_state(), original)


class JsoncConsistencyTest(unittest.TestCase):
    def test_runtime_regex_keeps_comma_inside_string_after_selected_file_load(self) -> None:
        content = '{// comment\n"rules":[{"name":"keep-comma","match":{"path_regex":"[,}]"},"extract":{"from":"body"},"output":{"log":false},},],}'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text('{"decode_rules":' + content + '}', encoding="utf-8-sig")
            with mock.patch.object(addon, "_DECODE_RULES", None), mock.patch.object(addon, "_DECODE_RULES_PATH", None), mock.patch.object(
                addon, "_DECODE_RULES_MTIME", None,
            ), mock.patch.object(addon, "_DECODE_RULES_FAILURE", None), mock.patch.object(addon.ctx, "log", mock.Mock(), create=True):
                actual = addon._get_selected_decode_rules(path)
                expected = launcher.load_decode_rules_beside_exe(path)[0]
                self.assertEqual(actual, expected)
                flow = flow_with_body(b"hello", "identity")
                with mock.patch.object(addon, "get_decode_rules", return_value=actual):
                    addon._apply_decode_rules(flow, side="request")
                self.assertEqual(flow.metadata[addon.META_PRETTY], "hello")

    def test_comment_markers_and_brackets_inside_strings_are_preserved(self) -> None:
        values = ["[,}]", "value,]", "https://example.invalid/a//b", "/*literal*/", 'a\\"b,}']
        content = json.dumps({"values": values})
        self.assertEqual(addon._loads_jsonc(content)["values"], values)


if __name__ == "__main__":
    unittest.main()
