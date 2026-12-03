from __future__ import annotations

import gzip
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mitmproxy import connection, http
from mitmproxy.net.http import http1

from response_rewrite import ResponseRewriter, load_rules_file


def make_flow(
    url: str = "https://api.example.com/foo?token=secret",
    method: str = "GET",
    status: int = 200,
    body: bytes = b"original",
) -> http.HTTPFlow:
    client = connection.Client(peername=("127.0.0.1", 12345), sockname=("127.0.0.1", 8866))
    server = connection.Server(address=("api.example.com", 443))
    flow = http.HTTPFlow(client, server)
    flow.request = http.Request.make(method, url)
    flow.response = http.Response.make(status, body)
    return flow


def rule(response: dict | None = None, **extra) -> dict:
    return {
        "name": "example",
        "match": {"host_exact": "api.example.com", "path_exact": "/foo"},
        "response": {"json": {"ok": True}} if response is None else response,
        **extra,
    }


class ResponseRewriteTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "Browser_config.json"
        self.warnings: list[str] = []
        self.stamp = 1_700_000_000_000_000_000

    def write(self, rules: list[dict]) -> None:
        self.path.write_text(json.dumps({"response_rules": {"rules": rules}}), encoding="utf-8")
        self.stamp += 1_000_000
        os.utime(self.path, ns=(self.stamp, self.stamp))

    def rewriter(self, rules: list[dict]) -> ResponseRewriter:
        self.write(rules)
        return ResponseRewriter(self.path, self.warnings.append)

    def test_actual_status_json_headers_and_revert(self) -> None:
        engine = self.rewriter([rule({
            "status_code": 201,
            "json": {"ok": True, "message": "你好"},
            "headers": {"X-Test": "yes", "X-Remove": None},
        })])
        flow = make_flow()
        flow.response.headers["X-Remove"] = "old"
        original = flow.response.get_state()
        self.assertEqual(engine.apply(flow), "example")
        self.assertEqual(flow.response.status_code, 201)
        self.assertEqual(flow.response.reason, "Created")
        self.assertEqual(json.loads(flow.response.content), {"ok": True, "message": "你好"})
        self.assertEqual(flow.response.headers["content-length"], str(len(flow.response.raw_content)))
        self.assertEqual(flow.response.headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(flow.response.headers["X-Test"], "yes")
        self.assertNotIn("X-Remove", flow.response.headers)
        self.assertTrue(flow.modified())
        flow.revert()
        self.assertEqual(flow.response.get_state(), original)

    def test_existing_backup_is_preserved(self) -> None:
        engine = self.rewriter([rule()])
        flow = make_flow()
        flow.backup()
        flow.response.status_code = 202
        engine.apply(flow)
        flow.revert()
        self.assertEqual(flow.response.status_code, 200)
        self.assertEqual(flow.response.content, b"original")

    def test_status_only_keeps_binary_compressed_body_and_headers(self) -> None:
        engine = self.rewriter([rule({"status_code": 503})])
        flow = make_flow(body=b"\x00\xff\x80")
        flow.response.encode("gzip")
        flow.response.headers["ETag"] = '"old"'
        original_content = flow.response.raw_content
        original_headers = flow.response.headers.copy()
        engine.apply(flow)
        self.assertEqual(flow.response.status_code, 503)
        self.assertEqual(flow.response.raw_content, original_content)
        self.assertEqual(flow.response.headers, original_headers)

    def test_gzip_binary_replacement_cleans_old_entity_headers(self) -> None:
        engine = self.rewriter([rule({
            "body": "新正文",
            "headers": {"Content-Length": "999"},
        })])
        flow = make_flow(body=b"\xff\x00\x80")
        flow.response.encode("gzip")
        self.assertEqual(gzip.decompress(flow.response.raw_content), b"\xff\x00\x80")
        for header in ("ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"):
            flow.response.headers[header] = "old-value"
        flow.response.headers["Transfer-Encoding"] = "chunked"
        flow.response.headers["Trailer"] = "Digest"
        flow.response.trailers = http.Headers(Digest="old")
        engine.apply(flow)
        self.assertEqual(flow.response.raw_content, "新正文".encode())
        self.assertEqual(flow.response.headers["content-length"], "9")
        for header in ("Content-Encoding", "Transfer-Encoding", "Trailer", "ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"):
            self.assertNotIn(header, flow.response.headers)
        self.assertIsNone(flow.response.trailers)

    def test_content_encoding_edits_are_rejected_before_touching_a_response(self) -> None:
        for name in ("Content-Encoding", "content-encoding", "CONTENT-ENCODING"):
            for value in ("gzip", "identity", None):
                for replacement in ({}, {"body": "replacement"}):
                    with self.subTest(name=name, value=value, replacement=replacement):
                        self.write([rule({**replacement, "headers": {name: value}})])
                        with self.assertRaisesRegex(ValueError, "cannot modify Content-Encoding"):
                            ResponseRewriter(self.path, self.warnings.append)

    def test_invalid_encoding_reload_retains_last_valid_rules_and_wire_body(self) -> None:
        engine = self.rewriter([rule({"headers": {"X-Test": "valid"}})])
        for value in ("gzip", None):
            self.write([rule({"headers": {"Content-Encoding": value}})])
            flow = make_flow(body=b"original compressed content")
            flow.response.encode("gzip")
            original_body = flow.response.raw_content
            self.assertEqual(engine.apply(flow), "example")
            self.assertEqual(flow.response.headers["X-Test"], "valid")
            self.assertEqual(flow.response.headers["Content-Encoding"], "gzip")
            self.assertEqual(flow.response.raw_content, original_body)
            self.assertEqual(flow.response.content, b"original compressed content")
        self.assertEqual(len(self.warnings), 2)

    def test_range_body_replacement_becomes_complete_response_and_reverts(self) -> None:
        engine = self.rewriter([rule({"json": {"ok": True}})])
        flow = make_flow(status=206, body=b"0123456789")
        flow.response.headers["Content-Range"] = "bytes 0-9/1000"
        flow.response.headers["Accept-Ranges"] = "bytes"
        flow.response.headers["ETag"] = '"partial"'
        original = flow.response.get_state()
        self.assertEqual(engine.apply(flow), "example")
        self.assertEqual(flow.response.status_code, 200)
        self.assertEqual(flow.response.reason, "OK")
        self.assertEqual(flow.response.raw_content, b'{"ok":true}')
        self.assertEqual(flow.response.headers["Content-Length"], "11")
        for header in ("Content-Range", "Accept-Ranges", "ETag"):
            self.assertNotIn(header, flow.response.headers)
        self.assertEqual(http1.expected_http_body_size(flow.request, flow.response), 11)
        self.assertEqual(http1.assemble_response(flow.response).split(b"\r\n\r\n", 1)[1], b'{"ok":true}')
        flow.revert()
        self.assertEqual(flow.response.get_state(), original)

    def test_range_replacement_preserves_explicit_nonpartial_status(self) -> None:
        for status in (201, 400, 416, 503):
            with self.subTest(status=status):
                engine = self.rewriter([rule({"status_code": status, "body": "replacement"})])
                flow = make_flow(status=206, body=b"0123456789")
                flow.response.headers["Content-Range"] = "bytes 0-9/1000"
                flow.response.headers["Accept-Ranges"] = "bytes"
                self.assertEqual(engine.apply(flow), "example")
                self.assertEqual(flow.response.status_code, status)
                self.assertEqual(flow.response.content, b"replacement")
                self.assertNotIn("Content-Range", flow.response.headers)
                self.assertNotIn("Accept-Ranges", flow.response.headers)

    def test_partial_status_cannot_be_combined_with_complete_replacement(self) -> None:
        for replacement in ({"body": ""}, {"json": []}):
            self.write([rule({"status_code": 206, **replacement})])
            with self.assertRaisesRegex(ValueError, "cannot combine status_code 206"):
                load_rules_file(self.path)

    def test_unrelated_header_change_preserves_valid_partial_response(self) -> None:
        for action in ({"headers": {"X-Test": "yes"}}, {"status_code": 206}):
            with self.subTest(action=action):
                engine = self.rewriter([rule(action)])
                flow = make_flow(status=206, body=b"0123456789")
                flow.response.headers["Content-Range"] = "bytes 0-9/1000"
                flow.response.headers["Accept-Ranges"] = "bytes"
                self.assertEqual(engine.apply(flow), "example")
                self.assertEqual(flow.response.status_code, 206)
                self.assertEqual(flow.response.headers["Content-Range"], "bytes 0-9/1000")
                self.assertEqual(flow.response.headers["Accept-Ranges"], "bytes")
                self.assertEqual(flow.response.raw_content, b"0123456789")
                self.assertEqual(http1.expected_http_body_size(flow.request, flow.response), 10)

    def test_leaving_partial_status_removes_stale_range_headers(self) -> None:
        engine = self.rewriter([rule({"status_code": 400})])
        flow = make_flow(status=206, body=b"0123456789")
        flow.response.headers["Content-Range"] = "bytes 0-9/1000"
        flow.response.headers["Accept-Ranges"] = "bytes"
        engine.apply(flow)
        self.assertEqual(flow.response.raw_content, b"0123456789")
        self.assertNotIn("Content-Range", flow.response.headers)
        self.assertNotIn("Accept-Ranges", flow.response.headers)

    def test_multipart_range_replacement_drops_old_boundary_and_head_body(self) -> None:
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                engine = self.rewriter([rule({"body": "replacement"})])
                flow = make_flow(method=method, status=206, body=b"--old-boundary\r\n...")
                flow.response.headers["Content-Type"] = "multipart/byteranges; boundary=old-boundary"
                engine.apply(flow)
                self.assertEqual(flow.response.status_code, 200)
                self.assertEqual(flow.response.headers["Content-Type"], "text/plain; charset=utf-8")
                self.assertEqual(flow.response.headers["Content-Length"], "11")
                self.assertEqual(flow.response.content, b"replacement" if method == "GET" else b"")

    def test_body_updates_charset_but_preserves_media_type(self) -> None:
        engine = self.rewriter([rule({"body": "新正文"})])
        flow = make_flow()
        flow.response.headers["content-type"] = 'text/html; charset="gbk"; version=1'
        engine.apply(flow)
        self.assertEqual(flow.response.headers["content-type"], "text/html; version=1; charset=utf-8")
        self.assertEqual(flow.response.text, "新正文")

    def test_json_null_and_empty_string_are_valid_replacements(self) -> None:
        for action, expected in (({"json": None}, b"null"), ({"body": ""}, b""), ({"json": []}, b"[]")):
            with self.subTest(action=action):
                engine = self.rewriter([rule(action)])
                flow = make_flow()
                self.assertEqual(engine.apply(flow), "example")
                self.assertEqual(flow.response.content, expected)

    def test_no_body_statuses_and_head_never_send_body(self) -> None:
        for method in ("GET", "HEAD"):
            for status in (200, 204, 205, 304):
                if method == "GET" and status == 200:
                    continue
                with self.subTest(method=method, status=status):
                    engine = self.rewriter([rule({"status_code": status, "body": "replacement"})])
                    flow = make_flow(method=method)
                    engine.apply(flow)
                    self.assertEqual(flow.response.raw_content, b"")
                    self.assertNotIn("Transfer-Encoding", flow.response.headers)
                    if status in (204, 304):
                        self.assertNotIn("Content-Length", flow.response.headers)
                    elif status == 205:
                        self.assertEqual(flow.response.headers["Content-Length"], "0")
                    else:
                        self.assertEqual(flow.response.headers["Content-Length"], str(len(b"replacement")))

    def test_status_only_transition_to_no_body(self) -> None:
        engine = self.rewriter([rule({"status_code": 204})])
        flow = make_flow()
        engine.apply(flow)
        self.assertEqual(flow.response.raw_content, b"")
        self.assertNotIn("Content-Length", flow.response.headers)

    def test_status_only_transition_from_no_body_sends_complete_empty_response(self) -> None:
        for status in (204, 205, 304):
            with self.subTest(status=status):
                engine = self.rewriter([rule({"status_code": 200})])
                flow = make_flow(status=status, body=b"")
                if status == 204:
                    del flow.response.headers["content-length"]
                elif status == 304:
                    # A legal 304 length describes the cached representation.
                    flow.response.headers["content-length"] = "123"
                self.assertEqual(http1.expected_http_body_size(flow.request, flow.response), 0)
                engine.apply(flow)
                wire = http1.assemble_response(flow.response)
                self.assertEqual(wire.split(b"\r\n\r\n", 1)[1], b"")
                self.assertEqual(flow.response.status_code, 200)
                self.assertEqual(flow.response.headers["content-length"], "0")
                self.assertEqual(http1.expected_http_body_size(flow.request, flow.response), 0)

    def test_removing_chunked_encoding_sends_body_without_stale_trailers(self) -> None:
        engine = self.rewriter([rule({"headers": {"Transfer-Encoding": None}})])
        flow = make_flow()
        del flow.response.headers["content-length"]
        flow.response.headers["transfer-encoding"] = "chunked"
        flow.response.headers["trailer"] = "X-Checksum"
        flow.response.trailers = http.Headers([(b"X-Checksum", b"old")])
        self.assertIn(b"0\r\nX-Checksum: old\r\n\r\n", http1.assemble_response(flow.response))
        engine.apply(flow)
        wire = http1.assemble_response(flow.response)
        self.assertEqual(wire.split(b"\r\n\r\n", 1)[1], b"original")
        self.assertEqual(http1.expected_http_body_size(flow.request, flow.response), 8)
        self.assertIsNone(flow.response.trailers)
        self.assertNotIn("trailer", flow.response.headers)
        self.assertNotIn("transfer-encoding", flow.response.headers)

    def test_unrelated_header_change_preserves_valid_chunked_trailers(self) -> None:
        engine = self.rewriter([rule({"headers": {"X-Test": "yes"}})])
        flow = make_flow()
        del flow.response.headers["content-length"]
        flow.response.headers["transfer-encoding"] = "chunked"
        flow.response.headers["trailer"] = "X-Checksum"
        flow.response.trailers = http.Headers([(b"X-Checksum", b"old")])
        engine.apply(flow)
        self.assertIn(b"0\r\nX-Checksum: old\r\n\r\n", http1.assemble_response(flow.response))
        self.assertEqual(flow.response.trailers["X-Checksum"], "old")

    def test_header_only_changes_preserve_body_and_repair_framing(self) -> None:
        for headers in ({"Content-Length": "999"}, {"Transfer-Encoding": "chunked"}, {"Transfer-Encoding": None}):
            with self.subTest(headers=headers):
                engine = self.rewriter([rule({"headers": headers})])
                flow = make_flow()
                engine.apply(flow)
                self.assertEqual(flow.response.content, b"original")
                if flow.response.headers.get("transfer-encoding") == "chunked":
                    self.assertNotIn("content-length", flow.response.headers)
                else:
                    self.assertEqual(flow.response.headers["content-length"], "8")

    def test_header_only_http2_cannot_add_transfer_encoding(self) -> None:
        engine = self.rewriter([rule({"headers": {"Transfer-Encoding": "chunked"}})])
        flow = make_flow()
        flow.response.http_version = "HTTP/2.0"
        engine.apply(flow)
        self.assertNotIn("transfer-encoding", flow.response.headers)

    def test_first_enabled_match_wins(self) -> None:
        engine = self.rewriter([
            rule({"body": "disabled"}, enabled=False),
            rule({"body": "other"}, match={"method": "POST"}),
            rule({"body": "first"}, name="first"),
            rule({"body": "last"}, name="last"),
        ])
        flow = make_flow()
        self.assertEqual(engine.apply(flow), "first")
        self.assertEqual(flow.response.content, b"first")

    def test_all_conditions_and_lists_match_original_host_url(self) -> None:
        engine = self.rewriter([rule(match={
            "host_exact": ["other.example.com", "API.EXAMPLE.COM"],
            "path_exact": ["/other", "/foo"],
            "path_contains": "token=secret",
            "path_regex": ["^/other$", r"^/foo\?token="],
            "url_exact": "https://api.example.com/foo?token=secret",
            "url_contains": ["/wrong", "example.com/foo"],
            "url_regex": r"^https://api\.example\.com/",
            "method": ["POST", "get"],
            "status_code": [201, 200],
        })])
        flow = make_flow("http://10.0.0.1:9000/changed")
        flow.metadata["xl_stat_log_host"] = "api.example.com"
        flow.metadata["xl_stat_log_url"] = "https://api.example.com/foo?token=secret"
        self.assertEqual(engine.apply(flow), "example")
        self.assertEqual(json.loads(flow.response.content), {"ok": True})

    def test_different_condition_leaves_response_untouched(self) -> None:
        for match in (
            {"path_exact": "/foo?token=secret"},
            {"host_exact": "other.example.com"},
            {"method": "POST"},
            {"status_code": 404},
            {"path_contains": "/other"},
            {"url_regex": "^http:"},
        ):
            with self.subTest(match=match):
                engine = self.rewriter([rule(match=match)])
                flow = make_flow()
                original = flow.response
                self.assertIsNone(engine.apply(flow))
                self.assertIs(flow.response, original)
                self.assertFalse(flow.modified())

    def test_streaming_or_missing_body_warns_once_and_does_not_modify(self) -> None:
        for streamed in (True, False):
            with self.subTest(streamed=streamed):
                self.warnings.clear()
                engine = self.rewriter([rule()])
                flow = make_flow()
                if streamed:
                    flow.response.stream = True
                else:
                    flow.response.raw_content = None
                original = flow.response.get_state()
                self.assertIsNone(engine.apply(flow))
                self.assertIsNone(engine.apply(flow))
                self.assertEqual(flow.response.get_state(), original)
                self.assertFalse(flow.modified())
                self.assertEqual(len(self.warnings), 1)
                self.assertNotIn("secret", self.warnings[0])
                self.assertNotIn("api.example.com", self.warnings[0])

    def test_failed_application_is_atomic(self) -> None:
        engine = self.rewriter([rule()])
        flow = make_flow()
        original = flow.response
        with mock.patch("response_rewrite._rewrite", side_effect=ValueError("sensitive-body")):
            self.assertIsNone(engine.apply(flow))
        self.assertIs(flow.response, original)
        self.assertFalse(flow.modified())
        self.assertNotIn("sensitive-body", self.warnings[0])

    def test_hot_reload_invalid_file_recovery_and_empty_rules(self) -> None:
        engine = self.rewriter([rule({"body": "old"})])
        self.write([rule({"body": "new"})])
        flow = make_flow()
        engine.apply(flow)
        self.assertEqual(flow.response.content, b"new")
        self.write([rule({"body": "bad"}, match={})])
        for _ in range(2):
            flow = make_flow()
            engine.apply(flow)
            self.assertEqual(flow.response.content, b"new")
        self.assertEqual(len(self.warnings), 1)
        self.write([rule({"body": "repaired"})])
        flow = make_flow()
        engine.apply(flow)
        self.assertEqual(flow.response.content, b"repaired")
        self.write([])
        flow = make_flow()
        self.assertIsNone(engine.apply(flow))
        self.assertEqual(flow.response.content, b"original")

    def test_invalid_update_then_restore_old_timestamp_recovers(self) -> None:
        engine = self.rewriter([rule({"body": "old"})])
        original_stat = self.path.stat()
        self.write([rule({"body": "bad"}, match={})])
        engine.apply(make_flow())
        self.write([rule({"body": "new"})])
        # Same length and original mtime, different from the invalid version.
        os.utime(self.path, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        self.assertEqual(self.path.stat().st_size, original_stat.st_size)
        flow = make_flow()
        engine.apply(flow)
        self.assertEqual(flow.response.content, b"new")

    def test_transient_read_failure_recovers_without_timestamp_change(self) -> None:
        engine = self.rewriter([rule({"body": "old"})])
        self.write([rule({"body": "new"})])
        with mock.patch("response_rewrite.load_rules_file", side_effect=PermissionError("busy")):
            for _ in range(2):
                flow = make_flow()
                engine.apply(flow)
                self.assertEqual(flow.response.content, b"old")
        self.assertEqual(len(self.warnings), 1)
        flow = make_flow()
        engine.apply(flow)
        self.assertEqual(flow.response.content, b"new")

    def test_missing_selected_file_retains_rules_and_never_uses_sibling(self) -> None:
        selected = self.path.with_name("Browser_test_config.json")
        self.path = selected
        engine = self.rewriter([rule({"body": "selected"})])
        original_bytes = selected.read_bytes()
        original_stat = selected.stat()
        selected.with_name("config.json").write_text(json.dumps({"response_rules": {
            "rules": [rule({"body": "wrong environment"})],
        }}), encoding="utf-8")
        selected.unlink()
        for _ in range(2):
            flow = make_flow()
            engine.apply(flow)
            self.assertEqual(flow.response.content, b"selected")
        self.assertEqual(len(self.warnings), 1)
        self.assertEqual(engine.path, selected.resolve())
        selected.write_bytes(original_bytes)
        os.utime(selected, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        engine.apply(make_flow())
        selected.unlink()
        engine.apply(make_flow())
        self.assertEqual(len(self.warnings), 2)

    def test_reload_occurs_even_without_response(self) -> None:
        engine = self.rewriter([rule({"body": "old"})])
        self.write([rule({"body": "new"})])
        flow = make_flow()
        flow.response = None
        self.assertIsNone(engine.apply(flow))
        self.assertEqual(engine.rules[0]["response"]["body"], "new")

    def test_jsonc_preserves_body_comment_markers_and_comma_braces(self) -> None:
        self.path.write_text('''{"response_rules": {
          // human comment
          "rules": [{
            "match": {"path_exact": "/foo",},
            "response": {"body": "https://x/* literal */,} ,]",},
          },], /* comment */
        }}''', encoding="utf-8-sig")
        engine = ResponseRewriter(self.path, self.warnings.append)
        flow = make_flow()
        self.assertEqual(engine.apply(flow), "rule-1")
        self.assertEqual(flow.response.text, "https://x/* literal */,} ,]")

    def test_startup_missing_or_bad_config_fails(self) -> None:
        with self.assertRaises(OSError):
            ResponseRewriter(self.path, self.warnings.append)
        self.path.write_text("{bad", encoding="utf-8")
        with self.assertRaises(ValueError):
            ResponseRewriter(self.path, self.warnings.append)
        self.assertFalse(self.warnings)

    def test_schema_rejects_invalid_rules_including_disabled_ones(self) -> None:
        invalid_rules = [
            None, [], {},
            rule(unknown=True), rule(name=" "), rule(name=1), rule(enabled=1),
            rule(match={}), rule(match={"path": "/foo"}),
            rule(match={"method": []}), rule(match={"method": ["GET", 1]}),
            rule(match={"path_regex": "["}), rule(match={"url_regex": [".*", "["]}),
            rule(match={"status_code": True}), rule(match={"status_code": "200"}),
            rule(match={"status_code": [200, 600]}),
            rule({}), rule({"headers": {}}), rule({"unknown": True}),
            rule({"status_code": 199}), rule({"status_code": 600}), rule({"status_code": True}),
            rule({"body": 123}), rule({"body": None}), rule({"json": {}, "body": ""}),
            rule({"headers": []}), rule({"headers": {"X-Test": 1}}),
            rule({"headers": {"X-Test": "a\r\nInjected: yes"}}),
            rule({"headers": {"X\n-Test": "yes"}}),
            rule({"headers": {"X-Test": "yes", "x-test": "no"}}),
            rule({"headers": {"Transfer-Encoding": "gzip"}}),
            rule({"json": float("nan")}), rule({"json": float("inf")}),
            rule({"body": "\ud800"}), rule({"json": "\ud800"}),
            rule({"body": 42}, enabled=False),
        ]
        for bad_rule in invalid_rules:
            with self.subTest(rule=bad_rule):
                self.write([rule(), bad_rule])
                with self.assertRaises(ValueError):
                    load_rules_file(self.path)

    def test_schema_rejects_invalid_roots_duplicates_and_unclosed_comments(self) -> None:
        for text in ("[]", "{}", '{"rules":{}}', '{"rules":[],"unknown":0}',
                     '{"rules":[],"rules":[]}', '{"rules":[]} /* open',
                     '{"rules":[{"match":{"method":"GET"},"response":{"json":1e1000}}]}'):
            with self.subTest(text=text):
                self.path.write_text('{"response_rules":' + text + '}', encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_rules_file(self.path)

    def test_split_files_and_split_documents_are_rejected(self) -> None:
        for name in ("response_rules.json", "Browser_test_response_rules.json"):
            path = self.path.with_name(name)
            path.write_text(json.dumps({"rules": [rule()]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_rules_file(path)
        self.path.write_text(json.dumps({"rules": [rule()]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_rules_file(self.path)


if __name__ == "__main__":
    unittest.main()
