from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mitmproxy import connection, http
from mitmproxy.proxy.layers.http import GetHttpConnection

import decode_xl_stat_mitm as addon
from host_mapping import parse_host_map
from response_rewrite import ResponseRewriter


def flow_for(url: str) -> http.HTTPFlow:
    client = connection.Client(peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8866))
    flow = http.HTTPFlow(client, connection.Server(address=None))
    flow.request = http.Request.make("GET", url)
    return flow


class ReplayRoutingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = parse_host_map({
            "host_rewrite": {"a.example": "b.example", "b.example": "c.example"},
            "hosts": {"b.example": "127.0.0.1", "other.example": "127.0.0.1"},
        })
        for name, value in (("get_host_map", self.config), ("get_decode_rules", [])):
            patch = mock.patch.object(addon, name, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(addon, "_safe_traffic_log")
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(addon.ctx, "log", mock.Mock(), create=True)
        patch.start()
        self.addCleanup(patch.stop)

    def test_unchanged_replay_does_not_chain_host_rewrites(self) -> None:
        flow = flow_for("https://a.example:8443/old")
        for _ in range(3):
            addon.request(flow)
            self.assertEqual(flow.request.host, "b.example")
            self.assertEqual(flow.request.host_header, "b.example:8443")
            self.assertEqual(flow.metadata[addon.META_LOG_URL], "https://a.example:8443/old")
            flow.is_replay = "request"

    def test_path_edit_preserves_original_host_and_uses_new_rule(self) -> None:
        flow = flow_for("https://a.example/old")
        addon.request(flow)
        flow.request.path = "/new?edited=1"
        flow.request.headers["X-Edited"] = "yes"
        flow.request.method = "POST"
        flow.request.content = b"edited body"
        flow.metadata[addon.META_RESP_PRETTY] = "old view"
        flow.metadata["xl_stat_response_rule"] = "old-rule"
        flow.is_replay = "request"
        addon.request(flow)
        self.assertEqual(flow.metadata[addon.META_LOG_URL], "https://a.example/new?edited=1")
        self.assertEqual(flow.request.host, "b.example")
        self.assertEqual(flow.request.headers["X-Edited"], "yes")
        self.assertEqual(flow.request.content, b"edited body")
        self.assertNotIn(addon.META_RESP_PRETTY, flow.metadata)
        self.assertNotIn("xl_stat_response_rule", flow.metadata)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response_rules": {"rules": [
                {"name": "old-rule", "match": {"path_exact": "/old"}, "response": {"status_code": 400}},
                {"name": "new-rule", "match": {"host_exact": "a.example", "path_exact": "/new"},
                 "response": {"status_code": 201}},
            ]}}), encoding="utf-8")
            flow.response = http.Response.make(200, b"upstream")
            self.assertEqual(ResponseRewriter(path, warn=mock.Mock()).apply(flow), "new-rule")
            self.assertEqual(flow.response.status_code, 201)

    def test_url_edit_uses_new_destination_and_new_identity(self) -> None:
        flow = flow_for("https://a.example/old")
        addon.request(flow)
        flow.request.url = "http://other.example:8080/token"
        flow.is_replay = "request"
        addon.request(flow)
        self.assertEqual(flow.request.url, "http://other.example:8080/token")
        self.assertEqual(flow.metadata[addon.META_LOG_HOST], "other.example")
        self.assertEqual(flow.metadata[addon.META_LOG_URL], "http://other.example:8080/token")

    def test_port_or_scheme_edits_do_not_advance_rewrite_chain(self) -> None:
        for field, value in (("port", 9443), ("scheme", "http")):
            with self.subTest(field=field):
                flow = flow_for("https://a.example:8443/old")
                addon.request(flow)
                setattr(flow.request, field, value)
                flow.is_replay = "request"
                addon.request(flow)
                self.assertEqual(flow.request.host, "b.example")
                self.assertEqual(getattr(flow.request, field), value)
                self.assertEqual(flow.metadata[addon.META_LOG_HOST], "a.example")
                self.assertIn("a.example", flow.metadata[addon.META_LOG_URL])

    def test_http2_replay_preserves_authority_without_adding_host(self) -> None:
        flow = flow_for("https://a.example:8443/path")
        flow.request.http_version = "HTTP/2.0"
        flow.request.authority = "a.example:8443"
        flow.request.headers.pop("Host", None)
        for _ in range(2):
            addon.request(flow)
            self.assertEqual(flow.request.authority, "b.example:8443")
            self.assertNotIn("Host", flow.request.headers)
            flow.is_replay = "request"

    def test_connected_socket_retains_logical_pool_key_and_physical_peer(self) -> None:
        server = connection.Server(address=("b.example", 443))
        server.tls = True
        data = SimpleNamespace(server=server)
        addon.server_connect(data)
        self.assertEqual(server.address, ("127.0.0.1", 443))
        server.peername = server.address
        server.state = connection.ConnectionState.OPEN
        addon.server_connected(data)
        self.assertEqual(server.address, ("b.example", 443))
        self.assertEqual(server.peername, ("127.0.0.1", 443))
        self.assertEqual(server.sni, "b.example")
        self.assertTrue(GetHttpConnection(address=("b.example", 443), tls=True, via=None).connection_spec_matches(server))
        self.assertFalse(GetHttpConnection(address=("other.example", 443), tls=True, via=None).connection_spec_matches(server))
        self.assertNotIn(server, addon._SERVER_ADDRESSES)

    def test_failed_connect_restores_address_for_subsequent_attempt(self) -> None:
        server = connection.Server(address=("b.example", 443))
        data = SimpleNamespace(server=server)
        addon.server_connect(data)
        server.error = "connection refused"
        addon.server_connect_error(data)
        self.assertEqual(server.address, ("b.example", 443))
        self.assertNotIn(server, addon._SERVER_ADDRESSES)


if __name__ == "__main__":
    unittest.main()
