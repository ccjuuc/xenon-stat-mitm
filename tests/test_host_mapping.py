from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mitmproxy import connection, exceptions, http
from mitmproxy.net.http import url as http_url
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

import decode_xl_stat_mitm as addon
from host_mapping import HostMapConfig, parse_host_map


def make_flow(url: str, *, http2: bool = False) -> http.HTTPFlow:
    client = connection.Client(
        peername=("127.0.0.1", 54321), sockname=("127.0.0.1", 8866)
    )
    flow = http.HTTPFlow(client, connection.Server(address=None))
    flow.request = http.Request.make("GET", url)
    flow.request.headers["host"] = http_url.hostport(
        flow.request.scheme,
        f"[{flow.request.host}]" if ":" in flow.request.host else flow.request.host,
        flow.request.port,
    )
    flow.client_conn.sni = flow.request.host
    flow.server_conn.address = (flow.request.host, flow.request.port)
    if http2:
        flow.request.http_version = "HTTP/2.0"
        flow.request.authority = flow.request.headers.pop("host")
    return flow


class HostMapParsingTest(unittest.TestCase):
    def test_legacy_values_split_by_destination_and_disabled_values_ignored(self) -> None:
        config = parse_host_map({
            "A.EXAMPLE.": " b.example. ",
            "b.example": "127.0.0.1",
            "v6.example": "2001:0db8::1",
            "disabled.example": None,
            "empty.example": " ",
        })
        self.assertEqual(config.hosts, {
            "b.example": "127.0.0.1", "v6.example": "2001:db8::1",
        })
        self.assertEqual(config.host_rewrite, {"a.example": "b.example"})
        self.assertEqual(config.resolve("A.Example."), ("b.example", "127.0.0.1"))
        self.assertEqual(len(config), 3)

    def test_missing_group_and_empty_maps_are_valid(self) -> None:
        for value in ({}, {"hosts": {}}, {"host_rewrite": {}}, {"hosts": {}, "host_rewrite": {}}):
            with self.subTest(value=value):
                config = parse_host_map(value)
                self.assertFalse(config)
                self.assertEqual(config.to_dict(), {"hosts": {}, "host_rewrite": {}})
                self.assertEqual(config.resolve("Unmatched.Example."), ("Unmatched.Example.", "Unmatched.Example."))
        self.assertTrue(parse_host_map({"hosts": {"a.example": "::1"}}))
        self.assertTrue(parse_host_map({"host_rewrite": {"a.example": "b.example"}}))

    def test_grouped_rewrite_then_hosts_does_not_use_original_hosts_or_recurse(self) -> None:
        config = parse_host_map({
            "hosts": {"a.example": "192.0.2.1", "b.example": "192.0.2.2", "c.example": "192.0.2.3"},
            "host_rewrite": {"a.example": "b.example", "b.example": "c.example"},
        })
        self.assertEqual(config.resolve("a.example"), ("b.example", "192.0.2.2"))
        self.assertEqual(config.connection_host("B.EXAMPLE."), "192.0.2.2")
        del config.hosts["b.example"]
        self.assertEqual(config.resolve("a.example"), ("b.example", "b.example"))
        self.assertEqual(config.connection_host("b.example"), "b.example")

    def test_rewrite_cycle_is_one_step(self) -> None:
        config = parse_host_map({"a.example": "b.example", "b.example": "a.example"})
        self.assertEqual(config.resolve("a.example"), ("b.example", "b.example"))

    def test_idna_hostnames_are_normalized(self) -> None:
        config = parse_host_map({"hosts": {"例子.测试": "::1"}})
        self.assertEqual(config.connection_host("例子.测试"), "::1")
        self.assertEqual(config.resolve("xn--fsqu00a.xn--0zwm56d"), ("xn--fsqu00a.xn--0zwm56d", "::1"))

    def test_invalid_types_groups_and_targets_fail(self) -> None:
        bad_configs = [
            None, [], "x", 1,
            {"hosts": None}, {"hosts": []}, {"host_rewrite": "x"},
            {"host": {"a.example": "127.0.0.1"}},
            {"hosts": {}, "a.example": "127.0.0.1"},
            {"hosts": {}, "unknown": {}},
            {"hosts": {"a.example": None}},
            {"hosts": {"a.example": ""}},
            {"hosts": {"a.example": 123}},
            {"hosts": {"a.example": "b.example"}},
            {"hosts": {"a.example": "999.1.2.3"}},
            {"hosts": {"a.example": "127.0.0.1:8080"}},
            {"hosts": {"a.example": "[::1]"}},
            {"host_rewrite": {"a.example": "127.0.0.1"}},
            {"host_rewrite": {"a.example": "::1"}},
            {"host_rewrite": {"a.example": ""}},
            {"host_rewrite": {"a.example": False}},
            {"host_rewrite": {"a.example": "http://b.example/path"}},
            {"host_rewrite": {"a.example": "b.example:443"}},
            {"host_rewrite": {"a.example": "bad host.example"}},
            {"host_rewrite": {"a.example": "-bad.example"}},
            {"host_rewrite": {"a.example": "bad..example"}},
            {"host_rewrite": {"a.example": "bad.example.."}},
            {"hosts": {"*.example": "127.0.0.1"}},
            {"hosts": {"http://a.example": "127.0.0.1"}},
            {"hosts": {"a.example": "127.0.0.1", "A.EXAMPLE.": "127.0.0.2"}},
            {"a.example": "127.0.0.1", "A.EXAMPLE.": "b.example"},
            {"a.example": True},
        ]
        for value in bad_configs:
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_host_map(value)

    def test_serialization_is_detached_and_roundtrips(self) -> None:
        config = parse_host_map({"a.example": "b.example", "b.example": "::1"})
        value = config.to_dict()
        self.assertEqual(parse_host_map(value), config)
        value["hosts"].clear()
        self.assertTrue(config.hosts)


class HostMapRoutingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = parse_host_map({
            "hosts": {"a.example": "192.0.2.1", "b.example": "127.0.0.1", "v6.example": "::1"},
            "host_rewrite": {"a.example": "b.example", "b.example": "c.example", "domain.example": "elsewhere.example"},
        })
        self.map_patch = mock.patch.object(addon, "get_host_map", return_value=self.config)
        self.log_patch = mock.patch.object(addon.ctx, "log", mock.Mock(), create=True)
        self.map_patch.start()
        self.log_patch.start()
        self.addCleanup(self.map_patch.stop)
        self.addCleanup(self.log_patch.stop)

    def connect(self, flow: http.HTTPFlow) -> connection.Server:
        # mitmproxy 12 constructs a fresh Server after the request hook and uses
        # request.host as its initial SNI. Testing the old flow.server_conn alone
        # would miss the actual connection behavior.
        server = connection.Server(address=(flow.request.host, flow.request.port))
        server.sni = flow.request.host if flow.request.scheme == "https" else None
        addon.server_connect(ServerConnectionHookData(server, flow.client_conn))
        return server

    def test_rewrite_chain_preserves_original_identity_and_targets_final_ip(self) -> None:
        flow = make_flow("https://a.example:8443/api?q=1")
        addon._apply_host_map(flow)
        self.assertEqual(flow.request.host, "b.example")
        self.assertEqual(flow.request.headers["host"], "b.example:8443")
        self.assertEqual(flow.metadata[addon.META_LOG_HOST], "a.example")
        self.assertEqual(flow.metadata[addon.META_LOG_URL], "https://a.example:8443/api?q=1")
        server = self.connect(flow)
        self.assertEqual(server.address, ("127.0.0.1", 8443))
        self.assertEqual(server.sni, "b.example")
        self.assertEqual(flow.client_conn.sni, "a.example")

    def test_direct_hosts_preserves_host_port_sni_and_ipv6_destination(self) -> None:
        flow = make_flow("https://v6.example:9443/token")
        addon._apply_host_map(flow)
        self.assertEqual(flow.request.host, "v6.example")
        self.assertEqual(flow.request.headers["host"], "v6.example:9443")
        server = self.connect(flow)
        self.assertEqual(server.address, ("::1", 9443))
        self.assertEqual(server.sni, "v6.example")

    def test_http2_rewrites_authority_without_inventing_host_header(self) -> None:
        flow = make_flow("https://a.example:8443/api", http2=True)
        addon._apply_host_map(flow)
        self.assertEqual(flow.request.authority, "b.example:8443")
        self.assertNotIn("host", flow.request.headers)
        self.assertEqual(self.connect(flow).sni, "b.example")

    def test_absolute_form_authority_and_default_port(self) -> None:
        for scheme, port in (("http", 80), ("https", 443)):
            with self.subTest(scheme=scheme):
                flow = make_flow(f"{scheme}://a.example:{port}/api")
                flow.request.authority = f"a.example:{port}"
                addon._apply_host_map(flow)
                self.assertEqual(flow.request.authority, "b.example")
                self.assertEqual(flow.request.headers["host"], "b.example")
                self.assertEqual(self.connect(flow).address, ("127.0.0.1", port))

    def test_ipv6_literal_host_header_keeps_brackets(self) -> None:
        self.config.hosts["2001:db8::1"] = "::1"
        flow = make_flow("https://[2001:db8::1]:8443/api", http2=True)
        addon._apply_host_map(flow)
        self.assertEqual(flow.request.host, "2001:db8::1")
        self.assertEqual(flow.request.authority, "[2001:db8::1]:8443")
        self.assertEqual(self.connect(flow).address, ("::1", 8443))

    def test_rewrite_without_hosts_uses_dns_of_rewritten_domain(self) -> None:
        flow = make_flow("https://domain.example/api")
        addon._apply_host_map(flow)
        server = self.connect(flow)
        self.assertEqual(server.address, ("elsewhere.example", 443))
        self.assertEqual(server.sni, "elsewhere.example")

    def test_rewritten_target_has_no_hosts_does_not_use_original_hosts(self) -> None:
        self.config.hosts.pop("b.example")
        flow = make_flow("https://a.example/api")
        addon._apply_host_map(flow)
        server = self.connect(flow)
        self.assertEqual(server.address, ("b.example", 443))
        self.assertEqual(server.sni, "b.example")

    def test_no_client_tls_sni_still_sets_logical_upstream_sni(self) -> None:
        flow = make_flow("https://a.example/api")
        flow.client_conn.sni = None
        addon._apply_host_map(flow)
        self.assertEqual(self.connect(flow).sni, "b.example")

    def test_same_ip_keeps_distinct_logical_sni(self) -> None:
        self.config.hosts["other.example"] = "127.0.0.1"
        servers = []
        for host in ("a.example", "other.example"):
            flow = make_flow(f"https://{host}/api")
            addon._apply_host_map(flow)
            servers.append(self.connect(flow))
        self.assertEqual(servers[0].address, servers[1].address)
        self.assertEqual([server.sni for server in servers], ["b.example", "other.example"])

    def test_unmatched_request_and_unaddressed_server_are_unchanged(self) -> None:
        flow = make_flow("https://untouched.example:8443/api")
        before = flow.request.get_state()
        addon._apply_host_map(flow)
        self.assertEqual(flow.request.get_state(), before)
        self.assertFalse(flow.metadata)
        server = connection.Server(address=None)
        addon.server_connect(SimpleNamespace(server=server))
        self.assertIsNone(server.address)


class HostMapFileTest(unittest.TestCase):
    def test_grouped_file_is_pinned_and_cached_until_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            selected = Path(directory) / "Browser_test_config.json"
            selected.write_text('{"host_map":{"hosts": {"a.example": "127.0.0.1"}}}', encoding="utf-8")
            with mock.patch.dict(addon.os.environ, {addon._HOST_MAP_FILE_ENV: str(selected)}), mock.patch.object(addon, "_HOST_MAP", None), mock.patch.object(addon.ctx, "log", mock.Mock(), create=True):
                first = addon.get_host_map()
                selected.write_text('{"host_map":{"hosts": {}}}', encoding="utf-8")
                self.assertIs(addon.get_host_map(), first)
                self.assertEqual(first.resolve("a.example"), ("a.example", "127.0.0.1"))

    def test_invalid_default_file_is_not_silently_replaced_with_builtins(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text('{"host_map":{"hosts": {"a.example": "oops.example"}}}', encoding="utf-8")
            with mock.patch.dict(addon.os.environ, {addon._HOST_MAP_FILE_ENV: ""}), mock.patch.object(addon, "_HOST_MAP", None), mock.patch.object(addon, "_exe_dir", return_value=root):
                with self.assertRaises(exceptions.OptionsError):
                    addon.get_host_map()


if __name__ == "__main__":
    unittest.main()
