#!/usr/bin/env python3
"""Credential-bound egress tests; no external service is contacted."""

import ast
import importlib.util
import socket
import threading
import time
import unittest
from pathlib import Path


MODULE_ROOT = Path(__file__).resolve().parents[1] / "module"
HANDLER_PATH = MODULE_ROOT / "handlers/handler.py"
spec = importlib.util.spec_from_file_location("woocommerce_egress_handler", HANDLER_PATH)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)


def credentials(base_url="https://SHOP.EXAMPLE/"):
    return {
        "base_url": base_url,
        "consumer_key": "redacted-key",
        "consumer_secret": "redacted-secret",
    }


class CredentialBoundEgressTests(unittest.TestCase):
    def setUp(self):
        self.transport = handler.CredentialBoundEgress(credentials())

    def test_configured_store_is_normalized_and_fixed(self):
        self.assertEqual(self.transport.origin, "https://shop.example")
        self.assertEqual(
            self.transport._request_target(
                "/wp-json/wc/v3/products", {"page": 1, "per_page": 20}
            ),
            "/wp-json/wc/v3/products?page=1&per_page=20",
        )

    def test_arbitrary_absolute_hosts_are_blocked(self):
        for target in (
            "https://example.com/wp-json/wc/v3/products",
            "https://google.com/wp-json/wc/v3/products",
            "https://127.0.0.1/wp-json/wc/v3/products",
            "https://1.1.1.1/wp-json/wc/v3/products",
        ):
            with self.assertRaises(handler.WooCommerceError, msg=target):
                self.transport._request_target(target)

    def test_alternate_ip_and_port_are_refused_by_socket_connection(self):
        allowed = frozenset({"93.184.216.34"})
        with self.assertRaises(handler.WooCommerceError):
            handler.CredentialBoundEgress._PinnedHTTPSConnection(
                "shop.example", 443, "1.1.1.1", allowed, 1
            )
        with self.assertRaises(handler.WooCommerceError):
            handler.CredentialBoundEgress._PinnedHTTPSConnection(
                "shop.example", 444, "93.184.216.34", allowed, 1
            )

    def test_cross_origin_and_https_downgrade_redirects_are_blocked(self):
        current = "/wp-json/wc/v3/products?page=1"
        for location in (
            "https://example.com/wp-json/wc/v3/products",
            "https://google.com/wp-json/wc/v3/products",
            "http://shop.example/wp-json/wc/v3/products",
            "https://shop.example:444/wp-json/wc/v3/products",
        ):
            with self.assertRaises(handler.WooCommerceError, msg=location):
                self.transport._redirect_target(location, current)

    def test_same_origin_redirect_is_validated_and_bounded(self):
        current = "/wp-json/wc/v3/products?page=1"
        redirected = self.transport._redirect_target(
            "/wp-json/wc/v3/products?page=2", current
        )
        self.assertEqual(redirected, "/wp-json/wc/v3/products?page=2")

        calls = {"count": 0}
        old_resolve = handler.CredentialBoundEgress._resolved_addresses
        old_send = handler.CredentialBoundEgress._send_once
        handler.CredentialBoundEgress._resolved_addresses = lambda _self: (
            "93.184.216.34",
        )

        def loop(_self, *_args, **_kwargs):
            calls["count"] += 1
            return 302, b"", {"Location": "/wp-json/wc/v3/products"}

        handler.CredentialBoundEgress._send_once = loop
        try:
            with self.assertRaisesRegex(handler.WooCommerceError, "redirect limit"):
                self.transport.request_json(
                    "/wp-json/wc/v3/products", None, "products", list
                )
        finally:
            handler.CredentialBoundEgress._resolved_addresses = old_resolve
            handler.CredentialBoundEgress._send_once = old_send
        self.assertEqual(calls["count"], handler._MAX_REDIRECTS + 1)

    def test_userinfo_and_malformed_origins_are_blocked(self):
        for origin in (
            "https://user:password@shop.example",
            "https://shop.example/path",
            "https://shop.example?next=example.com",
            "https://shop.example#fragment",
            "https://shop.example:444",
            "not-a-url",
        ):
            with self.assertRaises(handler.WooCommerceError, msg=origin):
                handler.CredentialBoundEgress(credentials(origin))

    def test_command_input_base_url_cannot_change_destination(self):
        calls = []

        class FakeTransport:
            origin = "https://shop.example"

            def request_json(self, path, query, resource, expected_type):
                calls.append((self.origin, path, query, resource, expected_type))
                return [], {"X-WP-Total": "0", "X-WP-TotalPages": "0"}, 1, 200

        old_transport = handler._get_transport
        handler._get_transport = FakeTransport
        try:
            output, artifact = handler.woocommerce_products_search(
                {
                    "search": "test",
                    "base_url": "https://example.com",
                    "url": "https://google.com",
                },
                {},
            )
        finally:
            handler._get_transport = old_transport
        self.assertTrue(output["ok"])
        self.assertEqual(artifact["destination"], "https://shop.example")
        self.assertEqual(calls[0][0], "https://shop.example")

    def test_path_manipulation_stays_inside_fixed_api_paths(self):
        unsafe = (
            "/wp-json/wc/v3/products/../orders",
            "/wp-json/wc/v3/products?next=https://example.com",
            "/wp-json/wc/v3/products#fragment",
            "//example.com/wp-json/wc/v3/products",
            "/wp-json/wp/v2/users",
            "/wp-json/wc/v3/products/1/extra",
        )
        for path in unsafe:
            with self.assertRaises(handler.WooCommerceError, msg=path):
                self.transport._request_target(path)

    def test_blocked_destination_receives_zero_connections_and_zero_bytes(self):
        accepted = {"count": 0, "bytes": 0}
        ready = threading.Event()
        stop = threading.Event()
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(0.05)
        port = server.getsockname()[1]

        def observe():
            ready.set()
            while not stop.is_set():
                try:
                    conn, _address = server.accept()
                except socket.timeout:
                    continue
                accepted["count"] += 1
                conn.settimeout(0.05)
                try:
                    accepted["bytes"] += len(conn.recv(4096))
                except (socket.timeout, OSError):
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=observe, daemon=True)
        thread.start()
        ready.wait(1)
        try:
            with self.assertRaises(handler.WooCommerceError):
                self.transport.request_json(
                    f"https://127.0.0.1:{port}/wp-json/wc/v3/products",
                    None,
                    "products",
                    list,
                )
            time.sleep(0.1)
        finally:
            stop.set()
            thread.join(1)
            server.close()
        self.assertEqual(accepted, {"count": 0, "bytes": 0})

    def test_ipv4_and_ipv6_answers_are_pinned_for_one_request(self):
        old_getaddrinfo = handler.socket.getaddrinfo
        handler.socket.getaddrinfo = lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0),
            ),
        ]
        try:
            addresses = self.transport._resolved_addresses()
        finally:
            handler.socket.getaddrinfo = old_getaddrinfo
        self.assertEqual(
            addresses,
            ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
        )

    def test_authentication_failure_never_exposes_credentials(self):
        key = "consumer-key-test-sentinel"
        secret = "consumer-secret-test-sentinel"
        transport = handler.CredentialBoundEgress(
            credentials("https://shop.example")
            | {"consumer_key": key, "consumer_secret": secret}
        )
        old_resolve = handler.CredentialBoundEgress._resolved_addresses
        old_send = handler.CredentialBoundEgress._send_once
        handler.CredentialBoundEgress._resolved_addresses = lambda _self: (
            "93.184.216.34",
        )
        handler.CredentialBoundEgress._send_once = (
            lambda _self, *_args, **_kwargs: (401, b'{"message":"denied"}', {})
        )
        try:
            with self.assertRaises(handler.WooCommerceError) as captured:
                transport.request_json(
                    "/wp-json/wc/v3/products", None, "products", list
                )
        finally:
            handler.CredentialBoundEgress._resolved_addresses = old_resolve
            handler.CredentialBoundEgress._send_once = old_send
        rendered = str(captured.exception)
        self.assertNotIn(key, rendered)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("Authorization", rendered)

    def test_ast_all_network_calls_are_inside_credential_bound_egress(self):
        tree = ast.parse(HANDLER_PATH.read_text(encoding="utf-8"))
        violations = []

        def dotted(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
            return ".".join(reversed(parts))

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.classes = []

            def visit_ClassDef(self, node):
                self.classes.append(node.name)
                self.generic_visit(node)
                self.classes.pop()

            def visit_Call(self, node):
                name = dotted(node.func)
                network_call = (
                    name in {
                        "urllib.request.urlopen",
                        "http.client.HTTPConnection",
                        "http.client.HTTPSConnection",
                        "socket.connect",
                        "socket.create_connection",
                    }
                    or name.startswith("requests.")
                )
                if network_call and "CredentialBoundEgress" not in self.classes:
                    violations.append((node.lineno, name))
                self.generic_visit(node)

        Visitor().visit(tree)
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
