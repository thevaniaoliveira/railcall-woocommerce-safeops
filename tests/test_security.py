#!/usr/bin/env python3
"""Release security and bundle-hygiene tests."""

import importlib.util
import json
import re
import socket
import unittest
from pathlib import Path


MODULE_ROOT = Path(__file__).resolve().parents[1] / "module"
HANDLER_PATH = MODULE_ROOT / "handlers/handler.py"
MANIFEST_PATH = MODULE_ROOT / "module.json"
spec = importlib.util.spec_from_file_location("woocommerce_security_handler", HANDLER_PATH)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)


class FakeResponse:
    def __init__(self, status, payload=b"{}"):
        self.status = status
        self._payload = payload
        self.headers = {}

    def read(self, _size):
        return self._payload


class SecurityTests(unittest.TestCase):
    def test_https_origin_rejects_unsafe_forms(self):
        unsafe = (
            "http://shop.example",
            "https://localhost",
            "https://store.local",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://user:pass@shop.example",
            "https://shop.example/path",
            "https://shop.example?x=1",
            "https://shop.example#fragment",
            "https://shop.example:8443",
        )
        for url in unsafe:
            with self.assertRaises(handler.WooCommerceError, msg=url):
                handler._validate_origin_syntax(url)

    def test_dns_resolution_rejects_private_answer(self):
        transport = handler.CredentialBoundEgress(
            {
                "base_url": "https://shop.example",
                "consumer_key": "redacted-key",
                "consumer_secret": "redacted-secret",
            }
        )
        original = handler.socket.getaddrinfo
        handler.socket.getaddrinfo = lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.4", 443))
        ]
        try:
            with self.assertRaises(handler.WooCommerceError):
                transport._resolved_addresses()
        finally:
            handler.socket.getaddrinfo = original

    def test_cross_origin_redirect_is_blocked_before_second_request(self):
        calls = {"request": 0}
        transport = handler.CredentialBoundEgress(
            {
                "base_url": "https://shop.example",
                "consumer_key": "redacted-key",
                "consumer_secret": "redacted-secret",
            }
        )
        old_resolve = handler.CredentialBoundEgress._resolved_addresses
        old_send = handler.CredentialBoundEgress._send_once
        handler.CredentialBoundEgress._resolved_addresses = lambda _self: (
            "93.184.216.34",
        )

        def redirect(_self, *_args, **_kwargs):
            calls["request"] += 1
            return 302, b"", {"Location": "https://example.com/"}

        handler.CredentialBoundEgress._send_once = redirect
        try:
            with self.assertRaisesRegex(handler.WooCommerceError, "redirect"):
                transport.request_json(
                    "/wp-json/wc/v3/products",
                    None,
                    "products",
                    list,
                )
        finally:
            handler.CredentialBoundEgress._resolved_addresses = old_resolve
            handler.CredentialBoundEgress._send_once = old_send
        self.assertEqual(calls["request"], 1)

    def test_write_transport_failure_is_attempted_once(self):
        calls = {"request": 0}

        transport = handler.CredentialBoundEgress(
            {
                "base_url": "https://shop.example",
                "consumer_key": "redacted-key",
                "consumer_secret": "redacted-secret",
            }
        )
        old_resolve = handler.CredentialBoundEgress._resolved_addresses
        old_send = handler.CredentialBoundEgress._send_once
        handler.CredentialBoundEgress._resolved_addresses = lambda _self: (
            "93.184.216.34",
        )

        def fail_once(_self, *_args, **_kwargs):
            calls["request"] += 1
            raise socket.timeout()

        handler.CredentialBoundEgress._send_once = fail_once
        try:
            with self.assertRaises(handler.WooCommerceUncertainError):
                transport.request_write_json(
                    "/wp-json/wc/v3/products/1",
                    {"stock_quantity": 2},
                    "product",
                )
        finally:
            handler.CredentialBoundEgress._resolved_addresses = old_resolve
            handler.CredentialBoundEgress._send_once = old_send
        self.assertEqual(calls["request"], 1)

    def test_order_outputs_exclude_customer_pii(self):
        raw = {
            "id": 1,
            "number": "1",
            "status": "pending",
            "line_items": [],
            "billing": {"email": "private@example.com"},
            "shipping": {"address_1": "private"},
            "customer_id": 99,
        }
        rendered = json.dumps(handler._normalise_order_detail(raw)).lower()
        for forbidden in ('"billing"', '"shipping"', "customer_id", "private@example.com"):
            self.assertNotIn(forbidden, rendered)

    def test_manifest_has_nine_honest_commands_and_closed_local_caps(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(manifest["commands"]), 9)
        self.assertFalse(manifest["requires"]["subprocess"])
        self.assertEqual(manifest["requires"]["filesystem_writes"], [])
        modes = {item["id"]: item["side_effects"] for item in manifest["commands"]}
        for command_id in modes:
            expected = "external" if "update" in command_id else "none"
            self.assertEqual(modes[command_id], expected)

    def test_bundle_has_no_store_ids_paths_or_secret_literals(self):
        rendered = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in (MANIFEST_PATH, HANDLER_PATH)
        )
        self.assertNotIn("/home/", rendered)
        self.assertNotIn("filaments.json", rendered)
        self.assertNotIn("we3d", rendered.casefold())
        self.assertIsNone(re.search(r"\b(?:ck|cs)_[A-Za-z0-9]{20,}\b", rendered))


if __name__ == "__main__":
    unittest.main(verbosity=2)
