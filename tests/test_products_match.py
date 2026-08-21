#!/usr/bin/env python3
"""Portable matcher and inventory-analysis tests for the WooCommerce module."""

import datetime
import importlib.util
import json
import math
import unittest
from pathlib import Path


HANDLER_PATH = Path(__file__).resolve().parents[1] / "module" / "handlers" / "handler.py"
spec = importlib.util.spec_from_file_location("woocommerce_handler", HANDLER_PATH)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)


def product(
    product_id,
    name,
    price,
    attributes,
    *,
    stock_status="instock",
    stock_quantity=8,
    category="equipment",
):
    return {
        "id": product_id,
        "name": name,
        "sku": f"TEST-{product_id}",
        "type": "simple",
        "status": "publish",
        "price": price,
        "stock_status": stock_status,
        "stock_quantity": stock_quantity,
        "permalink": f"https://shop.example/products/{product_id}",
        "categories": [{"name": category.title(), "slug": category}],
        "tags": [],
        "attributes": [
            {"name": key.replace("_", " ").title(), "slug": f"pa_{key}", "options": values}
            for key, values in attributes.items()
        ],
    }


PORTABLE_PRODUCTS = [
    product(
        501,
        "Trail Jacket",
        "79.00",
        {"fabric": ["recycled nylon"], "waterproof": ["yes"], "colour": ["blue"]},
        category="outerwear",
    ),
    product(
        902,
        "City Jacket",
        "59.00",
        {"fabric": ["cotton"], "waterproof": ["no"], "colour": ["black"]},
        category="outerwear",
    ),
    product(
        777,
        "Archive Jacket",
        "39.00",
        {"fabric": ["wool"], "colour": ["green"]},
        stock_status="outofstock",
        stock_quantity=0,
        category="outerwear",
    ),
]


class PortableProductsMatchTests(unittest.TestCase):
    def match(self, inputs, products=None):
        items = PORTABLE_PRODUCTS if products is None else products
        return handler._generic_products_match(inputs, items, len(items), False)

    def test_required_attribute_eliminates_mismatch_and_unknown(self):
        result = self.match({"required_attributes": {"waterproof": "yes"}})
        self.assertEqual(result["best_match"]["product_id"], 501)
        classes = {item["product_id"]: item["classification"] for item in result["not_recommended"]}
        self.assertEqual(classes[902], "HARD_REQUIREMENT_FAILED")
        self.assertEqual(classes[777], "INSUFFICIENT_EVIDENCE")

    def test_preferences_rank_but_do_not_eliminate(self):
        result = self.match(
            {
                "category": "outerwear",
                "preferred_attributes": {"colour": "black"},
                "stock_required": "yes",
            }
        )
        self.assertEqual(result["best_match"]["product_id"], 902)
        self.assertTrue(any(item["product_id"] == 501 for item in result["alternatives"]))

    def test_budget_and_stock_use_live_product_fields(self):
        result = self.match({"category": "outerwear", "budget_max": 60})
        self.assertEqual(result["best_match"]["product_id"], 902)
        classes = {item["product_id"]: item["classification"] for item in result["not_recommended"]}
        self.assertEqual(classes[501], "BUDGET_EXCEEDED")
        self.assertEqual(classes[777], "OUT_OF_STOCK")

    def test_generic_attribute_names_are_store_defined(self):
        result = self.match({"required_attributes": {"fabric": ["cotton"]}})
        evidence = result["best_match"]["why_it_matches"][0]
        self.assertEqual(evidence["source"], "woocommerce_product_attribute")
        self.assertEqual(evidence["actual"], ["cotton"])

    def test_deterministic_for_same_store_data(self):
        inputs = {"category": "outerwear", "preferred_attributes": {"colour": ["blue", "black"]}}
        first = self.match(inputs)
        second = self.match(inputs)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_empty_criteria_rejected(self):
        with self.assertRaises(handler.WooCommerceError):
            self.match({})

    def test_non_finite_budget_rejected(self):
        for value in (math.nan, math.inf, -math.inf):
            with self.assertRaises(handler.WooCommerceError):
                self.match({"budget_max": value})

    def test_descriptions_are_not_used(self):
        poisoned = [dict(PORTABLE_PRODUCTS[2], description="waterproof yes secret consumer_secret")]
        result = self.match({"required_attributes": {"waterproof": "yes"}}, poisoned)
        self.assertIsNone(result["best_match"])
        self.assertFalse(result["matching_policy"]["html_descriptions_used"])

    def test_handler_returns_two_elements_and_discovers_via_api(self):
        class FakeTransport:
            origin = "https://shop.example"

            def request_json(self, *_args, **_kwargs):
                return (
                    PORTABLE_PRODUCTS,
                    {"X-WP-Total": "3", "X-WP-TotalPages": "1"},
                    1,
                    200,
                )

        old_transport = handler._get_transport
        handler._get_transport = FakeTransport
        try:
            returned = handler.woocommerce_products_match(
                {"required_attributes": {"waterproof": "yes"}}, {}
            )
        finally:
            handler._get_transport = old_transport
        self.assertIsInstance(returned, tuple)
        self.assertEqual(len(returned), 2)
        self.assertEqual(returned[1], {})
        self.assertEqual(returned[0]["best_match"]["product_id"], 501)


class InventoryAnalyzeTests(unittest.TestCase):
    NOW = datetime.datetime(2026, 8, 12, 12, 0, tzinfo=datetime.timezone.utc)

    def inventory_product(self, stock=12):
        return {
            "id": 501,
            "name": "Trail Jacket",
            "sku": "TEST-501",
            "stock_quantity": stock,
            "stock_status": "instock",
        }

    def order(self, days_ago, quantity, status="completed"):
        return {
            "id": 1000 + days_ago,
            "status": status,
            "date_created_gmt": (self.NOW - datetime.timedelta(days=days_ago)).isoformat(),
            "billing": {"email": "must-not-leak@example.com"},
            "line_items": [{"product_id": 501, "quantity": quantity}],
        }

    def analyze(self, inputs, products=None, orders=None, truncated=False):
        parsed = handler._inventory_inputs(inputs)
        return handler._inventory_result(
            parsed,
            products or [self.inventory_product()],
            orders or [],
            self.NOW,
            truncated,
        )

    def test_missing_lead_time_does_not_invent_reorder_need(self):
        result = self.analyze({"product_ids": [501]}, orders=[self.order(2, 3)])
        row = result["products"][0]
        self.assertEqual(row["reorder_assessment"], "lead_time_required_for_reorder_assessment")
        self.assertIsNone(row["suggested_purchase_quantity"])

    def test_lead_time_and_safety_stock_produce_risk_not_purchase_quantity(self):
        result = self.analyze(
            {"product_ids": [501], "window_days": 30, "lead_time_days": 20, "safety_stock_days": 5},
            products=[self.inventory_product(stock=2)],
            orders=[self.order(2, 15), self.order(20, 15)],
        )
        row = result["products"][0]
        self.assertEqual(row["reorder_assessment"], "stockout_risk")
        self.assertIsNone(row["suggested_purchase_quantity"])

    def test_unknown_stock_stays_unknown(self):
        result = self.analyze({"product_ids": [501]}, products=[self.inventory_product(stock=None)])
        row = result["products"][0]
        self.assertEqual(row["low_stock"], "not_confirmed")
        self.assertIsNone(row["days_of_stock_cover"])

    def test_cancelled_orders_do_not_count(self):
        result = self.analyze(
            {"product_ids": [501]},
            orders=[self.order(2, 4, "completed"), self.order(1, 99, "cancelled")],
        )
        self.assertEqual(result["products"][0]["units_sold"], 4)

    def test_customer_pii_never_appears(self):
        result = self.analyze({"product_ids": [501]}, orders=[self.order(2, 3)])
        rendered = json.dumps(result).lower()
        self.assertNotIn("must-not-leak", rendered)
        self.assertNotIn("billing", rendered)

    def test_ranges_and_id_count_are_enforced(self):
        invalid = (
            {"product_ids": []},
            {"product_ids": list(range(1, 22))},
            {"product_ids": [501], "window_days": 91},
            {"product_ids": [501], "lead_time_days": -1},
            {"product_ids": [501.5]},
        )
        for inputs in invalid:
            with self.assertRaises(handler.WooCommerceError):
                handler._inventory_inputs(inputs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
