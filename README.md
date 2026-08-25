# WooCommerce SafeOps for RailCall

WooCommerce SafeOps adds nine signed WooCommerce REST API v3 commands to RailCall. It is for operators who need useful catalogue and order automation without allowing an approved change to overwrite newer store state.

## Evidence & trust

**Current contest submission: v1.0.2** · `contest:2026Q3`

- [Full test evidence → TESTS.md](TESTS.md)
- [Security model → SECURITY.md](SECURITY.md)
- [75-second evidence video](https://github.com/thevaniaoliveira/railcall-woocommerce-safeops/releases/download/evidence-v1.0.1/woocommerce-safeops-evidence.mp4)
- [RailCall Marketplace listing](https://railcall.ai/marketplace/thevaniaoliveira/woocommerce)

## Command surface

| Command | Class | Purpose |
|---|---|---|
| `products_search` | READ · low | Search live products by text or SKU. |
| `product_get` | READ · low | Retrieve one normalized product. |
| `products_match` | READ · low | Rank products from store-defined evidence; unknown never matches. |
| `inventory_analyze` | READ · low | Calculate observed velocity, cover and lead-time risk without customer PII. |
| `orders_list` | READ · low | List bounded, normalized orders. |
| `order_get` | READ · low | Retrieve one normalized order. |
| `product_update_stock` | WRITE · medium | Update managed stock after approval and live re-check. |
| `product_update_price` | WRITE · high | Update regular price with stale-approval protection. |
| `order_update_status` | WRITE · high | Change an order between allowed statuses after re-check. |

## Install in under 10 minutes

```bash
railcall market install thevaniaoliveira/woocommerce
railcall studio
```

Reload Modules, then configure `woocommerce-direct` with the store's HTTPS origin, consumer key and consumer secret. Create the key under **WooCommerce → Settings → Advanced → REST API**. Read permission covers the six reads; use Read/Write only for governed writes on controlled resources.

Example: Preview `woocommerce.product_update_stock` with product ID, `expected_stock_quantity: 12`, and `new_stock_quantity: 8`. After approval, the handler reads live stock again. It writes only if live stock is still 12. If it is now 10, the signed result is `STALE_APPROVAL_REFUSED` with `mutation_performed: false`.

Verify any receipt offline:

```bash
railcall verify <receipt-path>
```

## Security and evidence

The signed handler derives one exact HTTPS origin only from the local vault credential. It pins public DNS/IP answers per request, uses fixed WooCommerce paths, blocks cross-origin or downgrade redirects, never accepts a destination input, disables subprocess and filesystem writes, bounds responses, and never blindly retries a potentially sent write.

See [SECURITY.md](SECURITY.md) for the threat model, [TESTS.md](TESTS.md) for reproducible evidence, and the [75-second real demo](https://github.com/thevaniaoliveira/railcall-woocommerce-safeops/releases/download/evidence-v1.0.1/woocommerce-safeops-evidence.mp4): Station v1.5.0, 9/9 real staging commands, 34/34 unit/security tests, three stale refusals with zero stale mutations, and 165/165 receipts verified offline.

Known limits: the store URL must be an HTTPS origin; matching quality depends on structured store attributes; the current complete second-store re-run is not claimed because TCP/443 from the test machine timed out before TLS.

`contest:2026Q3`
