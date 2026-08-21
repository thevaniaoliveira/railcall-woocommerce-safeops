# Second-store portability evidence

## What is proven

Historical signed receipts show three read-only commands succeeded against an independent WooCommerce installation:

- `woocommerce.products_search`
- `woocommerce.product_get`
- `woocommerce.products_match`

No second-store write was executed.

## Current re-run

The Station v1.5.0 re-run failed safely on the first read after bounded GET retries. The signed receipt recorded `failed_safely`; the default credential was restored to the primary staging store.

Layered, unauthenticated diagnosis found:

1. DNS resolution succeeded and returned one public address.
2. Direct TCP/443 from WSL timed out before TLS.
3. Direct TCP/443 from Windows timed out before TLS.
4. The public site remained reachable from an independent external fetch.
5. No HTTP request, Authorization header, WooCommerce path, or write was sent during the diagnostic.

This local source-network failure occurs before certificate validation, HTTP, WooCommerce authentication, REST routing, redirects, and the signed module transport. A proxy workaround was deliberately not used because it would invalidate exact-origin evidence.

## Truthful status

- Historical independent-store READ proof: **3/3 PASS**
- Current complete second-store READ proof: **NOT PASS**
- Failure boundary: **TCP/443 before TLS from the test machine**
- Handler regression demonstrated: **NO**

A future re-run should use the same credential on an authorized source network and execute the five reads only. Until that succeeds, the listing must not claim complete current second-store portability.
