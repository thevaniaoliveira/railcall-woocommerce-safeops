# Security model

## Threat model

The module assumes its Python is cooperative but treats command inputs, configured store URLs, DNS answers, redirects, remote responses, and concurrent store changes as untrusted. It protects against SSRF, credential forwarding, DNS rebinding after validation, cross-origin redirects, stale approvals, response exhaustion, and blind write retries. It does not claim OS-level isolation from a malicious module or a compromised RailCall Station.

## Credential-bound origin

`CredentialBoundEgress.from_vault()` reads `base_url`, `consumer_key`, and `consumer_secret` only from `vault_get("woocommerce-direct")`. No command accepts a destination. The origin validator requires:

- `https` and effective port 443;
- a valid lower-case hostname;
- no user information, path, query, or fragment;
- no localhost, `.local`, IP-literal local/private/reserved destination, or DNS answer in a non-public range.

Every endpoint is constructed inside the signed handler and must match `/wp-json/wc/v3/products[/ID]` or `/wp-json/wc/v3/orders[/ID]`. Query values cannot replace the origin or path.

## Redirect and socket enforcement

Automatic redirects are disabled. A GET may follow at most two redirects only after revalidating the exact scheme, hostname, effective port, and allowed WooCommerce path. Cross-host, HTTPS-to-HTTP, alternate-port, userinfo, and out-of-scope path redirects fail before a second request. Writes never follow redirects.

The transport resolves the authorized hostname once per request, rejects any non-public answer, and passes only that validated IPv4/IPv6 set to a module-private HTTPS connection. The TCP connection dials one pinned IP on port 443; TLS still verifies the configured hostname. There is no persistent or global monkey patch.

## Secrets

Basic authentication is assembled only inside the transport. Consumer credentials never appear in command inputs, normalized outputs, artifacts, or intended error messages. Tests scan previews/receipts and the bundle for secret patterns. Order normalization excludes billing, shipping, customer IDs, email, and address data.

RailCall v1.5 infers credential form types from field names. `consumer_secret` is masked; `consumer_key` is rendered as a string because v1.5 has no per-field type metadata and does not classify that exact name as secret. Renaming it would break existing WooCommerce credentials, so the module preserves the API field name and treats both values as secrets internally.

## Writes

Writes require `expected_*` and `new_*` values. Immediately before mutation, the module reads live state. A mismatch returns `STALE_APPROVAL_REFUSED` and performs no mutation. A write is sent once. Timeout, connection failure, or 5xx after sending becomes `UNKNOWN/UNCERTAIN`; a safe GET reconciles when possible, but the mutation is never blindly repeated.

## RailCall platform boundary

The manifest honestly declares `requires.network: ["*"]` because WooCommerce is self-hosted and v1.5 has no dynamic credential-host syntax for ordinary HTTP modules. RailCall v1.5 `allowed_destinations` restricts known `station.llm.complete()` providers and maps those providers to a fixed broker table; it cannot derive a custom WooCommerce host from `credential_spec.base_url`. Declaring `woocommerce-direct`, `*`, fictitious hosts, or placeholders would not create truthful host pinning.

Therefore the native sandbox is not described as pinned. The independently signed `CredentialBoundEgress` provides exact-origin enforcement. `subprocess: false` and `filesystem_writes: []` remain active Station gates.

## Negative egress evidence

Automated tests prove rejection of `example.com`, `google.com`, loopback, alternate raw IP, alternate port, cross-host redirect, HTTPS downgrade, userinfo, command-supplied URL, and path manipulation. A local observer test records zero accepted connections and zero application bytes for a blocked destination. An AST test fails if any network primitive appears outside `CredentialBoundEgress`.
