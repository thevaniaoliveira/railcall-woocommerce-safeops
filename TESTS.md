# Test evidence

## Frozen release baseline

- Module: `thevaniaoliveira/woocommerce` v1.0.1 release candidate
- RailCall: official isolated Station v1.5.0
- Spec: v1 single-file
- Commands: 9/9 loaded and wired
- Manifest mode/risk: 9/9 complete
- Local module signature: PASS
- Test store: `https://staging.we3dmakers.pt` only for writes
- Marketplace check-only lint: 0 errors, 0 warnings ([sanitized response](evidence/lint-v1.0.1.json))

Current candidate hashes:

- `module.json`: `1b162d170eaaea636af5db04485e24cf9aa81946d1359db420c5e1591bbc62b5`
- `handler.py`: `b8aafb85fbb634ed94e36a0485bd62cc6ae3e35b8f48019db4db41867b664784`
- `module.sig`: `fd6d41ed0f9c7824dc0be51d197283ef4825d242e9a73f4dbfb9364678be5ad5`

## Automated unit/security tests

34/34 PASS:

- 22 existing matching, inventory, input, privacy, write-uncertainty, and bundle-hygiene tests;
- 12 credential-bound egress tests covering exact origin, redirect policy, IPv4/IPv6 pinning, static single-network-path enforcement, zero-contact blocked destinations, and authentication-error redaction.

No mock is counted as real integration evidence.

## Fresh Station v1.5.0

- Installed under an isolated HOME; the existing Station was not replaced.
- Module signature accepted; 9 commands loaded and wired.
- Credential saved through the official local credential endpoint without printing values.
- v1.5 behavior observed: credentialed external READs are normalized at runtime to `write_requires_approval` by the Station hard floor.
- All 9 commands executed against the real staging API.
- Real `products_search` returned product ID 2142 in one attempt.

## Governed writes

On product `RailCall SafeOps Test Product` and a fictitious test order:

- stock apply + restore: PASS;
- price apply + restore: PASS;
- order status apply + restore: PASS;
- stock stale refusal: PASS, `mutation_performed: false`;
- price stale refusal: PASS, `mutation_performed: false`;
- order stale refusal: PASS, `mutation_performed: false`.

No write was made outside staging. No blind write retry occurred.

## Receipts

Final v1.0.1 gate: 165/165 receipts in the isolated v1.5 workspace verified offline with the official `railcall verify` command. The final regression added all nine real staging executions, governed apply/restore operations, and three signed stale refusals. Secret scans found no consumer credential or Authorization header in the Preview or execution response examined.

## Second-store portability

Historical signed receipts prove 3/3 read-only commands (`products_search`, `product_get`, `products_match`) against an independent WooCommerce store. The current v1.5 re-run is **NOT PASS**.

The failure was isolated outside the module: DNS returned one public address, but direct TCP/443 timed out from both WSL and Windows before TLS. An unauthenticated diagnostic did not send an Authorization header or WooCommerce request. The store was reachable from an independent external fetch at the same time, which is consistent with source-network filtering or firewall policy. Because no TCP connection was established, the failure is not attributable to HTTP status, WooCommerce authentication, REST path, redirect policy, or `CredentialBoundEgress`. No proxy workaround and no second-store write were attempted. The default credential was restored to staging.

Current truthful status: three historical READs PASS; complete current second-store portability NOT PASS due to pre-TLS connectivity from the test machine.

## Release video evidence

A new real staging run produced sanitized evidence for the 75-second video:

- `products_search`: real GET, expected product ID 2142, one attempt;
- governed stock 12 → 13: APPLIED;
- governed restore 13 → 12: APPLIED;
- stale approval expected 12 / actual 13 / proposed 14: `STALE_APPROVAL_REFUSED`, mutation false;
- the three displayed receipts: signatures and integrity hashes present, 3/3 official offline verification PASS.

The video contains no credential values, Authorization header, customer PII, or production operation.

## Reproduce

From the public evidence repository:

```bash
python3 -m json.tool module/module.json >/dev/null
python3 -m py_compile module/handlers/handler.py
python3 -m unittest discover -s tests -v
railcall market module verify module
```

Then install the Marketplace module, configure a WooCommerce test credential, confirm nine commands in Modules, and use the Station Preview/Approve/Execute surface. Use only disposable staging resources for writes. Verify every resulting receipt with:

```bash
railcall verify <receipt-path>
```

The unit/security suite uses fakes only for pure helpers and failure branches. It does not claim a mock as integration evidence.

Production was not touched. Credentials, session tokens, approval codes, customer PII, and local private paths are excluded from public evidence.
