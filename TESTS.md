# Test evidence

## Frozen release baseline

- Module: **WooCommerce SafeOps v1.0.2** (`thevaniaoliveira/woocommerce`)
- RailCall: official isolated Station v1.5.0
- Spec: v1 single-file
- Commands: 9/9 loaded and wired
- Schemas: 9/9 commands declare input and output schemas
- Manifest mode/risk: 9/9 complete
- Local module signature: PASS
- Test store: `https://staging.we3dmakers.pt` only for writes
- Marketplace check-only lint: 0 errors, 0 warnings ([sanitized response](evidence/lint-v1.0.2.json))

Submitted v1.0.2 hashes:

- `module.json`: `4bd6283003272baba26379c043603d74f0e6bf393db80983d9c19aaa6b3341b6`
- `handler.py`: `b8aafb85fbb634ed94e36a0485bd62cc6ae3e35b8f48019db4db41867b664784`
- `module.sig`: `658edbaf4ee05b1f1a32fcc9b3c4e58bfd0bffeb9501df893d11a2f0a36bb3b7`
- Marketplace payload: `4ae697964258f93d325ae13bdda8e4182a5c349d07d7374a4222e10e14221f81`

## Evidence summary

- 9/9 commands, 9/9 schemas, and 9/9 mode+risk: PASS;
- 34/34 unit/security tests: PASS;
- all nine commands executed against the real WooCommerce staging API;
- stock, price, and order-status apply/restore: PASS;
- stale approval refusal: 3/3, with zero stale mutations;
- `CredentialBoundEgress`: PASS;
- unauthorized destination: BLOCKED with zero accepted connections and zero application bytes;
- redirects and IPv4/IPv6 DNS-to-socket pinning: PASS;
- receipts: 165/165 verified offline;
- bundle, output, Preview, and receipt secret scans: PASS.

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

Final v1.0.2 evidence gate: 165/165 receipts in the isolated v1.5 workspace verified offline with the official `railcall verify` command. The submitted v1.0.2 keeps the same tested handler SHA256 shown above; its version-only manifest change was re-signed and the 34/34 unit/security suite was rerun. The evidence includes all nine real staging executions, governed apply/restore operations, and three signed stale refusals. Secret scans found no consumer credential or Authorization header in the Preview or execution response examined.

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
