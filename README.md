<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Gateway & Atomic Swaps (`xcr-gateway`)

Zero-dependency HTTP/JSON-RPC 2.0 Merchant POS server, live browser wallet, practice-network explorer snapshotter, and EVM atomic swap contract (`swaps/CreditAtomicSwap.sol`) for **Credits (`XCR`)**.

## Related Repositories

- **Core Protocol, Node, CLI & SDK:** [xcr-org/xcr-core](https://github.com/xcr-org/xcr-core)
- **Credits Desktop (Windows, macOS, Linux):** [xcr-org/xcr-desktop](https://github.com/xcr-org/xcr-desktop)
- **Credits for iPhone & iPad (iOS):** [xcr-org/xcr-ios](https://github.com/xcr-org/xcr-ios)
- **Credits for Android:** [xcr-org/xcr-android](https://github.com/xcr-org/xcr-android)
- **Shared Design System & Mobile Engine (`xcr-ui`, `xcr-mobile`):** [xcr-org/xcr-ui](https://github.com/xcr-org/xcr-ui)
- **Websites & Brand (`xcr-credits.com`, `.org`, `.dev`, `.net`):** [xcr-org/xcr-web](https://github.com/xcr-org/xcr-web)

## Build, Security Invariants & Updates

- **Zero External Crates:** `Cargo.lock` must contain **zero** `crates.io` (`registry+`) entries; all protocol crates come from a pinned `core-X.Y.Z` git tag on [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core).
- **Security Hardening (`0.5.1+`):** Binds to `127.0.0.1:8080` by default; enforces loopback `Host` + `Sec-Fetch-Site` + `X-XCR-CSRF` / `X-XCR-Token` on wallet routes (`Access-Control-Allow-Origin: *` strictly limited to customer checkout endpoints); rejects `Transfer-Encoding` (`501`), malformed/conflicting `Content-Length` (`400`), and oversized bodies (`413`) without truncating payloads; and enforces exact `actualReceived >= amount` ERC-20 receipts in `swaps/CreditAtomicSwap.sol`.
- **Independent Updates (Tier 1):** `xcr-gateway` updates never require a chain reset or validator upgrade. Note that adding a JSON-RPC method (`jsonrpc.rs`) or HTTP route (`live_wallet.rs` / `standalone.rs`) requires a matching reference entry in [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) (`scripts/dev-site.rs`).

```bash
# Confirm zero crates.io dependencies (must print nothing)
rg "registry\+" Cargo.lock

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md)); brand usage is governed by [`TRADEMARK.md`](TRADEMARK.md).
