# Credits Gateway & Atomic Swaps (`xcr-gateway`)

Zero-dependency HTTP/JSON-RPC 2.0 Merchant POS server, live browser wallet, practice-network explorer snapshotter, and EVM atomic swap contract (`swaps/CreditAtomicSwap.sol`) for **Credits (`XCR`)**.

## Related Repositories

- **Core Protocol, Node, CLI & SDK:** [xcr-org/xcr-credits](https://github.com/xcr-org/xcr-credits)
- **Desktop & Mobile Wallets (`xcr-ui`, `xcr-desktop`, `xcr-mobile`):** [xcr-org/xcr-apps](https://github.com/xcr-org/xcr-apps)
- **Websites & Brand (`xcr-credits.com`, `.org`, `.dev`, `.net`):** [xcr-org/xcr-web](https://github.com/xcr-org/xcr-web)

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under `AGPL-3.0-or-later` (see [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md)).
