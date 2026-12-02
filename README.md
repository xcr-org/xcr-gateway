# Credits Gateway & Atomic Swaps (`xcr-gateway`)

Zero-dependency HTTP/JSON-RPC 2.0 Merchant POS server, live browser wallet, practice-network explorer snapshotter, and EVM atomic swap contract (`swaps/CreditAtomicSwap.sol`) for **Credits (`XCR`)**.

## Related Repositories

- **Core Protocol, Node, CLI & SDK:** [xcr-org/xcr-core](https://github.com/xcr-org/xcr-core)
- **Credits Desktop (Windows, macOS, Linux):** [xcr-org/xcr-desktop](https://github.com/xcr-org/xcr-desktop)
- **Credits for iPhone & iPad (iOS):** [xcr-org/xcr-ios](https://github.com/xcr-org/xcr-ios)
- **Credits for Android:** [xcr-org/xcr-android](https://github.com/xcr-org/xcr-android)
- **Shared Design System & Mobile Engine (`xcr-ui`, `xcr-mobile`):** [xcr-org/xcr-ui](https://github.com/xcr-org/xcr-ui)
- **Websites & Brand (`xcr-credits.com`, `.org`, `.dev`, `.net`):** [xcr-org/xcr-web](https://github.com/xcr-org/xcr-web)

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under `AGPL-3.0-or-later` (see [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md)).
