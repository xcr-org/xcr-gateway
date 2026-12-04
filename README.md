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
- **Security Hardening (`0.5.1+`):** Rejects `Transfer-Encoding` (`501`), malformed, repeated or conflicting `Content-Length` and any request head two HTTP readers could understand differently (`400`), and oversized requests (`413` / `431`) without truncating payloads; reads and answers every connection on its own thread with deadlines on the whole read and the whole write and a limit on open connections (`408` / `503`), so slow clients cannot stall the gateway; and enforces exact `actualReceived >= amount` ERC-20 receipts in `swaps/CreditAtomicSwap.sol`.
- **Two Listeners, Wallet Off By Default:** see [Listeners](#listeners-public-checkout-and-wallet) below. `Access-Control-Allow-Origin: *` is sent only on the public listener's customer checkout endpoints; the wallet listener enforces loopback peer + loopback `Host` + `Sec-Fetch-Site` + `X-XCR-CSRF` / `X-XCR-Token`.
- **Independent Updates (Tier 1):** `xcr-gateway` updates never require a chain reset or validator upgrade. Note that adding a JSON-RPC method (`jsonrpc.rs`) or HTTP route (`live_wallet.rs` / `standalone.rs`) requires a matching reference entry in [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) (`scripts/dev-site.rs`).

```bash
# Confirm zero crates.io dependencies (must print nothing)
rg "registry\+" Cargo.lock

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Listeners: public checkout and wallet

The gateway serves two kinds of caller on **two separate sockets**, and a request can only reach what its socket has:

| Flag | Serves | May bind to | Default |
| --- | --- | --- | --- |
| `--http ADDR` | **Public listener.** Only what a shop gives its customers: `/embed/*.js`, `/api/invoice-uri`, `/api/qr.svg`, `/api/checkout-status`, `/api/pay-button`, `/api/receipt`, `/api/receipt-key`, `/api/reserves`, `/api/cover-fee`, `/api/402/*`, `/api/relay*`, `/.well-known/xcr-pay.json`. Every other path, including the wallet page, `/api/state`, `/api/pay`, `/api/backup`, `/rpc` and `/mcp`, is `404`. | Any address. Safe to put behind a reverse proxy. | `127.0.0.1:8080` when neither flag is given |
| `--wallet-http ADDR` | **Wallet listener.** The browser wallet, everything it uses, `/rpc`, `/mcp` and the micropass window. | A loopback IP address only (`127.0.0.1:PORT` or `[::1]:PORT`); anything else is refused at start-up. | **Off** unless the flag is given |

```bash
# A personal wallet on this computer (8080 is where a site's <xcr-micropass> button looks for it):
xcr-gateway --testnet --wallet-http 127.0.0.1:8080 --open

# A shop: customers on the public listener, the owner's wallet page on loopback only:
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080 --wallet-http 127.0.0.1:8081

# A shop's checkout API with no wallet page at all:
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080
```

- **Reverse proxies:** point the proxy at the `--http` address and at nothing else. A proxy makes every request arrive from `127.0.0.1`, and most set `Host` to the address they forward to, so behind one a customer's request cannot be told from the owner's by its source or headers. That is why the wallet is on a socket of its own: the public listener has no route to it, whatever a request claims. The wallet listener additionally refuses requests that carry `Forwarded`, `X-Forwarded-*`, `X-Real-IP` or `Via`, which catches a proxy pointed at it by mistake (not every proxy sends them, so do not rely on it).
- **Using the wallet from another machine:** tunnel to the wallet listener, for example `ssh -L 8081:127.0.0.1:8081 shop-host`, and open `http://127.0.0.1:8081`. Never expose it through a proxy or a public bind.
- **The wallet listener gives other websites nothing:** every request on it, for a checkout endpoint too, must come from this computer with a loopback `Host` and from the wallet's own page or a local program, and it never sends a CORS header. Websites that embed the checkout or micropass scripts call the shop's public listener.
- `--relay` and `--explorer` hold no wallet and use `--http` only. `--open` opens the wallet page and so needs `--wallet-http`.
- **As a library:** `serve_gateway` and the `serve_live_wallet_gateway*` functions take a `GatewayListeners` (`public_only`, `wallet_only` or `both`) in place of a single `TcpListener`.

## License

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md)); brand usage is governed by [`TRADEMARK.md`](TRADEMARK.md).
