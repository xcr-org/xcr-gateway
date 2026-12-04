<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Gateway (`xcr-gateway`)

`xcr-gateway` is a self-hosted HTTP server for **Credits (`XCR`)**. One binary provides:

- **Merchant checkout:** an embeddable pay button, payment requests, QR codes, receipts, covered fees, proof of reserves and signed webhooks.
- **Paid APIs:** `HTTP 402` challenges for single calls, metered streams paid with payment-channel vouchers while they stream, and the web micropass (`<xcr-micropass>`), which lets a visitor's own wallet pay a site.
- **Browser wallet:** a wallet page with a JSON-RPC 2.0 endpoint (`/rpc`) and a Model Context Protocol endpoint for scoped AI-agent payments (`/mcp`). It is served on loopback only and is off by default.
- **Relay desk** (`--relay`): passes on payments that other wallets signed offline.
- **Explorer** (`--explorer`, `--snapshot`): read-only network status for the practice-network explorer.

The repository also holds the EVM atomic-swap contract, [`swaps/CreditAtomicSwap.sol`](swaps/CreditAtomicSwap.sol).

The gateway has no crates.io dependencies. Its only dependencies are the protocol crates of [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core), pinned by git tag in [`crates/xcr-gateway/Cargo.toml`](crates/xcr-gateway/Cargo.toml).

## Build

You need Rust 1.88 or later. No release binaries are published from this repository; build from source:

```bash
cargo build --release -p xcr-gateway
# The binary is target/release/xcr-gateway. To put it on your PATH instead:
cargo install --locked --path crates/xcr-gateway
```

## Use

### Listeners

The gateway serves two kinds of caller on two separate sockets. A request can reach only what its socket serves.

| Flag | Serves | May bind to | Default |
| --- | --- | --- | --- |
| `--http ADDR` | **Public listener.** Only what a shop gives its customers: `/embed/xcr-checkout.js`, `/embed/xcr-micropass.js`, `/api/invoice-uri`, `/api/qr.svg`, `/api/checkout-status`, `/api/pay-button`, `/api/receipt`, `/api/receipt-key`, `/api/reserves`, `/api/cover-fee`, `/api/402/challenge`, `/api/402/verify`, `/api/402/stream*`, `/api/relay`, `/api/relay-status` and `/.well-known/xcr-pay.json`. Every other path, including the wallet page, `/api/state`, `/api/pay`, `/api/backup`, `/rpc` and `/mcp`, answers `404`. | Any address. Safe to put behind a reverse proxy. | `127.0.0.1:8080` when neither flag is given |
| `--wallet-http ADDR` | **Wallet listener.** The browser wallet, everything it uses, `/rpc`, `/mcp` and the micropass window (`/micropass`). | A loopback IP address only (`127.0.0.1:PORT` or `[::1]:PORT`). The gateway refuses to start with any other address, including `localhost`. | Off unless the flag is given |

### Common commands

```bash
# A personal wallet on this computer, on the practice network.
# Port 8080 is where a site's <xcr-micropass> button looks for the wallet by default.
xcr-gateway --testnet --wallet-http 127.0.0.1:8080 --open

# A shop: customers on the public listener, the owner's wallet page on loopback only.
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080 --wallet-http 127.0.0.1:8081

# A shop's checkout API with no wallet page at all.
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080

# A relay desk, or a read-only explorer (practice network unless a network flag is given).
xcr-gateway --relay --http 127.0.0.1:8080
xcr-gateway --explorer --http 127.0.0.1:8080
```

### Options

| Option | Meaning |
| --- | --- |
| `--testnet`, `--mainnet` | Serve the live wallet on the practice network or on Mainnet. |
| `--devnet` | Use local devnet keys. Combine with `--node` or `--wallet`; the node defaults to `127.0.0.1:9500`. |
| `--node IP:PORT` | The node to use. Without it, the gateway uses the list of nodes saved beside the wallet. |
| `--wallet PATH` | The wallet file. The default is `./credit.wallet`. |
| `--password PASS` | The wallet file's passphrase, if it is encrypted. |
| `--webhook URL` | Send a signed `POST` when a payment settles. Requires a secret of at least 16 characters, from `--webhook-secret SECRET` or the `XCR_WEBHOOK_SECRET` environment variable. The environment variable keeps the secret out of the process list. |
| `--stream SPEC` | Sell a metered stream. Repeat the option for each stream. Example: `--stream v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/chat`. Requires the live wallet (`--testnet`, `--mainnet`, `--node` or `--wallet`). |
| `--open` | Open the wallet page in your browser. Requires `--wallet-http`. With `--explorer`, it opens the explorer page. |
| `--relay` | Run the relay desk only. It holds no wallet and uses `--http` only. |
| `--explorer`, `--seeds NAME=IP:PORT,...` | Run the explorer only, optionally against the nodes you name. It holds no wallet and uses `--http` only. |
| `--snapshot FILE` | Probe the validators once, write the explorer JSON to `FILE`, and exit. |
| `--data-dir PATH` | Where the standalone gateway and the relay desk keep their files. The default is `./gateway-data`. |
| `--version` | Print the version and exit. |

With no network, node or wallet flag, the gateway runs standalone: it serves the wallet and point-of-sale page over a chain that the process runs itself, which is useful for trying the interface.

### Security notes

- **Reverse proxies:** point the proxy at the `--http` address and at nothing else. A proxy makes every request arrive from `127.0.0.1`, and most set `Host` to the address they forward to, so behind a proxy a customer's request cannot be told from the owner's by its source or headers. For that reason the wallet has a socket of its own, and the public listener has no route to it.
- **Wallet listener checks:** every request on the wallet listener must come from this computer, name a loopback address or `localhost` in `Host`, and come from the wallet's own page or a local program. Requests that carry `Forwarded`, `X-Forwarded-*`, `X-Real-IP` or `Via` are refused, which catches a proxy pointed at the wallet by mistake. Not every proxy sends these headers, so do not rely on this check. Every wallet `POST` that changes something requires the `X-XCR-CSRF` or `X-XCR-Token` header. The wallet listener never sends a CORS header.
- **CORS:** `Access-Control-Allow-Origin: *` is sent only on the public listener's customer checkout endpoints. The stream, relay and covered-fee endpoints are for programs and carry no CORS header.
- **Using the wallet from another machine:** tunnel to the wallet listener, for example `ssh -L 8081:127.0.0.1:8081 shop-host`, and open `http://127.0.0.1:8081`. Do not expose the wallet through a proxy or a public bind.
- **Request handling:** the gateway rejects `Transfer-Encoding` (`501`), malformed, repeated or conflicting `Content-Length` and any request head that two HTTP readers could understand differently (`400`), and oversized requests (`413`, `431`). Each connection is read and answered on its own thread, with deadlines on the whole read and the whole write (`408`) and a limit on open connections (`503`), so a slow client cannot stall the gateway.
- **Atomic-swap contract:** `swaps/CreditAtomicSwap.sol` records the amount of ERC-20 tokens actually received and reverts if it is less than the amount asked for.

### Use as a library

`serve_gateway` and the `serve_live_wallet_gateway*` functions take a `GatewayListeners` value (`public_only`, `wallet_only` or `both`). The wallet listener must be bound to a loopback address; otherwise the functions return `InvalidInput`. `LiveGatewayOptions` carries the wallet passphrase, the webhook settings and the stream resources.

## Develop

```bash
# Confirm there are no crates.io dependencies (must print nothing)
grep "registry+" Cargo.lock

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Continuous integration:** `.github/workflows/ci.yml` runs the three `cargo` checks above on Linux, Windows and macOS.
- **Browser test:** the web micropass has a Playwright test that is skipped unless you ask for it. See [`crates/xcr-gateway/tests/browser/README.md`](crates/xcr-gateway/tests/browser/README.md).
- **Explorer feed:** `.github/workflows/explorer.yml` runs `xcr-gateway --snapshot` every 10 minutes and publishes the result as `explorer.json` on the `explorer-data` branch, which the practice-network explorer on `xcr-credits.net` reads.
- **Updating the core pin:** change the `core-X.Y.Z` tag on every `xcr-*` dependency in `crates/xcr-gateway/Cargo.toml`, then run `cargo fetch`.
- **Reference documentation:** when you add a JSON-RPC method (`src/jsonrpc.rs`) or an HTTP route (`src/live_wallet.rs`, `src/standalone.rs`), add the matching reference entry in [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) (`scripts/dev-site.rs`).
- **Independent updates:** a gateway update never requires a chain reset or a validator upgrade.

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) | Core protocol, node (`xcr-node`), command-line wallet (`xcr-cli`), wallet SDK (`xcr-sdk`) and protocol specifications |
| [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) (this repository) | Self-hosted merchant gateway (`xcr-gateway`): checkout and `HTTP 402` payment endpoints, browser wallet, practice-network explorer feed and the EVM atomic-swap contract |
| [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) | Shared design system (`xcr-ui`), mobile wallet engine (`xcr-mobile`) and multi-chain wallet library (`xcr-multichain`) |
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | Credits Desktop (`xcr-desktop`) for Windows, macOS and Linux, and its signed update manifests |
| [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) | Credits for iPhone and iPad (`xcr-ios`) |
| [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android) | Credits for Android (`xcr-android`) |
| [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
