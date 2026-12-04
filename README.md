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
| `--wallet-http ADDR` | **Wallet listener.** The browser wallet, everything it uses, `/rpc`, `/mcp` and the micropass window (`/micropass`), for the wallet's operator only (see [Signing in to the wallet listener](#signing-in-to-the-wallet-listener)). | A loopback IP address only (`127.0.0.1:PORT` or `[::1]:PORT`). The gateway refuses to start with any other address, including `localhost`. | Off unless the flag is given |

### Signing in to the wallet listener

Every request on the wallet listener must come from the wallet's operator, not merely from this computer: any other program on the computer can connect to `127.0.0.1`, and before this check it could read the wallet page (and the CSRF token in it), the balance, the history and the contacts.

- **The operator token.** At every start the gateway writes a new random token to a file that only the user running the gateway can read, from the moment it exists (mode `0600` on Unix; on Windows a protected access-control list naming only that user and `SYSTEM`; xcr-core's `owner_only`): beside the wallet file for the live gateway (`shop.wallet` gets `shop.operator-token` on Mainnet and `shop.testnet.operator-token` on the practice network; the startup banner prints the path), and `operator-token` in `--data-dir` for the standalone gateway. The token is never printed.
- **Browsers.** `--open` opens a local page (`<token file>.html`, also owner-only) that sends the browser to `http://127.0.0.1:PORT/login#<code>`. The page does not hold the operator token: it holds a one-time login code, which opens one browser session, once, within 60 seconds. The gateway deletes the page as soon as the code is used, or after 60 seconds if it never is, so a copy left in a backup, a search index or the browser's session-restore file opens nothing. The code is in the URL fragment, which the browser never sends to a server; the login page removes it from the address bar and exchanges it for an `HttpOnly; SameSite=Strict` session cookie. Without `--open`, no page is written: open `http://127.0.0.1:PORT/login#<token>` yourself with the token from the file. A restarted gateway makes a new token, so sign in again after a restart. The micropass window (`/micropass`) works only in a browser that has signed in.
- **Programs.** Send `Authorization: Bearer <token>`. A request with the token needs no CSRF header.
- **AI agents (`/mcp`).** Give an MCP client the **agent token**, never the operator token. The live gateway writes it at every start beside the wallet file (`shop.agent-token`, `shop.testnet.agent-token`; owner-only, printed path, never the token). It opens `POST /mcp` and nothing else: not sending from your Pocket, not the recovery words, not the agent's limits. See [AI agents](#ai-agents-mcp).
- **Everything else** on the wallet listener, including `GET /` and the read-only routes such as `/api/state`, `/api/history`, `/api/contacts` and `/api/subs`, answers `401`. Only the login page and the micropass window are served without the token, and neither holds a secret.

```bash
# A script on the shop's computer reading the wallet's state.
curl -H "Authorization: Bearer $(cat shop.operator-token)" http://127.0.0.1:8081/api/state
```

### AI agents (MCP)

`POST /mcp` is a Model Context Protocol server for AI agents that pay for APIs (`HTTP 402`) and metered streams. An agent reads web pages, emails and other tools' output, and any of them can try to talk it into paying someone (prompt injection), so the limits are enforced by the gateway, not by the agent:

- The agent pays from its **own Pocket**, derived from the wallet's seed, which you fund with what you are willing to let it spend. It never touches your Pocket.
- It signs in with the **agent token**, which opens `/mcp` only.
- **Limits you set** in the wallet page (card 21) or with `POST /api/agent/policy` (operator only): most per payment (default 0.50 XCR), most a day (default 5 XCR), most payments a minute (default 30), an optional list of the only recipients it may pay, and a pause switch. They are kept beside the wallet file (`<wallet>.agent-policy`, owner-only) with the day's spending, so a restart does not reset the budget.
- **Your approval above a threshold** (“ask me above”, default 0.10 XCR): a larger payment or stream deposit is not made. The agent is told it is waiting (`awaiting_owner_approval`), you approve or decline it in the wallet page (or `GET /api/agent`, `POST /api/agent/approve?id=…&decision=approve|decline`), and when the agent asks again with the same challenge an approved payment is made once. A request nobody answers is forgotten after 15 minutes. Set the threshold to 0 to approve every payment yourself.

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
| `--password-file FILE` | The wallet file's passphrase, if it is encrypted, read from `FILE` (one line; keep the file readable by you only). Without it an encrypted wallet starts locked and is unlocked from the wallet page. |
| `--password-stdin` | The same, read as one line from standard input. |
| `--webhook URL` | Send a signed `POST` when a payment settles, to an `https://` URL (sent with the system's `curl`, TLS 1.2 or later, certificates checked). `http://` is accepted only for this computer (`localhost`, `127.0.0.1` or `[::1]`). Failed deliveries are retried for up to 3 days. Requires the shop's secret. See [Checkout for merchants](#checkout-for-merchants). |
| `--webhook-secret-file FILE` | The shop's secret, at least 16 characters, read from `FILE`: it signs webhooks and checks the checkout intents the shop's server signs. The `XCR_WEBHOOK_SECRET` environment variable does the same. Without a secret the public checkout opens no invoices. |
| `--stream SPEC` | Sell a metered stream. Repeat the option for each stream. Example: `--stream v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/chat`. Requires the live wallet (`--testnet`, `--mainnet`, `--node` or `--wallet`). |
| `--open` | Open the wallet page in your browser, signed in with the operator token. Requires `--wallet-http`. With `--explorer`, it opens the explorer page. |
| `--relay` | Run the relay desk only. It holds no wallet and uses `--http` only. |
| `--explorer`, `--seeds NAME=IP:PORT,...` | Run the explorer only, optionally against the nodes you name. It holds no wallet and uses `--http` only. |
| `--snapshot FILE` | Probe the validators once, write the explorer JSON to `FILE`, and exit. |
| `--data-dir PATH` | Where the standalone gateway and the relay desk keep their files. The default is `./gateway-data`. |
| `--version` | Print the version and exit. |

Secrets are never taken from the command line: any user of the computer can read a program's command line (`ps`, `/proc/<pid>/cmdline`), and shells keep it in their history. The old `--password PASS` and `--webhook-secret SECRET` are refused with a message saying what to use instead.

With no network, node or wallet flag, the gateway runs standalone: it serves the wallet and point-of-sale page over a chain that the process runs itself, which is useful for trying the interface.

### Checkout for merchants

The price of an order always comes from the shop's server, never from the web page: a buyer can edit a page, not a signature.

**1. Sign a checkout intent on your server** for each order, with the shop's secret (`--webhook-secret`):

```
amount_bits = price in bits (1 XCR = 1,000,000 bits), e.g. 4950000 for 4.95 XCR
expires     = unix seconds, at most 30 days ahead
sig         = hex( HMAC-SHA256( secret, "xcr-checkout-intent.v1.{amount_bits}.{expires}.{invoice}" ) )
```

```python
import hmac, hashlib, time
expires = int(time.time()) + 900
msg = f"xcr-checkout-intent.v1.{amount_bits}.{expires}.{invoice}".encode()
sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
```

In Rust, `xcr_gateway::webhook::CheckoutIntent::sign(secret, invoice, amount_bits, expires)`. An invoice is 4 to 128 characters.

**2. Put it on the pay button:**

```html
<script src="https://pay.shop.example/embed/xcr-checkout.js"></script>
<div class="xcr-pay-button" data-invoice="ORDER-1042" data-amount-bits="4950000"
     data-expires="1767225600" data-sig="…64 hex…" data-memo="Indie Game Key"></div>
```

The button passes the intent to `GET /api/invoice-uri?invoice=…&amount_bits=…&expires=…&sig=…` and to `GET /api/checkout-status`. On the public listener `/api/invoice-uri` answers `403` for an intent that is missing, altered, signed with another secret or expired, and `409` for an invoice that is already open at another price: an invoice's price never changes. A link that names no invoice (a plain payment request) needs no intent. `/api/checkout-status` says `"paid":true` only once what was paid towards the invoice reaches the intent's price; an invoice the shop never priced is never paid. The shop's own terminal (the wallet listener) opens invoices with `amount=` directly.

**3. Verify each webhook.** A payment that settles is `POST`ed to `--webhook` as JSON:

```json
{"id":"evt_…","event":"payment.settled","timestamp":1767225000,"invoice":"ORDER-1042",
 "expected_bits":4950000,"received_bits":4950000,"paid":true,"amount":"∀ 4.950000 XCR",
 "bits":4950000,"one_time_address":"…","memo":"ORDER-1042: Indie Game Key"}
```

`id` is the event's unique id and always comes first. `received_bits` is everything received for the invoice so far, this payment included. `expected_bits` and `paid` are `null` when the gateway holds no intent for the invoice (for example after a restart): compare the amount with your order yourself.

The header `X-XCR-Signature: t=<unix seconds>,v1=<hex>` signs it with standard HMAC-SHA256 (RFC 2104) over `"{t}.{raw body}"`, so the signature covers the time of sending, the event id and the whole body. Your endpoint must do three things, in this order:

1. **Check the signature** on the raw body, before parsing the JSON. Answer `400` if it fails.
2. **Refuse an old timestamp**: more than 5 minutes from your clock. A copy of a delivery replayed later fails here.
3. **Handle each `id` once.** If you have already handled this `id`, answer `200` and do nothing. Otherwise record the order as paid and the `id` as handled together (for example in one database transaction, with a unique index on the event id), then answer `200`. A copy replayed within the 5 minutes, and a retry, both repeat an `id` you have handled.

If handling fails, answer `500` (or anything but `2xx`) and do not record the `id`. The gateway keeps each event in a queue on disk and sends it again, with the same body and `id` and a new signature, after 30 seconds, 2 minutes, 8 minutes, 32 minutes, about 2 hours and then every 6 hours, for up to 3 days. Redirects are not followed. While your endpoint cannot be reached at all, the whole queue waits on the same schedule. A restart of the gateway keeps the queue: it is sealed with a key derived from the webhook secret, so after you change the secret, undelivered events from before the change are set aside, not sent.

```python
import hmac, hashlib, json, time

def verify(secret, raw_body, header, tolerance=300):
    """Returns the event (a dict) if the signature and timestamp are good, else None."""
    pairs = [p.split("=", 1) for p in header.split(",") if "=" in p]
    ts = [v for k, v in pairs if k == "t"]
    sigs = [v for k, v in pairs if k == "v1"]          # several v1= while a secret changes
    if len(ts) != 1 or not ts[0].isdigit() or not sigs:
        return None
    t = int(ts[0])
    want = hmac.new(secret.encode(), f"{t}.".encode() + raw_body, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(want, s) for s in sigs) or abs(time.time() - t) > tolerance:
        return None
    return json.loads(raw_body)

event = verify(SECRET, request.body, request.headers["X-XCR-Signature"])
if event is None:
    return 400
with db.transaction():
    if db.insert_if_absent("webhook_events", event["id"]):   # unique index on id
        mark_paid(event["invoice"], event["received_bits"], event["paid"])
return 200
```

```js
// Node.js
const crypto = require("crypto");
function verify(secret, rawBody /* Buffer */, header, tolerance = 300) {
  const pairs = header.split(",").map(p => p.split("=", 2));
  const ts = pairs.filter(([k]) => k === "t").map(([, v]) => v);
  const sigs = pairs.filter(([k]) => k === "v1").map(([, v]) => Buffer.from(v, "hex"));
  if (ts.length !== 1 || !/^[0-9]+$/.test(ts[0]) || sigs.length === 0) return null;
  const want = crypto.createHmac("sha256", secret).update(`${ts[0]}.`).update(rawBody).digest();
  const ok = sigs.some(s => s.length === want.length && crypto.timingSafeEqual(s, want));
  if (!ok || Math.abs(Date.now() / 1000 - Number(ts[0])) > tolerance) return null;
  return JSON.parse(rawBody);  // then handle event.id once, as above
}
```

In Rust, `xcr_gateway::webhook::verify_webhook(secret, body, header, now, DEFAULT_WEBHOOK_TOLERANCE_SECS)` returns the timestamp and `event_id`, and `ProcessedWebhooks` remembers handled ids (keep them in your database too, or `save` them, so a restart forgets nothing).

The header may carry keys other than `t` and `v1`; ignore them. If the signature scheme ever changes, the new one will be sent beside `v1` for a transition period, so a receiver that checks `v1` keeps working until it moves.

**Upgrading from 0.5.3 or earlier.** Earlier gateways sent `X-XCR-Signature: sha256=<hex>` with no timestamp, which a receiver could not protect against replays, and accepted `http://` webhook URLs anywhere. That scheme is not sent any more: change your receiver to the checks above, and give the gateway an `https://` URL (or one on the same computer). A gateway started with a plain `http://` URL to another computer stops with a message saying so.

**Checkout status and receipts.** `/api/checkout-status` answers from memory: the gateway reads the wallet's history and receipt book once, when the wallet is unlocked, and keeps the figures up to date as payments and receipts arrive, so a poll reads no file and answers the same whether the wallet is locked or not. It says `"receipt":true`, `"receipt_id"` and `"refundable"` once the customer's receipt is in; travel-rule details are only in the shop's receipt book (`/api/receipts`, wallet listener). `POST /api/receipt` answers `{"accepted":true,"queued":true}` to every well-formed `xcrreceipt1_…` code, locked or not: the gateway opens queued receipts in the background while the wallet is unlocked (retrying ones whose payment is not final yet), and keeps them until the next unlock while it is locked. A receipt that turns out not to be for a payment to the shop is dropped without a word to the sender.

### Wallet file

The live gateway's wallet file is the one `xcr-cli` and the Credits apps use. A passphrase seals it as the two-slot file (`seal_paired_wallet`); without one it is a plain seed file. Every write goes through an owner-only temporary file, `fsync` and a rename, so a crash never leaves half a wallet, and a wallet file written by a newer version of Credits is refused and never overwritten.

A one-slot file written by gateways before core-0.5.6 (`XCRENC03`) still opens with its passphrase, at start-up or from the locked wallet page. Once it has opened it is written again as the two-slot file, and the old file is kept beside it as `<wallet>.v03.bak` (owner-only) until the wallet next opens in the new format, which deletes it.

### Cold and multisig signing

The wallet page signs requests prepared by a watch-only wallet (card 9, `POST /api/cold/sign?unsigned=…`) and multisig member shares (card 10, `POST /api/multisig/sign?policy=…&unsigned=…`). Both take an `xcrunsigned2_…` request, pasted whole or as its `xcrpart1_…` QR parts, and check it the way an air-gapped wallet does: the payment must go to the private address the request names, or it is refused. The answer carries the review (`review`, one line each: who is paid, as a saved contact or the recipient's short code, the amount, fee and total), `recipient_checked`, and the reply: `signed_uri` (`xcrsigned2_…`, or `xcrclaimsig1_…` for a claim request) with its `qr_parts`, or `share_uri` for a multisig share. An older `xcrunsigned1_…` request names only a one-time address, so it is still signed but answered with `recipient_checked:false` and a `warning`. Every signature is made for the gateway's network and is worthless on any other.

### Relay desk

`POST /api/relay` takes signed payments (`xcrrelay1_…`, `xcroffline1_…`, or their `xcrpart1_…` parts) and answers one result per complete code. `status` is `accepted`, `already_settled` (someone passed it on first), `held` (an offline payment the network keeps until its allowance closes, because the payer signed the same money twice), `pending` (the network runs it at its next seal), `queued` (the network could not be reached or gave no answer), `refused`, `waiting_for_parts` or `invalid`. Pending and queued codes are kept on disk and sent again every 30 seconds until the network has them or refuses them. `GET /api/relay-status?id=…` answers `settled` (`true`, `false`, or `null` when the node cannot be reached), `held` and `queued`; for a payment the desk passed on it looks where the network keeps it, so an offline payment is found in its allowance's record.

### Metered streams: what happens to the rest of a deposit

A stream is paid from a payment channel the buyer opens to the shop. The gateway settles the buyer's highest voucher when the session ends, and keeps trying while the node does not take it. Nobody can close a channel with an empty or already-settled voucher, before its expiry or after it. What a channel still holds after the last voucher goes back to the buyer only through the buyer's own signed reclaim, which the network accepts from three days after the channel's expiry (`PAYCHAN_RECLAIM_GRACE_SECS`); until then the shop's voucher always wins. The gateway therefore never returns a deposit itself: `GET /api/402/stream/status` gives `channel_expiry_unix` and `payer_reclaims_from_unix`. An agent on this gateway reclaims with the MCP tool `xcr_stream_reclaim` (`ScopedAgentPocket::reclaim_stream_deposits`), which leaves channels still in their grace period for a later call.

### Changes with core-0.5.6

- **Signatures are bound to the network.** Every signature the gateway makes (payments, vouchers, claims, channels, checks, swaps, cold signing) commits to its network's chain id and genesis, so it is refused on any other network. A new Pocket is registered with a signed registration and the protocol's default daily limit, 250 XCR.
- **`POST /api/pay` (wallet listener)** no longer takes `regulated` and no longer answers `zk_verified`: xcr-core removed the fast-path Proof of Innocence, which was not bound to the funds a payment spends. Proofs of Innocence are now made for shielded-pool payments only. The standalone demo still takes `regulated=0` to leave out the ISO 20022 memo.
- **Payment secrets.** The amount commitment's blinding, the range proof's randomness and the sealed memo of a payment or voucher come from the output's memo key, never from the value the recipient publishes when it claims. Memos are sealed and opened with ChaCha20-Poly1305 (`seal_stealth_memo`, `open_stealth_memo`).
- **JSON-RPC.** `xcr_resolveName` answers `owner_since_epoch` (when the current owner took the name) in place of `registered_epoch`. `xcr_sendRawTransaction` passes on `ClaimDrop`, `ReclaimDrop`, `ReclaimPayChannel` and `ReleaseHandle` in place of the retired `ClaimOrReclaimDrop`.
- **Streams, relay desk, cold signing and the wallet file:** see the sections above.

### Security notes

- **Reverse proxies:** point the proxy at the `--http` address and at nothing else. A proxy makes every request arrive from `127.0.0.1`, and most set `Host` to the address they forward to, so behind a proxy a customer's request cannot be told from the owner's by its source or headers. For that reason the wallet has a socket of its own, and the public listener has no route to it.
- **Wallet listener checks:** every request on the wallet listener must come from this computer, name a loopback address or `localhost` in `Host`, come from the wallet's own page or a local program, and carry the operator's session cookie or token (see [Signing in to the wallet listener](#signing-in-to-the-wallet-listener)). Requests that carry `Forwarded`, `X-Forwarded-*`, `X-Real-IP` or `Via` are refused, which catches a proxy pointed at the wallet by mistake. Not every proxy sends these headers, so do not rely on this check. Every wallet `POST` that changes something requires the `X-XCR-CSRF` or `X-XCR-Token` header unless it carries the operator token as `Authorization: Bearer`. The wallet listener never sends a CORS header.
- **CORS:** `Access-Control-Allow-Origin: *` is sent only on the public listener's customer checkout endpoints. The stream, relay and covered-fee endpoints are for programs and carry no CORS header.
- **Using the wallet from another machine:** tunnel to the wallet listener, for example `ssh -L 8081:127.0.0.1:8081 shop-host`, and open `http://127.0.0.1:8081/login#<token>` with the token from the shop host's token file. Do not expose the wallet through a proxy or a public bind.
- **Request handling:** the gateway rejects `Transfer-Encoding` (`501`), malformed, repeated or conflicting `Content-Length` and any request head that two HTTP readers could understand differently (`400`), and oversized requests (`413`, `431`). Each connection is read and answered on its own thread, with deadlines on the whole read and the whole write (`408`), so a slow client cannot stall the gateway. Each listener has a limit on open connections, in all and for each remote address. Behind a reverse proxy every connection comes from this computer, so a full listener makes room by closing the connection that has waited longest for its request: connections that send nothing cannot hold the slots, and a new connection is turned away (`503`) only when every slot holds a complete request.
- **Webhooks:** sent only over HTTPS with certificates checked (plain HTTP only to a loopback address, checked again after the name is resolved), never following a redirect. The gateway looks the name up itself at each delivery and tells `curl` the one address to use (`--resolve`), then checks that `curl` connected there, so the name's DNS cannot send the notification to `127.0.0.1`, a private network or a cloud metadata address between the check and the connection (DNS rebinding). A name must resolve to a public address; to notify a server on a private network, write its IP address in the URL. Link-local addresses (`169.254.0.0/16`, `fe80::/10`) are always refused. Everything `curl` is given (URL, address, headers, body) goes in through its standard input, never its command line; `curl` reads no `.curlrc` (`-q`), treats `{}` and `[]` literally (`--globoff`), and URLs with those or other unsafe characters are refused. If `HTTPS_PROXY` or `ALL_PROXY` is set, deliveries go through that proxy, which then does the lookup. Each delivery is signed with the time it is sent, and each event has one id for all its deliveries, so a receiver that follows [step 3](#checkout-for-merchants) refuses a replayed or repeated notification. The queue of undelivered events (`<wallet>.webhooks`, or `.testnet.webhooks` and `.devnet.webhooks`) is sealed with ChaCha20-Poly1305 under a key derived from the webhook secret (on Linux and macOS the file is also readable by its owner only).
- **Atomic-swap contract:** `swaps/CreditAtomicSwap.sol` is immutable and ownerless. It takes one lock across every state-changing function, so ERC-777 hooks and ETH receivers cannot call back in, and closes each escrow before paying out. It accepts tokens that return nothing (USDT) and refuses tokens that return `false`. It records the amount of ERC-20 tokens actually received and reverts if that is less than the amount asked for, so fee-on-transfer tokens cannot be locked. Rebasing tokens (stETH, AMPL) are not supported. The claim checks SHA-256 over exactly 32 bytes, as Credits does. A single lock runs from 15 minutes to 30 days. It has not had an independent audit, so the project has deployed it on no chain, and a Mainnet gateway refuses to start a swap against Ethereum or another EVM chain (`POST /api/htlc/lock`); Bitcoin, Lightning and Litecoin swaps are open. It opens after a clean audit report (xcr-core `docs/BITCOIN_ETHEREUM_XRP.md` §5).
- **Swap deadlines (`POST /api/htlc/lock`):** the gateway makes the secret, so it locks its XCR first and for longest. The other side's lock must run out at least the claim margin before the gateway's does: 1 hour for Bitcoin, Lightning and Ethereum, 13 hours for Optimism and Base, and 25 hours for Arbitrum One or any chain the asset code does not name. The extra hours are the rollup's sequencing or force-inclusion window, during which a claim can reach the rollup's history late. The other side's lock itself lasts 1 hour for Bitcoin and Lightning, 2 hours for Ethereum (so the owner can wait until it is finalized before claiming it), and the rollup's window plus 2 hours on a rollup: 14 hours for Optimism and Base, 26 hours for Arbitrum One or any chain the asset code does not name. A sequencer that holds the owner's claim back could otherwise let the lock expire before the owner can force the claim in through Ethereum. The gateway's own XCR lock grows with it: 4 hours for Bitcoin and Lightning, 5 for Ethereum, 29 for Optimism and Base, 53 for Arbitrum One. Claiming reveals the secret. The rule is in the contract's notes and in xcr-core `docs/BITCOIN_ETHEREUM_XRP.md` (section 5.2).

### Use as a library

`serve_gateway` and the `serve_live_wallet_gateway*` functions take a `GatewayListeners` value (`public_only`, `wallet_only` or `both`). The wallet listener must be bound to a loopback address; otherwise the functions return `InvalidInput`. `LiveGatewayOptions` carries the wallet passphrase, the webhook settings, the stream resources and, optionally, an operator token already issued with `operator::OperatorToken::issue` (otherwise the gateway issues one at `operator::token_path_for_wallet`). `serve_gateway_with_token` does the same for the standalone gateway. `operator::operator_request` sends a request to the wallet listener as its operator.

## Develop

```bash
# Confirm there are no crates.io dependencies (must print nothing)
grep "registry+" Cargo.lock
# The same rule, plus advisories and licences, as CI checks it (deny.toml)
cargo deny check advisories bans licenses sources

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Continuous integration:** `.github/workflows/ci.yml` runs the three `cargo` checks above on Linux, Windows and macOS, and compiles and tests the swap contract on Linux.
- **Swap contract:** `cd swaps && npm ci --ignore-scripts && npm test` compiles `CreditAtomicSwap.sol` with solc 0.8.38 (a warning fails it) and runs its tests in an in-process EVM (`swaps/test/`). This needs Node.js 20.19 or later. The npm packages are test tooling only, pinned in `swaps/package-lock.json`; nothing the gateway ships depends on them.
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
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | Credits Desktop (`xcr-desktop`) for Windows and Linux (macOS coming soon), and its signed update manifests |
| [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) | Credits for iPhone and iPad (`xcr-ios`), coming soon |
| [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android) | Credits for Android (`xcr-android`), coming soon |
| [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the project's [governance and release process](https://github.com/xcr-org/xcr-core/blob/main/docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
