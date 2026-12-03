// SPDX-License-Identifier: Apache-2.0

//! Live Network-Connected Consumer Wallet & Merchant POS Gateway (`xcr-gateway --testnet --wallet <PATH>`).
//!
//! Includes CSRF session-token protection (`X-XCR-Token`), `XCRENC01` memory-hard wallet lock/unlock,
//! natural decimal `XCR` parsing, AEAD-encrypted local activity history (`<wallet>.history`),
//! zero-click stealth auto-sweeping, visual `@contacts`, QR checkout, and Bearer Cash Vouchers.
//!
//! This file keeps the gateway's state and its HTTP router; what each route does lives in the
//! child modules. The router's `match (method, path)` must stay here: `xcr-web`'s
//! `scripts/dev-site.rs` reads this file as text to build the endpoint reference.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::StealthMetaAddress;
use xcr_sdk::{
    EncryptedActivityLog, PaymentRequestUri, QrCode, UnlockedSeed, format_pay_button_json,
    format_well_known_pay_json,
};
use xcr_types::{Address, Amount, Hash32, VaultState};
use xcr_zk::{AssociationTree, BlindedCommitment};

use self::checkout::memo_names_reference;
use self::request::{body_string_param, body_u8_param, parse_amount_or_chips, request_host};
use self::unlock_limiter::UnlockRateLimiter;
use crate::http_guard::Endpoint;
use crate::jsonrpc::handle_jsonrpc_post;
use crate::webhook::EMBED_CHECKOUT_JS;
use crate::{
    check_csrf_request_allowed, http_guard, json_escape, percent_decode, query_param,
    write_http_response,
};

mod checkout;
mod instruments;
mod micropass;
mod pay;
mod recovery;
mod request;
mod session;
mod signing;
mod state;
mod stealth;
mod streams;
mod subscriptions;
mod unlock_limiter;
mod vouchers;

const LIVE_RPC_TIMEOUT: Duration = Duration::from_secs(8);

struct LiveWalletGateway {
    wallet_path: PathBuf,
    /// The unlocked wallet; its keys are the ones for `network` ([`UnlockedSeed`]).
    unlocked_seed: Option<UnlockedSeed>,
    encrypted_on_disk: bool,
    pocket_addr: Address,
    stealth_meta: StealthMetaAddress,
    node_addr: SocketAddr,
    /// Short code of `stealth_meta` once published to the node (`xcrsid1_`).
    published_short_code: Option<String>,
    network_label: String,
    /// The network this gateway serves, which picks the wallet's keys.
    network: NetworkProfile,
    vault: VaultState,
    clean_tree: AssociationTree,
    clean_note: BlindedCommitment,
    csrf_token: String,
    rendered_wallet_html: String,
    scanned_non_mine: HashSet<Address>,
    last_stealth_sweep: Option<Instant>,
    webhook_url: Option<String>,
    webhook_secret: String,
    unlock_limiter: UnlockRateLimiter,
    issued_invoices: std::collections::BTreeMap<String, u64>,
    http402_gate: crate::agent_pay::Http402Gate,
    agent_pocket: crate::agent_pay::ScopedAgentPocket,
    /// The streams this gateway sells (`--stream`), and their sessions once the wallet is open.
    stream_resources: Vec<crate::agent_stream::StreamResource>,
    stream_hub: Option<std::sync::Arc<crate::agent_stream::StreamHub>>,
    /// The web micropass (`crate::micropass`): its window's token and requests awaiting an answer.
    micropass: micropass::MicropassSession,
}

/// What a live gateway can be started with beyond its wallet, node and network.
#[derive(Clone, Debug, Default)]
pub struct LiveGatewayOptions {
    /// The wallet file's passphrase, if it is encrypted.
    pub initial_password: Option<String>,
    pub webhook_url: Option<String>,
    /// Must pass [`crate::webhook::check_webhook_secret`] when `webhook_url` is set.
    pub webhook_secret: String,
    /// Metered streams to sell (`crate::agent_stream`), each under its own name.
    pub stream_resources: Vec<crate::agent_stream::StreamResource>,
}

/// Serves the Browser Wallet & Merchant POS Terminal connected to a live UDP `xcr-node` on
/// `network`, whose keys the wallet uses ([`xcr_sdk::network_seed`]).
pub fn serve_live_wallet_gateway(
    listener: TcpListener,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_password(
        listener,
        wallet_path,
        None,
        node_addr,
        network_label,
        network,
    )
}

/// Serves the Browser Wallet & Merchant POS Terminal with an optional initial `XCRENC01` passphrase.
pub fn serve_live_wallet_gateway_with_password(
    listener: TcpListener,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_full(
        listener,
        wallet_path,
        initial_password,
        node_addr,
        network_label,
        network,
        None,
        String::new(),
    )
}

/// Serves the full Browser Wallet, Embeddable Checkout JS, and HMAC-Signed Webhook Merchant Gateway.
///
/// With a `webhook_url`, `webhook_secret` must pass [`crate::webhook::check_webhook_secret`]
/// (not the retired public default, at least 16 characters), or this returns `InvalidInput`
/// without serving anything.
#[allow(clippy::too_many_arguments)]
pub fn serve_live_wallet_gateway_full(
    listener: TcpListener,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    webhook_url: Option<String>,
    webhook_secret: String,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_options(
        listener,
        wallet_path,
        node_addr,
        network_label,
        network,
        LiveGatewayOptions {
            initial_password: initial_password.map(str::to_owned),
            webhook_url,
            webhook_secret,
            stream_resources: Vec::new(),
        },
    )
}

/// Serves the live gateway with every option ([`LiveGatewayOptions`]): the wallet, the merchant
/// checkout and webhooks, and any metered streams it sells.
///
/// Returns `InvalidInput`, without serving anything, for a webhook secret that fails
/// [`crate::webhook::check_webhook_secret`] or a stream resource that fails
/// [`crate::agent_stream::StreamResource::validate`] or repeats a name.
pub fn serve_live_wallet_gateway_with_options(
    listener: TcpListener,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: LiveGatewayOptions,
) -> io::Result<()> {
    let LiveGatewayOptions {
        initial_password,
        webhook_url,
        webhook_secret,
        stream_resources,
    } = options;
    if webhook_url.is_some() {
        crate::webhook::check_webhook_secret(&webhook_secret)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    for (i, res) in stream_resources.iter().enumerate() {
        res.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if stream_resources[..i].iter().any(|r| r.name == res.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("two streams are both called `{}`", res.name),
            ));
        }
    }
    let mut gw = LiveWalletGateway::open(
        wallet_path,
        initial_password.as_deref(),
        node_addr,
        network_label,
        network,
    )?;
    gw.webhook_url = webhook_url;
    gw.webhook_secret = webhook_secret;
    gw.stream_resources = stream_resources;
    let rendered_wallet_html = gw.rendered_wallet_html.clone();
    let relay_desk = std::sync::Arc::new(std::sync::Mutex::new(crate::relay::RelayDesk::new(
        node_addr,
        Some(xcr_cli::sidecar_path_for_network(
            wallet_path,
            network,
            "relay-queue",
        )),
    )));
    crate::relay::spawn_retry_thread(std::sync::Arc::clone(&relay_desk));

    gw.record_stream_income();
    loop {
        let Ok((mut stream, peer_addr)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let req_text = match crate::read_http_request(&mut stream, 32_768) {
            crate::HttpReadOutcome::Empty => continue,
            crate::HttpReadOutcome::Reject(status, why) => {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                write_http_response(&mut stream, status, "application/json", "", body.as_bytes());
                continue;
            }
            crate::HttpReadOutcome::Request(s) => s,
        };
        gw.record_stream_income();
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let full_target = parts.next().unwrap_or("/");
        let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

        let kind = http_guard::endpoint(method, path);
        let mut extra_hdrs = Cow::Borrowed(http_guard::response_headers(kind));
        if kind == Endpoint::Wallet
            && let Some(why) =
                http_guard::refuse_wallet_request_from(&req_text, Some(peer_addr.ip()))
        {
            let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                &extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }
        if kind == Endpoint::Popup
            && let Some(why) =
                http_guard::refuse_popup_request_from(&req_text, Some(peer_addr.ip()))
        {
            let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                http_guard::response_headers(Endpoint::Wallet),
                body.as_bytes(),
            );
            continue;
        }
        // Relaying signed payments spends nothing of this gateway's, so anyone may post: the
        // relay routes are public endpoints (`http_guard::endpoint`), passed by the check above.
        if path.starts_with("/api/relay") {
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            if let Some((status, json)) =
                crate::relay::handle(&relay_desk, method, path, query, body)
            {
                write_http_response(
                    &mut stream,
                    status,
                    "application/json",
                    &extra_hdrs,
                    json.as_bytes(),
                );
                continue;
            }
        }
        // `/rpc` is for programs as well as the wallet page (stateless read + raw signed tx), and
        // `Endpoint::Shop` `POST` routes (`/api/cover-fee`, `/api/receipt`) are customer-facing.
        // Every mutating `Endpoint::Wallet` `POST` route MUST carry the server's `X-XCR-CSRF` /
        // `X-XCR-Token` header regardless of whether `Origin` / `Sec-Fetch-Site` are omitted!
        //
        // The micropass window (`crate::micropass`) has a token of its own, good for its two
        // requests and nothing else: it is the one wallet page other sites can open.
        let from_micropass_window =
            matches!(path, "/api/micropass/request" | "/api/micropass/confirm")
                && check_csrf_request_allowed(&req_text, &gw.micropass.token);
        if method == "POST"
            && kind == Endpoint::Wallet
            && path != "/rpc"
            && !from_micropass_window
            && !check_csrf_request_allowed(&req_text, &gw.csrf_token)
        {
            let body = r#"{"accepted":false,"error":"blocked by CSRF / session token protection"}"#;
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                &extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }

        let mut should_shutdown = false;
        let (status, content_type, body): (&str, &str, Cow<'_, str>) = match (method, path) {
            ("POST", "/rpc") => {
                let http_body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post(http_body, gw.node_addr)),
                )
            }
            ("GET", "/") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(&rendered_wallet_html),
            ),
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_CHECKOUT_JS),
            ),
            ("GET", "/embed/xcr-micropass.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(crate::micropass::EMBED_MICROPASS_JS),
            ),
            // Web micropass (crate::micropass): the window a site's button opens in the
            // visitor's own wallet, the request it passes on, and the visitor's budgets.
            ("GET", "/micropass") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Owned(gw.micropass.page.clone()),
            ),
            ("POST", "/api/micropass/request") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_request(raw_body)),
                )
            }
            ("POST", "/api/micropass/confirm") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_confirm(raw_body)),
                )
            }
            ("GET", "/api/micropass/sites") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.micropass_sites_json()),
            ),
            ("POST", "/api/micropass/site") => {
                let param = |k: &str| {
                    query_param(query, k)
                        .map(percent_decode)
                        .unwrap_or_default()
                };
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_site(
                        &param("origin"),
                        &param("monthly"),
                        &param("ceiling"),
                    )),
                )
            }
            ("GET", "/api/checkout-status") => {
                let inv = query_param(query, "inv")
                    .map(percent_decode)
                    .unwrap_or_default();
                let min_bits = query_param(query, "min_xcr")
                    .map(percent_decode)
                    .and_then(|s| xcr_sdk::parse_decimal_xcr(&s))
                    .map(|a| a.bits())
                    .unwrap_or(0);
                let mut status = gw.checkout_status_json(&inv, min_bits);
                // Receipts (crate::merchant): say whether the customer's receipt arrived.
                let extra = crate::merchant::receipt_status_fields(
                    gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                    &gw.wallet_path,
                    &inv,
                );
                if !extra.is_empty() && status.ends_with('}') {
                    status.pop();
                    status.push_str(&extra);
                    status.push('}');
                }
                ("200 OK", "application/json", Cow::Owned(status))
            }
            // Receipts, refunds and proof of reserves (crate::merchant).
            ("POST", "/api/receipt") => {
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_receipt_post(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        body,
                    )),
                )
            }
            ("GET", "/api/receipts") => {
                if check_csrf_request_allowed(&req_text, &gw.csrf_token) {
                    (
                        "200 OK",
                        "application/json",
                        Cow::Owned(crate::merchant::receipts_json(
                            gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                            &gw.wallet_path,
                        )),
                    )
                } else {
                    (
                        "403 Forbidden",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"error":"receipts are only shown on the shop's own terminal"}"#,
                        ),
                    )
                }
            }
            ("POST", "/api/refund") => {
                let id = query_param(query, "id")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = query_param(query, "amount")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_refund(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &id,
                        &amt,
                    )),
                )
            }
            ("GET", "/api/receipt-key") => {
                let key = gw.receive_code();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(r#"{{"key":"{}"}}"#, json_escape(&key))),
                )
            }
            ("GET", "/api/reserves") => match crate::merchant::reserves_report(&gw.wallet_path) {
                Some(text) => ("200 OK", "text/plain; charset=utf-8", Cow::Owned(text)),
                None => (
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    Cow::Borrowed("This shop hasn't published a reserves report."),
                ),
            },
            ("POST", "/api/reserves/publish") => {
                let label = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_default();
                let pad = query_param(query, "pad")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_reserves_publish(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &label,
                        pad,
                        body,
                    )),
                )
            }
            ("GET", "/api/subs") => ("200 OK", "application/json", Cow::Owned(gw.subs_json())),
            ("POST", "/api/subs/add") => {
                let lbl = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_else(|| "Sub".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 100);
                let iv = query_param(query, "interval")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2_592_000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_sub_add(&lbl, &to, amt, iv)),
                )
            }
            ("POST", "/api/subs/cancel") => {
                let id = query_param(query, "id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_sub_cancel(id)),
                )
            }
            ("POST", "/api/subs/run") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_sub_run()),
            ),
            ("POST", "/api/shamir/split") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let k = query_param(query, "k")
                    .and_then(|v| v.parse::<u8>().ok())
                    .or_else(|| body_u8_param(raw_body, "k"))
                    .unwrap_or(2);
                let n = query_param(query, "n")
                    .and_then(|v| v.parse::<u8>().ok())
                    .or_else(|| body_u8_param(raw_body, "n"))
                    .unwrap_or(3);
                let password = body_string_param(raw_body, "password").unwrap_or_default();
                let (st, json) = gw.handle_shamir_split(k, n, &password);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/shamir/combine") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let s = query_param(query, "shares")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "shares"))
                    .unwrap_or_default();
                let pw = body_string_param(raw_body, "password")
                    .or_else(|| query_param(query, "password").map(percent_decode));
                let (st, json) = gw.handle_shamir_combine(&s, pw.as_deref());
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/cold/sign") => {
                let u = query_param(query, "unsigned")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cold_sign(&u)),
                )
            }
            ("POST", "/api/pay-multi") => {
                let b = query_param(query, "batch")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_pay_multi(&b)),
                )
            }
            ("POST", "/api/multisig/sign") => {
                let p = query_param(query, "policy")
                    .map(percent_decode)
                    .unwrap_or_default();
                let u = query_param(query, "unsigned")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_multisig_sign(&p, &u)),
                )
            }
            ("POST", "/api/htlc/lock") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 100);
                let asset = query_param(query, "asset")
                    .map(percent_decode)
                    .unwrap_or_else(|| "BTC-LN".to_owned());
                let ca = query_param(query, "counter")
                    .map(percent_decode)
                    .unwrap_or_else(|| "0.001".to_owned());
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_htlc_lock_and_offer(&to, amt, &asset, &ca)),
                )
            }
            ("POST", "/api/paychan/open") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let dep = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_open(&to, dep)),
                )
            }
            ("POST", "/api/paychan/tick") => {
                let cid = query_param(query, "cid")
                    .map(percent_decode)
                    .unwrap_or_default();
                let cum = parse_amount_or_chips(query, 50);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_tick(&cid, cum)),
                )
            }
            ("POST", "/api/paychan/close") => {
                let v = query_param(query, "voucher")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_close(&v)),
                )
            }
            ("POST", "/api/check/issue") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 1000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_issue(&to, amt)),
                )
            }
            ("POST", "/api/check/cash") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_cash_or_cancel(&u, amt, false)),
                )
            }
            ("POST", "/api/check/cancel") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_cash_or_cancel(&u, Amount::ZERO, true)),
                )
            }
            ("POST", "/api/limited-key/issue") => {
                let amt = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_session_issue(amt)),
                )
            }
            ("POST", "/api/cover-fee") => {
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cover_fee(body)),
                )
            }
            ("POST", "/api/token/issue") => {
                let t = query_param(query, "ticker")
                    .map(percent_decode)
                    .unwrap_or_else(|| "VIP".to_owned());
                let s = query_param(query, "supply")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1_000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_asset_mint(&t, s)),
                )
            }
            ("GET", "/.well-known/xcr-pay.json") => {
                let user = query_param(query, "user")
                    .map(percent_decode)
                    .unwrap_or_else(|| "merchant".to_owned());
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format_well_known_pay_json(
                        &user,
                        &gw.stealth_meta,
                        &gw.network_label,
                    )),
                )
            }
            ("GET", "/api/qr.svg") => {
                let data = query_param(query, "data")
                    .map(percent_decode)
                    .unwrap_or_else(|| gw.receive_code());
                match QrCode::encode_str(&data) {
                    Ok(qr) => (
                        "200 OK",
                        "image/svg+xml; charset=utf-8",
                        Cow::Owned(qr.to_svg(4)),
                    ),
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Owned(format!(r#"{{"error":"{}"}}"#, json_escape(&e.to_string()))),
                    ),
                }
            }
            ("GET", "/api/invoice-uri") => {
                let amount = parse_amount_or_chips(query, 100);
                let inv = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_default();
                if !inv.is_empty() && inv.len() <= 128 && amount.bits() > 0 {
                    if gw.issued_invoices.len() >= 8_192 {
                        gw.issued_invoices.clear();
                    }
                    gw.issued_invoices.insert(inv.clone(), amount.bits());
                }
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                // `cover=1`: the shop pays the customer's network fee. Covered payments go to
                // the shop's public address (in full, never a short prefix), and the link says
                // where the wallet sends the signed payment.
                let cover = query_param(query, "cover").is_some_and(|v| v == "1");
                // `pocket=1`: an exchange's deposit link, paid to its public pocket.
                let pocket = query_param(query, "pocket").is_some_and(|v| v == "1");
                let target = if cover || pocket {
                    Hash32(gw.pocket_addr.0).to_hex()
                } else {
                    gw.stealth_meta.to_uri()
                };
                let req = PaymentRequestUri::new(target)
                    .with_amount(amount)
                    .with_invoice(inv.clone())
                    .with_memo(memo);
                let uri = match request_host(&req_text) {
                    Some(host) if cover => xcr_sdk::checkout::with_fee_cover(
                        &req.to_uri(),
                        &format!("http://{host}/api/cover-fee"),
                    ),
                    _ => req.to_uri(),
                };
                // Receipts (crate::merchant): `receipt=1` asks wallets to post a receipt here,
                // `tr=1` asks for travel-rule details, `vasp=` names the exchange. A public
                // pocket has no private address of its own, so the link carries the key.
                let uri = crate::merchant::add_receipt_params(
                    uri,
                    query_param(query, "receipt").is_some_and(|v| v == "1"),
                    query_param(query, "tr").is_some_and(|v| v == "1"),
                    &query_param(query, "vasp")
                        .map(percent_decode)
                        .unwrap_or_default(),
                    request_host(&req_text).as_deref(),
                    if cover || pocket {
                        Some(gw.receive_code())
                    } else {
                        None
                    }
                    .as_deref(),
                );
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(
                        r#"{{"uri":"{}","invoice":"{}"}}"#,
                        json_escape(&uri),
                        json_escape(&inv)
                    )),
                )
            }
            ("GET", "/api/state") => ("200 OK", "application/json", Cow::Owned(gw.state_json())),
            ("GET", "/api/pay-button") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_else(|| Hash32(gw.pocket_addr.0).to_hex());
                let amount = query_param(query, "amount")
                    .map(percent_decode)
                    .unwrap_or_else(|| "5.00".to_owned());
                let label = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_else(|| "Payment".to_owned());
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(format_pay_button_json(&to, &amount, &label)),
                )
            }
            ("GET", "/api/history") => {
                ("200 OK", "application/json", Cow::Owned(gw.history_json()))
            }
            ("GET", "/api/contacts") => {
                ("200 OK", "application/json", Cow::Owned(gw.contacts_json()))
            }
            ("POST", "/api/contacts/add") => {
                let alias = query_param(query, "alias")
                    .map(percent_decode)
                    .unwrap_or_default();
                let uri = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_add_contact(&alias, &uri)),
                )
            }
            ("POST", "/api/wallet/lock") => {
                gw.unlocked_seed = None; // Zeroizes master seed in RAM via Drop!
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"locked":true}"#),
                )
            }
            ("POST", "/api/wallet/unlock") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let pw = query_param(query, "password")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "password"))
                    .unwrap_or_default();
                let (st, json) = gw.handle_unlock_or_encrypt(peer_addr.ip(), &pw);
                (st, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/light-verify") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_light_verify()),
            ),
            ("POST", "/api/backup") | ("POST", "/api/export-mnemonic") => {
                let raw_body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                let password = body_string_param(raw_body, "password").unwrap_or_default();
                let from_wallet_page = http_guard::has_session_token(&req_text, &gw.csrf_token);
                let (status, json) = gw.handle_backup(from_wallet_page, &password);
                (status, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/backup") => (
                "405 Method Not Allowed",
                "application/json",
                Cow::Borrowed(crate::BACKUP_NEEDS_POST),
            ),
            ("POST", "/api/recover") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let words = query_param(query, "words")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "words"))
                    .unwrap_or_default();
                let pw = body_string_param(raw_body, "password")
                    .or_else(|| query_param(query, "password").map(percent_decode));
                let (st, json) = gw.handle_recover(&words, pw.as_deref());
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/pay") => {
                let amount = parse_amount_or_chips(query, 100);
                let invoice = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_else(|| "POS-0001".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let regulated = query_param(query, "regulated") != Some("0");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_pay(amount, &invoice, &to, regulated)),
                )
            }
            ("POST", "/api/voucher/create") => {
                let amount = parse_amount_or_chips(query, 100);
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_voucher_create(amount, &memo)),
                )
            }
            ("POST", "/api/voucher/claim") => {
                let uri = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_voucher_claim(&uri)),
                )
            }
            ("POST", "/api/scan-stealth") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_scan_stealth()),
            ),
            ("POST", "/api/mine-epoch") | ("POST", "/api/faucet") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(
                    r#"{"info":"live P2P network mines continuous 60s epochs automatically"}"#,
                ),
            ),
            ("POST", "/api/vault/queue") => {
                let credits = query_param(query, "credits")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(50);
                let res = match Amount::from_credits(credits).and_then(|amt| {
                    gw.vault
                        .queue_withdrawal(Address::from_bytes([0xee; 32]), amt, 1_000)
                        .ok()
                }) {
                    Some(wid) => Cow::Owned(format!(r#"{{"queued":true,"id":{wid}}}"#)),
                    None => Cow::Borrowed(r#"{"queued":false}"#),
                };
                ("200 OK", "application/json", res)
            }
            ("POST", "/api/vault/cancel") => {
                let id = query_param(query, "id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                let res = match gw.vault.emergency_cancel(id) {
                    Ok(restored) => {
                        Cow::Owned(format!(r#"{{"cancelled":true,"restored":"{}"}}"#, restored))
                    }
                    Err(_) => Cow::Borrowed(r#"{"cancelled":false}"#),
                };
                ("200 OK", "application/json", res)
            }
            ("POST", "/mcp") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let streams = gw.stream_hub();
                let resp = crate::agent_pay::handle_mcp_jsonrpc_with_streams(
                    raw_body,
                    &mut gw.agent_pocket,
                    &mut gw.http402_gate,
                    streams.as_deref(),
                );
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(resp),
                )
            }
            ("GET", "/api/402/challenge") => {
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_else(|| "/api/v1/resource".to_owned());
                let price = parse_amount_or_chips(query, 10);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let ch = gw.http402_gate.issue_challenge(&resource, price, now);
                gw.issued_invoices
                    .insert(ch.challenge_id.clone(), ch.amount.bits());
                extra_hdrs = Cow::Owned(format!(
                    "{}WWW-Authenticate: {}\r\n",
                    http_guard::response_headers(kind),
                    ch.to_www_authenticate_header()
                ));
                (
                    "402 Payment Required",
                    "application/json; charset=utf-8",
                    Cow::Owned(ch.to_json_body()),
                )
            }
            ("GET", "/api/402/verify") => {
                let auth = http_guard::header(&req_text, "authorization")
                    .or_else(|| http_guard::header(&req_text, "x-xcr-payment"))
                    .unwrap_or("");
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_else(|| "/api/v1/resource".to_owned());
                let min_price = parse_amount_or_chips(query, 1);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match crate::agent_pay::Http402Credential::parse_header(auth) {
                    Some(cred) => {
                        let _ = gw.sweep_gateway_stealth_outputs(false);
                        let settled_bits = gw
                            .unlocked_seed
                            .as_ref()
                            .map(|s| {
                                EncryptedActivityLog::load(
                                    &gw.sidecar_path("history"),
                                    s.as_bytes(),
                                )
                                .entries()
                                .iter()
                                .filter(|e| {
                                    e.kind == "received"
                                        && memo_names_reference(&e.memo, &cred.challenge_id)
                                })
                                .map(|e| e.amount.bits())
                                .fold(0u64, u64::saturating_add)
                            })
                            .unwrap_or(0);
                        let gross_settled = if settled_bits > 0 {
                            settled_bits
                                .saturating_add(xcr_types::MIN_BASE_FEE_BITS.saturating_mul(100))
                        } else {
                            0
                        };
                        match gw.http402_gate.verify_and_redeem(
                            &cred,
                            &resource,
                            min_price,
                            gross_settled,
                            now,
                        ) {
                            Ok(()) => (
                                "200 OK",
                                "application/json",
                                Cow::Owned(format!(
                                    r#"{{"authorized":true,"challenge_id":"{}","settled_bits":{settled_bits}}}"#,
                                    json_escape(&cred.challenge_id)
                                )),
                            ),
                            Err(e) => (
                                "402 Payment Required",
                                "application/json",
                                Cow::Owned(format!(
                                    r#"{{"authorized":false,"error":"{}"}}"#,
                                    json_escape(e)
                                )),
                            ),
                        }
                    }
                    None => (
                        "402 Payment Required",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"authorized":false,"error":"missing or malformed Authorization: XCR-402 header"}"#,
                        ),
                    ),
                }
            }
            // Metered streams paid by channel vouchers (crate::agent_stream).
            //
            // The stream itself is the one answer that is not written whole: its socket goes to
            // a thread that passes the upstream on as vouchers pay for it, while this loop keeps
            // serving (the vouchers arrive here, at `/api/402/stream/voucher`).
            ("GET", "/api/402/stream") | ("POST", "/api/402/stream") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let refuse = |status: &'static str, why: &str| {
                    (
                        status,
                        "application/json",
                        Cow::Owned(format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why))),
                    )
                };
                match gw.stream_hub() {
                    None => refuse("404 Not Found", "this gateway sells no streams"),
                    Some(_) if !crate::http::is_http_1_1(&req_text) => refuse(
                        "505 HTTP Version Not Supported",
                        "a stream needs HTTP/1.1 (chunked transfer encoding)",
                    ),
                    Some(hub) => match hub.begin_streaming(&session) {
                        Err(why) => refuse("409 Conflict", why),
                        Ok(res) => {
                            let method = method.to_owned();
                            let content_type =
                                http_guard::header(&req_text, "content-type").map(str::to_owned);
                            let body = req_text
                                .split_once("\r\n\r\n")
                                .map_or("", |(_, b)| b)
                                .as_bytes()
                                .to_vec();
                            let headers = extra_hdrs.into_owned();
                            std::thread::spawn(move || {
                                crate::agent_stream::serve_stream(
                                    &hub,
                                    &session,
                                    &res,
                                    stream,
                                    &method,
                                    content_type.as_deref(),
                                    &body,
                                    &headers,
                                );
                            });
                            continue;
                        }
                    },
                }
            }
            ("GET", "/api/402/stream/challenge") => {
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_default();
                match gw.stream_challenge(&resource) {
                    Some(ch) => {
                        extra_hdrs = Cow::Owned(format!(
                            "{}WWW-Authenticate: {}\r\n",
                            http_guard::response_headers(kind),
                            ch.to_www_authenticate_header()
                        ));
                        (
                            "402 Payment Required",
                            "application/json; charset=utf-8",
                            Cow::Owned(ch.to_json_body()),
                        )
                    }
                    None => (
                        "404 Not Found",
                        "application/json",
                        Cow::Borrowed(r#"{"ok":false,"error":"no stream of that name"}"#),
                    ),
                }
            }
            ("POST", "/api/402/stream/open") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let (st, json) = gw.handle_stream_open(raw_body);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/402/stream/voucher") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_voucher(&session, raw_body);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/402/stream/close") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_close(&session);
                (st, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/402/stream/status") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_status(&session);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/shutdown") => {
                should_shutdown = true;
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"shutdown":true}"#),
                )
            }
            _ => (
                "404 Not Found",
                "application/json",
                Cow::Borrowed(r#"{"error":"not found"}"#),
            ),
        };

        write_http_response(
            &mut stream,
            status,
            content_type,
            &extra_hdrs,
            body.as_bytes(),
        );

        if should_shutdown {
            return Ok(());
        }
    }
}
