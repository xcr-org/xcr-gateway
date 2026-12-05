// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! **Embeddable `"Pay with Credits (∀)"` checkout button**, **signed checkout intents** and
//! **signed merchant webhooks**.
//!
//! The price of an order comes from the merchant's server, never from the page: the server signs
//! a *checkout intent* (invoice, price in bits, expiry) with the shop's secret
//! ([`sign_checkout_intent`]) and puts it on the button:
//! ```html
//! <script src="https://pay.shop.example/embed/xcr-checkout.js"></script>
//! <div class="xcr-pay-button" data-invoice="ORDER-1042" data-amount-bits="4950000"
//!      data-expires="1767225600" data-sig="<64 hex>" data-memo="Indie Game Key"></div>
//! ```
//! The gateway's public `GET /api/invoice-uri` accepts only verified intents
//! ([`CheckoutIntent::verify`]), never changes an invoice it already has, and
//! `GET /api/checkout-status` compares what was paid with the intent's price.
//!
//! When a payment settles, the gateway `POST`s a JSON event ([`payment_event_json`]: a unique
//! event id, the invoice, the price it expected and what has been received for it) to the shop's
//! `https://` webhook URL ([`check_webhook_url`]; `http://` only on this computer). Each delivery
//! is signed with standard HMAC-SHA256 (RFC 2104) over `"{timestamp}.{body}"` and sent as
//! `X-XCR-Signature: t=<unix seconds>,v1=<64 hex>` ([`webhook_signature`]). Deliveries go through
//! a queue kept on disk ([`outbox::WebhookOutbox`]) and are retried, with the same event id,
//! until the shop answers `2xx`.
//!
//! Merchants check each delivery with [`verify_webhook`] (or its few-line equivalent in any
//! language, see the README): the signature, a timestamp within the tolerance, and the event id,
//! which they handle once ([`ProcessedWebhooks`]). Together these stop a captured delivery from
//! being replayed: a late copy is stale, and a copy within the tolerance repeats an id already
//! handled.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_crypto::ct_eq_slice;
use xcr_types::{Amount, Hash32};

use crate::hmac::{hmac_sha256, hmac_sha256_parts};
use crate::json_escape;

pub mod outbox;

/// Zero-dependency embeddable JavaScript checkout widget served at `GET /embed/xcr-checkout.js`.
pub const EMBED_CHECKOUT_JS: &str = r##"(function(){
  const scriptEl = document.currentScript || document.querySelector('script[src*="xcr-checkout.js"]');
  const origin = scriptEl ? new URL(scriptEl.src, window.location.href).origin : window.location.origin;

  function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // The order's price comes from the shop's server, signed (a checkout intent), never from
  // the page: a buyer can edit the page, not the signature.
  function intentOf(el) {
    const d = el.dataset;
    if (!d.invoice || !/^[0-9]+$/.test(d.amountBits || '') || !/^[0-9]+$/.test(d.expires || '') || !/^[0-9a-fA-F]{64}$/.test(d.sig || '')) return null;
    return { invoice: d.invoice, bits: d.amountBits, expires: d.expires, sig: d.sig };
  }

  function intentQuery(it) {
    return `invoice=${encodeURIComponent(it.invoice)}&amount_bits=${it.bits}&expires=${it.expires}&sig=${it.sig}`;
  }

  function formatXcr(bits) {
    const b = BigInt(bits);
    const frac = String(b % 1000000n).padStart(6, '0').replace(/0+$/, '');
    return (b / 1000000n).toString() + (frac ? '.' + frac.padEnd(2, '0') : '.00');
  }

  function mountButton(el) {
    if (el.dataset.xcrMounted) return;
    el.dataset.xcrMounted = '1';
    const it = intentOf(el);
    const memo = el.dataset.memo || 'Order';
    const btn = document.createElement('button');
    btn.style.cssText = 'background:#76b82a;color:#0b1105;border:none;border-radius:9px;padding:10px 18px;font:700 14px system-ui,sans-serif;cursor:pointer;box-shadow:0 2px 10px rgba(118,184,42,0.35);';
    if (!it) {
      btn.textContent = '∀ Checkout unavailable';
      btn.disabled = true;
      console.error('xcr-pay-button needs a signed checkout intent from the shop\'s server: data-invoice, data-amount-bits, data-expires and data-sig.');
      el.appendChild(btn);
      return;
    }
    const amt = formatXcr(it.bits);
    btn.textContent = `∀ Pay ${amt} XCR`;
    btn.onclick = () => openModal(el, it, amt, memo);
    el.appendChild(btn);
  }

  async function openModal(hostEl, it, amt, memo) {
    const inv = it.invoice;
    const info = await fetch(`${origin}/api/invoice-uri?${intentQuery(it)}&memo=${encodeURIComponent(memo)}`).then(r => r.json()).catch(() => ({ error: 'The shop\'s checkout could not be reached.' }));
    if (!info.uri) {
      alert(String(info.error || 'This checkout could not be opened.'));
      return;
    }
    const safeUri = String(info.uri || '');
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.72);display:flex;align-items:center;justify-content:center;z-index:99999;';
    const box = document.createElement('div');
    box.style.cssText = 'background:#181d22;color:#eef2f6;border:1px solid #2a323b;border-radius:16px;padding:22px;width:320px;text-align:center;font-family:system-ui,sans-serif;';
    box.innerHTML = `
      <div style="font-weight:700;font-size:16px;margin-bottom:4px;">Pay with Credits (\u2200)</div>
      <div style="color:#94a3b8;font-size:12.5px;margin-bottom:12px;">\u2200 ${escapeHtml(amt)} XCR \u00b7 ${escapeHtml(memo)} (${escapeHtml(inv)})</div>
      <div style="background:#fff;border-radius:12px;padding:10px;width:190px;height:190px;margin:0 auto 12px;">
        <img src="${origin}/api/qr.svg?data=${encodeURIComponent(safeUri)}" style="width:100%;height:100%;display:block;" alt="XCR QR"/>
      </div>
      <div id="xcrModalState" style="font-size:12.5px;color:#c8a96e;margin-bottom:12px;">Scan QR or tap URI \u2014 settles in ~170 ms</div>
      <input id="xcrModalUriInput" readonly onclick="this.select()" style="width:100%;background:#0f1215;border:1px solid #2a323b;color:#eef2f6;padding:6px 8px;border-radius:6px;font:11px monospace;margin-bottom:10px;"/>
      <button id="xcrCloseBtn" style="background:transparent;color:#94a3b8;border:1px solid #2a323b;border-radius:7px;padding:6px 14px;cursor:pointer;">Cancel</button>
    `;
    box.querySelector('#xcrModalUriInput').value = safeUri;
    overlay.appendChild(box);
    document.body.appendChild(overlay);

    const timer = setInterval(async () => {
      const st = await fetch(`${origin}/api/checkout-status?inv=${encodeURIComponent(inv)}&${intentQuery(it)}`).then(r => r.json()).catch(() => ({ paid: false }));
      if (st.paid) {
        clearInterval(timer);
        const stateEl = box.querySelector('#xcrModalState');
        if (stateEl) {
          stateEl.innerHTML = `<strong style="color:#76b82a">\u2713 PAID &amp; SETTLED (${escapeHtml(st.amount)})</strong>`;
        }
        hostEl.dispatchEvent(new CustomEvent('xcr:paid', { detail: st, bubbles: true }));
        setTimeout(() => overlay.remove(), 1800);
      }
    }, 1400);

    box.querySelector('#xcrCloseBtn').onclick = () => { clearInterval(timer); overlay.remove(); };
  }

  function initAll() { document.querySelectorAll('.xcr-pay-button').forEach(mountButton); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAll);
  else initAll();
})();
"##;

/// The header a webhook's signature travels in.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-XCR-Signature";

/// How far a webhook's timestamp may be from the receiver's clock, by default: 5 minutes.
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `X-XCR-Signature` value for a webhook `body` sent at `timestamp` (unix seconds):
/// `t=<timestamp>,v1=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>`.
///
/// The body carries the event's unique `id` (always its first field), so the signature covers
/// the timestamp, the event id and the body together.
pub fn webhook_signature(secret: &str, timestamp: u64, body: &str) -> String {
    let t = timestamp.to_string();
    let mac = hmac_sha256_parts(secret.as_bytes(), &[t.as_bytes(), b".", body.as_bytes()]);
    format!("t={t},v1={}", hex(&mac))
}

/// Why [`verify_webhook`] refused a webhook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookSignatureError {
    /// The header is not `t=<digits>,v1=<64 hex>[,v1=…]` (other keys are ignored).
    Malformed,
    /// No `v1` signature matches the body under this secret.
    Mismatch,
    /// The signature is good but its timestamp is further from now than the tolerance: a replay.
    Stale,
    /// The signature is good but the body does not start with the event's `"id"`.
    NoEventId,
}

impl std::fmt::Display for WebhookSignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed X-XCR-Signature header",
            Self::Mismatch => "X-XCR-Signature does not match the body",
            Self::Stale => "X-XCR-Signature timestamp is outside the tolerance (replayed?)",
            Self::NoEventId => "the webhook body does not start with an event id",
        })
    }
}

impl std::error::Error for WebhookSignatureError {}

/// A webhook whose signature and timestamp checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWebhook {
    /// When this delivery was signed (unix seconds). A retry is signed again, so it has a
    /// later timestamp than the first delivery of the same event.
    pub timestamp: u64,
    /// The event's unique id (`evt_` and 32 hex digits). Every delivery of one event, retries
    /// included, carries the same id: handle each id once ([`ProcessedWebhooks`]).
    pub event_id: String,
}

/// The longest event id accepted.
const MAX_EVENT_ID_LEN: usize = 64;

/// The event id a webhook body starts with (`{"id":"<id>",…`), if it has one.
pub fn webhook_event_id(body: &str) -> Option<&str> {
    let rest = body.strip_prefix(r#"{"id":""#)?;
    let (id, _) = rest.split_once('"')?;
    (!id.is_empty()
        && id.len() <= MAX_EVENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(id)
}

/// Checks a webhook as a merchant's server must, and returns its timestamp and event id.
///
/// `header_value` is the `X-XCR-Signature` header, `body` the raw request body exactly as
/// received (before any JSON parsing), `now_unix` the receiver's clock and `tolerance_secs`
/// how old (or how far ahead) the timestamp may be ([`DEFAULT_WEBHOOK_TOLERANCE_SECS`]).
///
/// A good signature proves the gateway sent this body at that time. It does not prove the
/// event is new to you: a retry, or a delivery replayed within the tolerance, has a good
/// signature too. So handle each [`VerifiedWebhook::event_id`] once ([`ProcessedWebhooks`]).
///
/// Any `v1` entry may match, so a sender can sign with an old and a new secret while the
/// secret is changed. Keys other than `t` and `v1` are ignored, so a later signature scheme
/// can be sent beside `v1` while receivers move to it. The comparison is constant-time.
pub fn verify_webhook(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<VerifiedWebhook, WebhookSignatureError> {
    let mut timestamp = None;
    let mut candidates = Vec::new();
    for item in header_value.trim().split(',') {
        let (k, v) = item
            .trim()
            .split_once('=')
            .ok_or(WebhookSignatureError::Malformed)?;
        match k {
            "t" if timestamp.is_none()
                && !v.is_empty()
                && v.len() <= 20
                && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                timestamp = Some(
                    v.parse::<u64>()
                        .map_err(|_| WebhookSignatureError::Malformed)?,
                );
            }
            "t" => return Err(WebhookSignatureError::Malformed),
            "v1" => candidates.push(v),
            _ => {}
        }
    }
    let t = timestamp.ok_or(WebhookSignatureError::Malformed)?;
    if candidates.is_empty() {
        return Err(WebhookSignatureError::Malformed);
    }
    let expected = webhook_signature(secret, t, body);
    let expected = expected.split_once(",v1=").map_or("", |(_, v)| v);
    let mut matched = false;
    for c in candidates {
        matched |= ct_eq_slice(c.to_ascii_lowercase().as_bytes(), expected.as_bytes());
    }
    if !matched {
        return Err(WebhookSignatureError::Mismatch);
    }
    if now_unix.abs_diff(t) > tolerance_secs {
        return Err(WebhookSignatureError::Stale);
    }
    let event_id = webhook_event_id(body).ok_or(WebhookSignatureError::NoEventId)?;
    Ok(VerifiedWebhook {
        timestamp: t,
        event_id: event_id.to_owned(),
    })
}

/// [`verify_webhook`], returning only the signed timestamp.
pub fn verify_webhook_signature(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<u64, WebhookSignatureError> {
    verify_webhook(secret, body, header_value, now_unix, tolerance_secs).map(|v| v.timestamp)
}

/// How long [`ProcessedWebhooks`] remembers an event id by default: 5 days, longer than the
/// gateway keeps retrying one event ([`outbox::DELIVERY_WINDOW_SECS`]) plus the tolerance.
pub const DEFAULT_PROCESSED_KEEP_SECS: u64 = 5 * 86_400;

// A retry of an event is always recognised as long as its id is remembered.
const _: () = assert!(
    DEFAULT_PROCESSED_KEEP_SECS > outbox::DELIVERY_WINDOW_SECS + DEFAULT_WEBHOOK_TOLERANCE_SECS
);

/// The event ids a merchant's server has already handled, so a retry or a replayed delivery
/// of the same event is answered `200` and not acted on twice.
///
/// Record an id with [`Self::mark_processed`] only once the event's effect (the order marked
/// paid) is stored. If handling fails, answer an error and do not record it: the gateway sends
/// the same event, with the same id, again. Keep the ids where your orders are (for example a
/// unique column in your database) or [`Self::save`] them, so a restart forgets nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessedWebhooks {
    /// Event id -> when it was handled (unix seconds).
    seen: std::collections::BTreeMap<String, u64>,
    keep_secs: u64,
}

impl ProcessedWebhooks {
    /// An empty set that forgets an id `keep_secs` after it was handled.
    pub fn new(keep_secs: u64) -> Self {
        Self {
            seen: std::collections::BTreeMap::new(),
            keep_secs,
        }
    }

    /// Whether the event `id` was handled (and is not yet forgotten).
    pub fn already_processed(&self, id: &str) -> bool {
        self.seen.contains_key(id)
    }

    /// Records that the event `id` was handled at `now_unix`, and forgets ids older than the
    /// keep time. Returns `false` if it was already recorded.
    pub fn mark_processed(&mut self, id: &str, now_unix: u64) -> bool {
        let keep = self.keep_secs;
        self.seen
            .retain(|_, at| now_unix.saturating_sub(*at) <= keep);
        if self.seen.contains_key(id) {
            return false;
        }
        self.seen.insert(id.to_owned(), now_unix);
        true
    }

    /// How many ids are remembered.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no id is remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Reads ids saved by [`Self::save`]; a missing file is an empty set.
    pub fn load(path: &std::path::Path, keep_secs: u64) -> io::Result<Self> {
        let mut set = Self::new(keep_secs);
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(set),
            Err(e) => return Err(e),
        };
        for line in text.lines() {
            let mut parts = line.split(' ');
            let (Some(id), Some(at), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a processed-webhooks file",
                ));
            };
            let at = at
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad time"))?;
            set.seen.insert(id.to_owned(), at);
        }
        Ok(set)
    }

    /// Saves the ids (one `id unix-seconds` line each) through a temporary file, flushed to
    /// disk before it replaces `path`. Event ids are not secret.
    pub fn save(&self, path: &std::path::Path) -> io::Result<()> {
        let text: String = self
            .seen
            .iter()
            .map(|(id, at)| format!("{id} {at}\n"))
            .collect();
        outbox::write_durably(path, text.as_bytes())
    }
}

/// The secret earlier builds signed webhooks with when none was given. It is published in the
/// source, so anyone could forge a "payment received" notification signed with it: it is refused.
pub const RETIRED_DEFAULT_WEBHOOK_SECRET: &str = "whsec_xcr_default";

/// The shortest webhook secret accepted.
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;

/// A new random webhook secret: `whsec_` and 64 hex digits (256 bits from the OS).
pub fn generate_webhook_secret() -> String {
    format!(
        "whsec_{}",
        xcr_types::Hash32(xcr_crypto::os_random_32()).to_hex()
    )
}

/// Checks a webhook secret is fit to sign notifications and checkout intents: not the retired
/// public default, and at least [`MIN_WEBHOOK_SECRET_LEN`] characters.
pub fn check_webhook_secret(secret: &str) -> Result<(), String> {
    if secret == RETIRED_DEFAULT_WEBHOOK_SECRET {
        return Err(format!(
            "the webhook secret `{RETIRED_DEFAULT_WEBHOOK_SECRET}` is public, so anyone could forge a notification with it; choose your own"
        ));
    }
    if secret.chars().count() < MIN_WEBHOOK_SECRET_LEN {
        return Err(format!(
            "the webhook secret must be at least {MIN_WEBHOOK_SECRET_LEN} characters"
        ));
    }
    Ok(())
}

/// Where a webhook goes, read from its URL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WebhookTarget<'a> {
    https: bool,
    /// `host[:port]` exactly as in the URL (the HTTP `Host` header).
    authority: &'a str,
    /// The host, without the brackets of an IPv6 address.
    host: &'a str,
    port: u16,
    /// The path and query, starting with `/`.
    path: String,
}

impl WebhookTarget<'_> {
    /// Whether the host is this computer: `localhost`, or a loopback address
    /// (`127.0.0.0/8`, `::1`).
    fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// The one address an `https://` webhook is delivered to, looked up here, once per
    /// delivery, and handed to `curl` (`--resolve`) so that `curl` does not look the name up
    /// again. Otherwise the name's DNS could answer this check with a public address and
    /// `curl` a moment later with `127.0.0.1` or a cloud metadata address ("DNS rebinding").
    ///
    /// - A host written as an IP address is the one the operator chose: any address that can
    ///   be connected to, except link-local ones (`169.254.0.0/16`, where cloud metadata
    ///   services answer, and `fe80::/10`).
    /// - `localhost` is this computer only.
    /// - Any other name must resolve to a public address ([`is_public_address`]); private,
    ///   loopback and other special addresses it resolves to are never used. A shop server on
    ///   a private network is named by its IP address in the URL.
    ///
    /// An IPv4 address is preferred, as older `curl` builds read only that form in `--resolve`.
    fn pinned_address(&self) -> io::Result<IpAddr> {
        let refuse = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return if is_link_local(ip) || ip.is_unspecified() || ip.is_multicast() {
                Err(refuse(format!(
                    "the webhook address {ip} is not one a webhook may be sent to"
                )))
            } else {
                Ok(ip)
            };
        }
        let found = (self.host, self.port).to_socket_addrs()?.map(|a| a.ip());
        choose_webhook_address(found, self.is_loopback()).ok_or_else(|| {
            refuse(format!(
                "the webhook host {} resolves to no public address; to deliver to a private network, write the server's IP address in the URL",
                self.host
            ))
        })
    }
}

/// Of the addresses a webhook's host name resolved to, the one to deliver to: for `localhost`
/// a loopback one, for any other name a public one ([`is_public_address`]), an IPv4 address
/// first. `None` if there is none.
fn choose_webhook_address(
    found: impl IntoIterator<Item = IpAddr>,
    localhost: bool,
) -> Option<IpAddr> {
    let allowed: Vec<IpAddr> = found
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| {
            if localhost {
                ip.is_loopback()
            } else {
                is_public_address(*ip)
            }
        })
        .collect();
    allowed
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| allowed.first())
        .copied()
}

/// `169.254.0.0/16` or `fe80::/10`.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Whether `ip` is a public unicast address: not loopback, private, shared (carrier NAT),
/// link-local, unique-local, documentation, benchmarking, reserved, multicast or unspecified,
/// and not one of those written as an IPv4-mapped IPv6 address.
pub(crate) fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0064 && s[1] == 0xff9b)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] & 0xe000) != 0x2000)
        }
    }
}

/// Reads a webhook URL: `https://` (or `http://`), a host and an optional port, and an
/// optional path. No spaces, control characters, user names or fragments.
fn parse_webhook_url(url: &str) -> Result<WebhookTarget<'_>, String> {
    if url.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(String::from(
            "the webhook URL must not contain spaces, control characters or non-ASCII characters (percent-encode them)",
        ));
    }
    // Characters `curl` could read as a pattern (`{a,b}`, `[1-9]`) or that have no place in a
    // URL. Square brackets are allowed only around an IPv6 address, checked below.
    if url.contains(['{', '}', '\\', '"', '<', '>', '^', '`', '|']) {
        return Err(String::from(
            "the webhook URL must not contain any of { } \\ \" < > ^ ` | (percent-encode them)",
        ));
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(String::from("the webhook URL must start with https://"));
    };
    if rest.contains('#') {
        return Err(String::from("the webhook URL must not have a #fragment"));
    }
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    if authority.contains('@') {
        return Err(String::from(
            "the webhook URL must not contain a user name or password",
        ));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| String::from("the webhook URL has an unclosed [IPv6 address]"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(String::from("the webhook URL has a bad [IPv6 address]"));
        }
        match after {
            "" => (host, None),
            p => (
                host,
                Some(p.strip_prefix(':').ok_or_else(|| {
                    String::from("the webhook URL has text after its [IPv6 address]")
                })?),
            ),
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(String::from("the webhook URL has no host"));
    }
    if host.contains(['[', ']']) || path.contains(['[', ']']) {
        return Err(String::from(
            "the webhook URL may use [ ] only around an IPv6 address (percent-encode them elsewhere)",
        ));
    }
    let port = match port {
        None => {
            if https {
                443
            } else {
                80
            }
        }
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| String::from("the webhook URL has a bad port"))?,
    };
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Ok(WebhookTarget {
        https,
        authority,
        host,
        port,
        path,
    })
}

/// Checks a webhook URL can be delivered to.
///
/// It must be `https://`: a webhook says which orders were paid, and over plain HTTP anyone
/// on the way could read it, hold it back or change it. `http://` is accepted only for this
/// computer (`localhost`, `127.0.0.1` or `[::1]`), where the notification never crosses a
/// network, for example a shop server on the same machine or a test. `https://` is sent by the
/// system's `curl` (TLS 1.2 or later, certificates checked), so it must be installed.
pub fn check_webhook_url(url: &str) -> Result<(), String> {
    let target = parse_webhook_url(url.trim())?;
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        if is_link_local(ip) || ip.is_unspecified() || ip.is_multicast() {
            return Err(format!(
                "the webhook address {ip} is not one a webhook may be sent to (link-local addresses such as 169.254.169.254 belong to cloud metadata services)"
            ));
        }
    }
    if !target.https {
        if target.is_loopback() {
            return Ok(());
        }
        return Err(String::from(
            "the webhook URL must start with https://; http:// is accepted only for this computer (localhost, 127.0.0.1 or [::1]), where the notification never crosses a network",
        ));
    }
    match Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) if st.success() => Ok(()),
        _ => Err(String::from(
            "https:// webhooks are sent with curl, which was not found; install curl",
        )),
    }
}

/// What a `payment.settled` webhook says about one payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentEvent {
    /// The order the payment names, if its memo names one.
    pub invoice: Option<String>,
    /// The price of that order from its checkout intent, if the gateway holds the intent.
    pub expected_bits: Option<u64>,
    /// Everything received for the order so far, this payment included (and the network's
    /// claim fees, which the payer paid), in bits.
    pub received_bits: u64,
    /// This payment, as it reached the shop's wallet.
    pub amount: Amount,
    /// Where it came from: a one-time address, a payer, or a channel.
    pub from: String,
    pub memo: String,
}

/// A new event id: `evt_` and 32 hex digits (128 bits from the OS).
pub fn new_event_id() -> String {
    format!("evt_{}", &Hash32(xcr_crypto::os_random_32()).to_hex()[..32])
}

/// The JSON body of a `payment.settled` webhook for `event`, which happened at `timestamp`,
/// with its unique `id` as the first field. Every delivery of the event sends this same body.
///
/// `paid` is `true` once `received_bits` reaches `expected_bits`, and `null` when the gateway
/// has no intent for the invoice (then the merchant must compare the amount itself).
pub fn payment_event_json(event: &PaymentEvent, timestamp: u64, id: &str) -> String {
    let opt_str = |v: &Option<String>| {
        v.as_deref().map_or_else(
            || String::from("null"),
            |s| format!("\"{}\"", json_escape(s)),
        )
    };
    let expected = event
        .expected_bits
        .map_or_else(|| String::from("null"), |b| b.to_string());
    let paid = event.expected_bits.map_or_else(
        || String::from("null"),
        |b| (event.received_bits >= b).to_string(),
    );
    format!(
        r#"{{"id":"{}","event":"payment.settled","timestamp":{timestamp},"invoice":{},"expected_bits":{expected},"received_bits":{},"paid":{paid},"amount":"{}","bits":{},"one_time_address":"{}","memo":"{}"}}"#,
        json_escape(id),
        opt_str(&event.invoice),
        event.received_bits,
        event.amount.format_symbolic(),
        event.amount.bits(),
        json_escape(&event.from),
        json_escape(&event.memo),
    )
}

/// Why one delivery attempt did not succeed.
#[derive(Debug)]
pub enum DeliveryError {
    /// The receiver could not be reached or did not answer in time.
    Transport(io::Error),
    /// The receiver answered with this status, which is not `2xx`.
    Status(u16),
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::Status(c) => write!(f, "the receiver answered HTTP {c}"),
        }
    }
}

/// Makes one delivery attempt of a webhook `body`: signs it now ([`webhook_signature`]) and
/// `POST`s it to `webhook_url`. A retry of the same event sends the same body (and so the
/// same event id) with a new signature. The gateway's own deliveries go through
/// [`outbox::WebhookOutbox`], which retries until the receiver answers `2xx`.
pub fn send_signed_webhook(
    webhook_url: &str,
    secret: &str,
    body: &str,
) -> Result<u16, DeliveryError> {
    let sig = webhook_signature(secret, now_unix(), body);
    match deliver(webhook_url, &sig, body) {
        Ok(code) if (200..300).contains(&code) => Ok(code),
        Ok(code) => Err(DeliveryError::Status(code)),
        Err(e) => Err(DeliveryError::Transport(e)),
    }
}

/// Posts a signed body to `webhook_url`.
fn deliver(webhook_url: &str, sig: &str, body: &str) -> io::Result<u16> {
    let url = webhook_url.trim();
    check_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let target =
        parse_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if target.https {
        return deliver_https(url, &target, sig, body);
    }
    // Plain HTTP goes to this computer only, whatever `localhost` resolves to.
    let sock_addr: SocketAddr = (target.host, target.port)
        .to_socket_addrs()?
        .find(|a| a.ip().is_loopback())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "an http:// webhook must resolve to a loopback address",
            )
        })?;

    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{WEBHOOK_SIGNATURE_HEADER}: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        target.path,
        target.authority,
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut resp_buf = [0u8; 256];
    let n = stream.read(&mut resp_buf).unwrap_or(0);
    let first = String::from_utf8_lossy(&resp_buf[..n]);
    first
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP status in reply"))
}

/// A value for a `curl` config file: quoted, with `\` and `"` escaped.
fn curl_config_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Whether `curl` would send this request through a proxy named in its environment. The proxy
/// then looks the name up, so the address cannot be pinned (see [`deliver_https`]).
fn curl_proxy_configured() -> bool {
    ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()))
}

/// The `curl` config for one HTTPS delivery: the URL, where to connect (`resolve`), the headers
/// and the body. It goes to `curl` on standard input, never on its command line, where other
/// users of the computer could read it; so nothing in it can become a command-line option.
fn curl_https_config(
    url: &str,
    target: &WebhookTarget<'_>,
    pinned: Option<IpAddr>,
    sig: &str,
    body: &str,
) -> String {
    let resolve = pinned.map_or_else(String::new, |ip| {
        let addr = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        format!(
            "resolve = {}\n",
            curl_config_string(&format!("{}:{}:{addr}", target.host, target.port))
        )
    });
    format!(
        "url = {}\n{resolve}request = \"POST\"\nheader = \"Content-Type: application/json\"\nheader = {}\ndata-binary = {}\n",
        curl_config_string(url),
        curl_config_string(&format!("{WEBHOOK_SIGNATURE_HEADER}: {sig}")),
        curl_config_string(body),
    )
}

/// The `curl` command line for an HTTPS delivery. `-q` comes first so no `.curlrc` is read;
/// `--globoff` keeps `{}` and `[]` literal; only `https` is spoken, redirects are never
/// followed, and everything else comes from the config on standard input.
fn curl_https_args() -> [&'static str; 22] {
    [
        "-q",
        "--config",
        "-",
        "--globoff",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "0",
        "--tlsv1.2",
        "--silent",
        "--connect-timeout",
        "5",
        "--max-time",
        "10",
        "--max-filesize",
        "65536",
        "--output",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
        "--write-out",
        "%{http_code} %{remote_ip}",
    ]
}

/// Posts over HTTPS with the system's `curl` (TLS 1.2 or later, certificates checked, no
/// redirects followed), to the address [`WebhookTarget::pinned_address`] chose: `curl` is told
/// it (`--resolve`) and the address it connected to is checked afterwards.
///
/// When a proxy is set for `curl` in the environment (`HTTPS_PROXY`, `ALL_PROXY`), the
/// operator has chosen to send traffic through it: the proxy looks the name up, so it is the
/// proxy's job to refuse private addresses.
fn deliver_https(url: &str, target: &WebhookTarget<'_>, sig: &str, body: &str) -> io::Result<u16> {
    let pinned = if curl_proxy_configured() {
        None
    } else {
        Some(target.pinned_address()?)
    };
    let config = curl_https_config(url, target, pinned, sig, body);
    let mut child = Command::new("curl")
        .args(curl_https_args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("https:// webhooks need curl: {e}"),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let written = String::from_utf8_lossy(&out.stdout);
    let (code, remote) = written
        .trim()
        .split_once(' ')
        .unwrap_or((written.trim(), ""));
    let code = code
        .parse::<u16>()
        .ok()
        .filter(|c| *c != 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "webhook delivery failed")
        })?;
    if let Some(ip) = pinned
        && remote
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map(|r| r.to_canonical())
            .ok()
            != Some(ip)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("curl connected to {remote}, not the checked address {ip}"),
        ));
    }
    Ok(code)
}

/// The longest a checkout intent may be valid for: 30 days.
pub const MAX_CHECKOUT_INTENT_SECS: u64 = 30 * 86_400;

/// What the shop's secret signs for a checkout intent. The two numbers come first, so the
/// invoice, which may contain anything, cannot shift a field boundary.
fn checkout_intent_message(invoice: &str, amount_bits: u64, expires_unix: u64) -> String {
    format!("xcr-checkout-intent.v1.{amount_bits}.{expires_unix}.{invoice}")
}

/// Signs a checkout intent: the merchant's server says order `invoice` costs `amount_bits`
/// (1 XCR = 1,000,000 bits) and can be paid until `expires_unix`. Returns the 64-hex `sig`:
/// `HMAC-SHA256(secret, "xcr-checkout-intent.v1.{amount_bits}.{expires_unix}.{invoice}")`.
pub fn sign_checkout_intent(
    secret: &str,
    invoice: &str,
    amount_bits: u64,
    expires_unix: u64,
) -> String {
    hex(&hmac_sha256(
        secret.as_bytes(),
        checkout_intent_message(invoice, amount_bits, expires_unix).as_bytes(),
    ))
}

/// A merchant-signed checkout intent, as the pay button passes it to `GET /api/invoice-uri`
/// and `GET /api/checkout-status`: `invoice`, `amount_bits`, `expires` and `sig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutIntent {
    pub invoice: String,
    pub amount_bits: u64,
    pub expires_unix: u64,
    pub sig: String,
}

impl CheckoutIntent {
    /// A new intent signed with `secret` ([`sign_checkout_intent`]).
    pub fn sign(secret: &str, invoice: &str, amount_bits: u64, expires_unix: u64) -> Self {
        Self {
            invoice: invoice.to_owned(),
            amount_bits,
            expires_unix,
            sig: sign_checkout_intent(secret, invoice, amount_bits, expires_unix),
        }
    }

    /// The intent in a query string, if it has one (`sig` present). Fields that are there but
    /// do not parse give an intent that fails [`Self::verify`].
    pub fn from_query(query: &str) -> Option<Self> {
        let get = |k: &str| crate::query_param(query, k).map(crate::percent_decode);
        let sig = get("sig")?;
        Some(Self {
            invoice: get("invoice").unwrap_or_default(),
            amount_bits: get("amount_bits").and_then(|v| v.parse().ok()).unwrap_or(0),
            expires_unix: get("expires").and_then(|v| v.parse().ok()).unwrap_or(0),
            sig,
        })
    }

    /// The intent as query parameters.
    pub fn to_query(&self) -> String {
        format!(
            "invoice={}&amount_bits={}&expires={}&sig={}",
            xcr_sdk::url_encode(&self.invoice),
            self.amount_bits,
            self.expires_unix,
            self.sig
        )
    }

    /// Checks the intent was signed with `secret` and is still open at `now_unix`.
    pub fn verify(&self, secret: &str, now_unix: u64) -> Result<(), &'static str> {
        if secret.is_empty() {
            return Err(
                "this shop has no checkout secret (--webhook-secret-file or XCR_WEBHOOK_SECRET), so it cannot take checkout intents",
            );
        }
        if self.invoice.len() < 4
            || self.invoice.len() > 128
            || self.invoice.chars().any(char::is_control)
        {
            return Err("an invoice is 4 to 128 printable characters");
        }
        if self.amount_bits == 0 {
            return Err("a checkout intent needs a price");
        }
        let want = sign_checkout_intent(secret, &self.invoice, self.amount_bits, self.expires_unix);
        if !ct_eq_slice(self.sig.to_ascii_lowercase().as_bytes(), want.as_bytes()) {
            return Err("the checkout intent's signature does not match");
        }
        if self.expires_unix <= now_unix {
            return Err("the checkout intent has expired");
        }
        if self.expires_unix - now_unix > MAX_CHECKOUT_INTENT_SECS {
            return Err("a checkout intent may be valid for 30 days at most");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn public_or_short_webhook_secrets_are_refused() {
        assert!(check_webhook_secret(RETIRED_DEFAULT_WEBHOOK_SECRET).is_err());
        assert!(check_webhook_secret("").is_err());
        assert!(check_webhook_secret("short-secret").is_err());
        assert!(check_webhook_secret("a long random secret").is_ok());

        let a = generate_webhook_secret();
        let b = generate_webhook_secret();
        assert_ne!(a, b);
        assert_eq!(a.len(), "whsec_".len() + 64);
        assert!(check_webhook_secret(&a).is_ok());
    }

    fn event() -> PaymentEvent {
        PaymentEvent {
            invoice: Some(String::from("WEB-102938")),
            expected_bits: Some(4_950_000),
            received_bits: 4_950_000,
            amount: Amount::from_chips(495).unwrap(),
            from: String::from("address:deadbeef1234"),
            memo: String::from("WEB-102938: Indie Game Key"),
        }
    }

    #[test]
    fn signed_merchant_webhook_delivers_and_verifies_hmac_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "whsec_sovereign_test_key";

        let receiver = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            raw
        });

        let url = format!("http://{addr}/hooks/xcr");
        let id = new_event_id();
        let sent = payment_event_json(&event(), now_unix(), &id);
        let code = send_signed_webhook(&url, secret, &sent).unwrap();
        assert_eq!(code, 200);

        let captured = receiver.join().unwrap();
        let (head, body) = captured.split_once("\r\n\r\n").unwrap();
        let sig_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("x-xcr-signature:"))
            .unwrap();
        let sig_val = sig_line.split_once(':').unwrap().1.trim();
        assert!(sig_val.starts_with("t="), "{sig_val}");
        let now = now_unix();
        let verified =
            verify_webhook(secret, body, sig_val, now, DEFAULT_WEBHOOK_TOLERANCE_SECS).unwrap();
        assert!(now.abs_diff(verified.timestamp) <= 2);
        assert_eq!(verified.event_id, id);
        assert_eq!(body, sent);
        assert_eq!(
            verify_webhook_signature("wrong_secret_value", body, sig_val, now, 300),
            Err(WebhookSignatureError::Mismatch)
        );
        // The merchant learns the order, its price and what came in for it.
        for want in [
            r#""event":"payment.settled""#,
            r#""invoice":"WEB-102938""#,
            r#""expected_bits":4950000"#,
            r#""received_bits":4950000"#,
            r#""paid":true"#,
            r#""id":"evt_"#,
            "Indie Game Key",
        ] {
            assert!(body.contains(want), "{want} not in {body}");
        }
    }

    /// The signature is plain HMAC-SHA256 over `"{t}.{body}"`, as a merchant's standard library
    /// computes it.
    #[test]
    fn webhook_signature_is_standard_hmac_over_timestamp_and_body() {
        let body = r#"{"event":"payment.settled"}"#;
        let sig = webhook_signature("whsec_merchant_secret", 1_765_000_000, body);
        let mac = crate::hmac::hmac_sha256(
            b"whsec_merchant_secret",
            format!("1765000000.{body}").as_bytes(),
        );
        assert_eq!(sig, format!("t=1765000000,v1={}", hex(&mac)));

        // The example on the developer site (xcr-web `dev/accept-payments`, secret
        // `whsec_test`), computed there with Python's `hmac`.
        let body = r#"{"id":"evt_5f1c0a9e2b7d4c38a6e1f0b9d2c4e7a1","event":"payment.settled","timestamp":1798761600,"invoice":"ORDER-1001","expected_bits":4950000,"received_bits":4950000,"paid":true,"amount":"∀ 4.950000 XCR","bits":4950000,"one_time_address":"address:abc","memo":"ORDER-1001: Flat white"}"#;
        let header =
            "t=1798761600,v1=0f78a48ecfe2aa6d75444ae27693491c97139d54bb5353953957e67e26915ea4";
        assert_eq!(webhook_signature("whsec_test", 1_798_761_600, body), header);
        let v = verify_webhook("whsec_test", body, header, 1_798_761_600, 300).unwrap();
        assert_eq!(v.event_id, "evt_5f1c0a9e2b7d4c38a6e1f0b9d2c4e7a1");
    }

    #[test]
    fn stale_tampered_or_malformed_webhooks_are_refused() {
        let secret = "whsec_merchant_secret";
        let body = payment_event_json(&event(), 1_765_000_000, "evt_1");
        let sig = webhook_signature(secret, 1_765_000_000, &body);
        let check = |b: &str, h: &str, now: u64| verify_webhook_signature(secret, b, h, now, 300);

        assert_eq!(check(&body, &sig, 1_765_000_000), Ok(1_765_000_000));
        assert_eq!(check(&body, &sig, 1_765_000_300), Ok(1_765_000_000));
        assert_eq!(check(&body, &sig, 1_764_999_700), Ok(1_765_000_000));
        // A captured delivery replayed later, or a clock far off, is stale.
        assert_eq!(
            check(&body, &sig, 1_765_000_301),
            Err(WebhookSignatureError::Stale)
        );
        assert_eq!(
            check(&body, &sig, 1_764_999_699),
            Err(WebhookSignatureError::Stale)
        );
        // Moving the timestamp forward to dodge that breaks the signature.
        let moved = sig.replace("t=1765000000", "t=1765000900");
        assert_eq!(
            check(&body, &moved, 1_765_000_900),
            Err(WebhookSignatureError::Mismatch)
        );
        // An edited body, or a body extended after the signed one, does not verify.
        let edited = body.replace("4950000", "4950001");
        assert_eq!(
            check(&edited, &sig, 1_765_000_000),
            Err(WebhookSignatureError::Mismatch)
        );
        let extended = format!("{body},\"paid\":true");
        assert_eq!(
            check(&extended, &sig, 1_765_000_000),
            Err(WebhookSignatureError::Mismatch)
        );
        // Several signatures (a secret being changed): any one may match.
        let v1 = sig.split_once(",v1=").unwrap().1;
        let rotated = format!("t=1765000000,v1={},v1={v1}", "0".repeat(64));
        assert_eq!(check(&body, &rotated, 1_765_000_000), Ok(1_765_000_000));
        for bad in [
            "",
            "sha256=abcd",
            "v1=abcd",
            "t=1765000000",
            "t=,v1=00",
            "t=-5,v1=00",
            "t=1,t=2,v1=00",
        ] {
            assert_eq!(
                check(&body, bad, 1_765_000_000),
                Err(WebhookSignatureError::Malformed),
                "{bad}"
            );
        }
    }

    /// The verifier hands back the event id, which is inside the signed body, so a receiver can
    /// handle each event once: a retry (new timestamp, same id) and a replay within the
    /// tolerance (same everything) both repeat an id already handled.
    #[test]
    fn verified_webhooks_name_their_event_and_each_event_is_handled_once() {
        let secret = "whsec_merchant_secret";
        let body = payment_event_json(
            &event(),
            1_765_000_000,
            "evt_0123456789abcdef0123456789abcdef",
        );
        let first = webhook_signature(secret, 1_765_000_000, &body);
        let retry = webhook_signature(secret, 1_765_000_030, &body);
        let a = verify_webhook(secret, &body, &first, 1_765_000_001, 300).unwrap();
        let b = verify_webhook(secret, &body, &retry, 1_765_000_031, 300).unwrap();
        assert_eq!(a.event_id, "evt_0123456789abcdef0123456789abcdef");
        assert_eq!(a.event_id, b.event_id);
        assert_ne!(a.timestamp, b.timestamp);

        let mut done = ProcessedWebhooks::new(DEFAULT_PROCESSED_KEEP_SECS);
        assert!(!done.already_processed(&a.event_id));
        assert!(done.mark_processed(&a.event_id, 1_765_000_001));
        // The retry, and a captured copy replayed within the tolerance, are recognised.
        assert!(done.already_processed(&b.event_id));
        let replayed = verify_webhook(secret, &body, &first, 1_765_000_200, 300).unwrap();
        assert!(done.already_processed(&replayed.event_id));
        assert!(!done.mark_processed(&replayed.event_id, 1_765_000_200));
        // A replay after the tolerance is refused before the id matters.
        assert_eq!(
            verify_webhook(secret, &body, &first, 1_765_000_301, 300),
            Err(WebhookSignatureError::Stale)
        );
        // Ids are remembered for longer than the gateway retries one event, then forgotten.
        let later = 1_765_000_001 + DEFAULT_PROCESSED_KEEP_SECS + 1;
        assert!(done.mark_processed("evt_other", later));
        assert!(!done.already_processed(&a.event_id));
        assert_eq!(done.len(), 1);

        // They survive a restart of the receiver.
        let path = std::env::temp_dir().join(format!(
            "xcr-processed-{}-{}",
            std::process::id(),
            new_event_id()
        ));
        done.save(&path).unwrap();
        let back = ProcessedWebhooks::load(&path, DEFAULT_PROCESSED_KEEP_SECS).unwrap();
        assert_eq!(back, done);
        let _ = std::fs::remove_file(&path);
        assert!(ProcessedWebhooks::load(&path, 1).unwrap().is_empty());

        // A body without a leading id is not a gateway event.
        let no_id = r#"{"event":"payment.settled"}"#;
        let sig = webhook_signature(secret, 1_765_000_000, no_id);
        assert_eq!(
            verify_webhook(secret, no_id, &sig, 1_765_000_000, 300),
            Err(WebhookSignatureError::NoEventId)
        );
        for bad in [
            r#"{"id":""}"#,
            r#"{"id":"a b"}"#,
            r#"{"id":"x"#,
            r#" {"id":"x"}"#,
        ] {
            assert_eq!(webhook_event_id(bad), None, "{bad}");
        }
        // A memo cannot pose as the id: it is escaped, and the id comes first.
        let mut tricky = event();
        tricky.memo = String::from(r#"","id":"evt_forged"#);
        let body = payment_event_json(&tricky, 1, "evt_real");
        assert_eq!(webhook_event_id(&body), Some("evt_real"));
        // Unknown keys (a later scheme sent beside v1) are ignored.
        let with_v2 = format!("{},v2=abc", webhook_signature(secret, 1_765_000_000, &body));
        assert!(verify_webhook(secret, &body, &with_v2, 1_765_000_000, 300).is_ok());
    }

    #[test]
    fn checkout_intents_verify_only_as_signed_and_while_open() {
        let secret = "whsec_merchant_secret";
        let now = 1_765_000_000;
        let intent = CheckoutIntent::sign(secret, "ORDER-1042", 4_950_000, now + 900);
        assert_eq!(intent.verify(secret, now), Ok(()));
        // It travels as query parameters and comes back the same.
        let back = CheckoutIntent::from_query(&format!("memo=x&{}", intent.to_query())).unwrap();
        assert_eq!(back, intent);
        assert_eq!(
            intent.sig,
            hex(&crate::hmac::hmac_sha256(
                secret.as_bytes(),
                format!("xcr-checkout-intent.v1.4950000.{}.ORDER-1042", now + 900).as_bytes()
            ))
        );

        // A buyer who edits the price, the order or the expiry breaks the signature.
        let tamper = |f: &dyn Fn(&mut CheckoutIntent)| {
            let mut t = intent.clone();
            f(&mut t);
            t.verify(secret, now)
        };
        assert!(tamper(&|t| t.amount_bits = 1).is_err());
        assert!(tamper(&|t| t.invoice = String::from("ORDER-1043")).is_err());
        assert!(tamper(&|t| t.expires_unix += 1).is_err());
        assert!(tamper(&|t| t.sig = "0".repeat(64)).is_err());
        assert!(intent.verify("another_shop_secret", now).is_err());
        assert!(intent.verify("", now).is_err());
        // Expired, or open for too long.
        assert!(intent.verify(secret, now + 900).is_err());
        let forever = CheckoutIntent::sign(secret, "ORDER-1042", 4_950_000, now + 31 * 86_400);
        assert!(forever.verify(secret, now).is_err());
        // Nothing to sign, or an order name a checkout cannot poll for.
        assert!(
            CheckoutIntent::sign(secret, "ORDER-1", 0, now + 60)
                .verify(secret, now)
                .is_err()
        );
        assert!(
            CheckoutIntent::sign(secret, "AB", 5, now + 60)
                .verify(secret, now)
                .is_err()
        );
        assert!(CheckoutIntent::from_query("invoice=ORDER-1&amount_bits=5").is_none());
    }

    /// Webhooks cross the network only over HTTPS; plain HTTP is accepted only for this
    /// computer, and is refused at delivery time too if the name does not resolve to it.
    #[test]
    fn webhook_urls_must_be_https_except_on_this_computer() {
        for ok in [
            "http://127.0.0.1:9000/hook",
            "http://127.8.9.10/hook",
            "http://localhost:3000/xcr?shop=1",
            "http://LOCALHOST/",
            "http://[::1]:8080/hook",
        ] {
            assert!(check_webhook_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com/hook",
            "http://192.168.1.20:8080/hook",
            "http://10.0.0.5/hook",
            "http://[2001:db8::1]/hook",
            "http://localhost.example.com/hook",
            "http://127.0.0.1.example.com/hook",
            "http://localhost@example.com/hook",
            "http://user:pw@127.0.0.1/hook",
            "ftp://example.com/hook",
            "HTTP://127.0.0.1/hook",
            "http://exa mple.com/hook",
            "https://example.com/\nhook",
            "https://example.com/hook#frag",
            "https://:443/hook",
            "https://example.com:0/hook",
            "https://example.com:99999/hook",
            "https://[::1/hook",
            "https://[::1]x/hook",
        ] {
            assert!(check_webhook_url(bad).is_err(), "{bad}");
        }
        let t = parse_webhook_url("https://shop.example:8443?x=1").unwrap();
        assert_eq!(
            (t.https, t.authority, t.host, t.port, t.path.as_str()),
            (true, "shop.example:8443", "shop.example", 8443, "/?x=1")
        );
        let t = parse_webhook_url("http://[::1]/h").unwrap();
        assert_eq!((t.host, t.port, t.authority), ("::1", 80, "[::1]"));
        assert!(t.is_loopback());
        // `deliver` checks the scheme again, so a non-loopback http URL is never sent.
        assert_eq!(
            deliver("http://example.com/hook", "t=1,v1=00", "{}")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            curl_config_string(r#"{"a":"b\"c"}"#),
            r#""{\"a\":\"b\\\"c\"}""#
        );
    }

    /// `curl` gets nothing it could read as an option or a pattern, reads no `.curlrc`, and is
    /// told the one address it may connect to.
    #[test]
    fn https_webhooks_are_pinned_to_a_checked_address() {
        for bad in [
            "https://example.com/{a,b}",
            "https://example.com/[1-9]",
            "https://example.com/a\\b",
            "https://example.com/\"x",
            "https://example.com/caf\u{e9}",
            "https://ex[ample.com/",
            "https://169.254.169.254/latest",
            "https://[fe80::1]/hook",
            "https://0.0.0.0/hook",
            "https://[::ffff:169.254.169.254]/hook",
        ] {
            assert!(check_webhook_url(bad).is_err(), "{bad}");
        }
        let t = parse_webhook_url("https://[2001:db8::1]:8443/h?x=%5B1%5D").unwrap();
        assert_eq!((t.host, t.port), ("2001:db8::1", 8443));

        // A name never leads to a private, loopback or link-local address, however its DNS
        // answers; an IPv4 address is preferred.
        let ips = |v: &[&str]| -> Vec<IpAddr> { v.iter().map(|s| s.parse().unwrap()).collect() };
        assert_eq!(
            choose_webhook_address(ips(&["127.0.0.1", "10.0.0.1", "169.254.169.254"]), false),
            None
        );
        assert_eq!(
            choose_webhook_address(
                ips(&["2606:4700::1", "192.168.0.9", "93.184.215.14"]),
                false
            ),
            Some("93.184.215.14".parse().unwrap())
        );
        assert_eq!(
            choose_webhook_address(ips(&["::ffff:10.1.2.3", "2606:4700::1"]), false),
            Some("2606:4700::1".parse().unwrap())
        );
        assert_eq!(
            choose_webhook_address(ips(&["93.184.215.14", "::1"]), true),
            Some("::1".parse().unwrap())
        );
        for private in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public_address(private.parse().unwrap()), "{private}");
        }
        for public in [
            "1.1.1.1",
            "93.184.215.14",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_address(public.parse().unwrap()), "{public}");
        }
        // An address the operator wrote is used as written (a shop server on a private
        // network), except a link-local one.
        let t = parse_webhook_url("https://10.0.0.5:8443/h").unwrap();
        assert_eq!(
            t.pinned_address().unwrap(),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
        let t = parse_webhook_url("https://169.254.169.254/h").unwrap();
        assert!(t.pinned_address().is_err());

        let args = curl_https_args();
        assert_eq!(args[0], "-q");
        for flag in ["--globoff", "--max-redirs", "--proto-redir", "--config"] {
            assert!(args.contains(&flag), "{flag}");
        }
        let t = parse_webhook_url("https://shop.example:8443/hook").unwrap();
        let config = curl_https_config(
            "https://shop.example:8443/hook",
            &t,
            Some("2606:4700::1".parse().unwrap()),
            "t=1,v1=00",
            "{}",
        );
        assert!(
            config.contains("resolve = \"shop.example:8443:[2606:4700::1]\"\n"),
            "{config}"
        );
        let config = curl_https_config("https://shop.example/", &t, None, "s", "{}");
        assert!(!config.contains("resolve"));
    }

    /// The pinned address is where `curl` connects, whatever the name would resolve to.
    #[test]
    fn curl_connects_to_the_pinned_address() {
        if curl_proxy_configured()
            || Command::new("curl")
                .arg("--version")
                .stdout(Stdio::null())
                .status()
                .map_or(true, |s| !s.success())
        {
            eprintln!("skipped: no curl, or a proxy is set for it");
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; 5];
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.read_exact(&mut hello);
            // A TLS handshake record: curl spoke TLS to the address it was given.
            hello[0]
        });
        let url = format!("https://localhost:{port}/hook");
        // No certificate here, so the delivery itself fails; what matters is where it went.
        assert!(send_signed_webhook(&url, "a-long-test-secret-0123456789", "{}").is_err());
        assert_eq!(seen.join().unwrap(), 0x16);
    }

    #[test]
    fn embed_checkout_js_escapes_untrusted_dom_strings() {
        assert!(EMBED_CHECKOUT_JS.contains("function escapeHtml("));
        assert!(!EMBED_CHECKOUT_JS.contains("${memo}"));
        assert!(!EMBED_CHECKOUT_JS.contains("${st.amount}"));
        assert!(!EMBED_CHECKOUT_JS.contains("value=\"${info.uri}\""));
        // The price comes from the signed intent, not from a `data-amount` a buyer can edit.
        assert!(!EMBED_CHECKOUT_JS.contains("dataset.amount ||"));
        assert!(EMBED_CHECKOUT_JS.contains("amount_bits="));
        assert!(EMBED_CHECKOUT_JS.contains("&sig="));
    }
}
