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
//! When a payment settles, the gateway `POST`s a JSON event ([`payment_event_json`]: the invoice,
//! the price it expected and what has been received for it) to the shop's webhook URL
//! (`http://` or `https://`), signed with standard HMAC-SHA256 (RFC 2104) over
//! `"{timestamp}.{body}"` and sent as `X-XCR-Signature: t=<unix seconds>,v1=<64 hex>`
//! ([`webhook_signature`]). Merchants check it with [`verify_webhook_signature`] (or its
//! three-line equivalent in any language, see the README) and refuse old timestamps.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_crypto::ct_eq_slice;
use xcr_types::{Amount, Hash32};

use crate::hmac::{hmac_sha256, hmac_sha256_parts};
use crate::json_escape;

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
pub fn webhook_signature(secret: &str, timestamp: u64, body: &str) -> String {
    let t = timestamp.to_string();
    let mac = hmac_sha256_parts(secret.as_bytes(), &[t.as_bytes(), b".", body.as_bytes()]);
    format!("t={t},v1={}", hex(&mac))
}

/// Why [`verify_webhook_signature`] refused a webhook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookSignatureError {
    /// The header is not `t=<digits>,v1=<64 hex>[,v1=…]`.
    Malformed,
    /// No `v1` signature matches the body under this secret.
    Mismatch,
    /// The signature is good but its timestamp is further from now than the tolerance: a replay.
    Stale,
}

impl std::fmt::Display for WebhookSignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed X-XCR-Signature header",
            Self::Mismatch => "X-XCR-Signature does not match the body",
            Self::Stale => "X-XCR-Signature timestamp is outside the tolerance (replayed?)",
        })
    }
}

/// Checks a webhook as a merchant's server must: `header_value` is the `X-XCR-Signature`
/// header, `body` the raw request body exactly as received (before any JSON parsing),
/// `now_unix` the receiver's clock and `tolerance_secs` how old (or how far ahead) the
/// timestamp may be ([`DEFAULT_WEBHOOK_TOLERANCE_SECS`]). Returns the signed timestamp.
///
/// Any `v1` entry may match, so a sender can sign with an old and a new secret while the
/// secret is changed. The comparison is constant-time.
pub fn verify_webhook_signature(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<u64, WebhookSignatureError> {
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
    Ok(t)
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

/// Checks a webhook URL can be delivered to: `http://` or `https://`, with no spaces or
/// control characters. `https://` is sent by the system's `curl` (TLS 1.2 or later, as
/// `xcr-sdk` resolves remote handles), so it must be installed.
pub fn check_webhook_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(String::from(
            "the webhook URL must not contain spaces or control characters",
        ));
    }
    if url.starts_with("http://") {
        return Ok(());
    }
    if !url.starts_with("https://") {
        return Err(String::from(
            "the webhook URL must start with https:// (or http://)",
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
            "https:// webhooks are sent with curl, which was not found; install curl or use an http:// URL on a network you trust",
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

/// The JSON body of a `payment.settled` webhook for `event`, sent at `timestamp`, with a unique
/// `id` a receiver can use to ignore a delivery it has already handled.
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

/// Sends a signed `payment.settled` webhook for `event` to `webhook_url` (`http://…` or
/// `https://…`) and returns the receiver's HTTP status.
pub fn dispatch_signed_webhook(
    webhook_url: &str,
    secret: &str,
    event: &PaymentEvent,
) -> io::Result<u16> {
    let ts = now_unix();
    let id = format!("evt_{}", &Hash32(xcr_crypto::os_random_32()).to_hex()[..32]);
    let body = payment_event_json(event, ts, &id);
    let sig = webhook_signature(secret, ts, &body);
    deliver(webhook_url, &sig, &body)
}

/// Posts a signed body to `webhook_url`.
fn deliver(webhook_url: &str, sig: &str, body: &str) -> io::Result<u16> {
    let url = webhook_url.trim();
    check_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if url.starts_with("https://") {
        return deliver_https(url, sig, body);
    }
    let rest = &url["http://".len()..];
    let (host_port, path_part) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, String::from("/")),
    };
    let addr_spec = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:80")
    };
    let host_header = host_port.split(':').next().unwrap_or(host_port);
    let sock_addr: SocketAddr = addr_spec
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "webhook host lookup failed"))?;

    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let req = format!(
        "POST {path_part} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\n{WEBHOOK_SIGNATURE_HEADER}: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// Posts over HTTPS with the system's `curl` (TLS 1.2 or later, certificates checked). The URL,
/// the signature and the body go in through `curl`'s config on standard input, never on its
/// command line, where other users of the computer could read them.
fn deliver_https(url: &str, sig: &str, body: &str) -> io::Result<u16> {
    let config = format!(
        "url = {}\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\nheader = {}\ndata-binary = {}\n",
        curl_config_string(url),
        curl_config_string(&format!("{WEBHOOK_SIGNATURE_HEADER}: {sig}")),
        curl_config_string(body),
    );
    let mut child = Command::new("curl")
        .args([
            "--config",
            "-",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--silent",
            "--max-time",
            "10",
            "--max-filesize",
            "65536",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "--write-out",
            "%{http_code}",
        ])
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
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|c| *c != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "webhook delivery failed"))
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
                "this shop has no checkout secret (--webhook-secret or XCR_WEBHOOK_SECRET), so it cannot take checkout intents",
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
            from: String::from("xcr1_deadbeef1234"),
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
        let code = dispatch_signed_webhook(&url, secret, &event()).unwrap();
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
        let t =
            verify_webhook_signature(secret, body, sig_val, now, DEFAULT_WEBHOOK_TOLERANCE_SECS)
                .unwrap();
        assert!(now.abs_diff(t) <= 2);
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

    #[test]
    fn webhook_urls_are_http_or_https_only() {
        assert!(check_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(check_webhook_url("ftp://example.com/hook").is_err());
        assert!(check_webhook_url("http://exa mple.com/hook").is_err());
        assert!(check_webhook_url("https://example.com/\nhook").is_err());
        assert_eq!(
            curl_config_string(r#"{"a":"b\"c"}"#),
            r#""{\"a\":\"b\\\"c\"}""#
        );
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
