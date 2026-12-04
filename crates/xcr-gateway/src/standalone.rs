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

//! The standalone gateway (`xcr-gateway` with no network, node or wallet flag): the wallet and
//! POS page served over a chain the process runs itself, with nothing to connect to.

mod runtime;

use std::borrow::Cow;
use std::io;
use std::path::Path;

use xcr_consensus::EpochLifecycleEngine;
use xcr_crypto::Keypair;
use xcr_sdk::{
    CreditWallet, PaymentRequestUri, QrCode, encode_mnemonic_24, format_well_known_pay_json,
    parse_decimal_xcr,
};
use xcr_storage::PersistentLedger;
use xcr_types::{Address, Amount};
use xcr_zk::{AssociationTree, BlindedCommitment};

use crate::BACKUP_NEEDS_POST;
use crate::http::{
    check_csrf_request_allowed, generate_csrf_token, json_escape, percent_decode, query_param,
};
use crate::http_guard::{self, Endpoint};
use crate::operator::OperatorToken;
use crate::server::{GatewayListeners, Incoming, Intake};
use crate::ui::WALLET_AND_POS_HTML;

struct GatewayRuntime {
    ledger: PersistentLedger,
    lifecycle: EpochLifecycleEngine,
    validators: Vec<(Address, Keypair)>,
    wallet: CreditWallet,
    merchant: CreditWallet,
    clean_tree: AssociationTree,
    clean_note: BlindedCommitment,
}

/// Starts the zero-dependency HTTP/1.1 Consumer Wallet & Merchant POS server on `listeners`
/// ([`GatewayListeners`]: the wallet page is served only on the loopback wallet listener).
///
/// The wallet listener serves only its operator (`crate::operator`): a new token is written to
/// [`crate::operator::token_path_for_data_dir`] at every start.
pub fn serve_gateway(listeners: GatewayListeners, data_dir: &Path) -> io::Result<()> {
    serve_gateway_with_token(listeners, data_dir, None)
}

/// [`serve_gateway`] with the operator token already issued (`None` issues one), so the caller
/// can print or open the login link ([`OperatorToken::login_url`]) before serving.
pub fn serve_gateway_with_token(
    listeners: GatewayListeners,
    data_dir: &Path,
    operator_token: Option<OperatorToken>,
) -> io::Result<()> {
    let mut rt = GatewayRuntime::open(data_dir)?;
    let csrf_token = generate_csrf_token();
    let rendered_wallet_html = WALLET_AND_POS_HTML.replace("__XCR_CSRF_TOKEN__", &csrf_token);

    let wallet_addr = listeners.wallet_addr();
    let intake = Intake::start_gateway(listeners, 16_384)?;
    let mut gate = crate::operator::gate_for(
        wallet_addr,
        operator_token,
        &crate::operator::token_path_for_data_dir(data_dir),
    )?;
    loop {
        let Incoming {
            request: req_text,
            peer: peer_addr,
            surface,
            mut conn,
        } = intake.next();
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let full_target = parts.next().unwrap_or("/");
        let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

        let kind = match http_guard::admit(surface, method, path, &req_text, peer_addr.ip()) {
            Ok(kind) => kind,
            Err((status, why)) => {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                conn.respond(
                    status,
                    "application/json",
                    http_guard::response_headers(surface, Endpoint::Wallet),
                    body.as_bytes(),
                );
                continue;
            }
        };
        // On the wallet listener, only the operator (`crate::operator`).
        let extra_hdrs = http_guard::response_headers(surface, kind);
        let Some(operator_bearer) = crate::operator::admit_operator(
            &mut gate, surface, method, path, &req_text, &mut conn, extra_hdrs,
        ) else {
            continue;
        };
        if method == "POST"
            && kind == Endpoint::Wallet
            && !operator_bearer
            && !check_csrf_request_allowed(&req_text, &csrf_token)
        {
            let body = r#"{"accepted":false,"error":"blocked by CSRF / session token protection"}"#;
            conn.respond(
                "403 Forbidden",
                "application/json",
                extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }

        let mut should_shutdown = false;
        let (status, content_type, body): (&str, &str, Cow<'_, str>) = match (method, path) {
            ("GET", "/") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(&rendered_wallet_html),
            ),
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(crate::webhook::EMBED_CHECKOUT_JS),
            ),
            ("GET", "/api/checkout-status") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(r#"{"paid":false}"#),
            ),
            ("GET", "/.well-known/xcr-pay.json") => (
                "200 OK",
                "application/json",
                Cow::Owned(format_well_known_pay_json(
                    "merchant",
                    &rt.merchant.stealth_meta_address(),
                    "xcr-local-gateway",
                )),
            ),
            ("GET", "/api/qr.svg") => {
                let data = query_param(query, "data")
                    .map(percent_decode)
                    .unwrap_or_else(|| rt.wallet.stealth_meta_address().to_uri());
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
                let chips = query_param(query, "chips")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(100);
                let inv = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_default();
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                let req = PaymentRequestUri::new(rt.merchant.stealth_meta_address().to_uri())
                    .with_amount(Amount::from_chips(chips).unwrap_or(Amount::ZERO))
                    .with_invoice(inv.clone())
                    .with_memo(memo);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(
                        r#"{{"uri":"{}","invoice":"{}"}}"#,
                        json_escape(&req.to_uri()),
                        json_escape(&inv)
                    )),
                )
            }
            // The demo wallet has no password; the session token shows the wallet page asked.
            ("POST", "/api/backup") if http_guard::has_session_token(&req_text, &csrf_token) => (
                "200 OK",
                "application/json",
                Cow::Owned(format!(
                    r#"{{"words":"{}"}}"#,
                    encode_mnemonic_24(&[0x51; 32])
                )),
            ),
            ("POST", "/api/backup") => (
                "403 Forbidden",
                "application/json",
                Cow::Borrowed(r#"{"error":"Only the wallet page can show the recovery words."}"#),
            ),
            ("GET", "/api/backup") => (
                "405 Method Not Allowed",
                "application/json",
                Cow::Borrowed(BACKUP_NEEDS_POST),
            ),
            ("GET", "/api/state") => ("200 OK", "application/json", Cow::Owned(rt.state_json())),
            ("GET", "/api/history") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(r#"{"entries":[]}"#),
            ),
            ("GET", "/api/contacts") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(r#"{"contacts":[]}"#),
            ),
            ("GET", "/api/light-verify") => (
                "200 OK",
                "application/json",
                Cow::Owned(rt.handle_light_verify()),
            ),
            ("POST", "/api/pay") => {
                let chips = if let Some(amt_s) = query_param(query, "amount")
                    && let Some(parsed) = parse_decimal_xcr(&percent_decode(amt_s))
                {
                    (parsed.bits() / 10_000).max(1)
                } else {
                    query_param(query, "chips")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(100)
                };
                let invoice = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_else(|| "POS-0001".to_owned());
                let regulated = query_param(query, "regulated") != Some("0");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(rt.handle_pay(chips, &invoice, regulated)?),
                )
            }
            ("POST", "/api/mine-epoch") => (
                "200 OK",
                "application/json",
                Cow::Owned(rt.handle_mine_epoch()?),
            ),
            ("POST", "/api/faucet") => (
                "200 OK",
                "application/json",
                Cow::Owned(rt.handle_faucet()?),
            ),
            ("POST", "/api/scan-stealth") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR"}"#),
            ),
            ("POST", "/api/vault/queue") => {
                let credits = query_param(query, "credits")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(50);
                let res = match Amount::from_credits(credits).and_then(|amt| {
                    rt.wallet
                        .queue_vault_withdrawal(Address::from_bytes([0xee; 32]), amt, 1_000)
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
                let res = match rt.wallet.emergency_cancel_vault_withdrawal(id) {
                    Ok(restored) => {
                        Cow::Owned(format!(r#"{{"cancelled":true,"restored":"{}"}}"#, restored))
                    }
                    Err(_) => Cow::Borrowed(r#"{"cancelled":false}"#),
                };
                ("200 OK", "application/json", res)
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

        conn.respond(status, content_type, extra_hdrs, body.as_bytes());

        if should_shutdown {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use crate::http::{http_request, http_request_with_token};

    #[test]
    fn web_wallet_and_merchant_pos_gateway_end_to_end_over_tcp() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_gateway_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_dir = dir.clone();
        let public = TcpListener::bind("127.0.0.1:0").unwrap();
        let public_addr = public.local_addr().unwrap();
        let listeners = GatewayListeners::both(public, listener);
        let handle = thread::spawn(move || serve_gateway(listeners, &srv_dir).unwrap());
        let token = operator_token(&dir);
        let op = |method: &str, target: &str| {
            crate::operator::operator_request(addr, &token, method, target, "", b"").unwrap()
        };

        // Another program on this computer gets neither the page nor its CSRF token, nor any of
        // the wallet's routes, read-only or not.
        for target in ["/", "/api/state", "/api/history", "/api/light-verify"] {
            let (code, body) = http_request(addr, "GET", target).unwrap();
            assert_eq!(code, 401, "{target}: {body}");
            assert!(!body.contains("const CSRF"), "{target}");
        }
        let (code_ui, html) = op("GET", "/");
        assert_eq!(code_ui, 200);
        assert!(html.contains("Credits (∀ / XCR) Wallet"));
        let tok_idx = html.find("const CSRF = \"").unwrap() + "const CSRF = \"".len();
        let csrf = &html[tok_idx..tok_idx + 32];

        let (code_st, st_json) = op("GET", "/api/state");
        assert_eq!(code_st, 200);
        assert!(st_json.contains(r#""pocket_nonce":0"#));

        // Unauthenticated `POST` without `Origin`/`Sec-Fetch-Site` (`curl` attack) must be
        // refused, with the page's CSRF token or without it:
        let (code_no_tok, _) = http_request(
            addr,
            "POST",
            "/api/pay?chips=495&invoice=CAFE-ZRH-99&regulated=1",
        )
        .unwrap();
        assert_eq!(code_no_tok, 401);
        let (code_csrf_only, _) = http_request_with_token(
            addr,
            "POST",
            "/api/pay?chips=495&invoice=CAFE-ZRH-99&regulated=1",
            csrf,
        )
        .unwrap();
        assert_eq!(code_csrf_only, 401);

        let (code_pay, pay_json) = op("POST", "/api/pay?chips=495&invoice=CAFE-ZRH-99&regulated=1");
        assert_eq!(code_pay, 200);
        assert!(pay_json.contains(r#""accepted":true"#), "{pay_json}");
        assert!(pay_json.contains(r#""bulletproof_bytes":672"#));
        assert!(pay_json.contains(r#""fee_endurance":"0.000075 XCR""#));
        assert!(pay_json.contains(r#""fee_burned":"0.000075 XCR""#));
        assert!(pay_json.contains(r#""zk_verified":true"#));

        let (_, vq_json) = op("POST", "/api/vault/queue?credits=200");
        assert!(vq_json.contains(r#""queued":true"#));
        let (_, vc_json) = op("POST", "/api/vault/cancel?id=1");
        assert!(vc_json.contains(r#""cancelled":true"#));

        let (_, lv_json) = op("GET", "/api/light-verify");
        assert!(lv_json.contains(r#""verified":true"#));

        let (code_fc, fc_json) = op("POST", "/api/faucet");
        assert_eq!(code_fc, 200);
        assert!(fc_json.contains(r#""faucet":true"#));

        // Verify cross-origin browser CSRF POST without `X-XCR-Token` is rejected with 403 Forbidden:
        let mut evil = TcpStream::connect(addr).unwrap();
        evil.write_all(
            format!(
                "POST /api/pay?amount=10.00 HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut evil_resp = String::new();
        evil.read_to_string(&mut evil_resp).unwrap();
        assert!(evil_resp.starts_with("HTTP/1.1 403 Forbidden"));

        // Another site can read the shop endpoints on the public listener. The wallet's are
        // not there at all, and on the wallet listener other sites get nothing.
        let cross_site_get = |to: std::net::SocketAddr, target: &str| {
            let mut s = TcpStream::connect(to).unwrap();
            s.write_all(
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {to}\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };
        for target in [
            "/",
            "/api/state",
            "/api/backup",
            "/api/history",
            "/api/invoice-uri?chips=100&invoice=WEB-1",
        ] {
            let resp = cross_site_get(addr, target);
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "{target}: {resp}"
            );
            assert!(!resp.contains("Access-Control-Allow-Origin"), "{target}");
        }
        let shop = cross_site_get(public_addr, "/api/invoice-uri?chips=100&invoice=WEB-1");
        assert!(shop.starts_with("HTTP/1.1 200 OK"), "{shop}");
        assert!(shop.contains("Access-Control-Allow-Origin: *"), "{shop}");

        // The public listener has no wallet: not for a program on this computer (which is what
        // every request behind a reverse proxy looks like), not with the session token.
        for target in ["/", "/api/state", "/api/history", "/api/light-verify"] {
            let (code, body) = http_request(public_addr, "GET", target).unwrap();
            assert_eq!(code, 404, "{target}: {body}");
            assert!(!body.contains(csrf), "{target}");
        }
        for target in [
            "/api/pay?chips=1",
            "/api/backup",
            "/api/faucet",
            "/api/shutdown",
        ] {
            let (code, body) = http_request_with_token(public_addr, "POST", target, csrf).unwrap();
            assert_eq!(code, 404, "{target}: {body}");
        }

        let _ = op("POST", "/api/shutdown");
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The token a gateway serving `data_dir` wrote when it started.
    fn operator_token(data_dir: &std::path::Path) -> OperatorToken {
        let path = crate::operator::token_path_for_data_dir(data_dir);
        for _ in 0..2400 {
            if let Ok(t) = OperatorToken::read(&path) {
                return t;
            }
            thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("the gateway wrote no operator token to {}", path.display());
    }

    #[test]
    fn stalled_connections_do_not_hold_up_the_gateway() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_gateway_stall_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_dir = dir.clone();
        let listeners = GatewayListeners::wallet_only(listener);
        let handle = thread::spawn(move || serve_gateway(listeners, &srv_dir).unwrap());
        let token = operator_token(&dir);

        // Clients that connect and never finish their request. Read one after another on the
        // gateway's own thread, each of these held it for the full read timeout.
        let stalled: Vec<TcpStream> = (0..6)
            .map(|i| {
                let mut s = TcpStream::connect(addr).unwrap();
                if i % 2 == 0 {
                    s.write_all(b"GET /api/checkout-status HTTP/1.1\r\nHost: x")
                        .unwrap();
                }
                s
            })
            .collect();
        thread::sleep(std::time::Duration::from_millis(100));

        let started = std::time::Instant::now();
        for _ in 0..5 {
            let (code, body) = crate::operator::operator_request(
                addr,
                &token,
                "GET",
                "/api/checkout-status",
                "",
                b"",
            )
            .unwrap();
            assert_eq!((code, body.as_str()), (200, r#"{"paid":false}"#));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        drop(stalled);

        let _ = crate::operator::operator_request(addr, &token, "POST", "/api/shutdown", "", b"");
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
