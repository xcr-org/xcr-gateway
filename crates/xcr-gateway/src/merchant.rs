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

//! Receipts, travel-rule details, private refunds and proof of reserves for the live gateway's
//! point of sale and checkout. The wallet logic is `xcr_cli::merchant`, shared with the apps.
//!
//! - `POST /api/receipt` (body `xcrreceipt1_…`): a customer's wallet hands over its receipt.
//!   Needs no token: wallets post it straight after paying, like `/api/cover-fee`. It is queued
//!   and opened off the request thread (`crate::live_wallet`'s receipt desk), with the same
//!   answer whether the wallet is locked or not.
//! - `GET /api/receipts` (POS token): the receipt book, with travel-rule details as IVMS101 JSON.
//! - `POST /api/refund?id=…&amount=…` (POS token): refund privately to the receipt's return address.
//! - `GET /api/receipt-key`: the private address receipts are sealed to.
//! - `GET /api/reserves`: the published proof-of-reserves report, for anyone to check.
//! - `POST /api/reserves/publish?label=…&pad=…` (POS token, body: `customer,balance` lines):
//!   builds a report proving this wallet's pocket covers the listed balances.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::merchant::{ReceiptBook, build_reserves, parse_receipt_id, refund_receipt};
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::payment_receipts::with_receipt;

use crate::json_escape;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fail(e: &str) -> String {
    format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e))
}

/// The shop's receipt book, next to its wallet file.
pub fn receipts_path(wallet: &Path) -> PathBuf {
    wallet.with_extension("receipts")
}

/// The published reserves report, next to the wallet file. `xcr-cli reserves-build --out` can
/// write it too, for lists too long to upload through the browser.
pub fn reserves_path(wallet: &Path) -> PathBuf {
    wallet.with_extension("reserves")
}

/// `GET /api/receipts`.
pub fn receipts_json(seed: Option<&[u8; 32]>, wallet: &Path) -> String {
    let Some(seed) = seed else {
        return String::from(r#"{"receipts":[],"locked":true}"#);
    };
    let rows: Vec<String> = ReceiptBook::load(&receipts_path(wallet), seed)
        .rows()
        .iter()
        .map(|r| {
            format!(
                r#"{{"id":"{}","invoice":"{}","amount":"{}","received":"{}","payer":"{}","confirmed":{},"refundable":{},"refunded":"{}","refunded_any":{},"travel_rule":"{}","ivms101":{}}}"#,
                r.id.to_hex(),
                json_escape(&r.invoice),
                r.amount.format_symbolic(),
                xcr_sdk::format_utc_minute(r.received_unix),
                json_escape(&r.payer),
                r.confirmed,
                r.can_refund,
                r.refunded.format_symbolic(),
                !r.refunded.is_zero(),
                json_escape(&r.travel_rule),
                if r.ivms101_json.is_empty() {
                    "null"
                } else {
                    &r.ivms101_json
                }
            )
        })
        .collect();
    format!(r#"{{"receipts":[{}]}}"#, rows.join(","))
}

/// `POST /api/refund`.
pub fn handle_refund(
    seed: Option<&[u8; 32]>,
    wallet: &Path,
    node: SocketAddr,
    id: &str,
    amount: &str,
) -> String {
    let Some(seed) = seed else {
        return fail("Unlock the wallet first.");
    };
    let Some(id) = parse_receipt_id(id) else {
        return fail("Choose a receipt to refund.");
    };
    let Some(amount) = parse_decimal_xcr(amount.trim()) else {
        return fail("Enter the refund amount, e.g. 4.95.");
    };
    match refund_receipt(seed, &receipts_path(wallet), &id, amount, now(), node) {
        Ok(msg) => format!(r#"{{"accepted":true,"message":"{}"}}"#, json_escape(&msg)),
        Err(e) => fail(&e),
    }
}

/// Adds receipt parameters to an invoice link when the checkout asks (`receipt=1`). `rkey` is
/// given for a public-pocket link, which has no private address of its own to seal to.
pub fn add_receipt_params(
    uri: String,
    query_receipt: bool,
    travel_rule: bool,
    vasp: &str,
    host: Option<&str>,
    rkey: Option<&str>,
) -> String {
    let Some(host) = host
        .filter(|_| query_receipt || travel_rule)
        .filter(|h| is_safe_host_authority(h))
    else {
        return uri;
    };
    let uri = if vasp.trim().is_empty() {
        uri
    } else {
        let sep = if uri.contains('?') { '&' } else { '?' };
        format!("{uri}{sep}vasp={}", xcr_sdk::url_encode(vasp.trim()))
    };
    let scheme = if host.starts_with("127.0.0.1")
        || host.starts_with("[::1]")
        || host.eq_ignore_ascii_case("localhost")
        || host.starts_with("localhost:")
    {
        "http"
    } else {
        "https"
    };
    with_receipt(
        &uri,
        &format!("{scheme}://{host}/api/receipt"),
        rkey,
        travel_rule,
    )
}

fn is_safe_host_authority(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// `GET /api/reserves`: the report, or `None` before one is published.
pub fn reserves_report(wallet: &Path) -> Option<String> {
    fs::read_to_string(reserves_path(wallet)).ok()
}

/// `POST /api/reserves/publish`.
pub fn handle_reserves_publish(
    seed: Option<&[u8; 32]>,
    wallet: &Path,
    node: SocketAddr,
    label: &str,
    pad: usize,
    csv: &str,
) -> String {
    let Some(seed) = seed else {
        return fail("Unlock the wallet first.");
    };
    match build_reserves(label, csv, &[*seed], pad, now(), node) {
        Ok(built) => {
            if let Err(e) = fs::write(reserves_path(wallet), built.report.to_text()) {
                return fail(&format!("Couldn't save the report: {e}"));
            }
            let entries: Vec<String> = built
                .entries
                .iter()
                .map(|(id, code)| {
                    format!(r#"{{"customer":"{}","entry":"{}"}}"#, json_escape(id), code)
                })
                .collect();
            format!(
                r#"{{"accepted":true,"assets":"{}","customers":{},"leaves":{},"entries":[{}]}}"#,
                built.assets_total.format_symbolic(),
                built.entries.len(),
                built.report.leaves.len(),
                entries.join(",")
            )
        }
        Err(e) => fail(&e),
    }
}
