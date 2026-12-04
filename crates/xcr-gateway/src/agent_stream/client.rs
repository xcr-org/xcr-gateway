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

//! The paying side of a metered stream: an agent with a
//! [`ScopedAgentPocket`] that opens a channel, reads the stream and pays for what it has
//! received, in arrears, every `voucher_interval_units` units.
//!
//! [`run_paid_stream`] is the whole flow in one call; the functions it is made of are public for
//! programs that drive the steps themselves.

use std::io::Read;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_sdk::checkout::json_string_field;
use xcr_sdk::hex_decode_array;
use xcr_types::{Address, Amount, Hash32};

use super::{StreamChallenge, StreamOpenRequest, StreamUnit, UnitFramer, now_unix};
use crate::agent_pay::{ScopedAgentPocket, extract_json_u64};
use crate::http::{HttpResponseStream, http_exchange};

/// Most bytes of a stream [`run_paid_stream`] keeps.
pub const MAX_COLLECTED_BYTES: usize = 8 * 1024 * 1024;
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// What a paid stream came to.
#[derive(Clone, Debug)]
pub struct PaidStream {
    /// The stream's bytes, as received.
    pub body: Vec<u8>,
    /// Units received, counted the way the seller counts them.
    pub units_received: u64,
    pub vouchers_sent: u64,
    /// The cumulative amount of the last voucher signed, in bits: all the seller can claim.
    pub signed_bits: u64,
    /// True if the stream ran to its clean end; false if it was cut or stopped early.
    pub complete: bool,
    pub session: String,
    pub channel_id: Hash32,
    /// The seller's last `GET /api/402/stream/status` answer.
    pub status: String,
    /// Why paying stopped before the stream did, if it did: the pocket refused a voucher (the
    /// deposit is used up, the policy is paused) or the seller refused one.
    pub stopped: Option<String>,
}

/// Asks `gateway` for the streaming challenge of `resource`.
pub fn fetch_challenge(gateway: SocketAddr, resource: &str) -> Result<StreamChallenge, String> {
    let target = format!(
        "/api/402/stream/challenge?resource={}",
        xcr_sdk::url_encode(resource)
    );
    let (code, _, body) =
        http_exchange(gateway, "GET", &target, "", b"").map_err(|e| e.to_string())?;
    if code != 402 {
        return Err(format!("expected 402 Payment Required, got {code}: {body}"));
    }
    json_string_field(&body, "www_authenticate")
        .and_then(|h| StreamChallenge::parse_header(&h))
        .ok_or_else(|| format!("no usable XCR-402-Stream challenge in: {body}"))
}

/// Posts a signed channel open and returns the session id.
pub fn open_session(gateway: SocketAddr, req: &StreamOpenRequest) -> Result<String, String> {
    let (code, _, body) = http_exchange(
        gateway,
        "POST",
        "/api/402/stream/open",
        "Content-Type: application/json\r\n",
        req.to_json().as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    if code != 200 {
        return Err(format!("stream open refused ({code}): {body}"));
    }
    json_string_field(&body, "session").ok_or_else(|| format!("no session in: {body}"))
}

/// Posts a voucher. Returns the bits the seller now counts as paid in this session.
pub fn post_voucher(gateway: SocketAddr, session: &str, voucher_uri: &str) -> Result<u64, String> {
    let (code, _, body) = http_exchange(
        gateway,
        "POST",
        &format!("/api/402/stream/voucher?session={session}"),
        "Content-Type: text/plain\r\n",
        voucher_uri.as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    if code != 200 {
        return Err(format!("voucher refused ({code}): {body}"));
    }
    extract_json_u64(&body, "paid_bits").ok_or_else(|| format!("no paid_bits in: {body}"))
}

/// `GET /api/402/stream/status` for `session`.
pub fn status(gateway: SocketAddr, session: &str) -> Result<String, String> {
    http_exchange(
        gateway,
        "GET",
        &format!("/api/402/stream/status?session={session}"),
        "",
        b"",
    )
    .map(|(_, _, body)| body)
    .map_err(|e| e.to_string())
}

/// Asks the seller to end `session` and settle.
pub fn close(gateway: SocketAddr, session: &str) -> Result<String, String> {
    http_exchange(
        gateway,
        "POST",
        &format!("/api/402/stream/close?session={session}"),
        "",
        b"",
    )
    .map(|(_, _, body)| body)
    .map_err(|e| e.to_string())
}

/// Waits (up to `timeout`) for `session` to end, and returns its last status.
pub fn wait_until_ended(gateway: SocketAddr, session: &str, timeout: Duration) -> String {
    let until = Instant::now() + timeout;
    loop {
        let st = status(gateway, session).unwrap_or_default();
        if st.contains(r#""state":"ended""#) || Instant::now() >= until {
            return st;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Buys the stream `resource` from `gateway` with `pocket`: opens a channel of `deposit`, reads
/// the stream, and after every `voucher_interval_units` units received signs a voucher for
/// exactly the units received so far. At the end it pays for the last units and closes.
///
/// `request` is an optional `(content type, body)` passed to the seller's upstream as a `POST`.
/// `stop_after_units` ends the stream early once that many units have arrived.
///
/// The pocket never signs for a unit that has not arrived, so the most this can cost is
/// `cost(units_received)`, and never more than `deposit` plus the channel's opening fee.
///
/// `Err` means no stream was received. Once one has begun the answer is `Ok`, with
/// [`PaidStream::stopped`] saying why paying stopped early, if it did.
pub fn run_paid_stream(
    pocket: &mut ScopedAgentPocket,
    gateway: SocketAddr,
    resource: &str,
    deposit: Amount,
    request: Option<(&str, &[u8])>,
    stop_after_units: Option<u64>,
) -> Result<PaidStream, String> {
    let challenge = fetch_challenge(gateway, resource)?;
    let terms = challenge.terms;
    let open = pocket.open_stream_channel(&challenge, deposit, now_unix())?;
    let payee = hex_decode_array::<32>(&challenge.payee)
        .map(Address::from_bytes)
        .ok_or("challenge payee is not a pocket address")?;
    let channel_id = open.channel_id(&pocket.network.chain_domain(), &payee);
    let session = open_session(gateway, &open)?;

    let target = format!("/api/402/stream?session={session}");
    let (method, headers, body) = match request {
        Some((content_type, body)) => ("POST", format!("Content-Type: {content_type}\r\n"), body),
        None => ("GET", String::new(), &b""[..]),
    };
    let mut resp = HttpResponseStream::start(
        gateway,
        &gateway.to_string(),
        method,
        &target,
        &headers,
        body,
        STREAM_READ_TIMEOUT,
    )
    .map_err(|e| e.to_string())?;
    if resp.status != 200 {
        let why = resp.read_to_end_limited(4096).unwrap_or_default();
        return Err(format!(
            "stream refused ({}): {}",
            resp.status,
            String::from_utf8_lossy(&why)
        ));
    }

    let mut out = PaidStream {
        body: Vec::new(),
        units_received: 0,
        vouchers_sent: 0,
        signed_bits: 0,
        complete: false,
        session: session.clone(),
        channel_id,
        status: String::new(),
        stopped: None,
    };
    let mut framer = UnitFramer::new(terms.unit);
    let mut paid_units = 0u64;
    let mut buf = [0u8; 4096];
    let mut failure = None;
    // Signs and posts a voucher for everything received, if that costs more than is signed.
    let pay = |pocket: &mut ScopedAgentPocket, out: &mut PaidStream| -> Result<(), String> {
        if terms.cost_bits(out.units_received) <= out.signed_bits {
            return Ok(());
        }
        let v = pocket.sign_stream_voucher(&channel_id, out.units_received, now_unix())?;
        out.signed_bits = v.cumulative_amount.bits();
        post_voucher(gateway, &session, &v.to_uri())?;
        out.vouchers_sent += 1;
        Ok(())
    };
    loop {
        match resp.read(&mut buf) {
            Ok(0) => {
                if terms.unit != StreamUnit::Byte && framer.finish().is_some() {
                    out.units_received += 1;
                }
                out.complete = true;
                break;
            }
            Ok(n) => {
                if out.body.len() + n > MAX_COLLECTED_BYTES {
                    failure = Some("stream is larger than MAX_COLLECTED_BYTES".to_owned());
                    break;
                }
                out.body.extend_from_slice(&buf[..n]);
                out.units_received += framer.count(&buf[..n]);
                if out.units_received - paid_units >= terms.voucher_interval_units {
                    if let Err(e) = pay(pocket, &mut out) {
                        failure = Some(e);
                        break;
                    }
                    paid_units = out.units_received;
                }
                if stop_after_units.is_some_and(|m| out.units_received >= m) {
                    break;
                }
            }
            // The seller cut the stream (or it broke): what arrived is still owed.
            Err(_) => break,
        }
    }
    // Pay for the units since the last voucher (with the connection still open, so a seller
    // that is mid-stream does not take the hang-up for the end), then ask the seller to settle.
    if failure.is_none()
        && let Err(e) = pay(pocket, &mut out)
    {
        // A session the seller has already ended can take no more vouchers.
        if !e.contains("unknown or finished") {
            failure = Some(e);
        }
    }
    drop(resp);
    let _ = close(gateway, &session);
    out.status = wait_until_ended(gateway, &session, Duration::from_secs(15));
    out.stopped = failure;
    Ok(out)
}
