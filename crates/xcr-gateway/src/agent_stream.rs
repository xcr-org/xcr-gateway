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

//! **Metered streaming payments**: an `HTTP 402` resource paid for while it streams.
//!
//! [`crate::agent_pay::Http402Gate`] charges for a whole HTTP call. Here the buyer (typically an
//! AI agent with a [`crate::agent_pay::ScopedAgentPocket`]) opens one payment channel to this
//! gateway's pocket and then, while the response streams, sends cumulative channel vouchers
//! (`xcrchan1_…`, [`PayChanVoucher`]). The gateway keeps streaming only while the highest valid
//! voucher, plus a small credit, covers what it has delivered. When the session ends it settles
//! that one highest voucher on chain with the ordinary channel close (`ClosePayChannel`).
//!
//! # The flow
//!
//! 1. `GET /api/402/stream/challenge?resource=NAME` answers `402` with
//!    `WWW-Authenticate: XCR-402-Stream …` ([`StreamChallenge`]): the payee pocket, the unit
//!    (`byte`, `line` or `sse-event`), the price per unit, how often vouchers are due and how many
//!    units the gateway delivers on credit.
//! 2. `POST /api/402/stream/open` with a [`StreamOpenRequest`]: the challenge and a signed channel
//!    open. The gateway checks the signature and the channel's terms itself, submits the open to
//!    its node, and answers with a session id.
//! 3. `GET` (or `POST`, with a request body for the upstream) `/api/402/stream?session=ID` streams
//!    the resource with `Transfer-Encoding: chunked`. The bytes are the upstream's, unchanged; the
//!    buyer counts units in them with [`UnitFramer`], exactly as the gateway does.
//! 4. `POST /api/402/stream/voucher?session=ID` with an `xcrchan1_…` voucher in the body, at least
//!    every `voucher_interval_units` units received.
//! 5. `POST /api/402/stream/close?session=ID`, or the stream simply ending, settles the highest
//!    voucher. `GET /api/402/stream/status?session=ID` shows what was delivered, paid and settled
//!    (`state` is `open`, `streaming`, `settling`, then `ended`), and whether the channel has
//!    been closed and the rest of the deposit returned (`deposit_returned`).
//!
//! # What each side can lose
//!
//! With `cost(n) = ceil(n × price_pico_per_unit / 1_000_000)` bits and `paid` the amount the
//! highest accepted voucher adds to the channel during this session, the gateway delivers unit
//! `n` only while `n <= floor(paid × 1_000_000 / price_pico_per_unit) + credit_units`
//! ([`StreamHub::wait_for_allowance`], the only place units are released). So:
//!
//! - **The seller** can have delivered at most `cost(credit_units)` bits more than it has been
//!   paid for: the *unpaid credit window*, sent in every challenge as `max_unpaid_bits`
//!   ([`StreamTerms::max_unpaid_bits`]). That is the whole of its exposure to a buyer who stops
//!   paying, plus the units of one last voucher it fails to settle before the channel expires.
//! - **The buyer** signs vouchers only for units it has received (`cost(received)`), so it never
//!   pays ahead: a seller that stops streaming keeps at most what was already delivered.
//!   `credit_units >= voucher_interval_units` is required of every resource so paying in arrears
//!   never stalls the stream. A buyer that chooses to sign ahead of delivery risks exactly the
//!   amount it signed ahead, and never more than its channel deposit; the gateway refuses
//!   vouchers above `cost(max_units)`, which it could never earn. The unspent deposit is the
//!   payer's again once the channel expires: see below.
//!
//! # The rest of the deposit
//!
//! At `core-0.5.3` the node's channel close pays the seller the voucher's amount and, if the
//! channel has not expired, leaves the rest in escrow; a close at or after the expiry (which
//! needs no voucher and no signature) returns it to the payer. So the gateway remembers every
//! channel it opened a session on, also across restarts, and closes each one when it expires
//! ([`StreamHub::housekeeping`]): the payer gets the unspent deposit back without asking, a few
//! seconds after `expiry_unix`. A voucher the node has not taken by then is submitted first and
//! holds the refund back for at most [`REFUND_GRACE_SECS`]. A payer can also close an expired
//! channel itself ([`crate::agent_pay::ScopedAgentPocket::reclaim_stream_deposits`]); it cannot
//! have the rest any earlier than the expiry it signed.
//!
//! What each settled voucher paid is queued for the seller's history
//! ([`StreamHub::drain_income`]).
//!
//! Neither bound is a tuned constant: both follow from the three numbers in the challenge.
//!
//! # Limits at `core-0.5.3`
//!
//! - The node's channel close takes whole-bit [`PayChanVoucher`]s only. Sub-bit vouchers
//!   (`xcrchanp1_`) cannot be settled on chain at this tag, so they are not accepted here: prices
//!   may be fractions of a bit per unit, the vouchers that pay them are whole bits.
//! - The node has no "get channel by id" call (`GetPayChannels` lists 32 channels). A new channel
//!   is therefore opened *through* the gateway, which then knows its terms first-hand. A channel
//!   that is already open is accepted only if the node's list or this gateway's own record of it
//!   says how much of it is left.
//!
//! # Memory
//!
//! At most [`MAX_STREAM_SESSIONS`] sessions run at once. A session keeps one voucher (the highest;
//! at most [`PayChanVoucher::MAX_RAW_LEN`] bytes), and its stream buffers at most
//! [`MAX_UNIT_BYTES`] of upstream data. Vouchers waiting to be settled are kept on disk, one small
//! file per channel, and at most [`MAX_PENDING_SETTLEMENTS`] of them. Channels waiting for their
//! expiry are one small file each too, at most 1,024; beyond that no new session opens.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{
    PublicKey, Signature, SignatureScheme, ct_eq_slice, domain_hash, os_random_16, os_random_32,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{PICO_PER_BIT, PayChanVoucher, hex_decode, hex_encode, paychan_open_signing_digest};
use xcr_types::{Address, Amount, Hash32};

use crate::agent_pay::{escape_attr, parse_kv_attributes};
use crate::http::{ChunkedResponse, HttpResponseStream};
use crate::{json_escape, write_http_response};

pub mod client;

/// The `WWW-Authenticate` scheme of a streaming challenge.
pub const STREAM_SCHEME: &str = "XCR-402-Stream";
/// Most sessions open at once (each holds one voucher and, while streaming, one thread).
pub const MAX_STREAM_SESSIONS: usize = 32;
/// Most vouchers kept waiting for settlement. At the limit no new session opens.
pub const MAX_PENDING_SETTLEMENTS: usize = 256;
/// Most upstream bytes buffered for one session: also the largest single `line` or `sse-event`.
pub const MAX_UNIT_BYTES: usize = 64 * 1024;
/// How long a streaming challenge can be used.
pub const STREAM_CHALLENGE_TTL_SECS: u64 = 300;
/// A channel must outlive the session by this long, so the gateway can settle before it expires:
/// the default of [`StreamResource::settle_margin_secs`].
pub const SETTLE_MARGIN_SECS: u64 = 300;
/// Most finished sessions remembered for `GET /api/402/stream/status`.
const MAX_ENDED_SESSIONS: usize = 64;
/// Most channels this gateway remembers the settled amount of.
const MAX_KNOWN_CHANNELS: usize = 1_024;
/// Most used challenge ids remembered (they also expire after [`STREAM_CHALLENGE_TTL_SECS`]).
const MAX_USED_CHALLENGES: usize = 8_192;
/// Most payments from streams waiting to be written to the seller's history.
const MAX_QUEUED_INCOME: usize = 1_024;
/// After a channel expires, a voucher the node has not taken yet holds the payer's refund back
/// for at most this long: the seller's last chance to be paid from that channel.
pub const REFUND_GRACE_SECS: u64 = 600;
const RPC_TIMEOUT: Duration = Duration::from_secs(8);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the gateway counts and charges for in a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamUnit {
    /// Every byte of the body.
    Byte,
    /// Every line (ending in `\n`), for example one JSON object per line.
    Line,
    /// Every server-sent event (a block ending in a blank line), for example one token of a
    /// language model's answer or one checkpoint the server defines.
    SseEvent,
}

impl StreamUnit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Byte => "byte",
            Self::Line => "line",
            Self::SseEvent => "sse-event",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "byte" => Some(Self::Byte),
            "line" => Some(Self::Line),
            "sse-event" => Some(Self::SseEvent),
            _ => None,
        }
    }
}

/// The price and payment rhythm of a stream. Everything a buyer needs to work out what it can
/// lose is here, and all of it is in the challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTerms {
    pub unit: StreamUnit,
    /// Price of one unit in pico-XCR (`1 bit = 1_000_000 pico`), so a unit can cost less than a bit.
    pub price_pico_per_unit: u64,
    /// The buyer owes a voucher at least this often, counted in units received.
    pub voucher_interval_units: u64,
    /// Units delivered beyond what has been paid for: the seller's whole exposure.
    pub credit_units: u64,
    /// Most units one session delivers.
    pub max_units: u64,
}

impl StreamTerms {
    /// What `units` cost, in bits, rounded up.
    pub fn cost_bits(&self, units: u64) -> u64 {
        let pico = u128::from(units) * u128::from(self.price_pico_per_unit);
        u64::try_from(pico.div_ceil(PICO_PER_BIT)).unwrap_or(u64::MAX)
    }

    /// How many units `paid_bits` pays for in full.
    pub fn units_covered(&self, paid_bits: u64) -> u64 {
        if self.price_pico_per_unit == 0 {
            return 0;
        }
        let units = u128::from(paid_bits) * PICO_PER_BIT / u128::from(self.price_pico_per_unit);
        u64::try_from(units).unwrap_or(u64::MAX)
    }

    /// The most the seller can have delivered without being paid: the cost of the credit window.
    pub fn max_unpaid_bits(&self) -> u64 {
        self.cost_bits(self.credit_units)
    }

    /// The smallest channel deposit accepted: enough to pay for one credit window.
    pub fn min_deposit_bits(&self) -> u64 {
        self.max_unpaid_bits().max(1)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.price_pico_per_unit == 0 {
            return Err("price_pico must be at least 1".into());
        }
        if self.voucher_interval_units == 0 {
            return Err("interval must be at least 1 unit".into());
        }
        if self.credit_units < self.voucher_interval_units {
            return Err(
                "credit must be at least interval, so a buyer paying for what it has received never stalls the stream"
                    .into(),
            );
        }
        if self.max_units == 0 {
            return Err("max_units must be at least 1".into());
        }
        if self.cost_bits(self.max_units) == u64::MAX {
            return Err("max_units × price_pico overflows".into());
        }
        Ok(())
    }
}

/// A resource this gateway streams for payment: where it comes from and what it costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamResource {
    /// The name buyers ask for (`?resource=NAME`).
    pub name: String,
    /// The `http://host[:port]/path` the gateway fetches and passes on.
    pub upstream_url: String,
    pub terms: StreamTerms,
    /// A session ends after this long, whatever has been delivered.
    pub max_session_secs: u64,
    /// A stream waiting for a voucher gives up after this long.
    pub stall_timeout_secs: u64,
    /// A channel must outlive the session by this long, so the gateway can settle before the
    /// channel expires ([`SETTLE_MARGIN_SECS`] unless the seller chooses otherwise).
    pub settle_margin_secs: u64,
}

impl StreamResource {
    /// Parses `NAME,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/stream`
    /// (`--stream`). `upstream=` comes last and takes the rest of the text. Optional:
    /// `max_secs=` (default 600), `stall_secs=` (default 15) and `margin_secs=` (default
    /// [`SETTLE_MARGIN_SECS`]).
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let (head, upstream) = spec
            .split_once(",upstream=")
            .ok_or("missing ,upstream=http://… (it must come last)")?;
        let mut parts = head.split(',');
        let name = parts.next().unwrap_or("").trim().to_owned();
        let mut unit = None;
        let mut price = None;
        let mut interval = None;
        let mut credit = None;
        let mut max_units = None;
        let mut max_secs = 600u64;
        let mut stall_secs = 15u64;
        let mut margin_secs = SETTLE_MARGIN_SECS;
        for part in parts {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| format!("expected key=value, got `{part}`"))?;
            let num = || {
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("`{k}` needs a whole number, got `{v}`"))
            };
            match k.trim() {
                "unit" => {
                    unit = Some(
                        StreamUnit::parse(v.trim())
                            .ok_or("unit must be byte, line or sse-event")?,
                    );
                }
                "price_pico" => price = Some(num()?),
                "interval" => interval = Some(num()?),
                "credit" => credit = Some(num()?),
                "max_units" => max_units = Some(num()?),
                "max_secs" => max_secs = num()?,
                "stall_secs" => stall_secs = num()?,
                "margin_secs" => margin_secs = num()?,
                other => return Err(format!("unknown stream option `{other}`")),
            }
        }
        let res = Self {
            name,
            upstream_url: upstream.trim().to_owned(),
            terms: StreamTerms {
                unit: unit.ok_or("missing unit=")?,
                price_pico_per_unit: price.ok_or("missing price_pico=")?,
                voucher_interval_units: interval.ok_or("missing interval=")?,
                credit_units: credit.ok_or("missing credit=")?,
                max_units: max_units.ok_or("missing max_units=")?,
            },
            max_session_secs: max_secs,
            stall_timeout_secs: stall_secs,
            settle_margin_secs: margin_secs,
        };
        res.validate()?;
        Ok(res)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 128
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            return Err("a stream's name is 1 to 128 letters, digits or / . _ -".into());
        }
        crate::http::parse_http_url(&self.upstream_url).map_err(|e| e.to_string())?;
        if self.max_session_secs == 0 || self.max_session_secs > 86_400 {
            return Err("max_secs must be between 1 and 86400".into());
        }
        if self.stall_timeout_secs == 0 || self.stall_timeout_secs > self.max_session_secs {
            return Err("stall_secs must be between 1 and max_secs".into());
        }
        if self.settle_margin_secs == 0 || self.settle_margin_secs > 86_400 {
            return Err("margin_secs must be between 1 and 86400".into());
        }
        self.terms.validate()
    }

    /// How long a channel must still have to run when a session opens on it.
    pub fn min_channel_ttl_secs(&self) -> u64 {
        self.max_session_secs
            .saturating_add(self.settle_margin_secs)
    }
}

/// Splits a stream into the units it is charged by. The gateway and the buyer run the same code,
/// so they count the same units.
pub struct UnitFramer {
    unit: StreamUnit,
    buf: Vec<u8>,
}

impl UnitFramer {
    pub fn new(unit: StreamUnit) -> Self {
        Self {
            unit,
            buf: Vec::new(),
        }
    }

    /// Bytes held that don't yet make a whole unit.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Where the first whole unit in the buffer ends, if there is one.
    fn unit_end(&self) -> Option<usize> {
        match self.unit {
            StreamUnit::Byte => (!self.buf.is_empty()).then_some(1),
            StreamUnit::Line => self.buf.iter().position(|&b| b == b'\n').map(|i| i + 1),
            StreamUnit::SseEvent => {
                // An event ends at a blank line: "\n\n" or "\r\n\r\n".
                let mut i = 0;
                while let Some(rel) = self.buf[i..].iter().position(|&b| b == b'\n') {
                    let nl = i + rel;
                    match self.buf.get(nl + 1) {
                        Some(b'\n') => return Some(nl + 2),
                        Some(b'\r') if self.buf.get(nl + 2) == Some(&b'\n') => return Some(nl + 3),
                        _ => i = nl + 1,
                    }
                }
                None
            }
        }
    }

    /// Takes the next whole unit out of the buffer.
    pub fn next_unit(&mut self) -> Option<Vec<u8>> {
        let end = self.unit_end()?;
        Some(self.buf.drain(..end).collect())
    }

    /// At the end of the stream: what is left is one last unit (a final line with no newline).
    pub fn finish(&mut self) -> Option<Vec<u8>> {
        (!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf))
    }

    /// How many units `data` completes, for a reader that only counts.
    pub fn count(&mut self, data: &[u8]) -> u64 {
        if self.unit == StreamUnit::Byte {
            return data.len() as u64;
        }
        self.push(data);
        let mut n = 0;
        while self.next_unit().is_some() {
            n += 1;
        }
        n
    }
}

/// A streaming `402` challenge: `WWW-Authenticate: XCR-402-Stream …`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamChallenge {
    pub challenge_id: String,
    pub resource: String,
    /// The gateway's pocket address (64 hex digits): the channel's payee.
    pub payee: String,
    pub network: String,
    pub terms: StreamTerms,
    /// `terms.max_unpaid_bits()`, stated so the bound needs no arithmetic to read.
    pub max_unpaid_bits: u64,
    pub min_deposit_bits: u64,
    /// The channel must not expire sooner than this many seconds after the session opens.
    pub min_channel_ttl_secs: u64,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl StreamChallenge {
    fn canonical(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.challenge_id,
            self.resource,
            self.payee,
            self.network,
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.terms.max_units,
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
        )
    }

    pub fn to_www_authenticate_header(&self) -> String {
        format!(
            r#"{STREAM_SCHEME} challenge_id="{}", resource="{}", payee="{}", network="{}", unit="{}", price_pico_per_unit="{}", voucher_interval_units="{}", credit_units="{}", max_unpaid_bits="{}", max_units="{}", min_deposit_bits="{}", min_channel_ttl_secs="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.resource),
            escape_attr(&self.payee),
            escape_attr(&self.network),
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.max_unpaid_bits,
            self.terms.max_units,
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix(STREAM_SCHEME)?;
        if !rest.starts_with(' ') {
            return None;
        }
        let a = parse_kv_attributes(rest);
        let num = |k: &str| a.get(k)?.parse::<u64>().ok();
        let terms = StreamTerms {
            unit: StreamUnit::parse(a.get("unit")?)?,
            price_pico_per_unit: num("price_pico_per_unit")?,
            voucher_interval_units: num("voucher_interval_units")?,
            credit_units: num("credit_units")?,
            max_units: num("max_units")?,
        };
        let ch = Self {
            challenge_id: a.get("challenge_id")?.clone(),
            resource: a.get("resource")?.clone(),
            payee: a.get("payee")?.clone(),
            network: a.get("network")?.clone(),
            terms,
            max_unpaid_bits: num("max_unpaid_bits")?,
            min_deposit_bits: num("min_deposit_bits")?,
            min_channel_ttl_secs: num("min_channel_ttl_secs")?,
            expires_unix: num("expires_unix")?,
            mac_hex: a.get("mac")?.clone(),
        };
        // The stated bound must be the one the terms give: a challenge that says otherwise is
        // refused rather than believed.
        (terms.validate().is_ok()
            && ch.max_unpaid_bits == terms.max_unpaid_bits()
            && !ch.challenge_id.is_empty()
            && ch.payee.len() == 64
            && ch.mac_hex.len() == 64)
            .then_some(ch)
    }

    pub fn to_json_body(&self) -> String {
        format!(
            r#"{{"status":402,"scheme":"{STREAM_SCHEME}","challenge_id":"{}","resource":"{}","payee":"{}","network":"{}","unit":"{}","price_pico_per_unit":{},"voucher_interval_units":{},"credit_units":{},"max_unpaid_bits":{},"max_units":{},"max_session_cost_bits":{},"min_deposit_bits":{},"min_channel_ttl_secs":{},"expires_unix":{},"mac":"{}","www_authenticate":"{}","bound":"The seller delivers at most credit_units units beyond what the highest voucher pays for, so it can lose at most max_unpaid_bits. A buyer that signs vouchers only for units it has received pays for nothing it did not get."}}"#,
            json_escape(&self.challenge_id),
            json_escape(&self.resource),
            json_escape(&self.payee),
            json_escape(&self.network),
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.max_unpaid_bits,
            self.terms.max_units,
            self.terms.cost_bits(self.terms.max_units),
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
            json_escape(&self.mac_hex),
            json_escape(&self.to_www_authenticate_header()),
        )
    }
}

/// What a buyer posts to `/api/402/stream/open`: the challenge it accepts and a signed channel
/// open ([`xcr_sdk::sign_paychan_open`]) paying the challenge's payee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamOpenRequest {
    /// The `WWW-Authenticate` value, as received.
    pub challenge_header: String,
    pub payer_pubkey: PublicKey,
    pub deposit: Amount,
    pub fee: Amount,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

impl StreamOpenRequest {
    pub fn to_json(&self) -> String {
        let mut pk = vec![self.payer_pubkey.scheme as u8];
        pk.extend_from_slice(self.payer_pubkey.merkle_root.as_bytes());
        format!(
            r#"{{"challenge":"{}","payer_pubkey":"{}","deposit_bits":"{}","fee_bits":"{}","expiry_unix":"{}","salt":"{}","sig":"{}"}}"#,
            json_escape(&self.challenge_header),
            hex_encode(&pk),
            self.deposit.bits(),
            self.fee.bits(),
            self.expiry_unix,
            hex_encode(&self.salt),
            hex_encode(&self.sig),
        )
    }

    pub fn from_json(body: &str) -> Option<Self> {
        let field = |k: &str| xcr_sdk::checkout::json_string_field(body, k);
        let pk = hex_decode(&field("payer_pubkey")?)?;
        if pk.len() != 33 {
            return None;
        }
        let sig = hex_decode(&field("sig")?)?;
        if sig.is_empty() || sig.len() > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        Some(Self {
            challenge_header: field("challenge")?,
            payer_pubkey: PublicKey {
                scheme: SignatureScheme::from_u8(pk[0])?,
                merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
            },
            deposit: Amount::from_bits(field("deposit_bits")?.parse().ok()?),
            fee: Amount::from_bits(field("fee_bits")?.parse().ok()?),
            expiry_unix: field("expiry_unix")?.parse().ok()?,
            salt: hex_decode(&field("salt")?)?.try_into().ok()?,
            sig,
        })
    }

    /// The payer's pocket address.
    pub fn payer(&self) -> Address {
        self.payer_pubkey.to_address()
    }

    /// The channel this request opens: the digest its signature covers.
    pub fn channel_id(&self, payee: &Address) -> Hash32 {
        paychan_open_signing_digest(
            &self.payer(),
            payee,
            self.deposit,
            self.fee,
            self.expiry_unix,
            &self.salt,
        )
    }
}

/// Why a voucher was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoucherError {
    UnknownSession,
    Malformed,
    WrongChannel,
    /// Not above the highest voucher already accepted (or the amount already settled).
    NotMonotonic,
    /// Above the channel's deposit.
    OverDeposit,
    /// Above what the whole session can cost.
    OverSessionMax,
    /// The session's time is up, or the channel is too close to its expiry to settle.
    Expired,
    BadSignature,
    /// The voucher could not be saved, so it was not accepted.
    Storage,
}

impl VoucherError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownSession => "unknown or finished stream session",
            Self::Malformed => "malformed xcrchan1_ voucher",
            Self::WrongChannel => "voucher is for a different channel",
            Self::NotMonotonic => "voucher does not exceed the highest one already accepted",
            Self::OverDeposit => "voucher exceeds the channel deposit",
            Self::OverSessionMax => "voucher exceeds what this session can cost",
            Self::Expired => "session or channel has expired",
            Self::BadSignature => "invalid voucher signature",
            Self::Storage => "voucher could not be stored; try again",
        }
    }
}

/// A channel as the gateway knows it when a session opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelState {
    pub channel_id: Hash32,
    pub payer_pubkey: PublicKey,
    /// Cumulative amount already settled on chain (or owed by a voucher still to be settled).
    pub base_bits: u64,
    /// The highest cumulative amount a voucher may name: settled plus what is left in escrow.
    pub capacity_bits: u64,
    pub expiry_unix: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Opened,
    Streaming,
}

struct Session {
    resource: StreamResource,
    channel: ChannelState,
    /// The highest voucher accepted: the only one kept.
    highest: Option<PayChanVoucher>,
    delivered_units: u64,
    phase: Phase,
    close_requested: bool,
    deadline_unix: u64,
}

impl Session {
    fn paid_bits(&self) -> u64 {
        self.highest.as_ref().map_or(0, |v| {
            v.cumulative_amount
                .bits()
                .saturating_sub(self.channel.base_bits)
        })
    }
}

struct EndedSession {
    id: String,
    channel_id: Hash32,
    channel_expiry_unix: u64,
    /// The node has closed the channel, which returns what was left of the deposit to the payer.
    deposit_returned: bool,
    reason: &'static str,
    delivered_units: u64,
    paid_bits: u64,
    owed_bits: u64,
    settlement: String,
    settled: bool,
    /// The node has been asked to settle at least once (or there was nothing to settle).
    attempted: bool,
}

#[derive(Clone, Copy)]
struct KnownChannel {
    payer_pubkey: PublicKey,
    capacity_bits: u64,
    settled_bits: u64,
    expiry_unix: u64,
}

/// A channel a session was opened on, whose deposit has not gone back to its payer yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenChannel {
    expiry_unix: u64,
    /// What this gateway knows the node has paid out of the channel so far, in bits.
    settled_bits: u64,
    /// The stream it was last used for.
    resource: String,
}

impl OpenChannel {
    fn to_line(&self) -> String {
        format!(
            "{} {} {}",
            self.expiry_unix, self.settled_bits, self.resource
        )
    }

    fn from_line(line: &str) -> Option<Self> {
        let mut parts = line.trim().splitn(3, ' ');
        Some(Self {
            expiry_unix: parts.next()?.parse().ok()?,
            settled_bits: parts.next()?.parse().ok()?,
            resource: parts.next()?.to_owned(),
        })
    }
}

/// What a settled voucher paid this gateway: one line of the seller's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamIncome {
    pub channel_id: Hash32,
    /// The stream that was sold.
    pub resource: String,
    pub amount: Amount,
    /// The channel's cumulative amount after this payment: with the channel id, what names it.
    pub cumulative_bits: u64,
}

impl StreamIncome {
    fn file_name(&self) -> String {
        format!(
            "{}.{}.income",
            self.channel_id.to_hex(),
            self.cumulative_bits
        )
    }

    fn from_file(name: &str, text: &str) -> Option<Self> {
        let mut name_parts = name.strip_suffix(".income")?.splitn(2, '.');
        let channel_id = xcr_sdk::hex_decode_array::<32>(name_parts.next()?).map(Hash32)?;
        let cumulative_bits = name_parts.next()?.parse().ok()?;
        let (amount, resource) = text.trim().split_once(' ')?;
        Some(Self {
            channel_id,
            resource: resource.to_owned(),
            amount: Amount::from_bits(amount.parse().ok()?),
            cumulative_bits,
        })
    }
}

struct HubState {
    resources: Vec<StreamResource>,
    used_challenges: BTreeSet<String>,
    used_order: VecDeque<String>,
    sessions: BTreeMap<String, Session>,
    ended: VecDeque<EndedSession>,
    /// Highest vouchers of finished sessions, not yet settled on chain.
    pending: BTreeMap<Hash32, PayChanVoucher>,
    channels: BTreeMap<Hash32, KnownChannel>,
    /// Channels to close once they expire, so their payers get the rest of the deposit back.
    open_channels: BTreeMap<Hash32, OpenChannel>,
    /// Settled payments not yet in the seller's history ([`StreamHub::drain_income`]).
    income: VecDeque<StreamIncome>,
}

/// What [`StreamHub::wait_for_allowance`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Allowance {
    /// This many more units may be delivered now.
    Deliver(u64),
    /// The stream is over, for this reason.
    End(&'static str),
}

/// All streaming sessions of one gateway: issues challenges, checks vouchers, releases units and
/// settles. Shared between the gateway's request loop and the threads that write streams.
pub struct StreamHub {
    state: Mutex<HubState>,
    wake: Condvar,
    node_addr: SocketAddr,
    payee: Address,
    network: String,
    secret: [u8; 32],
    /// Folder for vouchers awaiting settlement (`None` keeps them in memory only, for tests).
    store_dir: Option<PathBuf>,
}

impl StreamHub {
    /// A hub paying `payee` (this gateway's pocket) through the node at `node_addr`. Vouchers left
    /// in `store_dir` by an earlier run are loaded and settled.
    pub fn new(
        resources: Vec<StreamResource>,
        payee: Address,
        network: impl Into<String>,
        node_addr: SocketAddr,
        store_dir: Option<PathBuf>,
    ) -> Arc<Self> {
        let mut pending = BTreeMap::new();
        let mut open_channels = BTreeMap::new();
        let mut income = VecDeque::new();
        if let Some(dir) = &store_dir
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            let most = MAX_PENDING_SETTLEMENTS + MAX_KNOWN_CHANNELS + MAX_QUEUED_INCOME;
            for entry in entries.flatten().take(most * 2) {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if name.ends_with(".voucher") {
                    if let Some(v) = PayChanVoucher::from_uri(&text)
                        && pending.len() < MAX_PENDING_SETTLEMENTS
                    {
                        pending.insert(v.channel_id, v);
                    }
                } else if let Some(hex) = name.strip_suffix(".channel") {
                    if let Some(id) = xcr_sdk::hex_decode_array::<32>(hex).map(Hash32)
                        && let Some(ch) = OpenChannel::from_line(&text)
                        && open_channels.len() < MAX_KNOWN_CHANNELS
                    {
                        open_channels.insert(id, ch);
                    }
                } else if let Some(paid) = StreamIncome::from_file(&name, &text)
                    && income.len() < MAX_QUEUED_INCOME
                {
                    income.push_back(paid);
                }
            }
        }
        Arc::new(Self {
            state: Mutex::new(HubState {
                resources,
                used_challenges: BTreeSet::new(),
                used_order: VecDeque::new(),
                sessions: BTreeMap::new(),
                ended: VecDeque::new(),
                pending,
                channels: BTreeMap::new(),
                open_channels,
                income,
            }),
            wake: Condvar::new(),
            node_addr,
            payee,
            network: network.into(),
            secret: os_random_32(),
            store_dir,
        })
    }

    /// Starts the thread that ends sessions whose time is up, retries settlements the node did
    /// not take, and closes expired channels so their payers get the unspent deposit back. It
    /// stops when the hub is dropped.
    pub fn spawn_housekeeping(self: &Arc<Self>) {
        let weak: Weak<Self> = Arc::downgrade(self);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let Some(hub) = weak.upgrade() else {
                    return;
                };
                hub.housekeeping(now_unix());
            }
        });
    }

    /// One round of housekeeping: see [`Self::spawn_housekeeping`].
    pub fn housekeeping(&self, now: u64) {
        let (expired, pending): (Vec<String>, Vec<Hash32>) = {
            let st = self.lock();
            (
                st.sessions
                    .iter()
                    .filter(|(_, s)| s.phase == Phase::Opened && now >= s.deadline_unix)
                    .map(|(id, _)| id.clone())
                    .collect(),
                st.pending.keys().copied().collect(),
            )
        };
        for id in expired {
            self.end_session(&id, "expired");
        }
        for channel_id in pending {
            self.settle(&channel_id);
        }
        self.return_expired_deposits(now);
    }

    /// Closes every channel whose time is up, which is what makes the node pay the rest of its
    /// deposit back to the payer: the payer does not have to ask.
    ///
    /// At `core-0.5.3` a close before the channel's expiry pays the seller and leaves the rest
    /// in escrow; only a close at or after the expiry returns it. That close needs no voucher
    /// and no signature, so the gateway sends it itself. A voucher the node has not taken yet
    /// goes first, and holds the refund back for at most [`REFUND_GRACE_SECS`].
    fn return_expired_deposits(&self, now: u64) {
        let due: Vec<(Hash32, bool)> = {
            let st = self.lock();
            st.open_channels
                .iter()
                .filter(|(id, ch)| {
                    now >= ch.expiry_unix
                        && !st.sessions.values().any(|s| s.channel.channel_id == **id)
                })
                .map(|(id, ch)| {
                    let hold = st.pending.contains_key(id)
                        && now < ch.expiry_unix.saturating_add(REFUND_GRACE_SECS);
                    (*id, hold)
                })
                .collect()
        };
        for (channel_id, hold) in due {
            if hold {
                continue;
            }
            let resp = rpc_call(
                self.node_addr,
                &NodeRpcRequest::ClosePayChannel {
                    channel_id,
                    cumulative_amount: Amount::ZERO,
                    voucher_sig65: Vec::new(),
                },
                RPC_TIMEOUT,
            );
            match resp {
                // Closed now, or closed already (by the payer, or by a voucher settled after
                // the expiry): either way the deposit is back.
                Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                    self.forget_channel(&channel_id, true);
                }
                // The node never had it (the open was refused, or its ledger was reset).
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                    if message.contains("PayChan not found") =>
                {
                    self.forget_channel(&channel_id, false);
                }
                // Not expired by the node's clock yet, or some other refusal: next round.
                Ok(_) => {}
                // The node is away: no point asking it about the other channels now.
                Err(_) => return,
            }
        }
    }

    fn channel_path(&self, channel_id: &Hash32) -> Option<PathBuf> {
        self.store_dir
            .as_ref()
            .map(|d| d.join(format!("{}.channel", channel_id.to_hex())))
    }

    /// Writes `text` to `path` whole, or not at all.
    fn write_file(path: &std::path::Path, text: &str) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)
    }

    /// Records that `channel` is open on chain and must be closed when it expires. Kept on disk
    /// too, so a gateway that restarts still returns the deposit.
    fn remember_channel(&self, channel: &ChannelState, resource: &str) {
        let mut st = self.lock();
        let record = st
            .open_channels
            .entry(channel.channel_id)
            .or_insert(OpenChannel {
                expiry_unix: channel.expiry_unix,
                settled_bits: channel.base_bits,
                resource: String::new(),
            });
        record.resource = resource.to_owned();
        let line = record.to_line();
        drop(st);
        if let Some(path) = self.channel_path(&channel.channel_id) {
            let _ = Self::write_file(&path, &line);
        }
    }

    fn forget_channel(&self, channel_id: &Hash32, returned: bool) {
        let mut st = self.lock();
        st.open_channels.remove(channel_id);
        if returned {
            for e in st.ended.iter_mut().filter(|e| e.channel_id == *channel_id) {
                e.deposit_returned = true;
            }
        }
        drop(st);
        if let Some(path) = self.channel_path(channel_id) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Channels this gateway still has to close when they expire.
    pub fn channels_awaiting_expiry(&self) -> usize {
        self.lock().open_channels.len()
    }

    /// Hands every settled payment not yet in the seller's history to `record`, once each.
    ///
    /// The hub has no wallet key, so it cannot write the (encrypted) history itself: the gateway
    /// calls this from its own loop while the wallet is unlocked. Until then the payments wait
    /// here, and on disk.
    pub fn drain_income(&self, mut record: impl FnMut(&StreamIncome)) {
        let queued: Vec<StreamIncome> = self.lock().income.drain(..).collect();
        for paid in queued {
            record(&paid);
            if let Some(dir) = &self.store_dir {
                let _ = std::fs::remove_file(dir.join(paid.file_name()));
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The gateway's pocket address as the challenge states it.
    pub fn payee_hex(&self) -> String {
        Hash32(self.payee.0).to_hex()
    }

    fn mac(&self, ch: &StreamChallenge) -> String {
        domain_hash(
            "XCR.GATEWAY.HTTP402.STREAM_CHALLENGE.V1",
            &[&self.secret, ch.canonical().as_bytes()],
        )
        .to_string()
    }

    /// A fresh challenge for the resource called `resource`, or `None` if there is none.
    pub fn issue_challenge(&self, resource: &str, now: u64) -> Option<StreamChallenge> {
        let res = {
            let st = self.lock();
            st.resources.iter().find(|r| r.name == resource)?.clone()
        };
        let mut id = String::from("X402S-");
        id.push_str(&hex_encode(&os_random_16()));
        let mut ch = StreamChallenge {
            challenge_id: id,
            resource: res.name.clone(),
            payee: self.payee_hex(),
            network: self.network.clone(),
            terms: res.terms,
            max_unpaid_bits: res.terms.max_unpaid_bits(),
            min_deposit_bits: res.terms.min_deposit_bits(),
            min_channel_ttl_secs: res.min_channel_ttl_secs(),
            expires_unix: now.saturating_add(STREAM_CHALLENGE_TTL_SECS),
            mac_hex: String::new(),
        };
        ch.mac_hex = self.mac(&ch);
        Some(ch)
    }

    /// Checks an open request against the challenge it answers, without touching the node:
    /// the challenge is ours, unexpired and unused; the channel pays this gateway, is signed by
    /// the payer, holds enough and lasts long enough. Returns the resource and the channel id.
    pub(crate) fn check_open(
        &self,
        req: &StreamOpenRequest,
        now: u64,
    ) -> Result<(StreamResource, Hash32), &'static str> {
        let ch = StreamChallenge::parse_header(&req.challenge_header)
            .ok_or("malformed XCR-402-Stream challenge")?;
        if !ct_eq_slice(ch.mac_hex.as_bytes(), self.mac(&ch).as_bytes()) {
            return Err("invalid stream challenge MAC");
        }
        if ch.expires_unix <= now {
            return Err("stream challenge has expired");
        }
        let st = self.lock();
        if st.used_challenges.contains(&ch.challenge_id) {
            return Err("stream challenge already used (replay rejected)");
        }
        let res = st
            .resources
            .iter()
            .find(|r| r.name == ch.resource)
            .ok_or("unknown stream resource")?
            .clone();
        if res.terms != ch.terms || res.min_channel_ttl_secs() != ch.min_channel_ttl_secs {
            return Err("stream terms have changed; ask for a new challenge");
        }
        if st.sessions.len() >= MAX_STREAM_SESSIONS {
            return Err("too many stream sessions are open; try again later");
        }
        if st.pending.len() >= MAX_PENDING_SETTLEMENTS {
            return Err("settlement backlog is full; try again later");
        }
        if st.open_channels.len() >= MAX_KNOWN_CHANNELS {
            return Err("too many channels are waiting for their expiry; try again later");
        }
        drop(st);
        let payer = req.payer();
        if payer == self.payee {
            return Err("a channel must be opened from a different pocket than the payee's");
        }
        if req.deposit.bits() < res.terms.min_deposit_bits() {
            return Err("channel deposit is below min_deposit_bits");
        }
        if req.expiry_unix < now.saturating_add(res.min_channel_ttl_secs()) {
            return Err("channel expires too soon (see min_channel_ttl_secs)");
        }
        let channel_id = req.channel_id(&self.payee);
        let sig_ok = Signature::from_bytes(&req.sig)
            .is_some_and(|s| req.payer_pubkey.verify(channel_id.as_bytes(), &s));
        if !sig_ok {
            return Err("invalid channel open signature (is the payee this gateway's pocket?)");
        }
        Ok((res, channel_id))
    }

    /// Submits the channel open to the node and says what the channel now holds.
    ///
    /// A channel the node opens now is known exactly: nothing settled, the whole deposit left.
    /// One that was already open is looked up, first in the node's channel list and then in this
    /// gateway's own record of channels it settled; if neither knows it, it is refused.
    fn open_on_chain(
        &self,
        req: &StreamOpenRequest,
        channel_id: Hash32,
        settle_margin_secs: u64,
        now: u64,
    ) -> Result<ChannelState, String> {
        let resp = rpc_call(
            self.node_addr,
            &NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer: req.payer(),
                payer_pubkey: req.payer_pubkey,
                payee: self.payee,
                deposit: req.deposit,
                fee: req.fee,
                expiry_unix: req.expiry_unix,
                salt: req.salt,
                sig65: req.sig.clone(),
            },
            RPC_TIMEOUT,
        );
        let message = match resp {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => message,
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                return Err(format!("node refused the channel: {message}"));
            }
            Ok(_) => return Err("unexpected reply from the node".into()),
            Err(e) => return Err(format!("node unreachable: {e}")),
        };
        let mut state = ChannelState {
            channel_id,
            payer_pubkey: req.payer_pubkey,
            base_bits: 0,
            capacity_bits: req.deposit.bits(),
            expiry_unix: req.expiry_unix,
        };
        if message.contains("already open") {
            let listed =
                match rpc_call(self.node_addr, &NodeRpcRequest::GetPayChannels, RPC_TIMEOUT) {
                    Ok(NodeRpcResponse::PayChannelList { channels }) => {
                        channels.into_iter().find(|c| c.0 == channel_id)
                    }
                    _ => None,
                };
            let st = self.lock();
            if let Some((_, _, pubkey, payee, left, expiry, closed, settled)) = listed {
                if closed || payee != self.payee || pubkey != req.payer_pubkey {
                    return Err("that channel is closed or is not this gateway's".into());
                }
                state.base_bits = settled.bits();
                state.capacity_bits = settled.bits().saturating_add(left.bits());
                state.expiry_unix = expiry;
            } else if let Some(k) = st
                .channels
                .get(&channel_id)
                .filter(|k| k.payer_pubkey == req.payer_pubkey)
            {
                state.base_bits = k.settled_bits;
                state.capacity_bits = k.capacity_bits;
                state.expiry_unix = k.expiry_unix;
            } else {
                return Err(
                    "that channel is already open and its balance can't be looked up; open a new channel through this gateway"
                        .into(),
                );
            }
            // A voucher this gateway still has to settle has already spent part of the channel.
            if let Some(v) = st.pending.get(&channel_id) {
                state.base_bits = state.base_bits.max(v.cumulative_amount.bits());
            }
            if state.expiry_unix < now.saturating_add(settle_margin_secs) {
                return Err("that channel is about to expire".into());
            }
        }
        Ok(state)
    }

    /// Opens a session: checks the request ([`Self::check_open`]), opens the channel on chain and
    /// records the session. Returns the session id and the JSON answer.
    pub fn open_session(&self, req: &StreamOpenRequest, now: u64) -> Result<String, String> {
        let (res, channel_id) = self.check_open(req, now)?;
        let channel = self.open_on_chain(req, channel_id, res.settle_margin_secs, now)?;
        self.remember_channel(&channel, &res.name);
        let challenge_id = StreamChallenge::parse_header(&req.challenge_header)
            .map(|c| c.challenge_id)
            .unwrap_or_default();
        self.insert_session(res, channel, &challenge_id, now)
            .map_err(str::to_owned)
    }

    /// Records a session on a channel whose state is known. Returns the session id.
    pub(crate) fn insert_session(
        &self,
        resource: StreamResource,
        channel: ChannelState,
        challenge_id: &str,
        now: u64,
    ) -> Result<String, &'static str> {
        let mut st = self.lock();
        if st.sessions.len() >= MAX_STREAM_SESSIONS {
            return Err("too many stream sessions are open; try again later");
        }
        if st
            .sessions
            .values()
            .any(|s| s.channel.channel_id == channel.channel_id)
        {
            return Err("that channel already has an open stream session");
        }
        if channel.capacity_bits.saturating_sub(channel.base_bits)
            < resource.terms.min_deposit_bits()
        {
            return Err("what is left in the channel is below min_deposit_bits");
        }
        if !st.used_challenges.insert(challenge_id.to_owned()) {
            return Err("stream challenge already used (replay rejected)");
        }
        st.used_order.push_back(challenge_id.to_owned());
        if st.used_order.len() > MAX_USED_CHALLENGES
            && let Some(old) = st.used_order.pop_front()
        {
            st.used_challenges.remove(&old);
        }
        if st.channels.len() >= MAX_KNOWN_CHANNELS {
            st.channels.retain(|_, k| k.expiry_unix > now);
            if st.channels.len() >= MAX_KNOWN_CHANNELS {
                st.channels.pop_first();
            }
        }
        st.channels
            .entry(channel.channel_id)
            .or_insert(KnownChannel {
                payer_pubkey: channel.payer_pubkey,
                capacity_bits: channel.capacity_bits,
                settled_bits: channel.base_bits,
                expiry_unix: channel.expiry_unix,
            });
        let id = hex_encode(&os_random_16());
        let deadline_unix = now.saturating_add(resource.max_session_secs).min(
            channel
                .expiry_unix
                .saturating_sub(resource.settle_margin_secs),
        );
        st.sessions.insert(
            id.clone(),
            Session {
                resource,
                channel,
                highest: None,
                delivered_units: 0,
                phase: Phase::Opened,
                close_requested: false,
                deadline_unix,
            },
        );
        Ok(id)
    }

    /// The JSON answer to a successful open.
    pub fn session_opened_json(&self, id: &str) -> String {
        let st = self.lock();
        let Some(s) = st.sessions.get(id) else {
            return r#"{"ok":false,"error":"unknown stream session"}"#.to_owned();
        };
        format!(
            r#"{{"ok":true,"session":"{id}","channel_id":"{}","base_bits":{},"capacity_bits":{},"deadline_unix":{},"stream":"/api/402/stream?session={id}","voucher":"/api/402/stream/voucher?session={id}","close":"/api/402/stream/close?session={id}","status":"/api/402/stream/status?session={id}"}}"#,
            s.channel.channel_id.to_hex(),
            s.channel.base_bits,
            s.channel.capacity_bits,
            s.deadline_unix,
        )
    }

    fn voucher_path(&self, channel_id: &Hash32) -> Option<PathBuf> {
        self.store_dir
            .as_ref()
            .map(|d| d.join(format!("{}.voucher", channel_id.to_hex())))
    }

    fn store_voucher(&self, v: &PayChanVoucher) -> io::Result<()> {
        match self.voucher_path(&v.channel_id) {
            Some(path) => Self::write_file(&path, &v.to_uri()),
            None => Ok(()),
        }
    }

    /// Takes a voucher for session `id`. It is accepted only if it is for the session's channel,
    /// above every voucher before it, within the deposit and the session's maximum cost, in time,
    /// and signed by the channel's payer. Returns the amount now paid in this session, in bits.
    pub fn accept_voucher(
        &self,
        id: &str,
        voucher_uri: &str,
        now: u64,
    ) -> Result<u64, VoucherError> {
        let v = PayChanVoucher::from_uri(voucher_uri).ok_or(VoucherError::Malformed)?;
        // Cheap checks first, under the lock; the signature (the costly part) outside it.
        let (channel, floor_bits) = {
            let st = self.lock();
            let s = st.sessions.get(id).ok_or(VoucherError::UnknownSession)?;
            Self::check_voucher_fields(s, &v, now)?;
            (s.channel, s.channel.base_bits.saturating_add(s.paid_bits()))
        };
        if !v.verify_offchain(
            &channel.channel_id,
            &channel.payer_pubkey,
            Amount::from_bits(channel.capacity_bits),
            Amount::from_bits(floor_bits),
        ) {
            return Err(VoucherError::BadSignature);
        }
        let mut st = self.lock();
        let s = st
            .sessions
            .get_mut(id)
            .ok_or(VoucherError::UnknownSession)?;
        // Another voucher may have been accepted meanwhile: check again against the new highest.
        Self::check_voucher_fields(s, &v, now)?;
        // Saved before it counts: a voucher only in memory would be lost with the process.
        self.store_voucher(&v).map_err(|_| VoucherError::Storage)?;
        s.highest = Some(v);
        let paid = s.paid_bits();
        drop(st);
        self.wake.notify_all();
        Ok(paid)
    }

    fn check_voucher_fields(s: &Session, v: &PayChanVoucher, now: u64) -> Result<(), VoucherError> {
        if v.channel_id != s.channel.channel_id {
            return Err(VoucherError::WrongChannel);
        }
        if now >= s.deadline_unix
            || now.saturating_add(s.resource.settle_margin_secs) > s.channel.expiry_unix
        {
            return Err(VoucherError::Expired);
        }
        let cum = v.cumulative_amount.bits();
        if cum <= s.channel.base_bits.saturating_add(s.paid_bits()) {
            return Err(VoucherError::NotMonotonic);
        }
        if cum > s.channel.capacity_bits {
            return Err(VoucherError::OverDeposit);
        }
        let terms = &s.resource.terms;
        if cum - s.channel.base_bits > terms.cost_bits(terms.max_units) {
            return Err(VoucherError::OverSessionMax);
        }
        Ok(())
    }

    /// Blocks until session `id` may be sent more units, or its stream must end.
    ///
    /// This is where the bound is enforced: units are released only while
    /// `delivered < units_covered(paid) + credit_units` (and below `max_units`). A stream that
    /// has used its credit waits here for a voucher, for at most the resource's stall timeout.
    pub(crate) fn wait_for_allowance(&self, id: &str) -> Allowance {
        let mut st = self.lock();
        let mut stall_until: Option<Instant> = None;
        loop {
            let Some(s) = st.sessions.get(id) else {
                return Allowance::End("closed");
            };
            if s.close_requested {
                return Allowance::End("closed");
            }
            if now_unix() >= s.deadline_unix {
                return Allowance::End("expired");
            }
            let terms = &s.resource.terms;
            if s.delivered_units >= terms.max_units {
                return Allowance::End("max_units");
            }
            let allowed = terms
                .units_covered(s.paid_bits())
                .saturating_add(terms.credit_units)
                .min(terms.max_units);
            if allowed > s.delivered_units {
                return Allowance::Deliver(allowed - s.delivered_units);
            }
            let until = *stall_until.get_or_insert_with(|| {
                Instant::now() + Duration::from_secs(s.resource.stall_timeout_secs)
            });
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return Allowance::End("unpaid");
            };
            if left.is_zero() {
                return Allowance::End("unpaid");
            }
            st = self
                .wake
                .wait_timeout(st, left.min(Duration::from_secs(1)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// After a stream has run to its end: waits (for at most the stall timeout) for the voucher
    /// that pays for the last units, which a buyer paying in arrears can only send now.
    fn wait_for_final_payment(&self, id: &str) {
        let mut st = self.lock();
        let mut until: Option<Instant> = None;
        loop {
            let Some(s) = st.sessions.get(id) else {
                return;
            };
            if s.close_requested
                || now_unix() >= s.deadline_unix
                || s.paid_bits() >= s.resource.terms.cost_bits(s.delivered_units)
            {
                return;
            }
            let until = *until.get_or_insert_with(|| {
                Instant::now() + Duration::from_secs(s.resource.stall_timeout_secs)
            });
            let Some(left) = until
                .checked_duration_since(Instant::now())
                .filter(|l| !l.is_zero())
            else {
                return;
            };
            st = self
                .wake
                .wait_timeout(st, left.min(Duration::from_secs(1)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn record_delivered(&self, id: &str, units: u64) {
        if let Some(s) = self.lock().sessions.get_mut(id) {
            s.delivered_units = s.delivered_units.saturating_add(units);
        }
    }

    /// Marks session `id` as streaming. A session streams once.
    pub(crate) fn begin_streaming(&self, id: &str) -> Result<StreamResource, &'static str> {
        let mut st = self.lock();
        let s = st
            .sessions
            .get_mut(id)
            .ok_or("unknown or finished stream session")?;
        if s.phase != Phase::Opened {
            return Err("this session's stream has already been started");
        }
        s.phase = Phase::Streaming;
        Ok(s.resource.clone())
    }

    /// Ends session `id` and settles its highest voucher on chain. Returns the status JSON.
    pub fn end_session(&self, id: &str, reason: &'static str) -> String {
        let channel_id = {
            let mut st = self.lock();
            let Some(s) = st.sessions.remove(id) else {
                drop(st);
                return self.status_json(id);
            };
            let paid_bits = s.paid_bits();
            let has_voucher = s.highest.is_some();
            if let Some(v) = s.highest {
                st.pending.insert(v.channel_id, v);
            }
            if st.ended.len() >= MAX_ENDED_SESSIONS {
                st.ended.pop_front();
            }
            st.ended.push_back(EndedSession {
                id: id.to_owned(),
                channel_id: s.channel.channel_id,
                channel_expiry_unix: s.channel.expiry_unix,
                deposit_returned: false,
                reason,
                delivered_units: s.delivered_units,
                paid_bits,
                owed_bits: s.resource.terms.cost_bits(s.delivered_units),
                settlement: if has_voucher {
                    "pending".to_owned()
                } else {
                    "nothing to settle".to_owned()
                },
                settled: !has_voucher,
                attempted: !has_voucher,
            });
            has_voucher.then_some(s.channel.channel_id)
        };
        self.wake.notify_all();
        if let Some(channel_id) = channel_id {
            self.settle(&channel_id);
        }
        self.status_json(id)
    }

    /// Asks a session to stop. One that is streaming stops at its next unit and settles from its
    /// own thread; one that is not is ended here.
    pub fn request_close(&self, id: &str) -> String {
        let streaming = {
            let mut st = self.lock();
            match st.sessions.get_mut(id) {
                Some(s) => {
                    s.close_requested = true;
                    s.phase == Phase::Streaming
                }
                None => {
                    drop(st);
                    return self.status_json(id);
                }
            }
        };
        self.wake.notify_all();
        if streaming {
            self.status_json(id)
        } else {
            self.end_session(id, "closed")
        }
    }

    /// Submits the pending voucher of `channel_id` with the node's channel close. A voucher the
    /// node takes (or has already been paid past) is done; any other answer leaves it pending
    /// for the next round of housekeeping.
    fn settle(&self, channel_id: &Hash32) {
        let Some(v) = self.lock().pending.get(channel_id).cloned() else {
            return;
        };
        let resp = rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClosePayChannel {
                channel_id: v.channel_id,
                cumulative_amount: v.cumulative_amount,
                voucher_sig65: v.signature_65.clone(),
            },
            RPC_TIMEOUT,
        );
        // `on_chain` is what the node says the channel has paid out in all (for a channel it had
        // already closed, that can be less than this voucher: it came too late).
        let (done, on_chain, note) = match resp {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                amount,
                message,
                ..
            }) => (true, Some(amount.bits()), message),
            // The chain is already at or past this voucher (a later one was settled, or the
            // channel was closed with it): there is nothing more this voucher can claim.
            Ok(NodeRpcResponse::ContractReceipt { message, .. })
                if message.contains("stale PayChan voucher") =>
            {
                (true, None, message)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => (false, None, message),
            Ok(_) => (false, None, "unexpected reply from the node".to_owned()),
            Err(e) => (false, None, format!("node unreachable: {e}")),
        };
        let mut st = self.lock();
        let mut record_line = None;
        let mut paid = None;
        if let Some(on_chain) = on_chain
            && let Some(ch) = st.open_channels.get_mut(channel_id)
        {
            let now_settled = on_chain.min(v.cumulative_amount.bits());
            let gained = now_settled.saturating_sub(ch.settled_bits);
            if gained > 0 {
                ch.settled_bits = now_settled;
                record_line = Some(ch.to_line());
                paid = Some(StreamIncome {
                    channel_id: *channel_id,
                    resource: ch.resource.clone(),
                    amount: Amount::from_bits(gained),
                    cumulative_bits: now_settled,
                });
            }
        }
        if let Some(paid) = &paid {
            // On disk before it is queued, like the voucher was: income is not to be lost with
            // the process either.
            if let Some(dir) = &self.store_dir {
                let line = format!("{} {}", paid.amount.bits(), paid.resource);
                let _ = Self::write_file(&dir.join(paid.file_name()), &line);
            }
            if let (Some(path), Some(line)) = (self.channel_path(channel_id), &record_line) {
                let _ = Self::write_file(&path, line);
            }
            if st.income.len() >= MAX_QUEUED_INCOME {
                st.income.pop_front();
            }
            st.income.push_back(paid.clone());
        }
        if done {
            // Only drop the voucher that was submitted: a newer one may have replaced it.
            if st.pending.get(channel_id) == Some(&v) {
                st.pending.remove(channel_id);
                if let Some(path) = self.voucher_path(channel_id)
                    && !st
                        .sessions
                        .values()
                        .any(|s| s.channel.channel_id == *channel_id)
                {
                    let _ = std::fs::remove_file(path);
                }
            }
            if let Some(k) = st.channels.get_mut(channel_id) {
                k.settled_bits = k.settled_bits.max(v.cumulative_amount.bits());
            }
        }
        for e in st.ended.iter_mut().filter(|e| e.channel_id == *channel_id) {
            e.attempted = true;
            if !e.settled {
                e.settled = done;
                e.settlement = note.clone();
            }
        }
    }

    /// `GET /api/402/stream/status`: what a session has delivered and been paid.
    pub fn status_json(&self, id: &str) -> String {
        let st = self.lock();
        if let Some(s) = st.sessions.get(id) {
            let terms = &s.resource.terms;
            return format!(
                r#"{{"found":true,"state":"{}","delivered_units":{},"paid_bits":{},"owed_bits":{},"credit_units":{},"deadline_unix":{}}}"#,
                if s.phase == Phase::Streaming {
                    "streaming"
                } else {
                    "open"
                },
                s.delivered_units,
                s.paid_bits(),
                terms.cost_bits(s.delivered_units),
                terms.credit_units,
                s.deadline_unix,
            );
        }
        if let Some(e) = st.ended.iter().rev().find(|e| e.id == id) {
            return format!(
                r#"{{"found":true,"state":"{}","reason":"{}","delivered_units":{},"paid_bits":{},"owed_bits":{},"settled":{},"settlement":"{}","channel_expiry_unix":{},"deposit_returned":{}}}"#,
                if e.attempted { "ended" } else { "settling" },
                e.reason,
                e.delivered_units,
                e.paid_bits,
                e.owed_bits,
                e.settled,
                json_escape(&e.settlement),
                e.channel_expiry_unix,
                e.deposit_returned,
            );
        }
        r#"{"found":false}"#.to_owned()
    }

    /// Vouchers of finished sessions that the node has not settled yet.
    pub fn pending_settlements(&self) -> usize {
        self.lock().pending.len()
    }
}

/// Reads the upstream one unit at a time.
struct UpstreamUnits {
    resp: HttpResponseStream,
    framer: UnitFramer,
    unit: StreamUnit,
    eof: bool,
}

impl UpstreamUnits {
    /// The next piece to deliver and how many units it is: up to `max_units` bytes of a byte
    /// stream, or one line or event. `Ok(None)` at the clean end of the upstream.
    fn next(&mut self, max_units: u64) -> io::Result<Option<(Vec<u8>, u64)>> {
        let mut buf = [0u8; 16 * 1024];
        if self.unit == StreamUnit::Byte {
            let want = buf
                .len()
                .min(usize::try_from(max_units).unwrap_or(usize::MAX));
            let n = self.resp.read(&mut buf[..want])?;
            return Ok((n > 0).then(|| (buf[..n].to_vec(), n as u64)));
        }
        loop {
            if let Some(unit) = self.framer.next_unit() {
                return Ok(Some((unit, 1)));
            }
            if self.eof {
                return Ok(self.framer.finish().map(|u| (u, 1)));
            }
            if self.framer.buffered() >= MAX_UNIT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream unit exceeds MAX_UNIT_BYTES",
                ));
            }
            let room = (MAX_UNIT_BYTES - self.framer.buffered()).min(buf.len());
            let n = self.resp.read(&mut buf[..room])?;
            if n == 0 {
                self.eof = true;
            } else {
                self.framer.push(&buf[..n]);
            }
        }
    }
}

/// Serves `GET|POST /api/402/stream?session=ID` on `client`, from its own thread, for a session
/// [`StreamHub::begin_streaming`] has just marked as streaming: fetches the resource's upstream and passes it on unit by unit, each only once
/// [`StreamHub::wait_for_allowance`] releases it. When the stream ends, for whatever reason, the
/// session is ended and its highest voucher settled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_stream(
    hub: &Arc<StreamHub>,
    session_id: &str,
    res: &StreamResource,
    mut client: TcpStream,
    method: &str,
    request_content_type: Option<&str>,
    request_body: &[u8],
    response_headers: &str,
) {
    let refuse = |client: &mut TcpStream, status: &str, why: &str| {
        let body = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why));
        write_http_response(
            client,
            status,
            "application/json",
            response_headers,
            body.as_bytes(),
        );
    };
    let upstream_headers = request_content_type
        .filter(|ct| ct.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let resp = HttpResponseStream::start_url(
        &res.upstream_url,
        method,
        &upstream_headers,
        request_body,
        UPSTREAM_TIMEOUT,
    );
    let resp = match resp {
        Ok(r) if r.status == 200 => r,
        other => {
            hub.end_session(session_id, "upstream_error");
            let why = match other {
                Ok(r) => format!("upstream answered {}", r.status),
                Err(e) => format!("upstream unreachable: {e}"),
            };
            return refuse(&mut client, "502 Bad Gateway", &why);
        }
    };
    let content_type = resp
        .header("content-type")
        .filter(|ct| ct.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .unwrap_or("application/octet-stream")
        .to_owned();
    let headers = format!(
        "{response_headers}X-XCR-Stream-Unit: {}\r\nX-Accel-Buffering: no\r\n",
        res.terms.unit.as_str()
    );
    let mut upstream = UpstreamUnits {
        resp,
        framer: UnitFramer::new(res.terms.unit),
        unit: res.terms.unit,
        eof: false,
    };
    let mut out = match ChunkedResponse::begin(client, "200 OK", &content_type, &headers) {
        Ok(o) => o,
        Err(_) => {
            hub.end_session(session_id, "client_gone");
            return;
        }
    };
    let reason = loop {
        let allowed = match hub.wait_for_allowance(session_id) {
            Allowance::Deliver(n) => n,
            Allowance::End(reason) => break reason,
        };
        match upstream.next(allowed) {
            Ok(Some((bytes, units))) => {
                if out.write_chunk(&bytes).is_err() {
                    break "client_gone";
                }
                hub.record_delivered(session_id, units);
            }
            Ok(None) => break "complete",
            Err(_) => break "upstream_error",
        }
    };
    // Only a stream that ran to the upstream's end is closed cleanly; any other is cut, so the
    // buyer's HTTP client reports a truncated body.
    if reason == "complete" {
        let _ = out.finish();
    } else {
        drop(out);
    }
    if matches!(reason, "complete" | "max_units") {
        hub.wait_for_final_payment(session_id);
    }
    hub.end_session(session_id, reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::sign_paychan_open;

    fn terms() -> StreamTerms {
        StreamTerms {
            unit: StreamUnit::Line,
            price_pico_per_unit: 2_500_000, // 2.5 bits a line
            voucher_interval_units: 4,
            credit_units: 6,
            max_units: 1_000,
        }
    }

    fn resource() -> StreamResource {
        StreamResource {
            name: "v1/lines".into(),
            upstream_url: "http://127.0.0.1:9/lines".into(),
            terms: terms(),
            max_session_secs: 600,
            stall_timeout_secs: 1,
            settle_margin_secs: SETTLE_MARGIN_SECS,
        }
    }

    const PAYER_SEED: [u8; 32] = [0x91; 32];
    const NOW: u64 = 1_900_000_000;

    fn hub() -> Arc<StreamHub> {
        StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            "xcr-devnet-local",
            "127.0.0.1:9".parse().unwrap(),
            None,
        )
    }

    /// A signed open for `hub`'s first challenge with `deposit` bits.
    fn open_request(hub: &StreamHub, deposit: u64, expiry: u64) -> StreamOpenRequest {
        let ch = hub.issue_challenge("v1/lines", NOW).unwrap();
        let salt = [7u8; 16];
        let fee = Amount::from_bits(500);
        let (_, pk, _, sig) = sign_paychan_open(
            &PAYER_SEED,
            &hub.payee,
            Amount::from_bits(deposit),
            fee,
            expiry,
            salt,
        );
        StreamOpenRequest {
            challenge_header: ch.to_www_authenticate_header(),
            payer_pubkey: pk,
            deposit: Amount::from_bits(deposit),
            fee,
            expiry_unix: expiry,
            salt,
            sig,
        }
    }

    /// A session on a fresh channel, as if the node had just opened it.
    fn session(hub: &StreamHub, deposit: u64) -> (String, Hash32) {
        let req = open_request(hub, deposit, NOW + 3_600);
        let (res, channel_id) = hub.check_open(&req, NOW).unwrap();
        let id = hub
            .insert_session(
                res,
                ChannelState {
                    channel_id,
                    payer_pubkey: req.payer_pubkey,
                    base_bits: 0,
                    capacity_bits: deposit,
                    expiry_unix: req.expiry_unix,
                },
                "challenge-1",
                NOW,
            )
            .unwrap();
        (id, channel_id)
    }

    fn voucher(channel_id: Hash32, bits: u64) -> String {
        PayChanVoucher::sign_tick(&PAYER_SEED, channel_id, Amount::from_bits(bits)).to_uri()
    }

    #[test]
    fn cost_rounds_up_and_the_stated_bound_is_the_credit_window() {
        let t = terms();
        assert_eq!(t.cost_bits(0), 0);
        assert_eq!(t.cost_bits(1), 3); // 2.5 bits rounds up
        assert_eq!(t.cost_bits(4), 10);
        assert_eq!(t.units_covered(10), 4);
        assert_eq!(t.units_covered(9), 3);
        assert_eq!(t.max_unpaid_bits(), t.cost_bits(t.credit_units));
        assert_eq!(t.max_unpaid_bits(), 15);

        // For any amount paid, what the allowance rule lets through costs at most
        // `max_unpaid_bits` more than was paid.
        for price in [1u64, 999_999, 1_000_000, 2_500_000, 7_777_777] {
            let t = StreamTerms {
                price_pico_per_unit: price,
                ..terms()
            };
            for paid in 0..200u64 {
                let deliverable = t.units_covered(paid) + t.credit_units;
                assert!(
                    t.cost_bits(deliverable) <= paid + t.max_unpaid_bits(),
                    "price {price} paid {paid}"
                );
            }
        }

        // Credit below the voucher interval would stall a buyer paying in arrears.
        assert!(
            StreamTerms {
                credit_units: 3,
                ..terms()
            }
            .validate()
            .is_err()
        );
        assert!(
            StreamTerms {
                price_pico_per_unit: 0,
                ..terms()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn challenge_round_trips_and_states_its_bound() {
        let hub = hub();
        let ch = hub.issue_challenge("v1/lines", NOW).unwrap();
        assert!(hub.issue_challenge("nope", NOW).is_none());
        let hdr = ch.to_www_authenticate_header();
        assert!(hdr.contains(r#"price_pico_per_unit="2500000""#), "{hdr}");
        assert!(hdr.contains(r#"voucher_interval_units="4""#), "{hdr}");
        assert!(hdr.contains(r#"credit_units="6""#), "{hdr}");
        assert!(hdr.contains(r#"max_unpaid_bits="15""#), "{hdr}");
        assert_eq!(StreamChallenge::parse_header(&hdr).unwrap(), ch);
        // A whole-call challenge is not a streaming one, and the other way round.
        assert!(crate::agent_pay::Http402Challenge::parse_header(&hdr).is_none());
        // A challenge whose stated bound is not what its terms give is refused.
        let lie = hdr.replace(r#"max_unpaid_bits="15""#, r#"max_unpaid_bits="1""#);
        assert!(StreamChallenge::parse_header(&lie).is_none());
        assert!(ch.to_json_body().contains(r#""max_unpaid_bits":15"#));
    }

    #[test]
    fn spec_parsing_and_unit_framing() {
        let r = StreamResource::parse_spec(
            "v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/stream?a=1,b=2",
        )
        .unwrap();
        assert_eq!(r.name, "v1/chat");
        assert_eq!(r.upstream_url, "http://127.0.0.1:9000/v1/stream?a=1,b=2");
        assert_eq!(r.terms.unit, StreamUnit::SseEvent);
        assert_eq!(r.terms.credit_units, 40);
        assert!(StreamResource::parse_spec("x,unit=byte").is_err());
        assert!(
            StreamResource::parse_spec(
                "x,unit=byte,price_pico=1,interval=5,credit=1,max_units=9,upstream=http://h/"
            )
            .is_err()
        );
        assert!(
            StreamResource::parse_spec(
                "x,unit=byte,price_pico=1,interval=1,credit=1,max_units=9,upstream=https://h/"
            )
            .is_err()
        );

        let mut f = UnitFramer::new(StreamUnit::SseEvent);
        f.push(b"data: a\n\ndata: b\r\n\r\ndata: c\n");
        assert_eq!(f.next_unit().unwrap(), b"data: a\n\n");
        assert_eq!(f.next_unit().unwrap(), b"data: b\r\n\r\n");
        assert!(f.next_unit().is_none());
        assert_eq!(f.finish().unwrap(), b"data: c\n");

        let mut f = UnitFramer::new(StreamUnit::Line);
        assert_eq!(f.count(b"one\ntwo\nthr"), 2);
        assert_eq!(f.count(b"ee\n"), 1);
        assert!(f.finish().is_none());
        assert_eq!(UnitFramer::new(StreamUnit::Byte).count(b"12345"), 5);
    }

    #[test]
    fn open_is_checked_before_the_node_is_asked() {
        let hub = hub();
        let good = open_request(&hub, 1_000, NOW + 3_600);
        assert!(hub.check_open(&good, NOW).is_ok());

        // A forged or altered challenge.
        let mut forged = good.clone();
        forged.challenge_header = forged.challenge_header.replace(
            r#"price_pico_per_unit="2500000""#,
            r#"price_pico_per_unit="1""#,
        );
        assert!(hub.check_open(&forged, NOW).is_err());
        // Another gateway's challenge (different secret).
        let other = self::hub();
        let mut foreign = good.clone();
        foreign.challenge_header = other
            .issue_challenge("v1/lines", NOW)
            .unwrap()
            .to_www_authenticate_header();
        assert_eq!(
            hub.check_open(&foreign, NOW),
            Err("invalid stream challenge MAC")
        );
        // Expired challenge.
        assert_eq!(
            hub.check_open(&good, NOW + STREAM_CHALLENGE_TTL_SECS),
            Err("stream challenge has expired")
        );
        // Deposit below one credit window, and a channel that expires before it could be settled.
        assert!(
            hub.check_open(&open_request(&hub, 14, NOW + 3_600), NOW)
                .is_err()
        );
        assert!(
            hub.check_open(&open_request(&hub, 1_000, NOW + 800), NOW)
                .is_err()
        );
        // A signature over other terms than the ones sent (a deposit the payer never signed).
        let mut inflated = good.clone();
        inflated.deposit = Amount::from_bits(1_000_000);
        assert!(hub.check_open(&inflated, NOW).is_err());
        // A channel that pays someone else: its signature does not cover this gateway as payee.
        let (_, pk, _, sig) = sign_paychan_open(
            &PAYER_SEED,
            &Address::from_bytes([0x33; 32]),
            good.deposit,
            good.fee,
            good.expiry_unix,
            good.salt,
        );
        let mut elsewhere = good.clone();
        elsewhere.payer_pubkey = pk;
        elsewhere.sig = sig;
        assert!(hub.check_open(&elsewhere, NOW).is_err());
        // The JSON form survives the trip.
        assert_eq!(StreamOpenRequest::from_json(&good.to_json()).unwrap(), good);
    }

    #[test]
    fn vouchers_must_be_signed_for_this_channel_rising_within_deposit_and_in_time() {
        let hub = hub();
        let (id, channel_id) = session(&hub, 100);
        let now = now_unix().min(NOW);

        assert_eq!(
            hub.accept_voucher(&id, "xcrchan1_zz", now),
            Err(VoucherError::Malformed)
        );
        assert_eq!(
            hub.accept_voucher("no-such-session", &voucher(channel_id, 10), now),
            Err(VoucherError::UnknownSession)
        );
        // Another channel's voucher, properly signed by the same payer.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(Hash32::from_bytes([9; 32]), 10), now),
            Err(VoucherError::WrongChannel)
        );
        // Signed by someone who is not the channel's payer.
        let forged =
            PayChanVoucher::sign_tick(&[0x55; 32], channel_id, Amount::from_bits(10)).to_uri();
        assert_eq!(
            hub.accept_voucher(&id, &forged, now),
            Err(VoucherError::BadSignature)
        );
        // A real signature moved onto a larger amount.
        let mut tampered =
            PayChanVoucher::sign_tick(&PAYER_SEED, channel_id, Amount::from_bits(10));
        tampered.cumulative_amount = Amount::from_bits(90);
        assert_eq!(
            hub.accept_voucher(&id, &tampered.to_uri(), now),
            Err(VoucherError::BadSignature)
        );
        // Above the deposit.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 101), now),
            Err(VoucherError::OverDeposit)
        );

        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 10), now),
            Ok(10)
        );
        // The same voucher again, and a lower one: not monotonic.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 10), now),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 9), now),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 25), now),
            Ok(25)
        );

        // Past the session's deadline, or too close to the channel's expiry to settle.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 30), NOW + 600),
            Err(VoucherError::Expired)
        );
        // Only the highest voucher is kept.
        assert_eq!(
            hub.lock().sessions[&id]
                .highest
                .as_ref()
                .unwrap()
                .cumulative_amount
                .bits(),
            25
        );
    }

    #[test]
    fn a_voucher_above_what_the_session_can_cost_is_refused() {
        let res = StreamResource {
            terms: StreamTerms {
                max_units: 10,
                ..terms()
            },
            ..resource()
        };
        let hub = StreamHub::new(
            vec![res],
            Address::from_bytes([0x22; 32]),
            "xcr-devnet-local",
            "127.0.0.1:9".parse().unwrap(),
            None,
        );
        let (id, channel_id) = session(&hub, 1_000);
        // 10 units at 2.5 bits cost 25 bits.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 26), NOW),
            Err(VoucherError::OverSessionMax)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 25), NOW),
            Ok(25)
        );
    }

    #[test]
    fn a_reused_channel_only_counts_what_is_paid_above_its_settled_amount() {
        let hub = hub();
        let req = open_request(&hub, 100, NOW + 3_600);
        let (res, channel_id) = hub.check_open(&req, NOW).unwrap();
        let id = hub
            .insert_session(
                res.clone(),
                ChannelState {
                    channel_id,
                    payer_pubkey: req.payer_pubkey,
                    base_bits: 40,
                    capacity_bits: 100,
                    expiry_unix: req.expiry_unix,
                },
                "c-1",
                NOW,
            )
            .unwrap();
        // An old voucher from the earlier session is worth nothing now.
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 40), NOW),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 50), NOW),
            Ok(10)
        );
        // One session per channel, and one session per challenge.
        let state = ChannelState {
            channel_id,
            payer_pubkey: req.payer_pubkey,
            base_bits: 40,
            capacity_bits: 100,
            expiry_unix: req.expiry_unix,
        };
        assert_eq!(
            hub.insert_session(res.clone(), state, "c-2", NOW),
            Err("that channel already has an open stream session")
        );
        let other = ChannelState {
            channel_id: Hash32::from_bytes([4; 32]),
            ..state
        };
        assert_eq!(
            hub.insert_session(res, other, "c-1", NOW),
            Err("stream challenge already used (replay rejected)")
        );
    }

    #[test]
    fn units_are_released_only_within_the_credit_window() {
        let hub = hub();
        let (id, channel_id) = session(&hub, 1_000);
        // Nothing paid: exactly the credit window.
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(6));
        hub.record_delivered(&id, 6);
        // Credit used up and no voucher: the stream waits, then gives up.
        let waited = Instant::now();
        assert_eq!(hub.wait_for_allowance(&id), Allowance::End("unpaid"));
        assert!(waited.elapsed() >= Duration::from_millis(900));

        // Paying for 4 lines (10 bits) releases 4 more.
        hub.accept_voucher(&id, &voucher(channel_id, 10), now_unix().min(NOW))
            .unwrap();
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(4));
        hub.record_delivered(&id, 4);
        {
            let st = hub.lock();
            let s = &st.sessions[&id];
            let unpaid = s.resource.terms.cost_bits(s.delivered_units) - s.paid_bits();
            assert_eq!(unpaid, 15);
            assert!(unpaid <= s.resource.terms.max_unpaid_bits());
        }

        // A voucher arriving while the stream waits wakes it.
        let hub2 = Arc::clone(&hub);
        let id2 = id.clone();
        let payer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            hub2.accept_voucher(&id2, &voucher(channel_id, 20), now_unix().min(NOW))
                .unwrap();
        });
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(4));
        payer.join().unwrap();

        // A close request ends it.
        hub.lock().sessions.get_mut(&id).unwrap().close_requested = true;
        assert_eq!(hub.wait_for_allowance(&id), Allowance::End("closed"));
    }

    #[test]
    fn sessions_are_bounded_and_an_unsettled_voucher_stays_pending_and_on_disk() {
        let dir = std::env::temp_dir().join(format!("xcr_gw_stream_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hub = StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            "xcr-devnet-local",
            // Nothing listens here, so settlement fails and the voucher must be kept.
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
            Some(dir.clone()),
        );
        let (id, channel_id) = session(&hub, 100);
        hub.accept_voucher(&id, &voucher(channel_id, 10), NOW)
            .unwrap();
        hub.accept_voucher(&id, &voucher(channel_id, 30), NOW)
            .unwrap();
        let file = dir.join(format!("{}.voucher", channel_id.to_hex()));
        assert_eq!(
            PayChanVoucher::from_uri(&std::fs::read_to_string(&file).unwrap())
                .unwrap()
                .cumulative_amount
                .bits(),
            30
        );

        // More sessions than the limit are refused.
        let state = hub.lock().sessions[&id].channel;
        for i in 1..MAX_STREAM_SESSIONS {
            let ch = ChannelState {
                channel_id: Hash32::from_bytes([i as u8; 32]),
                ..state
            };
            hub.insert_session(resource(), ch, &format!("c{i}"), NOW)
                .unwrap();
        }
        let extra = ChannelState {
            channel_id: Hash32::from_bytes([0xEE; 32]),
            ..state
        };
        assert!(hub.insert_session(resource(), extra, "extra", NOW).is_err());
        assert!(
            hub.check_open(&open_request(&hub, 100, NOW + 3_600), NOW)
                .is_err()
        );
    }

    #[test]
    fn channels_to_close_and_income_to_record_survive_a_restart() {
        let dir =
            std::env::temp_dir().join(format!("xcr_gw_stream_channels_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dead_node = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let make = || {
            StreamHub::new(
                vec![resource()],
                Address::from_bytes([0x22; 32]),
                "xcr-devnet-local",
                dead_node,
                Some(dir.clone()),
            )
        };
        let hub = make();
        let channel_id = Hash32::from_bytes([0x51; 32]);
        let channel = ChannelState {
            channel_id,
            payer_pubkey: xcr_sdk::pocket_keypair(&PAYER_SEED).public_key(),
            base_bits: 40,
            capacity_bits: 100,
            expiry_unix: NOW + 100,
        };
        hub.remember_channel(&channel, "v1/tokens");
        let paid = StreamIncome {
            channel_id,
            resource: "v1/tokens".to_owned(),
            amount: Amount::from_bits(30),
            cumulative_bits: 70,
        };
        std::fs::write(dir.join(paid.file_name()), "30 v1/tokens").unwrap();
        drop(hub);

        let hub = make();
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        assert_eq!(
            hub.lock().open_channels[&channel_id],
            OpenChannel {
                expiry_unix: NOW + 100,
                settled_bits: 40,
                resource: "v1/tokens".to_owned(),
            }
        );
        // Income is handed over once, and then is gone from the disk too.
        let mut got = Vec::new();
        hub.drain_income(|p| got.push(p.clone()));
        assert_eq!(got, vec![paid.clone()]);
        hub.drain_income(|p| panic!("handed over twice: {p:?}"));
        assert!(!dir.join(paid.file_name()).exists());
        // A channel is left alone until it expires, and kept while the node can't be asked.
        hub.housekeeping(NOW + 99);
        hub.housekeeping(NOW + 100);
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        drop(hub);
        let hub = make();
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        hub.drain_income(|p| panic!("handed over twice: {p:?}"));
        hub.forget_channel(&channel_id, true);
        assert_eq!(make().channels_awaiting_expiry(), 0);
    }

    #[test]
    fn a_voucher_the_node_did_not_take_is_kept_for_the_next_run() {
        let dir =
            std::env::temp_dir().join(format!("xcr_gw_stream_pending_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dead_node = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let make = || {
            StreamHub::new(
                vec![resource()],
                Address::from_bytes([0x22; 32]),
                "xcr-devnet-local",
                dead_node,
                Some(dir.clone()),
            )
        };
        let hub = make();
        let (id, channel_id) = session(&hub, 100);
        hub.accept_voucher(&id, &voucher(channel_id, 30), NOW)
            .unwrap();
        assert_eq!(hub.pending_settlements(), 0);
        let status = hub.end_session(&id, "closed");
        assert!(status.contains(r#""settled":false"#), "{status}");
        assert!(status.contains(r#""paid_bits":30"#), "{status}");
        assert_eq!(hub.pending_settlements(), 1);
        drop(hub);

        // A new process finds the voucher again.
        let again = make();
        assert_eq!(again.pending_settlements(), 1);
        assert_eq!(
            again.lock().pending[&channel_id].cumulative_amount.bits(),
            30
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
