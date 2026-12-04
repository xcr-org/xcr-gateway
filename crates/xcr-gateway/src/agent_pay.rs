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

//! **Native `HTTP 402 Payment Required` & Model Context Protocol (`MCP`) Scoped AI-Agent Rails.**
//!
//! Enables autonomous AI agents and API providers to settle sub-second (`~150–250 ms`),
//! sub-tenth-cent machine-to-machine micropayments on **Credits (`XCR`)** with **zero Stripe KYC,
//! zero chargebacks, and zero exposure of the human owner's master wallet seed**:
//!
//! 1. **API Seller Side ([`Http402Gate`]):**
//!    - Issues domain-MACed `402 Payment Required` challenges (`WWW-Authenticate: XCR-402 ...`)
//!      binding `(challenge_id, resource, amount_bits, recipient, network, expires_unix)`.
//!    - Verifies `Authorization: XCR-402 ...` (or `X-XCR-Payment`) receipts in `O(1)` with strict
//!      `paid_bits >= expected_bits` enforcement and single-use anti-replay tracking.
//! 2. **AI Agent Side ([`ScopedAgentPocket`] + `POST /mcp` JSON-RPC 2.0):**
//!    - Enforces hard local + on-chain spending guardrails (`max_bits_per_call`, `max_bits_per_day`,
//!      optional recipient allowlist, and instant pause/revoke).
//!    - Exposes a zero-dependency **Model Context Protocol (`MCP` `2025-03-26`)** JSON-RPC 2.0
//!      tool server (`initialize`, `ping`, `tools/list`, `tools/call`) so Claude, Gemini, Codex,
//!      or local agents can inspect budgets, evaluate `402` challenges, and pay per API call safely.
//! 3. **Streams ([`crate::agent_stream`]):** a resource paid for while it streams, over one
//!    payment channel. The agent's side is [`ScopedAgentPocket::open_stream_channel`],
//!    [`ScopedAgentPocket::sign_stream_voucher`] and, once a channel has expired,
//!    [`ScopedAgentPocket::reclaim_stream_deposits`]; the MCP tools are
//!    `xcr_stream_parse_challenge`, `xcr_stream_open`, `xcr_stream_voucher`, `xcr_stream_reclaim`
//!    and `xcr_issue_stream_challenge`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{ct_eq_slice, domain_hash, os_random_16, os_random_32};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{PayChanVoucher, ZeroizingSeed, hex_decode_array, sign_paychan_open};
use xcr_types::{Address, Amount, Hash32};

use crate::agent_stream::{StreamChallenge, StreamHub, StreamOpenRequest, StreamTerms};

/// Maximum redeemed challenge / tx IDs kept in the anti-replay window before FIFO eviction.
const MAX_REDEEMED_CHALLENGES: usize = 8_192;
/// Most streaming channels a scoped agent keeps track of at once.
pub const MAX_AGENT_STREAM_CHANNELS: usize = 16;
/// How much longer than the seller's minimum an agent's channel runs, unless
/// [`ScopedAgentPocket::stream_channel_extra_secs`] says otherwise.
pub const AGENT_CHANNEL_EXTRA_SECS: u64 = 300;
/// Default validity window (`300s` = 5 minutes) for an `HTTP 402` payment challenge.
pub const DEFAULT_402_TTL_SECS: u64 = 300;

/// Parsed `WWW-Authenticate: XCR-402 ...` challenge parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http402Challenge {
    pub challenge_id: String,
    pub resource: String,
    pub recipient: String,
    pub amount: Amount,
    pub network: String,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl Http402Challenge {
    /// Formats the standards-style `WWW-Authenticate` response header value.
    pub fn to_www_authenticate_header(&self) -> String {
        format!(
            r#"XCR-402 challenge_id="{}", resource="{}", recipient="{}", amount_bits="{}", network="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.resource),
            escape_attr(&self.recipient),
            self.amount.bits(),
            escape_attr(&self.network),
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    /// Formats the machine-readable `402 Payment Required` JSON body alongside an `xcr:` URI.
    pub fn to_json_body(&self) -> String {
        let uri = format!(
            "xcr:{}?chips={}&invoice={}",
            self.recipient,
            self.amount.bits() / 10_000,
            self.challenge_id
        );
        format!(
            r#"{{"status":402,"scheme":"XCR-402","challenge_id":"{}","resource":"{}","recipient":"{}","amount":"{}","amount_bits":{},"network":"{}","expires_unix":{},"mac":"{}","payment_uri":"{}"}}"#,
            json_escape(&self.challenge_id),
            json_escape(&self.resource),
            json_escape(&self.recipient),
            self.amount.format_symbolic(),
            self.amount.bits(),
            json_escape(&self.network),
            self.expires_unix,
            json_escape(&self.mac_hex),
            json_escape(&uri),
        )
    }

    /// Parses a `WWW-Authenticate: XCR-402 ...` header value.
    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix("XCR-402")?.trim();
        let attrs = parse_kv_attributes(rest);
        let challenge_id = attrs.get("challenge_id")?.clone();
        let resource = attrs.get("resource")?.clone();
        let recipient = attrs.get("recipient")?.clone();
        let amount_bits: u64 = attrs.get("amount_bits")?.parse().ok()?;
        let network = attrs.get("network")?.clone();
        let expires_unix: u64 = attrs.get("expires_unix")?.parse().ok()?;
        let mac_hex = attrs.get("mac")?.clone();
        if challenge_id.is_empty()
            || recipient.is_empty()
            || amount_bits == 0
            || mac_hex.len() != 64
        {
            return None;
        }
        Some(Self {
            challenge_id,
            resource,
            recipient,
            amount: Amount::from_bits(amount_bits),
            network,
            expires_unix,
            mac_hex,
        })
    }
}

/// Client `Authorization: XCR-402 ...` (or `X-XCR-Payment`) proof header presented after paying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http402Credential {
    pub challenge_id: String,
    pub tx_id: String,
    pub paid_bits: u64,
    pub resource: String,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl Http402Credential {
    pub fn to_authorization_header(&self) -> String {
        format!(
            r#"XCR-402 challenge_id="{}", tx_id="{}", paid_bits="{}", resource="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.tx_id),
            self.paid_bits,
            escape_attr(&self.resource),
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix("XCR-402")?.trim();
        let attrs = parse_kv_attributes(rest);
        Some(Self {
            challenge_id: attrs.get("challenge_id")?.clone(),
            tx_id: attrs.get("tx_id")?.clone(),
            paid_bits: attrs.get("paid_bits")?.parse().ok()?,
            resource: attrs.get("resource")?.clone(),
            expires_unix: attrs.get("expires_unix")?.parse().ok()?,
            mac_hex: attrs.get("mac")?.clone(),
        })
    }
}

/// Stateless-MAC + single-use replay guard for `HTTP 402` API endpoints.
pub struct Http402Gate {
    secret: [u8; 32],
    recipient: String,
    network: String,
    issued_amounts: BTreeMap<String, (String, u64, u64)>,
    redeemed_challenges: BTreeSet<String>,
    redeemed_txs: BTreeSet<String>,
    redeemed_order: VecDeque<(String, String)>,
}

impl Http402Gate {
    pub fn new(recipient: String, network: impl Into<String>) -> Self {
        Self::with_secret(os_random_32(), recipient, network)
    }

    pub fn with_secret(secret: [u8; 32], recipient: String, network: impl Into<String>) -> Self {
        Self {
            secret,
            recipient,
            network: network.into(),
            issued_amounts: BTreeMap::new(),
            redeemed_challenges: BTreeSet::new(),
            redeemed_txs: BTreeSet::new(),
            redeemed_order: VecDeque::new(),
        }
    }

    fn compute_mac(
        &self,
        challenge_id: &str,
        resource: &str,
        amount_bits: u64,
        expires_unix: u64,
    ) -> String {
        domain_hash(
            "XCR.GATEWAY.HTTP402.CHALLENGE.V1",
            &[
                &self.secret,
                challenge_id.as_bytes(),
                resource.as_bytes(),
                self.recipient.as_bytes(),
                &amount_bits.to_le_bytes(),
                self.network.as_bytes(),
                &expires_unix.to_le_bytes(),
            ],
        )
        .to_string()
    }

    /// Issues a fresh `402 Payment Required` challenge for `resource` costing `amount`.
    pub fn issue_challenge(
        &mut self,
        resource: &str,
        amount: Amount,
        now_unix: u64,
    ) -> Http402Challenge {
        let nonce = os_random_16();
        let mut id = String::from("X402-");
        for b in nonce {
            use std::fmt::Write;
            let _ = write!(&mut id, "{b:02x}");
        }
        let expires_unix = now_unix.saturating_add(DEFAULT_402_TTL_SECS);
        let mac_hex = self.compute_mac(&id, resource, amount.bits(), expires_unix);

        if self.issued_amounts.len() >= MAX_REDEEMED_CHALLENGES {
            self.issued_amounts.retain(|_, (_, _, exp)| *exp > now_unix);
        }
        self.issued_amounts.insert(
            id.clone(),
            (resource.to_owned(), amount.bits(), expires_unix),
        );

        Http402Challenge {
            challenge_id: id,
            resource: resource.to_owned(),
            recipient: self.recipient.clone(),
            amount,
            network: self.network.clone(),
            expires_unix,
            mac_hex,
        }
    }

    /// Verifies a client's `Http402Credential` together with the settled amount (`settled_bits`)
    /// observed on the gateway's ledger / stealth activity log for `challenge_id` or `tx_id`.
    pub fn verify_and_redeem(
        &mut self,
        cred: &Http402Credential,
        expected_resource: &str,
        expected_min_amount: Amount,
        settled_bits: u64,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if cred.expires_unix <= now_unix {
            return Err("402 challenge has expired");
        }
        if cred.resource != expected_resource {
            return Err("402 credential resource mismatch");
        }
        if cred.tx_id.len() < 16 {
            return Err("invalid transaction id");
        }
        if self.redeemed_challenges.contains(&cred.challenge_id)
            || self.redeemed_txs.contains(&cred.tx_id)
        {
            return Err("402 payment credential already redeemed (replay rejected)");
        }

        let required_bits =
            if let Some((res, bits, exp)) = self.issued_amounts.get(&cred.challenge_id) {
                if res != expected_resource || *exp != cred.expires_unix {
                    return Err("402 challenge metadata mismatch");
                }
                (*bits).max(expected_min_amount.bits())
            } else {
                expected_min_amount.bits()
            };

        let expected_mac = self.compute_mac(
            &cred.challenge_id,
            &cred.resource,
            required_bits,
            cred.expires_unix,
        );
        if !ct_eq_slice(cred.mac_hex.as_bytes(), expected_mac.as_bytes()) {
            return Err("invalid 402 challenge MAC");
        }
        if cred.paid_bits < required_bits || settled_bits < required_bits {
            return Err("settled payment amount is below required 402 resource price");
        }

        self.issued_amounts.remove(&cred.challenge_id);
        if self.redeemed_order.len() >= MAX_REDEEMED_CHALLENGES
            && let Some((old_c, old_tx)) = self.redeemed_order.pop_front()
        {
            self.redeemed_challenges.remove(&old_c);
            self.redeemed_txs.remove(&old_tx);
        }
        self.redeemed_challenges.insert(cred.challenge_id.clone());
        self.redeemed_txs.insert(cred.tx_id.clone());
        self.redeemed_order
            .push_back((cred.challenge_id.clone(), cred.tx_id.clone()));
        Ok(())
    }
}

/// Hard spending guardrails for an autonomous AI agent's scoped Pocket/delegate key.
#[derive(Clone, Debug)]
pub struct ScopedAgentPolicy {
    /// Maximum amount an agent may pay on any single `HTTP 402` or MCP tool call.
    pub max_per_call: Amount,
    /// Maximum cumulative amount an agent may spend within a UTC day (`86,400s`).
    pub max_per_day: Amount,
    /// Optional recipient allowlist (empty = any valid `XCR` stealth/pocket recipient).
    pub allowed_recipients: BTreeSet<String>,
    /// Emergency kill-switch pausing all autonomous payments instantly.
    pub paused: bool,
}

impl Default for ScopedAgentPolicy {
    fn default() -> Self {
        Self {
            max_per_call: Amount::from_chips(50).unwrap_or(Amount::from_bits(500_000)), // 0.50 XCR
            max_per_day: Amount::from_credits(5).unwrap_or(Amount::from_bits(5_000_000)), // 5.00 XCR
            allowed_recipients: BTreeSet::new(),
            paused: false,
        }
    }
}

/// A payment channel a scoped agent opened to pay for a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentStreamChannel {
    pub channel_id: Hash32,
    /// The seller's pocket address (64 hex digits).
    pub payee: String,
    pub deposit: Amount,
    /// When the agent signed the channel's opening: the day whose budget the deposit counts in.
    pub opened_unix: u64,
    pub expiry_unix: u64,
    /// The seller's terms when the channel was opened: every voucher is priced by these.
    pub terms: StreamTerms,
    /// The cumulative amount of the highest voucher signed so far, in bits.
    pub signed_bits: u64,
}

/// Scoped AI-Agent wallet engine exposed to local MCP clients (`POST /mcp`).
///
/// Holds only a dedicated agent seed (or limited delegate key), never the user's primary vault seed.
pub struct ScopedAgentPocket {
    agent_seed: Option<ZeroizingSeed>,
    pub policy: ScopedAgentPolicy,
    pub current_utc_day: u64,
    pub spent_today: Amount,
    pub calls_paid_today: u64,
    pub network: NetworkProfile,
    pub node_addr: SocketAddr,
    /// How much longer than the seller's minimum this agent's channels run: room for the open
    /// to reach the seller before the channel is too short for it.
    pub stream_channel_extra_secs: u64,
    stream_channels: Vec<AgentStreamChannel>,
}

impl ScopedAgentPocket {
    pub fn new(
        agent_seed: Option<ZeroizingSeed>,
        policy: ScopedAgentPolicy,
        network: NetworkProfile,
        node_addr: SocketAddr,
    ) -> Self {
        Self {
            agent_seed,
            policy,
            current_utc_day: now_unix() / 86_400,
            spent_today: Amount::ZERO,
            calls_paid_today: 0,
            network,
            node_addr,
            stream_channel_extra_secs: AGENT_CHANNEL_EXTRA_SECS,
            stream_channels: Vec::new(),
        }
    }

    fn roll_day(&mut self, now: u64) {
        let day = now / 86_400;
        if day > self.current_utc_day {
            self.current_utc_day = day;
            self.spent_today = Amount::ZERO;
            self.calls_paid_today = 0;
        }
    }

    pub fn remaining_today(&mut self, now: u64) -> Amount {
        self.roll_day(now);
        Amount::from_bits(
            self.policy
                .max_per_day
                .bits()
                .saturating_sub(self.spent_today.bits()),
        )
    }

    /// Evaluates whether `challenge` satisfies all agent guardrails before touching the network.
    pub fn check_challenge(
        &mut self,
        challenge: &Http402Challenge,
        now: u64,
    ) -> Result<(), String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        if challenge.expires_unix <= now {
            return Err("402 challenge has already expired".to_owned());
        }
        if challenge.amount.bits() == 0 {
            return Err("402 challenge amount must be non-zero".to_owned());
        }
        if challenge.amount > self.policy.max_per_call {
            return Err(format!(
                "402 amount {} exceeds per-call cap {}",
                challenge.amount.format_symbolic(),
                self.policy.max_per_call.format_symbolic()
            ));
        }
        let rem = self.remaining_today(now);
        if challenge.amount > rem {
            return Err(format!(
                "402 amount {} exceeds remaining daily agent budget {}",
                challenge.amount.format_symbolic(),
                rem.format_symbolic()
            ));
        }
        if !self.policy.allowed_recipients.is_empty()
            && !self
                .policy
                .allowed_recipients
                .contains(&challenge.recipient)
        {
            return Err("recipient is not in agent's allowed_recipients list".to_owned());
        }
        Ok(())
    }

    /// Pays a verified `Http402Challenge` over 1-RTT Credits FastPay and returns the ready-to-send
    /// `Http402Credential` (`Authorization: XCR-402 ...`).
    pub fn pay_challenge(
        &mut self,
        challenge: &Http402Challenge,
        now: u64,
    ) -> Result<Http402Credential, String> {
        self.check_challenge(challenge, now)?;
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        xcr_cli::set_cli_network(self.network);
        let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS.max(100));
        let parsed_recipient = xcr_sdk::parse_recipient(&challenge.recipient)
            .map_err(|e| e.to_string())?
            .recipient;
        let outcome = xcr_cli::cli_send_to_recipient_with_seed(
            seed.as_bytes(),
            &parsed_recipient,
            challenge.amount,
            fee,
            &challenge.challenge_id,
            now,
            self.node_addr,
        )
        .map_err(|e| format!("1-RTT payment failed: {e}"))?;
        let receipt = match outcome {
            xcr_cli::SafeSendOutcome::Private { latency_ms } => format!("private:{latency_ms}"),
            xcr_cli::SafeSendOutcome::FreeTransfer { message } => message,
        };

        self.spent_today = self.spent_today.saturating_add(challenge.amount);
        self.calls_paid_today = self.calls_paid_today.saturating_add(1);
        let tx_hash = Hash32(
            domain_hash(
                "XCR.AGENT.402.RECEIPT.V1",
                &[
                    challenge.challenge_id.as_bytes(),
                    receipt.as_bytes(),
                    &now.to_le_bytes(),
                ],
            )
            .0,
        );
        Ok(Http402Credential {
            challenge_id: challenge.challenge_id.clone(),
            tx_id: tx_hash.to_string(),
            paid_bits: challenge.amount.bits(),
            resource: challenge.resource.clone(),
            expires_unix: challenge.expires_unix,
            mac_hex: challenge.mac_hex.clone(),
        })
    }
}

impl ScopedAgentPocket {
    /// The agent's own pocket address, if a key is loaded: where its channels are paid from.
    pub fn pocket_address(&self) -> Option<Address> {
        self.agent_seed
            .as_ref()
            .map(|s| xcr_sdk::pocket_keypair(s.as_bytes()).address())
    }

    /// The fee an agent pays the network to open a channel.
    pub fn stream_open_fee() -> Amount {
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS)
    }

    /// Whether opening a channel of `deposit` for `challenge` fits the agent's guardrails.
    ///
    /// A stream can cost at most its channel's deposit, so the deposit (plus the opening fee) is
    /// what is checked against `max_per_call` and the day's budget: the whole of what the seller
    /// could ever be paid, whatever is streamed.
    pub fn check_stream_challenge(
        &mut self,
        challenge: &StreamChallenge,
        deposit: Amount,
        now: u64,
    ) -> Result<(), String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        if challenge.expires_unix <= now {
            return Err("stream challenge has already expired".to_owned());
        }
        if challenge.network != self.network.chain_id() {
            return Err(format!(
                "stream challenge is for network {}, this agent is on {}",
                challenge.network,
                self.network.chain_id()
            ));
        }
        challenge.terms.validate()?;
        if deposit.bits() < challenge.min_deposit_bits {
            return Err(format!(
                "deposit {} is below the seller's minimum {}",
                deposit.format_symbolic(),
                Amount::from_bits(challenge.min_deposit_bits).format_symbolic()
            ));
        }
        let total = deposit.saturating_add(Self::stream_open_fee());
        if total > self.policy.max_per_call {
            return Err(format!(
                "channel deposit {} (plus fee) exceeds per-call cap {}",
                deposit.format_symbolic(),
                self.policy.max_per_call.format_symbolic()
            ));
        }
        let rem = self.remaining_today(now);
        if total > rem {
            return Err(format!(
                "channel deposit {} (plus fee) exceeds remaining daily agent budget {}",
                deposit.format_symbolic(),
                rem.format_symbolic()
            ));
        }
        if !self.policy.allowed_recipients.is_empty()
            && !self.policy.allowed_recipients.contains(&challenge.payee)
        {
            return Err("payee is not in agent's allowed_recipients list".to_owned());
        }
        Ok(())
    }

    /// Signs the opening of a channel of `deposit` to the challenge's payee and returns the
    /// request to post to the seller's `/api/402/stream/open`.
    ///
    /// The deposit and fee count against today's budget at once, in full: from here on the seller
    /// can submit this open and hold the deposit until the channel expires, even if no voucher is
    /// ever signed. What was not spent is taken off again when the channel has expired and the
    /// node has paid it back ([`Self::reclaim_stream_deposits`]).
    pub fn open_stream_channel(
        &mut self,
        challenge: &StreamChallenge,
        deposit: Amount,
        now: u64,
    ) -> Result<StreamOpenRequest, String> {
        self.check_stream_challenge(challenge, deposit, now)?;
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        let payee = hex_decode_array::<32>(&challenge.payee)
            .map(Address::from_bytes)
            .ok_or("stream challenge payee is not a 64-hex pocket address")?;
        if xcr_sdk::pocket_keypair(seed.as_bytes()).address() == payee {
            return Err("refusing to open a channel to the agent's own pocket".to_owned());
        }
        // A channel is kept while it runs, and after that for as long as its refund could
        // still change today's budget.
        let today = now / 86_400;
        self.stream_channels
            .retain(|c| c.expiry_unix > now || c.opened_unix / 86_400 == today);
        if self.stream_channels.len() >= MAX_AGENT_STREAM_CHANNELS {
            return Err(
                "too many streaming channels are open; wait for one to expire, or reclaim the expired ones"
                    .to_owned(),
            );
        }
        let fee = Self::stream_open_fee();
        let expiry_unix = now
            .saturating_add(challenge.min_channel_ttl_secs)
            .saturating_add(self.stream_channel_extra_secs);
        let salt = os_random_16();
        let (_, payer_pubkey, channel_id, sig) =
            sign_paychan_open(seed.as_bytes(), &payee, deposit, fee, expiry_unix, salt);
        self.spent_today = self.spent_today.saturating_add(deposit).saturating_add(fee);
        self.calls_paid_today = self.calls_paid_today.saturating_add(1);
        self.stream_channels.push(AgentStreamChannel {
            channel_id,
            payee: challenge.payee.clone(),
            deposit,
            opened_unix: now,
            expiry_unix,
            terms: challenge.terms,
            signed_bits: 0,
        });
        Ok(StreamOpenRequest {
            challenge_header: challenge.to_www_authenticate_header(),
            payer_pubkey,
            deposit,
            fee,
            expiry_unix,
            salt,
            sig,
        })
    }

    /// The agent's record of a channel it opened.
    pub fn stream_channel(&self, channel_id: &Hash32) -> Option<&AgentStreamChannel> {
        self.stream_channels
            .iter()
            .find(|c| c.channel_id == *channel_id)
    }

    /// Signs the voucher that pays for `units_received` units of the stream on `channel_id`, at
    /// the price agreed when the channel was opened: `cost(units_received)` in total, never more.
    ///
    /// The amount is worked out here, not taken from the caller, so a seller (or a confused
    /// agent) cannot have a larger one signed. It must rise above the last voucher and stay
    /// within the deposit and the seller's `max_units`.
    pub fn sign_stream_voucher(
        &mut self,
        channel_id: &Hash32,
        units_received: u64,
        now: u64,
    ) -> Result<PayChanVoucher, String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        let ch = self
            .stream_channels
            .iter_mut()
            .find(|c| c.channel_id == *channel_id)
            .ok_or("this agent did not open that channel")?;
        if ch.expiry_unix <= now {
            return Err("that channel has expired".to_owned());
        }
        if units_received > ch.terms.max_units {
            return Err("more units than the stream's max_units".to_owned());
        }
        let cumulative = ch.terms.cost_bits(units_received);
        if cumulative <= ch.signed_bits {
            return Err("nothing new to pay for since the last voucher".to_owned());
        }
        if cumulative > ch.deposit.bits() {
            return Err(format!(
                "paying for {units_received} units would exceed the channel deposit {}",
                ch.deposit.format_symbolic()
            ));
        }
        ch.signed_bits = cumulative;
        Ok(PayChanVoucher::sign_tick(
            seed.as_bytes(),
            *channel_id,
            Amount::from_bits(cumulative),
        ))
    }

    /// What the node says a channel that is past its expiry paid the seller in all, closing the
    /// channel first if nobody has yet. `None` if the node has no such channel.
    ///
    /// Closing an expired channel needs no signature and pays the rest of the deposit back to
    /// the payer (the seller's gateway normally does it; this works whoever did). The node's
    /// answer for a channel that is already closed carries the settled amount, so that is the
    /// answer waited for.
    fn expired_channel_settled(&self, channel_id: &Hash32) -> Result<Option<Amount>, String> {
        for _ in 0..2 {
            let resp = rpc_call(
                self.node_addr,
                &NodeRpcRequest::ClosePayChannel {
                    channel_id: *channel_id,
                    cumulative_amount: Amount::ZERO,
                    voucher_sig65: Vec::new(),
                },
                Duration::from_secs(8),
            );
            match resp {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    amount,
                    message,
                    ..
                }) if message.contains("already closed") => return Ok(Some(amount)),
                // Closed by this call: ask once more for what it settled at.
                Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {}
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                    if message.contains("PayChan not found") =>
                {
                    return Ok(None);
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    return Err(format!("node refused to close the channel: {message}"));
                }
                Ok(_) => return Err("unexpected reply from the node".to_owned()),
                Err(e) => return Err(format!("node unreachable: {e}")),
            }
        }
        Err("the node closed the channel but does not report it closed".to_owned())
    }

    /// Takes the unspent part of expired channels' deposits off today's spending, so the budget
    /// shows what streams actually cost. Returns the total the node paid back.
    ///
    /// For every channel of this agent that is past its expiry, the node is asked what the
    /// channel paid the seller (and to close it, if it is still open); the deposit less that
    /// amount is back in the agent's pocket. It is taken off `spent_today` if the channel was
    /// opened today; a deposit from an earlier day is no longer in today's figure. The opening
    /// fee is spent either way.
    ///
    /// A channel the node does not know is left counted in full: at `core-0.5.3` a signed
    /// opening can be submitted at any time, so its deposit can still be taken into escrow. A
    /// channel the node could not be asked about is left for the next call.
    pub fn reclaim_stream_deposits(&mut self, now: u64) -> Amount {
        self.roll_day(now);
        let today = now / 86_400;
        let mut returned = Amount::ZERO;
        let mut kept = Vec::with_capacity(self.stream_channels.len());
        for ch in std::mem::take(&mut self.stream_channels) {
            if ch.expiry_unix > now {
                kept.push(ch);
                continue;
            }
            match self.expired_channel_settled(&ch.channel_id) {
                Ok(Some(settled)) => {
                    let unspent =
                        Amount::from_bits(ch.deposit.bits().saturating_sub(settled.bits()));
                    returned = returned.saturating_add(unspent);
                    if ch.opened_unix / 86_400 == today {
                        self.spent_today = Amount::from_bits(
                            self.spent_today.bits().saturating_sub(unspent.bits()),
                        );
                    }
                }
                Ok(None) | Err(_) => kept.push(ch),
            }
        }
        self.stream_channels = kept;
        returned
    }
}

/// Handles a **Model Context Protocol (`MCP` JSON-RPC 2.0)** request on `POST /mcp`.
pub fn handle_mcp_jsonrpc(
    raw_json: &str,
    agent: &mut ScopedAgentPocket,
    gate: &mut Http402Gate,
) -> String {
    handle_mcp_jsonrpc_with_streams(raw_json, agent, gate, None)
}

/// [`handle_mcp_jsonrpc`] for a gateway that also sells streams: `streams` issues the challenges
/// of `xcr_issue_stream_challenge`.
pub fn handle_mcp_jsonrpc_with_streams(
    raw_json: &str,
    agent: &mut ScopedAgentPocket,
    gate: &mut Http402Gate,
    streams: Option<&StreamHub>,
) -> String {
    let id_raw = extract_json_id(raw_json).unwrap_or_else(|| "null".to_owned());
    let Some(method) = extract_json_str(raw_json, "method") else {
        return format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":-32600,"message":"missing method"}}}}"#
        );
    };
    let now = now_unix();

    match method.as_str() {
        "initialize" => format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"xcr-gateway-mcp","version":"{}"}}}}}}"#,
            xcr_types::FULL_VERSION
        ),
        "notifications/initialized" | "ping" => {
            format!(r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{}}}}"#)
        }
        "tools/list" => format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"tools":[{},{},{},{},{},{},{},{},{}]}}}}"#,
            r#"{"name":"xcr_agent_budget","description":"Inspect the scoped AI agent's remaining daily and per-call XCR budget.","inputSchema":{"type":"object","properties":{}}}"#,
            r#"{"name":"xcr_parse_402_challenge","description":"Parse a WWW-Authenticate: XCR-402 header and check whether it fits the agent's spending policy.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"}},"required":["www_authenticate"]}}"#,
            r#"{"name":"xcr_pay_402","description":"Pay an HTTP 402 XCR-402 challenge in ~200ms using the scoped agent key and return the Authorization header.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"}},"required":["www_authenticate"]}}"#,
            r#"{"name":"xcr_issue_402_challenge","description":"Issue a signed HTTP 402 XCR-402 challenge to monetize an agent tool or API endpoint.","inputSchema":{"type":"object","properties":{"resource":{"type":"string"},"amount_xcr":{"type":"string"}},"required":["resource","amount_xcr"]}}"#,
            r#"{"name":"xcr_stream_parse_challenge","description":"Parse a WWW-Authenticate: XCR-402-Stream header: the unit, price per unit, voucher interval and credit window of a metered stream, what a channel of deposit_xcr would allow, and whether it fits the agent's spending policy.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"},"deposit_xcr":{"type":"string"}},"required":["www_authenticate","deposit_xcr"]}}"#,
            r#"{"name":"xcr_stream_open","description":"Sign the opening of a payment channel of deposit_xcr for an XCR-402-Stream challenge with the scoped agent key. Returns open_request, the JSON body to POST to the seller's /api/402/stream/open. The deposit is the most the stream can ever cost.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"},"deposit_xcr":{"type":"string"}},"required":["www_authenticate","deposit_xcr"]}}"#,
            r#"{"name":"xcr_stream_voucher","description":"Sign the channel voucher that pays for units_received units of a stream (the total received so far, not the units since the last voucher). Returns the xcrchan1_ voucher to POST to the seller's /api/402/stream/voucher?session=ID. Call it at least every voucher_interval_units units, only for units actually received.","inputSchema":{"type":"object","properties":{"channel_id":{"type":"string"},"units_received":{"type":"integer"}},"required":["channel_id","units_received"]}}"#,
            r#"{"name":"xcr_stream_reclaim","description":"For every streaming channel of this agent that has expired, ask the node what it paid the seller, close it if it is still open (which pays the rest of the deposit back), and take the unspent part off today's spending. Returns the amount returned and the budget left.","inputSchema":{"type":"object","properties":{}}}"#,
            r#"{"name":"xcr_issue_stream_challenge","description":"Issue an XCR-402-Stream challenge for one of this gateway's metered stream resources.","inputSchema":{"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"]}}"#,
        ),
        "tools/call" => {
            let Some(tool_name) = extract_json_str(raw_json, "name") else {
                return mcp_err(&id_raw, -32602, "missing tool name");
            };
            match tool_name.as_str() {
                "xcr_agent_budget" => {
                    let rem = agent.remaining_today(now);
                    let text = format!(
                        r#"{{"paused":{},"max_per_call":"{}","max_per_day":"{}","spent_today":"{}","remaining_today":"{}","calls_paid_today":{}}}"#,
                        agent.policy.paused,
                        agent.policy.max_per_call.format_symbolic(),
                        agent.policy.max_per_day.format_symbolic(),
                        agent.spent_today.format_symbolic(),
                        rem.format_symbolic(),
                        agent.calls_paid_today,
                    );
                    mcp_tool_ok(&id_raw, &text)
                }
                "xcr_parse_402_challenge" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = Http402Challenge::parse_header(&hdr) else {
                        return mcp_tool_err(&id_raw, "malformed WWW-Authenticate XCR-402 header");
                    };
                    match agent.check_challenge(&ch, now) {
                        Ok(()) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"allowed":true,"challenge_id":"{}","amount":"{}","recipient":"{}","resource":"{}"}}"#,
                                json_escape(&ch.challenge_id),
                                ch.amount.format_symbolic(),
                                json_escape(&ch.recipient),
                                json_escape(&ch.resource),
                            ),
                        ),
                        Err(reason) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"allowed":false,"reason":"{}","amount":"{}"}}"#,
                                json_escape(&reason),
                                ch.amount.format_symbolic(),
                            ),
                        ),
                    }
                }
                "xcr_pay_402" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = Http402Challenge::parse_header(&hdr) else {
                        return mcp_tool_err(&id_raw, "malformed WWW-Authenticate XCR-402 header");
                    };
                    match agent.pay_challenge(&ch, now) {
                        Ok(cred) => {
                            let auth = cred.to_authorization_header();
                            mcp_tool_ok(
                                &id_raw,
                                &format!(
                                    r#"{{"paid":true,"tx_id":"{}","authorization_header":"{}"}}"#,
                                    json_escape(&cred.tx_id),
                                    json_escape(&auth),
                                ),
                            )
                        }
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_issue_402_challenge" => {
                    let resource = extract_json_str(raw_json, "resource")
                        .unwrap_or_else(|| "/api/paid".into());
                    let amt_str =
                        extract_json_str(raw_json, "amount_xcr").unwrap_or_else(|| "0.01".into());
                    let Some(amt) = xcr_sdk::parse_decimal_xcr(&amt_str) else {
                        return mcp_tool_err(&id_raw, "invalid amount_xcr decimal");
                    };
                    if amt.is_zero() {
                        return mcp_tool_err(&id_raw, "amount_xcr must be > 0");
                    }
                    let ch = gate.issue_challenge(&resource, amt, now);
                    let hdr = ch.to_www_authenticate_header();
                    mcp_tool_ok(
                        &id_raw,
                        &format!(
                            r#"{{"challenge_id":"{}","www_authenticate":"{}","expires_unix":{}}}"#,
                            json_escape(&ch.challenge_id),
                            json_escape(&hdr),
                            ch.expires_unix,
                        ),
                    )
                }
                "xcr_stream_parse_challenge" | "xcr_stream_open" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = StreamChallenge::parse_header(&hdr) else {
                        return mcp_tool_err(
                            &id_raw,
                            "malformed WWW-Authenticate XCR-402-Stream header",
                        );
                    };
                    let Some(deposit) = extract_json_str(raw_json, "deposit_xcr")
                        .and_then(|s| xcr_sdk::parse_decimal_xcr(&s))
                        .filter(|a| !a.is_zero())
                    else {
                        return mcp_tool_err(&id_raw, "invalid deposit_xcr decimal");
                    };
                    let terms = format!(
                        r#""resource":"{}","payee":"{}","unit":"{}","price_pico_per_unit":{},"voucher_interval_units":{},"credit_units":{},"seller_max_unpaid_bits":{},"max_units":{},"deposit":"{}","units_deposit_pays_for":{},"buyer_max_spend":"{}""#,
                        json_escape(&ch.resource),
                        json_escape(&ch.payee),
                        ch.terms.unit.as_str(),
                        ch.terms.price_pico_per_unit,
                        ch.terms.voucher_interval_units,
                        ch.terms.credit_units,
                        ch.max_unpaid_bits,
                        ch.terms.max_units,
                        deposit.format_symbolic(),
                        ch.terms
                            .units_covered(deposit.bits())
                            .min(ch.terms.max_units),
                        deposit
                            .saturating_add(ScopedAgentPocket::stream_open_fee())
                            .format_symbolic(),
                    );
                    if tool_name == "xcr_stream_parse_challenge" {
                        let verdict = match agent.check_stream_challenge(&ch, deposit, now) {
                            Ok(()) => r#""allowed":true"#.to_owned(),
                            Err(reason) => {
                                format!(r#""allowed":false,"reason":"{}""#, json_escape(&reason))
                            }
                        };
                        return mcp_tool_ok(&id_raw, &format!("{{{verdict},{terms}}}"));
                    }
                    match agent.open_stream_channel(&ch, deposit, now) {
                        Ok(req) => {
                            let payee = hex_decode_array::<32>(&ch.payee)
                                .map(Address::from_bytes)
                                .unwrap_or_default();
                            mcp_tool_ok(
                                &id_raw,
                                &format!(
                                    r#"{{"opened":true,"channel_id":"{}","expiry_unix":{},"open_request":"{}",{terms}}}"#,
                                    req.channel_id(&payee).to_hex(),
                                    req.expiry_unix,
                                    json_escape(&req.to_json()),
                                ),
                            )
                        }
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_stream_voucher" => {
                    let Some(channel_id) = extract_json_str(raw_json, "channel_id")
                        .and_then(|s| hex_decode_array::<32>(&s))
                        .map(Hash32::from_bytes)
                    else {
                        return mcp_err(&id_raw, -32602, "missing or malformed channel_id");
                    };
                    let Some(units) = extract_json_u64(raw_json, "units_received") else {
                        return mcp_err(&id_raw, -32602, "missing units_received");
                    };
                    match agent.sign_stream_voucher(&channel_id, units, now) {
                        Ok(v) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"voucher":"{}","cumulative_bits":{},"units_paid_for":{units}}}"#,
                                v.to_uri(),
                                v.cumulative_amount.bits(),
                            ),
                        ),
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_stream_reclaim" => {
                    let returned = agent.reclaim_stream_deposits(now);
                    mcp_tool_ok(
                        &id_raw,
                        &format!(
                            r#"{{"returned":"{}","returned_bits":{},"spent_today":"{}","remaining_today":"{}"}}"#,
                            returned.format_symbolic(),
                            returned.bits(),
                            agent.spent_today.format_symbolic(),
                            agent.remaining_today(now).format_symbolic(),
                        ),
                    )
                }
                "xcr_issue_stream_challenge" => {
                    let Some(resource) = extract_json_str(raw_json, "resource") else {
                        return mcp_err(&id_raw, -32602, "missing resource");
                    };
                    match streams.and_then(|h| h.issue_challenge(&resource, now)) {
                        Some(ch) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"challenge_id":"{}","www_authenticate":"{}","expires_unix":{},"max_unpaid_bits":{}}}"#,
                                json_escape(&ch.challenge_id),
                                json_escape(&ch.to_www_authenticate_header()),
                                ch.expires_unix,
                                ch.max_unpaid_bits,
                            ),
                        ),
                        None => mcp_tool_err(
                            &id_raw,
                            "this gateway has no stream resource of that name (see --stream)",
                        ),
                    }
                }
                _ => mcp_err(&id_raw, -32601, "unknown MCP tool"),
            }
        }
        _ => mcp_err(&id_raw, -32601, "method not found"),
    }
}

fn mcp_tool_ok(id_raw: &str, text: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"content":[{{"type":"text","text":"{}"}}],"isError":false}}}}"#,
        json_escape(text)
    )
}

fn mcp_tool_err(id_raw: &str, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"content":[{{"type":"text","text":"{}"}}],"isError":true}}}}"#,
        json_escape(msg)
    )
}

fn mcp_err(id_raw: &str, code: i32, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":{code},"message":"{}"}}}}"#,
        json_escape(msg)
    )
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn parse_kv_attributes(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == k_start {
            break;
        }
        let key = s[k_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                val.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            out.insert(key, val);
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.insert(key, s[v_start..i].to_owned());
        }
    }
    out
}

pub(crate) fn escape_attr(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            other => vec![other],
        })
        .collect()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        let rest = json[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(after_quote) = val_part.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = after_quote.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => out.push('\n'),
                                'r' => out.push('\r'),
                                't' => out.push('\t'),
                                other => out.push(other),
                            }
                        }
                    } else if c == '"' {
                        return Some(out);
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        search_from = after_key;
    }
    None
}

/// A whole-number field, written as a JSON number or as a string of digits.
pub(crate) fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        if let Some(after_colon) = json[after_key..].trim_start().strip_prefix(':') {
            let val = after_colon.trim_start();
            let val = val.strip_prefix('"').unwrap_or(val);
            let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return digits.parse().ok();
            }
        }
        search_from = after_key;
    }
    None
}

fn extract_json_id(json: &str) -> Option<String> {
    let needle = "\"id\"";
    let idx = json.find(needle)?;
    let rest = json[idx + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        return Some(format!("\"{}\"", &stripped[..end]));
    }
    let end = rest.find([',', '}', ' ', '\r', '\n']).unwrap_or(rest.len());
    let token = &rest[..end];
    (!token.is_empty()).then(|| token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_402_challenge_roundtrip_dust_rejection_and_anti_replay() {
        let mut gate = Http402Gate::with_secret(
            [0x55; 32],
            "xcrstealth2_demo_recipient".to_owned(),
            "xcr-mainnet-2027",
        );
        let price = Amount::from_chips(25).unwrap(); // 0.25 XCR
        let now = 1_800_000_000;
        let ch = gate.issue_challenge("/api/v1/inference", price, now);

        let hdr = ch.to_www_authenticate_header();
        let parsed = Http402Challenge::parse_header(&hdr).expect("parse XCR-402 header");
        assert_eq!(parsed, ch);

        let cred = Http402Credential {
            challenge_id: ch.challenge_id.clone(),
            tx_id: "aa".repeat(32),
            paid_bits: price.bits(),
            resource: "/api/v1/inference".to_owned(),
            expires_unix: ch.expires_unix,
            mac_hex: ch.mac_hex.clone(),
        };

        // 1-bit dust payment must be rejected even with valid MAC:
        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, 1, now + 5)
                .is_err()
        );

        // Exact settled amount succeeds once:
        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, price.bits(), now + 5)
                .is_ok()
        );

        // Second presentation of the same credential or tx_id is rejected as replay:
        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, price.bits(), now + 6)
                .is_err()
        );
    }

    #[test]
    fn mcp_server_enforces_per_call_and_daily_agent_caps() {
        let mut gate = Http402Gate::with_secret(
            [0x77; 32],
            "xcrstealth2_shop".to_owned(),
            "xcr-mainnet-2027",
        );
        let policy = ScopedAgentPolicy {
            max_per_call: Amount::from_chips(10).unwrap(), // 0.10 XCR max per call
            max_per_day: Amount::from_chips(25).unwrap(),  // 0.25 XCR max per day
            allowed_recipients: BTreeSet::new(),
            paused: false,
        };
        let mut agent = ScopedAgentPocket::new(
            None,
            policy,
            NetworkProfile::Mainnet,
            "127.0.0.1:9500".parse().unwrap(),
        );

        let init = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            &mut agent,
            &mut gate,
        );
        assert!(init.contains("xcr-gateway-mcp"));

        let tools = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &mut agent,
            &mut gate,
        );
        assert!(tools.contains("xcr_pay_402"));

        // Challenge above 0.10 XCR per-call cap is rejected by policy check:
        let now = now_unix();
        let expensive = gate.issue_challenge("/v1/big-model", Amount::from_chips(50).unwrap(), now);
        assert!(agent.check_challenge(&expensive, now).is_err());

        // Challenge within 0.10 XCR per-call cap passes policy check:
        let small = gate.issue_challenge("/v1/embed", Amount::from_chips(5).unwrap(), now);
        assert!(agent.check_challenge(&small, now).is_ok());
    }
}
