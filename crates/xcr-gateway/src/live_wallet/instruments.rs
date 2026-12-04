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

//! Payment instruments beyond a plain transfer: atomic swaps (HTLC), payment channels, digital
//! checks, limited session keys and token issues.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::domain_hash;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{
    AtomicSwapOffer, DigitalCheck, LimitedKeyGrant, PayChanVoucher, TokenIssue,
    generate_htlc_secret, hex_decode_array, sign_check_cancel, sign_check_cash, sign_htlc_lock,
    sign_paychan_open,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

/// The gateway makes the secret in a swap it starts (`POST /api/htlc/lock`), so its owner is
/// the one side that could take both legs: let their own lock run out, take the XCR back, and
/// still claim the other side's asset with the secret. Only the order of the two deadlines
/// prevents that. The other side's lock must run out *first*, and by enough for them to see the
/// secret and claim the XCR afterwards. So the side that made the secret, which is refunded
/// second, always has the longer lock. The rule is written in xcr-core
/// `docs/BITCOIN_ETHEREUM_XRP.md` (section 5.2) and in `swaps/CreditAtomicSwap.sol`.
///
/// How long the offer may be taken, from the moment the gateway locks its XCR.
pub(super) const SWAP_OFFER_WINDOW_SECS: u64 = 2 * 3_600;
/// The least time the other side has to claim the XCR after the last moment the secret can be
/// revealed on their chain (the end of their own lock), before any rollup window is added.
pub(super) const SWAP_CLAIM_MARGIN_SECS: u64 = 3_600;
/// How long the other side locks for on Bitcoin, Lightning or Litecoin.
pub(super) const SWAP_TAKER_LOCK_SECS: u64 = 3_600;
/// The base of the other side's lock on an EVM chain: long enough for the gateway's owner to
/// wait until that lock is finalized before claiming it (which reveals the secret), and still
/// claim in good time. A rollup adds its late-inclusion window to this (see
/// [`CounterChain::taker_lock_secs`]).
pub(super) const SWAP_TAKER_LOCK_EVM_SECS: u64 = 2 * 3_600;
/// Arbitrum One: a transaction can be forced in through Ethereum up to 24 hours after it was
/// sent, carrying the time it was sent (the force-inclusion delay, 7,200 Ethereum blocks).
pub(super) const ARBITRUM_ONE_WINDOW_SECS: u64 = 24 * 3_600;
/// OP Stack chains (Optimism, Base): the sequencing window, 3,600 Ethereum blocks. Up to 12
/// hours of the chain's history can be filled in after the fact.
pub(super) const OP_STACK_WINDOW_SECS: u64 = 12 * 3_600;

/// Where the other side of a swap locks its asset, as far as the deadlines care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CounterChain {
    /// Bitcoin, Lightning or Litecoin.
    Utxo,
    /// Ethereum itself (`ETH`, or a token code ending `-ERC20`).
    Ethereum,
    /// Optimism or Base (`-OP`, `-OPTIMISM`, `-BASE`).
    OpStack,
    /// Arbitrum One (`-ARB`, `-ARBITRUM`).
    Arbitrum,
    /// Anything else. Treated like the slowest rollup we know of.
    Unknown,
}

impl CounterChain {
    /// Reads the chain from an asset code such as `BTC-LN`, `ETH`, `USDT-ERC20` or `USDC-BASE`.
    pub(super) fn of_asset(asset: &str) -> Self {
        let code = asset.trim().to_ascii_uppercase();
        let parts: Vec<&str> = code
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|p| !p.is_empty())
            .collect();
        let any = |names: &[&str]| parts.iter().any(|p| names.contains(p));
        if parts.is_empty() {
            Self::Unknown
        } else if any(&["ARB", "ARB1", "ARBITRUM"]) {
            Self::Arbitrum
        } else if any(&["OP", "OPTIMISM", "BASE"]) {
            Self::OpStack
        } else if code == "ETH" || any(&["ERC20", "ETHEREUM"]) {
            Self::Ethereum
        } else if parts
            .iter()
            .all(|p| ["BTC", "LN", "LTC", "BITCOIN", "LIGHTNING"].contains(p))
        {
            Self::Utxo
        } else {
            Self::Unknown
        }
    }

    /// How long after the time its blocks carry the chain can still add a transaction to its
    /// history (and so reveal a secret).
    pub(super) fn late_inclusion_secs(self) -> u64 {
        match self {
            Self::Utxo | Self::Ethereum => 0,
            Self::OpStack => OP_STACK_WINDOW_SECS,
            Self::Arbitrum | Self::Unknown => ARBITRUM_ONE_WINDOW_SECS,
        }
    }

    /// How long the other side's lock runs, from the moment they take the offer.
    ///
    /// On a rollup the lock must outlast the window in which the gateway's owner can be made to
    /// wait. A sequencer that is up but holds the owner's claim back can still include the
    /// depositor's `refund` and carry the chain's clock past the lock's expiry. The owner can
    /// force the claim in through Ethereum only once the window has passed, and the forced
    /// transaction then carries that later time and reverts as expired. So the lock lasts the
    /// window plus the base time, and the owner's forced claim still lands before it ends.
    pub(super) fn taker_lock_secs(self) -> u64 {
        match self {
            Self::Utxo => SWAP_TAKER_LOCK_SECS,
            _ => SWAP_TAKER_LOCK_EVM_SECS + self.late_inclusion_secs(),
        }
    }

    /// The gap between the two deadlines: the claim margin plus the chain's late-inclusion
    /// window.
    pub(super) fn claim_margin_secs(self) -> u64 {
        SWAP_CLAIM_MARGIN_SECS + self.late_inclusion_secs()
    }
}

/// Whether `swaps/CreditAtomicSwap.sol` has had its independent audit. Until it has, the project
/// deploys it nowhere and a Mainnet gateway starts no swap that needs it: only Bitcoin, Lightning
/// and Litecoin swaps, which use script HTLCs. The same rule as xcr-core's
/// `EVM_SWAP_CONTRACT_AUDITED` (`docs/BITCOIN_ETHEREUM_XRP.md` section 5).
pub(super) const EVM_SWAP_CONTRACT_AUDITED: bool = false;

/// Why a Mainnet gateway refuses to start a swap against an EVM chain.
pub(super) const EVM_SWAPS_CLOSED_ON_MAINNET: &str = "Swaps against Ethereum and other EVM chains open on Mainnet after the swap contract's independent audit; Bitcoin, Lightning and Litecoin swaps are open";

/// Whether the gateway may start a swap against `counter` on `network`. Practice networks
/// allow every chain so the contract keeps being exercised.
pub(super) fn swap_open_on(network: NetworkProfile, counter: CounterChain) -> bool {
    network != NetworkProfile::Mainnet || EVM_SWAP_CONTRACT_AUDITED || counter == CounterChain::Utxo
}

/// The deadlines of a swap the gateway starts at `now_unix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SwapSchedule {
    /// When the gateway's own XCR lock runs out and can be refunded.
    pub own_lock_expiry_unix: u64,
    /// How long the other side locks for, from the moment they take the offer.
    pub taker_lock_secs: u64,
    /// The last moment the offer may be taken. A lock made after it could outlast the gateway's
    /// own, or leave less than the claim margin.
    pub offer_expiry_unix: u64,
    /// The gap the schedule keeps between the two deadlines.
    pub claim_margin_secs: u64,
}

impl SwapSchedule {
    pub(super) fn starting_at(now_unix: u64, counter: CounterChain) -> Self {
        let taker_lock_secs = counter.taker_lock_secs();
        let claim_margin_secs = counter.claim_margin_secs();
        let offer_expiry_unix = now_unix.saturating_add(SWAP_OFFER_WINDOW_SECS);
        Self {
            own_lock_expiry_unix: offer_expiry_unix
                .saturating_add(taker_lock_secs)
                .saturating_add(claim_margin_secs),
            taker_lock_secs,
            offer_expiry_unix,
            claim_margin_secs,
        }
    }

    /// The latest the other side's lock can run out, if they take the offer at the last moment.
    pub(super) fn latest_taker_lock_expiry_unix(&self) -> u64 {
        self.offer_expiry_unix.saturating_add(self.taker_lock_secs)
    }
}

impl LiveWalletGateway {
    pub(super) fn resolve_pocket_target(&self, s: &str) -> Option<Address> {
        let t = s.trim();
        if t.len() == 64
            && let Some(raw) = decode_hex32_gw(t)
        {
            return Some(Address::from_bytes(raw));
        }
        if let Ok(NodeRpcResponse::InspectResult {
            kind: 1, address, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::InspectQuery {
                query: t.to_owned(),
            },
            LIVE_RPC_TIMEOUT,
        ) {
            return Some(address);
        }
        None
    }

    pub(super) fn handle_htlc_lock_and_offer(
        &self,
        to_str: &str,
        amount: Amount,
        asset: &str,
        counter_amt: &str,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        if !swap_open_on(self.network, CounterChain::of_asset(asset)) {
            return format!(r#"{{"ok":false,"error":"{EVM_SWAPS_CLOSED_ON_MAINNET}"}}"#);
        }
        let Some(recipient) = self.resolve_pocket_target(to_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable recipient handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.HTLC.V1", &[&os_ent]).0;
        let (preimage, hashlock) = generate_htlc_secret(&ent);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let schedule = SwapSchedule::starting_at(now, CounterChain::of_asset(asset));
        let exp = schedule.own_lock_expiry_unix;
        // Public salt must not reveal bytes of the HTLC preimage entropy.
        let salt = xcr_crypto::os_random_16();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
            &seed.chain_domain(),
            seed.as_bytes(),
            &recipient,
            amount,
            fee,
            &hashlock,
            exp,
            salt,
        );
        if let Ok(offer) = AtomicSwapOffer::sign_new(
            &seed.chain_domain(),
            seed.as_bytes(),
            amount,
            asset,
            counter_amt,
            hashlock,
            schedule.taker_lock_secs,
            schedule.offer_expiry_unix,
        ) {
            let _ = rpc_call(
                self.node_addr,
                &NodeRpcRequest::PostSwapOffer {
                    offer_bytes: offer.to_bytes(),
                },
                LIVE_RPC_TIMEOUT,
            );
        }
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::LockHtlc {
                escrow_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                fee,
                hashlock,
                expiry_unix: exp,
                salt,
                sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => format!(
                r#"{{"ok":true,"escrow_id":"{}","preimage":"{}","hashlock":"{}","expiry_unix":{},"counter_lock_secs":{},"counter_lock_must_expire_by_unix":{},"claim_margin_secs":{}}}"#,
                escrow_id,
                Hash32(preimage),
                hashlock,
                exp,
                schedule.taker_lock_secs,
                schedule.latest_taker_lock_expiry_unix(),
                schedule.claim_margin_secs
            ),
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"HTLC RPC failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_paychan_open(&self, payee_str: &str, deposit: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(payee) = self.resolve_pocket_target(payee_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable payee handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.CHAN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (payer, payer_pubkey, channel_id, sig65) = sign_paychan_open(
            &seed.chain_domain(),
            seed.as_bytes(),
            &payee,
            deposit,
            fee,
            now.saturating_add(3_600),
            salt,
        );
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee,
                deposit,
                fee,
                expiry_unix: now.saturating_add(3_600),
                salt,
                sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"channel_id":"{}"}}"#, channel_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"PayChan open RPC failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_paychan_tick(&self, cid_hex: &str, cumulative: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(raw) = decode_hex32_gw(cid_hex.trim()) else {
            return r#"{"ok":false,"error":"Invalid 64-hex channel_id"}"#.to_owned();
        };
        let v = PayChanVoucher::sign_tick(
            &seed.chain_domain(),
            seed.as_bytes(),
            Hash32::from_bytes(raw),
            cumulative,
        );
        format!(r#"{{"ok":true,"voucher":"{}"}}"#, v.to_uri())
    }

    pub(super) fn handle_paychan_close(&self, voucher_uri: &str) -> String {
        let Some(v) = PayChanVoucher::from_uri(voucher_uri) else {
            return r#"{"ok":false,"error":"Invalid xcrchan1_ voucher"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClosePayChannel {
                channel_id: v.channel_id,
                cumulative_amount: v.cumulative_amount,
                voucher_sig65: v.signature_65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"message":"PayChan close failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_check_issue(&self, payee_str: &str, max_amount: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(payee) = self.resolve_pocket_target(payee_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable payee handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.CHK.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(86_400);
        match DigitalCheck::issue(
            &seed.chain_domain(),
            seed.as_bytes(),
            payee,
            max_amount,
            exp,
            salt,
        ) {
            Ok(chk) => format!(
                r#"{{"ok":true,"check_id":"{}","uri":"{}"}}"#,
                chk.check_id,
                chk.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    pub(super) fn handle_check_cash_or_cancel(
        &self,
        uri: &str,
        actual: Amount,
        cancel: bool,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(chk) = DigitalCheck::from_uri(&seed.chain_domain(), uri) else {
            return r#"{"ok":false,"error":"Invalid xcrcheck1_ URI"}"#.to_owned();
        };
        let (actor_pubkey, actor_sig65, send_amt) = if cancel {
            let (_, pk, sig) =
                sign_check_cancel(&seed.chain_domain(), seed.as_bytes(), &chk.check_id);
            (pk, sig, Amount::ZERO)
        } else {
            match sign_check_cash(&seed.chain_domain(), seed.as_bytes(), &chk, actual) {
                Ok((pk, sig)) => (pk, sig, actual),
                Err(e) => return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
            }
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: cancel,
                check_bytes: chk.to_bytes().to_vec(),
                check_id: chk.check_id,
                actor_pubkey,
                actual_amount: send_amt,
                actor_sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"error":"Check RPC failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_session_issue(&self, max_spend: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.SESS.V1", &[&os_ent]).0;
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(7_200);
        match LimitedKeyGrant::issue(
            &seed.chain_domain(),
            seed.as_bytes(),
            max_spend,
            None,
            exp,
            ent,
        ) {
            Ok(g) => format!(
                r#"{{"ok":true,"session_id":"{}","uri":"{}"}}"#,
                g.session_id,
                g.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    pub(super) fn handle_asset_mint(&self, ticker: &str, supply: u64) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.TOKEN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let Ok(mint) = TokenIssue::sign_new(
            &seed.chain_domain(),
            seed.as_bytes(),
            ticker,
            supply,
            0,
            fee,
            salt,
        ) else {
            return r#"{"ok":false,"error":"Invalid ticker or supply"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::IssueToken {
                asset_id: mint.asset_id,
                issuer: mint.issuer,
                issuer_pubkey: mint.issuer_pubkey,
                ticker: mint.ticker,
                total_supply: mint.total_supply,
                decimals: mint.decimals,
                fee: mint.fee,
                salt: mint.salt,
                sig65: mint.sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"asset_id":"{}"}}"#, mint.asset_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"Mint RPC failed"}"#.to_owned(),
        }
    }
}

pub(super) fn decode_hex32_gw(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [CounterChain; 5] = [
        CounterChain::Utxo,
        CounterChain::Ethereum,
        CounterChain::OpStack,
        CounterChain::Arbitrum,
        CounterChain::Unknown,
    ];

    #[test]
    fn the_side_that_made_the_secret_is_refunded_second_with_time_to_spare() {
        for counter in ALL {
            for now in [0u64, 1_800_000_000, u64::MAX / 2] {
                let s = SwapSchedule::starting_at(now, counter);
                // The gateway's lock outlasts the other side's, however late the offer is
                // taken, by at least the time they need to claim once the secret is out plus
                // the time their chain can take to show it.
                assert!(s.offer_expiry_unix > now);
                assert!(s.latest_taker_lock_expiry_unix() < s.own_lock_expiry_unix);
                assert_eq!(
                    s.own_lock_expiry_unix - s.latest_taker_lock_expiry_unix(),
                    SWAP_CLAIM_MARGIN_SECS + counter.late_inclusion_secs()
                );
                assert!(s.taker_lock_secs < s.own_lock_expiry_unix - now);
                // The other side's lock is long enough for the EVM contract to accept it
                // (`MIN_SWAP_DURATION` in swaps/CreditAtomicSwap.sol is 1 hour), and on a
                // rollup it outlasts the window in which a claim can be held back.
                assert!(s.taker_lock_secs >= 3_600);
                assert!(s.taker_lock_secs >= counter.late_inclusion_secs());
            }
        }
        // Bitcoin and Lightning keep the deadlines they had: 4 hours and 1 hour.
        let btc = SwapSchedule::starting_at(0, CounterChain::of_asset("BTC-LN"));
        assert_eq!(
            (btc.own_lock_expiry_unix, btc.taker_lock_secs),
            (4 * 3_600, 3_600)
        );
    }

    /// A rollup's sequencer can be down, and a claim (and so the secret) can then reach its
    /// history up to a day after the time its block carries. The other side still has an hour
    /// after that.
    #[test]
    fn rollup_swaps_leave_room_for_the_sequencing_window() {
        let gap = |asset: &str| {
            SwapSchedule::starting_at(0, CounterChain::of_asset(asset)).claim_margin_secs
        };
        assert_eq!(gap("BTC-LN"), 3_600);
        assert_eq!(gap("LN-BTC"), 3_600);
        assert_eq!(gap("BTC"), 3_600);
        assert_eq!(gap("ETH"), 3_600);
        assert_eq!(gap("usdt-erc20"), 3_600);
        assert_eq!(gap("USDC-BASE"), 13 * 3_600);
        assert_eq!(gap("ETH-OP"), 13 * 3_600);
        assert_eq!(gap("USDC-ARB"), 25 * 3_600);
        assert_eq!(gap("USDC-ARBITRUM"), 25 * 3_600);
        // A chain we cannot name gets the longest window we know of, not the shortest.
        assert_eq!(gap("USDC"), 25 * 3_600);
        assert_eq!(gap("WBTC-POLYGON"), 25 * 3_600);
        assert_eq!(gap(""), 25 * 3_600);
        assert_eq!(gap("BTC-ARB"), 25 * 3_600);
        // An Arbitrum swap: the XCR stays locked 2 h (offer) + 26 h (their lock) + 25 h.
        let arb = SwapSchedule::starting_at(0, CounterChain::Arbitrum);
        assert_eq!(arb.own_lock_expiry_unix, 53 * 3_600);
    }

    /// A live sequencer that censors the owner's claim can still include the depositor's
    /// refund. The owner can force the claim in only after the force-inclusion window, so the
    /// other side's lock must outlast that window by a margin. Otherwise the forced claim
    /// reverts as expired, the depositor keeps the asset, and the other side can still claim
    /// the XCR once the secret is out.
    #[test]
    fn a_rollup_lock_outlasts_the_window_in_which_a_claim_can_be_held_back() {
        let lock = |asset: &str| CounterChain::of_asset(asset).taker_lock_secs();
        assert_eq!(lock("BTC-LN"), 3_600);
        assert_eq!(lock("ETH"), 2 * 3_600);
        assert_eq!(lock("USDT-ERC20"), 2 * 3_600);
        assert_eq!(lock("USDC-BASE"), 14 * 3_600);
        assert_eq!(lock("ETH-OP"), 14 * 3_600);
        assert_eq!(lock("USDC-ARB"), 26 * 3_600);
        assert_eq!(lock("WBTC-POLYGON"), 26 * 3_600);
        assert_eq!(lock(""), 26 * 3_600);
        for counter in [
            CounterChain::OpStack,
            CounterChain::Arbitrum,
            CounterChain::Unknown,
        ] {
            assert_eq!(
                counter.taker_lock_secs() - counter.late_inclusion_secs(),
                SWAP_TAKER_LOCK_EVM_SECS,
                "the window plus the base time"
            );
        }
        // The XCR lock: 2 h (offer) + their lock + the claim margin plus the window.
        let at = |counter| SwapSchedule::starting_at(0, counter).own_lock_expiry_unix;
        assert_eq!(at(CounterChain::Utxo), 4 * 3_600);
        assert_eq!(at(CounterChain::Ethereum), 5 * 3_600);
        assert_eq!(at(CounterChain::OpStack), 29 * 3_600);
        assert_eq!(at(CounterChain::Arbitrum), 53 * 3_600);
        assert_eq!(at(CounterChain::Unknown), 53 * 3_600);
    }

    /// The contract's own notes must tell the same story as the code above.
    #[test]
    fn evm_swaps_stay_closed_on_mainnet_until_the_contract_is_audited() {
        for asset in ["BTC", "BTC-LN", "LTC"] {
            assert!(swap_open_on(
                NetworkProfile::Mainnet,
                CounterChain::of_asset(asset)
            ));
        }
        for asset in ["ETH", "USDC-ERC20", "USDC-BASE", "ETH-ARB", "XRP"] {
            let counter = CounterChain::of_asset(asset);
            assert!(!swap_open_on(NetworkProfile::Mainnet, counter), "{asset}");
            assert!(
                swap_open_on(NetworkProfile::TestnetBeta, counter),
                "{asset}"
            );
        }
    }

    #[test]
    fn the_swap_contract_documents_the_same_order_of_deadlines() {
        let sol = include_str!("../../../../swaps/CreditAtomicSwap.sol");
        assert!(sol.contains("refunded second"), "the rule is stated");
        assert!(sol.contains("MIN_SWAP_DURATION = 1 hours"));
        assert!(sol.contains("26 hours on Arbitrum One"));
        assert!(sol.contains("(`counter_lock_secs`)"));
        // The windows quoted there are the ones used above.
        assert!(sol.contains("up to 24 hours on Arbitrum One"));
        assert!(sol.contains("up to 12 hours of its history late"));
        assert!(sol.contains("13 hours on Optimism or Base, 25 hours on Arbitrum One"));
        // solc refuses a second `SPDX-License-Identifier:`, so the banner spells it without
        // the colon and the one machine-readable line follows it.
        assert_eq!(sol.matches("SPDX-License-Identifier:").count(), 1);
        // Comment lines only use the NatSpec tags the compiler knows.
        for line in sol.lines().filter(|l| l.trim_start().starts_with("///")) {
            for word in line.split_whitespace().filter(|w| w.starts_with('@')) {
                assert!(
                    matches!(word, "@title" | "@notice" | "@dev" | "@param" | "@return"),
                    "{word} in {line:?}"
                );
            }
        }
    }
}
