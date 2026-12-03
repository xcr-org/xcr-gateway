// SPDX-License-Identifier: Apache-2.0

//! Payment instruments beyond a plain transfer: atomic swaps (HTLC), payment channels, digital
//! checks, limited session keys and token issues.

use std::time::{SystemTime, UNIX_EPOCH};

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
        let exp = now.saturating_add(3_600);
        // Public salt must not reveal bytes of the HTLC preimage entropy.
        let salt = xcr_crypto::os_random_16();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
            seed.as_bytes(),
            &recipient,
            amount,
            fee,
            &hashlock,
            exp,
            salt,
        );
        if let Ok(offer) = AtomicSwapOffer::sign_new(
            seed.as_bytes(),
            amount,
            asset,
            counter_amt,
            hashlock,
            3_600,
            exp,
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
                r#"{{"ok":true,"escrow_id":"{}","preimage":"{}","hashlock":"{}"}}"#,
                escrow_id,
                Hash32(preimage),
                hashlock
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
        let v = PayChanVoucher::sign_tick(seed.as_bytes(), Hash32::from_bytes(raw), cumulative);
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
        match DigitalCheck::issue(seed.as_bytes(), payee, max_amount, exp, salt) {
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
        let Some(chk) = DigitalCheck::from_uri(uri) else {
            return r#"{"ok":false,"error":"Invalid xcrcheck1_ URI"}"#.to_owned();
        };
        let (actor_pubkey, actor_sig65, send_amt) = if cancel {
            let (_, pk, sig) = sign_check_cancel(seed.as_bytes(), &chk.check_id);
            (pk, sig, Amount::ZERO)
        } else {
            match sign_check_cash(seed.as_bytes(), &chk, actual) {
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
        match LimitedKeyGrant::issue(seed.as_bytes(), max_spend, None, exp, ent) {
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
        let Ok(mint) = TokenIssue::sign_new(seed.as_bytes(), ticker, supply, 0, fee, salt) else {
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
