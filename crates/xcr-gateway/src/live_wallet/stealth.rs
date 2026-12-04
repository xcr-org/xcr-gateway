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

//! Finding stealth payments sent to this wallet and sweeping them into its pocket.

use std::time::{Duration, Instant};

use xcr_crypto::{StealthOutput, open_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2, rpc_call};
use xcr_types::Amount;

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

pub(super) const STEALTH_SWEEP_DEBOUNCE: Duration = Duration::from_millis(1_000);
/// After the node failed to answer a sweep, how long checkout polls wait before asking again:
/// a poll must never keep the gateway waiting on an unreachable node.
pub(super) const STEALTH_SWEEP_RETRY: Duration = Duration::from_secs(15);

impl LiveWalletGateway {
    pub(super) fn sweep_gateway_stealth_outputs(&mut self, force: bool) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        };
        let wait = if self.last_sweep_failed {
            STEALTH_SWEEP_RETRY
        } else {
            STEALTH_SWEEP_DEBOUNCE
        };
        if !force && self.last_stealth_sweep.is_some_and(|t| t.elapsed() < wait) {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        }
        self.last_stealth_sweep = Some(Instant::now());

        let master_seed = *seed_guard.as_bytes();
        let chain = seed_guard.chain_domain();
        let pocket_kp = xcr_sdk::pocket_keypair(&master_seed);
        let stealth_kp = xcr_sdk::stealth_keypair(&master_seed);

        let outputs: Vec<StealthOutputRecordV2> = match xcr_net::fetch_all_stealth_outputs(
            self.node_addr,
            Duration::from_millis(2_500),
        ) {
            Ok(outputs) => outputs,
            Err(_) => match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetStealthOutputs,
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::StealthOutputs { outputs }) => outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                    .collect(),
                _ => {
                    self.last_sweep_failed = true;
                    self.last_stealth_sweep = Some(Instant::now());
                    return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#
                        .to_owned();
                }
            },
        };
        self.last_sweep_failed = false;

        if self.scanned_non_mine.len() > 100_000 {
            self.scanned_non_mine.clear();
        }

        let scanned = outputs.len();
        let mut claimed_count = 0usize;
        let mut claimed_sum = Amount::ZERO;
        let mut memos_json = Vec::new();
        // Check every new output in parallel first, then claim the matches in order.
        let (fresh, memos): (Vec<StealthOutput>, Vec<(Amount, Vec<u8>)>) = outputs
            .into_iter()
            .filter(|o| !self.scanned_non_mine.contains(&o.0))
            .map(
                |(one_time_address, paid, ephemeral_pub, view_tag, enc_memo, kem_ciphertext)| {
                    (
                        StealthOutput {
                            ephemeral_pub,
                            kem_ciphertext,
                            view_tag,
                            one_time_address,
                        },
                        (paid, enc_memo),
                    )
                },
            )
            .unzip();
        let opened = stealth_kp.scan_and_open_many_with_memo_key(&fresh);
        for ((cand, (paid, enc_memo)), opened_keys) in fresh.iter().zip(memos).zip(opened) {
            let one_time_address = cand.one_time_address;
            if let Some((kdf, memo_key)) = opened_keys {
                // Sealed under the output's memo key, never under `kdf`, which the claim
                // below publishes.
                let dec_memo = open_stealth_memo(&memo_key, &enc_memo);
                let sig64 = stealth_kp.sign_claim(&chain, &one_time_address, &self.pocket_addr);
                if let Ok(NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    ..
                }) = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::ClaimStealthUtxo {
                        one_time_address,
                        claimant_pocket: self.pocket_addr,
                        claimant_pubkey: pocket_kp.public_key(),
                        spend_pub: stealth_kp.meta_address().spend_pub,
                        kdf,
                        claim_signature: sig64,
                    },
                    LIVE_RPC_TIMEOUT,
                ) {
                    claimed_count += 1;
                    claimed_sum = claimed_sum.saturating_add(claimed_amount);
                    self.record_income(
                        &master_seed,
                        "received",
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.as_deref().unwrap_or(""),
                    );
                    // The network takes the claim fee out of what the payer sent. It is written
                    // down exactly, so a checkout compares what the payer paid with the price
                    // instead of allowing for a fee it has to guess.
                    let claim_fee = paid.checked_sub(claimed_amount).unwrap_or(Amount::ZERO);
                    if !claim_fee.is_zero() {
                        self.record_income(
                            &master_seed,
                            super::checkout::CLAIM_FEE_KIND,
                            claim_fee,
                            one_time_address.short_hex(),
                            dec_memo.as_deref().unwrap_or(""),
                        );
                    }
                    self.notify_webhook(
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.clone().unwrap_or_default(),
                        true,
                    );
                    if let Some(m) = dec_memo {
                        memos_json.push(format!("\"{}\"", json_escape(&m)));
                    }
                }
            } else {
                self.scanned_non_mine.insert(one_time_address);
            }
        }
        format!(
            r#"{{"scanned":{},"claimed":{},"amount":"{}","memos":[{}]}}"#,
            scanned,
            claimed_count,
            claimed_sum.format_symbolic(),
            memos_json.join(",")
        )
    }

    pub(super) fn handle_scan_stealth(&mut self) -> String {
        self.sweep_gateway_stealth_outputs(true)
    }
}
