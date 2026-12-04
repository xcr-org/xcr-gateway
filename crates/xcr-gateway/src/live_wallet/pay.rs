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

//! Sending payments: the code this wallet asks payers to scan, resolving who a payment is for,
//! and paying one recipient or a batch.

use std::time::Duration;

use xcr_crypto::{
    Scalar, StealthMetaAddress, derive_stealth_output_with_memo_key, domain_hash,
    encrypt_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{EncryptedActivityLog, parse_decimal_xcr};
use xcr_types::{Amount, FeeSplit, Transaction, TransactionKind};
use xcr_zk::{BulletproofRange64, ProofOfInnocence};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

impl LiveWalletGateway {
    /// Resolves a recipient (or, when it's blank, the invoice text) with the resolver every
    /// wallet shares, using this wallet's saved contacts and node. Unrecognised text is an
    /// error, never a hashed address.
    /// What this wallet asks payers to scan: its short code (`xcrsid1_`) once its stealth address
    /// is published to the node, giving a small QR code; otherwise the full address.
    pub(super) fn receive_code(&mut self) -> String {
        let meta = self.stealth_meta.clone();
        if let Some(code) = &self.published_short_code
            && *code == meta.short_code()
        {
            return code.clone();
        }
        if let Ok(NodeRpcResponse::StealthAddressPublished { id }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::PublishStealthAddress {
                meta_bytes: meta.to_bytes(),
            },
            LIVE_RPC_TIMEOUT,
        ) && id == meta.id()
        {
            let code = meta.short_code();
            self.published_short_code = Some(code.clone());
            return code;
        }
        meta.to_uri()
    }

    pub(super) fn resolve_target(
        &self,
        raw: &str,
        invoice_fallback: &str,
    ) -> Result<(StealthMetaAddress, Option<Amount>, Option<String>), String> {
        let target = if raw.trim().is_empty() {
            invoice_fallback
        } else {
            raw
        };
        xcr_cli::resolve_recipient_destination(Some(&self.wallet_path), target, self.node_addr)
            .map_err(|e| e.to_string())
    }

    pub(super) fn handle_pay(
        &mut self,
        base_amount: Amount,
        invoice: &str,
        recipient: &str,
        regulated: bool,
    ) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked — enter passphrase first"}"#
                .to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if base_amount.is_zero() {
            return r#"{"accepted":false,"error":"invalid XCR amount"}"#.to_owned();
        }
        let fee = Amount::from_bits(500);

        let mut kp = xcr_sdk::pocket_keypair(master_seed);

        let Ok(NodeRpcResponse::PocketInfo {
            found: true, nonce, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetPocket {
                address: self.pocket_addr,
            },
            LIVE_RPC_TIMEOUT,
        )
        else {
            return r#"{"accepted":false,"error":"wallet Pocket not found on target node"}"#
                .to_owned();
        };

        let (target_meta, uri_amt, uri_memo) = match self.resolve_target(recipient, invoice) {
            Ok(t) => t,
            Err(e) => {
                return format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let amount = uri_amt.filter(|a| !a.is_zero()).unwrap_or(base_amount);
        let effective_memo = if !invoice.trim().is_empty() {
            invoice.trim().to_owned()
        } else {
            uri_memo.unwrap_or_default()
        };

        let eph_seed = domain_hash(
            "XCR.CLI.EPH.V1",
            &[
                master_seed,
                &nonce.to_le_bytes(),
                recipient.as_bytes(),
                effective_memo.as_bytes(),
            ],
        )
        .0;
        let Some((stealth_out, shared_secret, memo_key)) =
            derive_stealth_output_with_memo_key(&target_meta, &eph_seed)
        else {
            return r#"{"ok":false,"error":"recipient stealth address has an invalid ML-KEM key"}"#
                .to_owned();
        };

        let gamma = Scalar::hash_from_parts(
            "XCR.CLI.BP_GAMMA.V1",
            &[&shared_secret, &nonce.to_le_bytes()],
        );
        let bp_seed = domain_hash(
            "XCR.CLI.BP_SEED.V1",
            &[&shared_secret, &nonce.to_le_bytes()],
        )
        .0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
        };
        let bp_bytes = bp_proof.to_bytes();

        let (innocence_nullifier, zk_verified) = if regulated {
            let root = self.clean_tree.root();
            let path = self.clean_tree.inclusion_path(0).unwrap();
            let ctx = format!("{effective_memo}:{nonce}");
            if let Some(poi) =
                ProofOfInnocence::generate(master_seed, self.clean_note, path, root, ctx.as_bytes())
            {
                let ok = poi.verify(&root, ctx.as_bytes());
                (Some(poi.nullifier), ok)
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };

        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
        let kind = TransactionKind::FastTransfer {
            from: self.pocket_addr,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount,
            fee,
            nonce,
            commitment: commitment_hash,
            innocence_nullifier,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);

        let req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: sig_bytes,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes.clone(),
        };

        match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                ..
            }) => {
                let encrypted_memo = encrypt_stealth_memo(&memo_key, &effective_memo);
                let _ = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                );
                self.last_stealth_sweep = None;
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "sent",
                    amount,
                    tx_id.to_hex(),
                    &effective_memo,
                );
                let fs = FeeSplit::compute(fee);
                format!(
                    r#"{{"accepted":true,"tx_id":"{}","latency_ms":{},"bulletproof_bytes":{},"fee_worker":"{}","fee_endurance":"{}","fee_burned":"{}","zk_verified":{},"decrypted_invoice":"{}","state_root":"{}"}}"#,
                    tx_id,
                    finality_latency_ms,
                    bp_bytes.len(),
                    fee_worker,
                    fs.endurance_deposit,
                    fee_burned,
                    zk_verified,
                    json_escape(&effective_memo),
                    new_state_root
                )
            }
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: false,
                message,
                ..
            }) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&message)
            ),
            Ok(other) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"accepted":false,"error":"RPC error: {}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    pub(super) fn handle_pay_multi(&mut self, batch_raw: &str) -> String {
        // Check every recipient before paying anyone, so a bad leg can't leave the batch
        // half sent.
        for leg in batch_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let dest = leg.split(':').next().unwrap_or("").trim();
            if let Err(e) = self.resolve_target(dest, "") {
                return format!(
                    r#"{{"ok":false,"error":"{}: nothing was sent"}}"#,
                    json_escape(&e)
                );
            }
        }
        let mut count = 0usize;
        for leg in batch_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut parts = leg.splitn(3, ':');
            let dest = parts.next().unwrap_or("").trim();
            let amt_s = parts.next().unwrap_or("").trim();
            let note = parts.next().unwrap_or("Batch");
            let Some(amt) = parse_decimal_xcr(amt_s).filter(|a| !a.is_zero()) else {
                return format!(
                    r#"{{"ok":false,"error":"invalid leg {}"}}"#,
                    json_escape(leg)
                );
            };
            let res = self.handle_pay(amt, note, dest, false);
            if !res.contains(r#""accepted":true"#) {
                return res;
            }
            count += 1;
        }
        format!(r#"{{"ok":true,"settled":{count}}}"#)
    }
}
