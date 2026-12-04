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

//! Bearer cash vouchers: creating one and claiming one.

use std::time::Duration;

use xcr_crypto::{Scalar, domain_hash, seal_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{BearerVoucher, EncryptedActivityLog};
use xcr_types::{Amount, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn handle_voucher_create(&self, amount: Amount, memo: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if amount.is_zero() {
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
            return r#"{"accepted":false,"error":"Pocket not registered"}"#.to_owned();
        };

        let os_ent = xcr_crypto::os_random_32();
        let secret = domain_hash(
            "XCR.GW.VOUCHER_SK.V1",
            &[master_seed, &nonce.to_le_bytes(), &os_ent],
        )
        .0;
        let voucher = BearerVoucher::new(
            secret,
            Some(amount),
            if memo.trim().is_empty() {
                None
            } else {
                Some(memo.trim().to_owned())
            },
        );
        let (stealth_out, _kdf, _, _) = voucher.derive_claim_material();
        // Not from `kdf`: the claim publishes it (XCR-07).
        let memo_key = voucher.claim_memo_key();

        let gamma = Scalar::hash_from_parts(
            "XCR.CLI.VOUCHER_GAMMA.V2",
            &[&memo_key, &nonce.to_le_bytes()],
        );
        let bp_seed = domain_hash("XCR.CLI.VOUCHER_BP.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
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
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) =
            xcr_sdk::sign_fast_transfer(&seed_guard.chain_domain(), &mut kp, &kind);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id: tx_id,
                    kind,
                    signature_bytes: sig_bytes,
                },
                value_commitment: v_commit.to_bytes(),
                bulletproof_672: bp_proof.to_bytes(),
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            }) => {
                let uri = voucher.to_uri();
                let encrypted_memo = seal_stealth_memo(&memo_key, memo);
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
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_out",
                    amount,
                    &uri,
                    memo,
                );
                format!(
                    r#"{{"accepted":true,"uri":"{}","tx_id":"{}","latency_ms":{}}}"#,
                    json_escape(&uri),
                    tx_id,
                    finality_latency_ms
                )
            }
            Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => {
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"voucher RPC failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_voucher_claim(&self, uri: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        let Some(voucher) = BearerVoucher::parse(uri) else {
            return r#"{"accepted":false,"error":"invalid xcr://claim# voucher URI"}"#.to_owned();
        };
        let pocket_kp = xcr_sdk::pocket_keypair(master_seed);
        let (one_time_address, spend_pub, kdf, claim_signature) =
            voucher.sign_claim_for(&seed_guard.chain_domain(), &self.pocket_addr);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket: self.pocket_addr,
                claimant_pubkey: pocket_kp.public_key(),
                spend_pub,
                kdf,
                claim_signature,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                ..
            }) => {
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_in",
                    claimed_amount,
                    one_time_address.short_hex(),
                    voucher.memo.as_deref().unwrap_or(""),
                );
                format!(
                    r#"{{"accepted":true,"amount":"{}"}}"#,
                    claimed_amount.format_symbolic()
                )
            }
            Ok(NodeRpcResponse::StealthClaimReceipt { message, .. }) => {
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"claim RPC failed"}"#.to_owned(),
        }
    }
}
