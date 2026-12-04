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

//! Signing transfers prepared elsewhere: cold (offline) transfers and multisig member shares.

use xcr_sdk::{UnsignedColdTransfer, multisig_sign_cold_transfer, policy_from_uri};

use super::LiveWalletGateway;
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn handle_cold_sign(&self, unsigned_uri: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"unlock wallet first"}"#.to_owned();
        };
        let Some(u) = UnsignedColdTransfer::from_uri(unsigned_uri) else {
            return r#"{"ok":false,"error":"invalid xcrunsigned1_ URI"}"#.to_owned();
        };
        match u.sign_offline(seed.as_bytes()) {
            Ok(signed) => format!(
                r#"{{"ok":true,"amount":"{}","nonce":{},"signed_uri":"{}"}}"#,
                u.amount.format_symbolic(),
                u.nonce,
                signed.to_uri()
            ),
            Err(e) => format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    /// Signs an `xcrunsigned1_` transfer from a multisig account as one member (this wallet),
    /// returning the `xcrshare1_` member signature for the combiner (`docs/QUANTUM_READINESS.md`
    /// item 10).
    pub(super) fn handle_multisig_sign(&self, policy_uri: &str, unsigned_uri: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(policy) = policy_from_uri(policy_uri) else {
            return r#"{"ok":false,"error":"invalid xcrmsig1_ policy"}"#.to_owned();
        };
        let Some(u) = UnsignedColdTransfer::from_uri(unsigned_uri) else {
            return r#"{"ok":false,"error":"invalid xcrunsigned1_ URI"}"#.to_owned();
        };
        match multisig_sign_cold_transfer(&policy, seed.as_bytes(), &u) {
            Ok(share) => format!(r#"{{"ok":true,"share_uri":"{}"}}"#, share.to_uri()),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }
}
