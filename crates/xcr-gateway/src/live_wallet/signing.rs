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

//! Signing transfers prepared elsewhere: cold (offline) requests and multisig member shares.
//!
//! Both read any cold-signing request (`xcrunsigned2_`, its `xcrpart1_` QR parts, the older
//! `xcrunsigned1_`, or for cold signing an `xcrclaimreq1_` claim), check it the way an
//! air-gapped wallet does ([`ColdSignRequest::review`]: an `xcrunsigned2_` request must pay the
//! private address it names) and answer with the review lines next to the signature, so the
//! owner sees who is paid before carrying the reply back.

use xcr_sdk::{
    ColdRequestCollector, ColdRequestProgress, ColdReview, ColdSignRequest, LocalHandleBook,
    multisig_sign_cold_request, policy_from_uri,
};

use super::LiveWalletGateway;
use crate::json_escape;

/// Reads a whole request, or all of its QR parts pasted together.
fn read_request(text: &str) -> Result<ColdSignRequest, String> {
    match ColdRequestCollector::new().add(text) {
        Ok(ColdRequestProgress::Complete(request)) => Ok(request),
        Ok(ColdRequestProgress::Partial { have, count }) => Err(format!(
            "the request is incomplete: {have} of {count} QR parts given"
        )),
        Err(e) => Err(e.to_string()),
    }
}

fn error_json(message: &str) -> String {
    format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(message))
}

/// The review as JSON fields: `review` (one line each, as the owner reads them), `warning`
/// (`null`, or the unchecked-recipient warning) and `recipient_checked`.
fn review_json(review: &ColdReview) -> String {
    let lines: Vec<String> = review
        .lines()
        .iter()
        .map(|l| format!(r#""{}""#, json_escape(l)))
        .collect();
    let warning = review
        .warning()
        .map_or_else(|| "null".to_owned(), |w| format!(r#""{}""#, json_escape(w)));
    format!(
        r#""review":[{}],"warning":{},"recipient_checked":{},"amount":"{}","nonce":{}"#,
        lines.join(","),
        warning,
        review.recipient_checked(),
        review.amount.format_symbolic(),
        review
            .nonce
            .map_or_else(|| "null".to_owned(), |n| n.to_string()),
    )
}

impl LiveWalletGateway {
    /// This wallet's saved contacts, which put a name to a recipient on the review.
    fn contacts(&self) -> LocalHandleBook {
        LocalHandleBook::load(&self.sidecar_path("aliases"))
    }

    /// Signs a cold request with this wallet's keys for the gateway's network and returns the
    /// reply (`xcrsigned2_` or `xcrclaimsig1_`), its QR parts, and the review.
    pub(super) fn handle_cold_sign(&self, request_text: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return error_json("unlock wallet first");
        };
        let request = match read_request(request_text) {
            Ok(r) => r,
            Err(e) => return error_json(&e),
        };
        let contacts = self.contacts();
        match request.sign_offline(&seed.chain_domain(), seed.as_bytes(), Some(&contacts)) {
            Ok((review, signature)) => {
                let parts: Vec<String> = signature
                    .to_qr_parts()
                    .iter()
                    .map(|p| format!(r#""{}""#, json_escape(p)))
                    .collect();
                format!(
                    r#"{{"ok":true,{},"signed_uri":"{}","qr_parts":[{}]}}"#,
                    review_json(&review),
                    json_escape(&signature.to_uri()),
                    parts.join(",")
                )
            }
            Err(e) => error_json(e.message()),
        }
    }

    /// Signs a cold transfer request from a multisig account as one member (this wallet),
    /// returning the `xcrshare1_` member signature for the combiner and the review
    /// (`docs/QUANTUM_READINESS.md` item 10).
    pub(super) fn handle_multisig_sign(&self, policy_uri: &str, request_text: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return error_json("Unlock wallet first");
        };
        let Some(policy) = policy_from_uri(policy_uri) else {
            return error_json("invalid xcrmsig1_ policy");
        };
        let request = match read_request(request_text) {
            Ok(r) => r,
            Err(e) => return error_json(&e),
        };
        let contacts = self.contacts();
        match multisig_sign_cold_request(
            &seed.chain_domain(),
            &policy,
            seed.as_bytes(),
            &request,
            Some(&contacts),
        ) {
            Ok((review, share)) => format!(
                r#"{{"ok":true,{},"share_uri":"{}"}}"#,
                review_json(&review),
                share.to_uri()
            ),
            Err(e) => error_json(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use xcr_consensus::NetworkProfile;
    use xcr_sdk::{ColdTransferRequest, stealth_keypair};
    use xcr_types::{Address, Amount};

    use super::*;

    fn gateway(tag: &str) -> (LiveWalletGateway, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-cold-{tag}-{}-{}",
            std::process::id(),
            &xcr_types::Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let gw = LiveWalletGateway::open(
            &dir.join("cold.wallet"),
            None,
            node,
            "test".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        (gw, dir)
    }

    fn request(from: Address) -> ColdTransferRequest {
        let shop = stealth_keypair(&[0x5B; 32]).meta_address();
        ColdTransferRequest::prepare(
            from,
            3,
            shop,
            Amount::from_chips(1_250).unwrap(),
            Amount::from_bits(500),
            "table 4",
            [0x11; 32],
        )
        .unwrap()
        .0
    }

    /// An `xcrunsigned2_` request, pasted whole or as its QR parts, is checked and signed for
    /// the gateway's network, and the answer carries the review: who it pays, checked. The
    /// older request is still signed, with the unchecked-recipient warning; a request from
    /// another account is refused.
    #[test]
    fn cold_requests_are_reviewed_and_signed_for_the_gateways_network() {
        let (gw, dir) = gateway("sign");
        let req = request(gw.pocket_addr);
        for text in [req.to_uri(), req.to_qr_parts().join(" ")] {
            let json = gw.handle_cold_sign(&text);
            assert!(json.contains(r#""ok":true"#), "{json}");
            assert!(json.contains(r#""recipient_checked":true"#), "{json}");
            assert!(json.contains(r#""warning":null"#), "{json}");
            assert!(json.contains("Note to the recipient: table 4"), "{json}");
            assert!(json.contains(r#""nonce":3"#), "{json}");
            assert!(json.contains(r#""signed_uri":"xcrsigned2_"#), "{json}");
        }

        let old = gw.handle_cold_sign(&req.transfer.to_uri());
        assert!(old.contains(r#""ok":true"#), "{old}");
        assert!(old.contains(r#""recipient_checked":false"#), "{old}");
        assert!(old.contains("Recipient not checked"), "{old}");

        let other = gw.handle_cold_sign(&request(Address::from_bytes([9; 32])).to_uri());
        assert!(other.contains(r#""ok":false"#), "{other}");

        let partial = gw.handle_cold_sign(&req.to_qr_parts()[0]);
        assert!(partial.contains("incomplete"), "{partial}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
