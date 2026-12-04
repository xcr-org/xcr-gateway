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

//! Stage-4 **Zero-Dependency HTTP/JSON Consumer Wallet & Merchant POS Gateway** (`xcr-gateway`).
//!
//! Exposes a lightweight `std::net::TcpListener` HTTP/1.1 server backed by real Curve25519
//! 672-byte `BulletproofRange64` range proofs, Privacy Pool `ProofOfInnocence` verification,
//! encrypted `ISO-20022` commercial receipts, `Savings Vault` wrench-attack cancellation,
//! `MobileLightClient` Merkle proofs, and `PersistentLedger` (`XCRWAL01`) crash-safe storage.

pub mod agent_pay;
pub mod agent_stream;
pub mod explorer;
pub mod hmac;
mod http;
mod http_guard;
pub mod jsonrpc;
pub mod live_wallet;
pub mod merchant;
pub mod micropass;
pub mod operator;
pub mod relay;
mod server;
mod standalone;
pub mod ui;
pub mod webhook;

pub use http::{HttpResponseStream, http_exchange, http_request, http_request_with_token};
pub(crate) use http::{
    check_csrf_request_allowed, generate_csrf_token, json_escape, percent_decode, query_param,
    write_http_response,
};
pub use server::GatewayListeners;
pub use standalone::{serve_gateway, serve_gateway_with_token};

/// `GET /api/backup` used to answer with the recovery words; now it only says how to ask.
pub(crate) const BACKUP_NEEDS_POST: &str = r#"{"error":"Recovery words are shown only to the wallet page, with POST /api/backup (and the wallet password, if it has one)."}"#;
