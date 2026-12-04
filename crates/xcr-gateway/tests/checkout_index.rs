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

//! The public checkout answers from memory (XCR-24): polls read no file, and say the same
//! whether the shop's wallet is locked or not.
//!
//! No node runs: the gateway points at a closed local port. The payments the checkout sees are
//! written into the wallet's history before the gateway starts, as an earlier run would have.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

use xcr_gateway::GatewayListeners;
use xcr_gateway::http_request;
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::operator::{OperatorToken, operator_request, token_path_for_wallet};
use xcr_gateway::webhook::CheckoutIntent;
use xcr_sdk::EncryptedActivityLog;
use xcr_types::Amount;

const DEVNET: xcr_consensus::NetworkProfile = xcr_consensus::NetworkProfile::LocalDevnet;
const SECRET: &str = "whsec_checkout_index_test_secret";
const SEED: [u8; 32] = [0x5A; 32];
const PRICE: u64 = 4_950_000;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = env::temp_dir().join(format!(
        "xcr_gw_checkout_index_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// A shop wallet (encrypted with `password`, if given) whose history already holds ORDER-1,
/// paid in full, and ORDER-2, paid a cent.
fn shop_wallet(dir: &Path, password: Option<&str>) -> PathBuf {
    let wallet = dir.join("shop.wallet");
    match password {
        Some(pw) => {
            let sealed = xcr_sdk::encrypt_wallet_seed(&SEED, pw, [3u8; 16], 1).unwrap();
            fs::write(&wallet, sealed).unwrap();
        }
        None => {
            let mut plain = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
            plain.extend_from_slice(&SEED);
            fs::write(&wallet, plain).unwrap();
        }
    }
    let history = xcr_cli::sidecar_path_for_network(&wallet, DEVNET, "history");
    let keys = xcr_sdk::network_seed(&SEED, DEVNET);
    for (bits, memo) in [
        (PRICE - 10, "ORDER-1: Coffee"),
        (10, "ORDER-1: Coffee"),
        (10_000, "ORDER-2"),
    ] {
        EncryptedActivityLog::append_and_persist(
            &history,
            &keys,
            "received",
            Amount::from_bits(bits),
            "peer".to_owned(),
            memo,
        );
    }
    wallet
}

struct Shop {
    public: SocketAddr,
    wallet: SocketAddr,
    token: OperatorToken,
}

fn start(wallet: &Path, password: Option<&str>) -> Shop {
    let public = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner = TcpListener::bind("127.0.0.1:0").unwrap();
    let (public_addr, wallet_addr) = (public.local_addr().unwrap(), owner.local_addr().unwrap());
    let no_node = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let w = wallet.to_path_buf();
    let options = LiveGatewayOptions {
        initial_password: password.map(str::to_owned),
        webhook_secret: SECRET.into(),
        ..LiveGatewayOptions::default()
    };
    thread::spawn(move || {
        serve_live_wallet_gateway_with_options(
            GatewayListeners::both(public, owner),
            &w,
            no_node,
            "practice".into(),
            DEVNET,
            options,
        )
    });
    let path = token_path_for_wallet(wallet, DEVNET);
    for _ in 0..2400 {
        if let Ok(token) = OperatorToken::read(&path) {
            return Shop {
                public: public_addr,
                wallet: wallet_addr,
                token,
            };
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("no operator token");
}

impl Shop {
    fn owner(&self, method: &str, target: &str, body: &str) -> (u16, String) {
        operator_request(
            self.wallet,
            &self.token,
            method,
            target,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        )
        .unwrap()
    }

    /// The shop's server opens `invoice` at `bits` through the public checkout.
    fn open(&self, invoice: &str, bits: u64) {
        let intent = CheckoutIntent::sign(SECRET, invoice, bits, now() + 600);
        let (code, body) = http_request(
            self.public,
            "GET",
            &format!("/api/invoice-uri?{}", intent.to_query()),
        )
        .unwrap();
        assert_eq!(code, 200, "{body}");
    }

    fn poll(&self, invoice: &str) -> String {
        let (code, body) = http_request(
            self.public,
            "GET",
            &format!("/api/checkout-status?inv={invoice}"),
        )
        .unwrap();
        assert_eq!(code, 200, "{body}");
        body
    }

    fn stop(self, dir: PathBuf) {
        let _ = self.owner("POST", "/api/shutdown", "");
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn checkout_polls_read_no_file() {
    let dir = temp_dir("no_reads");
    let wallet = shop_wallet(&dir, None);
    let shop = start(&wallet, None);
    shop.open("ORDER-1", PRICE);
    shop.open("ORDER-2", PRICE);
    assert!(shop.poll("ORDER-1").contains(r#""paid":true"#));
    // A cent against a 4.95 order is not paid.
    assert_eq!(shop.poll("ORDER-2"), r#"{"paid":false}"#);

    // Take the history and the receipt book away: a poll that read them would now see nothing.
    let history = xcr_cli::sidecar_path_for_network(&wallet, DEVNET, "history");
    fs::write(&history, b"not a history").unwrap();
    fs::write(xcr_gateway::merchant::receipts_path(&wallet), b"not a book").unwrap();
    for _ in 0..50 {
        assert!(shop.poll("ORDER-1").contains(r#""paid":true"#));
        assert_eq!(shop.poll("ORDER-2"), r#"{"paid":false}"#);
    }
    shop.stop(dir);
}

#[test]
fn a_locked_wallet_answers_the_checkout_as_an_unlocked_one_does() {
    let dir = temp_dir("locked");
    let wallet = shop_wallet(&dir, Some("shop-pass-123"));
    let shop = start(&wallet, Some("shop-pass-123"));
    shop.open("ORDER-1", PRICE);
    shop.open("ORDER-2", PRICE);

    let ask = |shop: &Shop| {
        let receipt = http_request(shop.public, "POST", "/api/receipt").unwrap();
        let posted = xcr_gateway::http_exchange(
            shop.public,
            "POST",
            "/api/receipt",
            "",
            b"xcrreceipt1_0011223344",
        )
        .unwrap();
        (
            shop.poll("ORDER-1"),
            shop.poll("ORDER-2"),
            shop.poll("ORDER-404"),
            receipt,
            (posted.0, posted.2),
        )
    };
    let unlocked = ask(&shop);
    assert!(unlocked.0.contains(r#""paid":true"#), "{unlocked:?}");
    assert_eq!(
        unlocked.4,
        (200, String::from(r#"{"accepted":true,"queued":true}"#))
    );

    let (code, body) = shop.owner("POST", "/api/wallet/lock", "");
    assert_eq!(code, 200, "{body}");
    let locked = ask(&shop);
    assert_eq!(locked, unlocked);

    // Unlocked again, still the same; and an invoice opened while locked works too.
    shop.open("ORDER-3", 1);
    let (code, body) = shop.owner(
        "POST",
        "/api/wallet/unlock",
        r#"{"password":"shop-pass-123"}"#,
    );
    assert_eq!(code, 200, "{body}");
    assert_eq!(ask(&shop), unlocked);
    assert_eq!(shop.poll("ORDER-3"), r#"{"paid":false}"#);
    shop.stop(dir);
}
