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

//! Receipts, private refunds, travel-rule details and proof of reserves, end to end on a real
//! daemon. The customer's side runs the same code as Credits Desktop and Credits Mobile
//! (`xcr_cli::merchant`); the shop's side is the gateway's checkout and point of sale.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use xcr_cli::merchant::{
    MerchantAction, MerchantCtx, MerchantView, check_reserves, run as run_merchant,
};
use xcr_cli::{
    WalletFile, cli_get_balance, cli_init_wallet, cli_scan_and_claim_stealth_v2,
    cli_shutdown_daemon,
};
use xcr_gateway::http_request;
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::operator::{OperatorToken, operator_request, token_path_for_wallet};
use xcr_gateway::webhook::CheckoutIntent;
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::{http_request as wallet_http, json_bool_field, json_string_field};
use xcr_sdk::payment_receipts::{
    TravelRuleData, TravelRuleParty, asks_travel_rule, receipt_key, receipt_url,
};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_MERCHANT_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_gateway_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn balance(wallet: &Path, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A shop's gateway: the public listener its customers use, and the wallet listener with the
/// operator token for the shop's own terminal.
struct ShopGateway {
    public: SocketAddr,
    wallet: SocketAddr,
    token: OperatorToken,
}

fn start_gateway(shop: &Path, node: SocketAddr) -> ShopGateway {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let public_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wallet = listener.local_addr().unwrap();
    let public = public_listener.local_addr().unwrap();
    let shop_path = shop.to_path_buf();
    let token_path = token_path_for_wallet(shop, xcr_consensus::NetworkProfile::LocalDevnet);
    std::thread::spawn(move || {
        let _ = serve_live_wallet_gateway_with_options(
            xcr_gateway::GatewayListeners::both(public_listener, listener),
            &shop_path,
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
            LiveGatewayOptions {
                webhook_secret: SHOP_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );
    });
    for _ in 0..2400 {
        if let Ok(token) = OperatorToken::read(&token_path) {
            return ShopGateway {
                public,
                wallet,
                token,
            };
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("the gateway wrote no operator token");
}

/// The shop's secret: its server signs checkout intents with it.
const SHOP_SECRET: &str = "whsec_merchant_test_shop_secret";

/// The checkout intent the shop's server signs for `invoice` at `price`, as query parameters.
fn intent(invoice: &str, price: &str) -> String {
    CheckoutIntent::sign(SHOP_SECRET, invoice, xcr(price).bits(), now() + 600).to_query()
}

fn xcr(s: &str) -> Amount {
    xcr_sdk::parse_decimal_xcr(s).unwrap()
}

#[test]
fn shop_refunds_a_customer_privately_through_the_receipt() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("refund");
    let d = spawn_daemon(
        "shop_refunds_a_customer_privately_through_the_receipt",
        &dir,
    );
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let customer = dir.join("customer.wallet");
    let customer_seed = [0xD1; 32];
    cli_init_wallet(&WalletFile::new(&shop), [0xD2; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&customer), customer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let customer_seed = xcr_cli::cli_keys_seed(&customer_seed);
    let shop_gw = start_gateway(&shop, node);
    let gw = shop_gw.public;

    // The checkout asks the customer's wallet for a receipt.
    let (code, body) = http_request(
        gw,
        "GET",
        &format!(
            "/api/invoice-uri?{}&memo=Coffee&receipt=1",
            intent("POS-21", "4.95")
        ),
    )
    .unwrap();
    assert_eq!(code, 200, "{body}");
    let link = json_string_field(&body, "uri").unwrap();
    assert_eq!(receipt_url(&link), Some(format!("http://{gw}/api/receipt")));

    // The customer pays with a one-time return address in the receipt.
    let customer_start = balance(&customer, node);
    let ctx = MerchantCtx {
        seed: Some(customer_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    // The shop's wallet is locked while the customer pays: the receipt is taken all the same
    // (the answer does not say the wallet is locked) and waits for the unlock.
    let as_owner = |method: &str, target: &str, body: &str| {
        operator_request(
            shop_gw.wallet,
            &shop_gw.token,
            method,
            target,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        )
        .unwrap()
    };
    assert_eq!(as_owner("POST", "/api/wallet/lock", "").0, 200);
    let mut view = MerchantView::default();
    let msg = run_merchant(
        MerchantAction::PayWithReceipt {
            to: link.clone(),
            amount: Amount::ZERO,
            memo: String::new(),
            travel_rule: None,
            return_address: true,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert!(msg.contains("The shop has your receipt"), "{msg}");
    assert!(view.receipt_code.is_empty());
    let (_, book) = as_owner("GET", "/api/receipts", "");
    assert!(book.contains(r#""receipts":[]"#), "{book}");
    let (code, unlocked) = as_owner("POST", "/api/wallet/unlock", r#"{"password":"shop"}"#);
    assert_eq!(code, 200, "{unlocked}");
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let price = xcr("4.95");
    assert_eq!(
        balance(&customer, node),
        customer_start
            .checked_sub(price.saturating_add(fee))
            .unwrap()
    );

    // The checkout sees the payment and its receipt.
    let mut status = String::new();
    for _ in 0..30 {
        status = http_request(gw, "GET", "/api/checkout-status?inv=POS-21")
            .unwrap()
            .1;
        if status.contains(r#""paid":true"#) && status.contains(r#""receipt":true"#) {
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    assert!(status.contains(r#""paid":true"#), "{status}");
    assert!(status.contains(r#""receipt":true"#), "{status}");
    assert!(status.contains(r#""refundable":true"#), "{status}");
    let receipt_id = json_string_field(&status, "receipt_id").unwrap();

    // Receipts and refunds are for the shop's own terminal only: not on the public listener,
    // and on the wallet listener only for its operator.
    let wallet = shop_gw.wallet;
    for at in [gw, wallet] {
        let (code, _) = http_request(at, "GET", "/api/receipts").unwrap();
        assert_ne!(code, 200);
        let (code_unauth_refund, _) = http_request(
            at,
            "POST",
            &format!("/api/refund?id={receipt_id}&amount=2.00"),
        )
        .unwrap();
        assert_ne!(code_unauth_refund, 200);
    }
    let owner = |method: &str, target: &str| {
        operator_request(wallet, &shop_gw.token, method, target, "", b"").unwrap()
    };
    let (code, receipts) = owner("GET", "/api/receipts");
    assert_eq!(code, 200, "{receipts}");
    assert!(receipts.contains(&receipt_id), "{receipts}");

    // The shop refunds part of it. Nothing in the request names the customer.
    let shop_before = balance(&shop, node);
    let (code, refund) = owner("POST", &format!("/api/refund?id={receipt_id}&amount=2.00"));
    assert_eq!(code, 200, "{refund}");
    assert_eq!(json_bool_field(&refund, "accepted"), Some(true), "{refund}");
    assert_eq!(
        balance(&shop, node),
        shop_before
            .checked_sub(xcr("2").saturating_add(fee))
            .unwrap()
    );

    // The customer's ordinary scan finds the refund, labelled with the invoice.
    let before_scan = balance(&customer, node);
    let mut found = None;
    for _ in 0..10 {
        let (_, hits) =
            cli_scan_and_claim_stealth_v2(&WalletFile::new(&customer), node, true).unwrap();
        if let Some(h) = hits.into_iter().find(|h| h.2) {
            found = Some(h);
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    let (_, amount, claimed, _, memo) = found.expect("refund found by the customer's scan");
    assert!(claimed);
    // Sweeping a private output into the pocket costs its usual small claim fee.
    assert!(amount <= xcr("2") && amount > xcr("1.999"), "{amount:?}");
    assert_eq!(memo.as_deref(), Some("Refund: POS-21"));
    assert_eq!(balance(&customer, node), before_scan.saturating_add(amount));

    // A return address takes one refund.
    let (_, again) = owner("POST", &format!("/api/refund?id={receipt_id}&amount=1.00"));
    assert_eq!(json_bool_field(&again, "accepted"), Some(false), "{again}");
    assert!(again.contains("Already refunded"), "{again}");

    // A receipt for a payment to someone else is refused, even when sealed to this shop.
    let (_, key_json) = http_request(gw, "GET", "/api/receipt-key").unwrap();
    assert!(json_string_field(&key_json, "key").is_some(), "{key_json}");
    // It is taken like any other (the answer never depends on what the wallet makes of it), and
    // never reaches the book.
    let (code, junk) = wallet_http(
        "POST",
        &format!("http://{gw}/api/receipt"),
        Some("xcrreceipt1_00"),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(code, 200);
    assert_eq!(junk, r#"{"accepted":true,"queued":true}"#);
    std::thread::sleep(Duration::from_millis(500));
    let (_, book) = owner("GET", "/api/receipts");
    assert_eq!(book.matches(r#""id":"#).count(), 1, "{book}");
}

fn alice(account: &str) -> TravelRuleParty {
    TravelRuleParty {
        primary_name: "Citizen".into(),
        secondary_name: "Alice".into(),
        account: account.into(),
        town: "Hobart".into(),
        country: "AU".into(),
        ..TravelRuleParty::default()
    }
}

#[test]
fn exchange_receives_travel_rule_details_with_a_deposit_to_its_public_pocket() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("travel_rule");
    let d = spawn_daemon(
        "exchange_receives_travel_rule_details_with_a_deposit_to_its_public_pocket",
        &dir,
    );
    let node = d.addr;
    let exchange = dir.join("exchange.wallet");
    let customer = dir.join("customer.wallet");
    let customer_seed = [0xE1; 32];
    let (exchange_addr, _) =
        cli_init_wallet(&WalletFile::new(&exchange), [0xE2; 32], node).unwrap();
    let (customer_addr, _) =
        cli_init_wallet(&WalletFile::new(&customer), customer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let customer_seed = xcr_cli::cli_keys_seed(&customer_seed);
    let gw = start_gateway(&exchange, node).public;

    // The exchange's deposit link pays its public pocket and asks for travel-rule details.
    let (_, body) = http_request(
        gw,
        "GET",
        &format!(
            "/api/invoice-uri?pocket=1&receipt=1&tr=1&{}&vasp=Example%20Exchange",
            intent("DEP-88213", "3")
        ),
    )
    .unwrap();
    let link = json_string_field(&body, "uri").unwrap();
    assert!(asks_travel_rule(&link), "{link}");
    assert!(receipt_key(&link).is_some(), "{link}");

    let ctx = MerchantCtx {
        seed: Some(customer_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = MerchantView::default();
    // Without the details the wallet stops before paying.
    let start = balance(&customer, node);
    let refused = run_merchant(
        MerchantAction::PayWithReceipt {
            to: link.clone(),
            amount: Amount::ZERO,
            memo: String::new(),
            travel_rule: None,
            return_address: false,
        },
        &ctx,
        &mut view,
    )
    .unwrap_err();
    assert!(refused.contains("travel-rule"), "{refused}");
    assert_eq!(balance(&customer, node), start);

    let details = TravelRuleData {
        originator: alice(&customer_addr.short_hex()),
        beneficiary: TravelRuleParty {
            customer_id: "88213".into(),
            ..alice("EX-88213")
        },
        originating_vasp: String::new(),
        beneficiary_vasp: String::new(),
    };
    let msg = run_merchant(
        MerchantAction::PayWithReceipt {
            to: link,
            amount: Amount::ZERO,
            memo: String::new(),
            travel_rule: Some(Box::new(details)),
            return_address: true,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert!(msg.contains("The shop has your receipt"), "{msg}");
    assert_eq!(
        balance(&customer, node),
        start.checked_sub(xcr("3")).unwrap()
    );

    // The exchange's book holds the IVMS101 details, with its name filled in from the link. The
    // gateway opens queued receipts on a thread of its own, so give it a moment.
    let exchange_seed = xcr_cli::load_wallet_seed(&exchange).unwrap();
    let mut rows = Vec::new();
    for _ in 0..50 {
        rows = xcr_cli::merchant::ReceiptBook::load(
            &xcr_gateway::merchant::receipts_path(&exchange),
            &exchange_seed,
        )
        .rows();
        if !rows.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.amount, xcr("3"));
    assert_eq!(r.invoice, "DEP-88213");
    assert_eq!(r.travel_rule, "Alice Citizen to Example Exchange");
    assert!(r.ivms101_json.contains(r#""townName":"Hobart""#));
    assert!(
        r.ivms101_json
            .contains(r#""customerIdentification":"88213""#)
    );
    assert!(!r.confirmed, "public deposits are matched by the exchange");
    assert!(r.can_refund);
    let _ = exchange_addr;
}

#[test]
fn reserves_report_is_checked_against_live_balances() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("reserves");
    let d = spawn_daemon("reserves_report_is_checked_against_live_balances", &dir);
    let node = d.addr;
    let exchange = dir.join("exchange.wallet");
    let exchange_seed = [0xF1; 32];
    cli_init_wallet(&WalletFile::new(&exchange), exchange_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let exchange_seed = xcr_cli::cli_keys_seed(&exchange_seed);
    cli_init_wallet(&WalletFile::new(dir.join("other.wallet")), [0xF2; 32], node).unwrap();
    let gw = start_gateway(&exchange, node).public;

    // Nothing published yet.
    let (code, _) = http_request(gw, "GET", "/api/reserves").unwrap();
    assert_eq!(code, 404);

    // The exchange owes 12.5 + 3 XCR and holds 20.
    let csv = "customer,balance\nalice@example,12.5\nbob@example,3\n";
    let built = xcr_cli::merchant::build_reserves(
        "Example Exchange",
        csv,
        &[exchange_seed],
        8,
        now(),
        node,
    )
    .unwrap();
    assert_eq!(built.report.leaves.len(), 8);
    let report_path = xcr_gateway::merchant::reserves_path(&exchange);
    fs::write(&report_path, built.report.to_text()).unwrap();

    // Anyone checks the published report, with nothing of their own.
    let url = format!("http://{gw}/api/reserves");
    let anyone = check_reserves(&url, "", "", None, node).unwrap();
    assert!(anyone.ok, "{}", anyone.message);
    assert_eq!(anyone.your_balance, None);
    assert_eq!(anyone.entries, 8);

    // Alice checks her own entry, under the id the exchange knows her by and the balance she
    // expects.
    assert_eq!(built.entries[0].0, "alice@example");
    let alice_entry = &built.entries[0].1;
    let ok = check_reserves(&url, alice_entry, "alice@example", Some(xcr("12.5")), node).unwrap();
    assert!(ok.ok, "{}", ok.message);
    assert_eq!(ok.your_balance, Some(xcr("12.5")));
    assert_eq!(ok.entries, 8);
    assert!(
        ok.message.contains("counted for alice@example"),
        "{}",
        ok.message
    );

    // XCR-19: an entry counts only for the customer it was made for. Bob, handed Alice's entry
    // instead of his own, is refused even though he expects less than it counts.
    let bob = check_reserves(&url, alice_entry, "bob@example", Some(xcr("3")), node).unwrap();
    assert!(!bob.ok);
    assert_eq!(bob.your_balance, None);
    assert!(
        bob.message.contains("made for a different customer id"),
        "{}",
        bob.message
    );
    // His own entry checks under his own id.
    assert_eq!(built.entries[1].0, "bob@example");
    let bob_entry = &built.entries[1].1;
    let ok = check_reserves(&url, bob_entry, "bob@example", Some(xcr("3")), node).unwrap();
    assert!(ok.ok, "{}", ok.message);
    assert_eq!(ok.your_balance, Some(xcr("3")));

    // Alice, expecting more than the report counts for her, is refused too.
    let low = check_reserves(
        &url,
        alice_entry,
        "alice@example",
        Some(xcr("12.500001")),
        node,
    )
    .unwrap();
    assert!(!low.ok);
    assert_eq!(low.your_balance, None);
    assert!(
        low.message.contains("you expected at least"),
        "{}",
        low.message
    );

    // An entry is never checked on its own: the id and the balance must both be given.
    assert!(check_reserves(&url, alice_entry, "", Some(xcr("12.5")), node).is_err());
    assert!(check_reserves(&url, alice_entry, "alice@example", None, node).is_err());

    // The apps send the same check as an action, carrying the id and balance with the entry.
    let ctx = MerchantCtx {
        seed: None,
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = MerchantView::default();
    let check = |customer_id: &str, view: &mut MerchantView| {
        run_merchant(
            MerchantAction::CheckReserves {
                report: url.clone(),
                entry: alice_entry.clone(),
                customer_id: customer_id.to_owned(),
                expected_balance: Some(xcr("12.5")),
            },
            &ctx,
            view,
        )
    };
    check("alice@example", &mut view).unwrap();
    assert!(view.reserves.as_ref().unwrap().ok);
    let refused = check("bob@example", &mut view).unwrap_err();
    assert!(
        refused.contains("made for a different customer id"),
        "{refused}"
    );
    assert!(!view.reserves.as_ref().unwrap().ok);

    // An exchange that owes more than it holds can't make a report.
    let short = xcr_cli::merchant::build_reserves(
        "Example Exchange",
        "alice,500\n",
        &[exchange_seed],
        0,
        now(),
        node,
    );
    assert!(short.is_err());

    // Moving the reserves out after publishing is caught.
    let other_addr = xcr_sdk::pocket_keypair(&xcr_cli::cli_keys_seed(&[0xF2; 32])).address();
    xcr_cli::cli_free_transfer_with_seed(
        &exchange_seed,
        &xcr_types::Hash32(other_addr.0).to_hex(),
        xcr("10"),
        now(),
        node,
    )
    .unwrap();
    let moved =
        check_reserves(&url, alice_entry, "alice@example", Some(xcr("12.5")), node).unwrap();
    assert!(!moved.ok);
    assert!(
        moved.message.contains("Ask for a fresh report"),
        "{}",
        moved.message
    );
}
