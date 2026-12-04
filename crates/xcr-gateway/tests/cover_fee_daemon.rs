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

//! A shop's checkout covers its customer's network fee, end to end on a real daemon: the
//! gateway hands out a covered payment link, the customer's wallet (the same code Credits
//! Desktop and Credits Mobile run) signs the payment and posts it, and the gateway adds the fee
//! and submits it.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::payments::{PaymentsAction, PaymentsCtx, PaymentsView, run};
use xcr_cli::{WalletFile, cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::http_request;
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::webhook::CheckoutIntent;
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::{fee_cover_url, json_string_field};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_COVER_DAEMON_DATADIR";
/// The shop's secret: its server signs checkout intents with it.
const SHOP_SECRET: &str = "whsec_cover_fee_test_shop_secret";

/// The checkout intent the shop's server signs for `invoice` at `price`, as query parameters.
fn intent(invoice: &str, price: Amount) -> String {
    CheckoutIntent::sign(SHOP_SECRET, invoice, price.bits(), now() + 600).to_query()
}

/// Serves the shop's public listener, with its secret.
fn serve_shop(listener: TcpListener, shop: PathBuf, node: SocketAddr) {
    std::thread::spawn(move || {
        let _ = serve_live_wallet_gateway_with_options(
            xcr_gateway::GatewayListeners::public_only(listener),
            &shop,
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
            LiveGatewayOptions {
                webhook_secret: SHOP_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );
    });
}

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

#[test]
fn shop_covers_the_customers_fee_through_its_checkout_link() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("cover_fee");
    let d = spawn_daemon(
        "shop_covers_the_customers_fee_through_its_checkout_link",
        &dir,
    );
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let customer = dir.join("customer.wallet");
    let customer_seed = [0xC5; 32];
    let (shop_addr, _) = cli_init_wallet(&WalletFile::new(&shop), [0x5C; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&customer), customer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let customer_seed = xcr_cli::cli_keys_seed(&customer_seed);
    let (other_addr, _) =
        cli_init_wallet(&WalletFile::new(dir.join("other.wallet")), [0x07; 32], node).unwrap();

    // Customers reach the shop on its public listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw = listener.local_addr().unwrap();
    serve_shop(listener, shop.clone(), node);

    // The shop's checkout hands out a link that offers to cover the fee.
    let price = Amount::from_chips(495).unwrap();
    let (code, body) = http_request(
        gw,
        "GET",
        &format!(
            "/api/invoice-uri?{}&memo=Coffee&cover=1",
            intent("POS-7", price)
        ),
    )
    .unwrap();
    assert_eq!(code, 200, "{body}");
    let link = json_string_field(&body, "uri").unwrap();
    assert_eq!(
        fee_cover_url(&link),
        Some(format!("http://{gw}/api/cover-fee"))
    );
    assert!(link.contains(&Hash32(shop_addr.0).to_hex()), "{link}");

    let shop_start = balance(&shop, node);
    let customer_start = balance(&customer, node);
    let ctx = PaymentsCtx {
        seed: Some(customer_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    let msg = run(
        PaymentsAction::PayWithCoveredFee {
            link: link.clone(),
            amount: price,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert!(msg.contains("covered"), "{msg}");

    // The customer paid exactly the price; the shop got the price less the fee it covered.
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    assert_eq!(
        balance(&customer, node),
        customer_start.checked_sub(price).unwrap()
    );
    assert_eq!(
        balance(&shop, node),
        shop_start.saturating_add(price).checked_sub(fee).unwrap()
    );

    // The checkout sees the invoice as paid.
    let (_, status) = http_request(gw, "GET", "/api/checkout-status?inv=POS-7").unwrap();
    assert!(status.contains(r#""paid":true"#), "{status}");

    // A buyer who pays a cent against a 4.95 order, with a link edited to ask a cent, or who
    // asks the checkout to reprice the order, has not paid it.
    let (_, body) = http_request(
        gw,
        "GET",
        &format!(
            "/api/invoice-uri?{}&memo=Tea&cover=1",
            intent("POS-8", price)
        ),
    )
    .unwrap();
    let pos8 = json_string_field(&body, "uri").unwrap();
    for (target, want) in [
        ("/api/invoice-uri?amount=0.01&invoice=POS-8&cover=1", 403),
        (
            &format!(
                "/api/invoice-uri?{}&cover=1",
                intent("POS-8", price).replace("amount_bits=4950000", "amount_bits=10000")
            ) as &str,
            403,
        ),
        (
            &format!(
                "/api/invoice-uri?{}&cover=1",
                intent("POS-8", Amount::from_chips(1).unwrap())
            ),
            409,
        ),
    ] {
        let (code, body) = http_request(gw, "GET", target).unwrap();
        assert_eq!(code, want, "{target}: {body}");
    }
    let cent = Amount::from_chips(1).unwrap();
    let tiny_link = pos8.replace("chips=495", "chips=1");
    assert_ne!(tiny_link, pos8);
    run(
        PaymentsAction::PayWithCoveredFee {
            link: tiny_link,
            amount: cent,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    let (_, status) = http_request(
        gw,
        "GET",
        &format!(
            "/api/checkout-status?inv=POS-8&min_xcr=0.01&{}",
            intent("POS-8", cent)
        ),
    )
    .unwrap();
    assert_eq!(status, r#"{"paid":false}"#);
    let customer_start = customer_start.checked_sub(cent).unwrap();

    // The shop won't cover a payment to someone else, and nothing is spent.
    let elsewhere = xcr_sdk::checkout::with_fee_cover(
        &format!("xcr:{}?amount=1", Hash32(other_addr.0).to_hex()),
        &format!("http://{gw}/api/cover-fee"),
    );
    let refused = run(
        PaymentsAction::PayWithCoveredFee {
            link: elsewhere,
            amount: Amount::from_credits(1).unwrap(),
        },
        &ctx,
        &mut view,
    )
    .unwrap_err();
    assert!(refused.contains("only covers"), "{refused}");
    assert_eq!(
        balance(&customer, node),
        customer_start.checked_sub(price).unwrap()
    );
}

#[test]
fn wallet_opens_the_shops_pay_button_and_pays_it() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("pay_button");
    let d = spawn_daemon("wallet_opens_the_shops_pay_button_and_pays_it", &dir);
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let customer = dir.join("customer.wallet");
    let customer_seed = [0xC6; 32];
    cli_init_wallet(&WalletFile::new(&shop), [0x5E; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&customer), customer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let customer_seed = xcr_cli::cli_keys_seed(&customer_seed);
    // Customers reach the shop on its public listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw = listener.local_addr().unwrap();
    serve_shop(listener, shop.clone(), node);

    // The wallet opens the shop's pay button from its web address.
    let ctx = PaymentsCtx {
        seed: Some(customer_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    run(
        PaymentsAction::OpenPayButton {
            source: format!("http://{gw}/api/pay-button?amount=2.50&label=Sticker%20pack"),
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    let opened = view.pay_button.clone().unwrap();
    assert_eq!(opened.from_host, gw.to_string());
    let choice = xcr_cli::payments::read_pay_button_choice(&opened.button.actions[0]).unwrap();
    assert_eq!(choice.amount, Some(Amount::from_chips(250).unwrap()));
    assert_eq!(choice.memo.as_deref(), Some("Sticker pack"));

    // Paying it is an ordinary send (the apps show their send review first).
    let shop_start = balance(&shop, node);
    xcr_cli::cli_send_to_recipient_with_seed(
        &customer_seed,
        &choice.recipient,
        choice.amount.unwrap(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        choice.memo.as_deref().unwrap_or(""),
        now(),
        node,
    )
    .unwrap();
    assert_eq!(
        balance(&shop, node),
        shop_start.saturating_add(Amount::from_chips(250).unwrap())
    );
}
