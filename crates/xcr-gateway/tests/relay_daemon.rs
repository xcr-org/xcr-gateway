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

//! A wallet with no connection gets a payment to the network through a relay, end to end on a
//! real daemon: as text messages posted to `xcr-gateway --relay` the way an SMS gateway posts
//! them, and stored and forwarded while the node is unreachable.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use xcr_cli::offline::{OfflineAction, OfflineCtx, OfflineView, offline_receive_link, run};
use xcr_cli::{WalletFile, cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::http_request;
use xcr_gateway::relay::{DeskResult, RelayDesk, serve_relay};
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::url_encode;
use xcr_types::Amount;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_RELAY_DAEMON_DATADIR";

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
    let dir = env::temp_dir().join(format!("xcr_gateway_relay_{tag}_{}", std::process::id()));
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

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// Posts a form body the way an SMS gateway does.
fn post_form(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(500);
    (code, body.to_owned())
}

#[test]
fn a_payment_texted_to_a_relay_settles_and_waits_out_an_outage() {
    // The gateway here serves devnet, so the CLI uses the wallets' devnet keys too.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("sms");
    let d = spawn_daemon(
        "a_payment_texted_to_a_relay_settles_and_waits_out_an_outage",
        &dir,
    );
    let node = d.addr;
    let sender_seed = [0x71; 32];
    let sender_w = dir.join("sender.wallet");
    let shop_w = dir.join("shop.wallet");
    cli_init_wallet(&WalletFile::new(&sender_w), sender_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let sender_seed = xcr_cli::cli_keys_seed(&sender_seed);
    let (shop, _) = cli_init_wallet(&WalletFile::new(&shop_w), [0x72; 32], node).unwrap();
    let shop_start = balance(&shop_w, node);

    // The sender has no data connection: it signs, and gets the code as text messages.
    let offline = OfflineCtx {
        seed: Some(sender_seed),
        node: "127.0.0.1:9".parse().unwrap(),
        dir: &dir,
        network: "practice",
        now_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let mut v = OfflineView::default();
    run(
        OfflineAction::SignForRelay {
            to: offline_receive_link(&shop, None),
            amount: xcr(3),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    let code = v.relay_code.clone().unwrap();
    assert!(code.sms_parts.len() > 10);
    assert!(code.sms_parts.iter().all(|p| p.len() <= 160));

    // A relay-only gateway, as `xcr-gateway --relay --node …` runs it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = listener.local_addr().unwrap();
    let relay_dir = dir.join("relay");
    thread::spawn(move || serve_relay(listener, node, &relay_dir));

    // Texts arrive one by one, out of order, from the SMS provider.
    let mut parts = code.sms_parts.clone();
    parts.swap(0, 3);
    let last = parts.len() - 1;
    for (i, p) in parts.iter().enumerate() {
        let (status, json) = post_form(
            relay,
            "/api/relay",
            &format!("From=%2B15550001&To=%2B15550002&Body={}", url_encode(p)),
        );
        assert_eq!(status, 200, "{json}");
        if i < last {
            assert!(json.contains("waiting_for_parts"), "{json}");
        } else {
            assert!(json.contains(r#""status":"accepted""#), "{json}");
        }
    }
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(3)).unwrap()
    );
    let (_, status) = http_request(
        relay,
        "GET",
        &format!("/api/relay-status?id={}", code.id.to_hex()),
    )
    .unwrap();
    assert!(status.contains(r#""settled":true"#), "{status}");
    // Junk is turned away.
    let (status, json) = post_form(relay, "/api/relay", "Body=hello");
    assert_eq!(status, 400, "{json}");

    // Store and forward: a second payment reaches a relay whose node is down. It is queued on
    // disk, and sent once a relay can reach the node again.
    run(
        OfflineAction::SignForRelay {
            to: offline_receive_link(&shop, None),
            amount: xcr(2),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    let second = v.relay_code.clone().unwrap();
    let queue = dir.join("queue.txt");
    let mut cut_off = RelayDesk::new("127.0.0.1:9".parse().unwrap(), Some(queue.clone()));
    assert_eq!(
        cut_off.post(&second.text),
        vec![DeskResult::Queued { tx_id: second.id }]
    );
    assert_eq!(cut_off.retry_queue(), 0);
    drop(cut_off);
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(3)).unwrap()
    );
    let mut back = RelayDesk::new(node, Some(queue));
    assert_eq!(back.queued(), 1);
    assert_eq!(back.retry_queue(), 1);
    assert_eq!(back.queued(), 0);
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(5)).unwrap()
    );
}
