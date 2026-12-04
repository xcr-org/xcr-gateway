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

//! The web micropass in a real browser. This starts what the browser script needs (a node, a
//! shop's gateway, a visitor's wallet gateway, and four third-party sites on their own ports)
//! and then runs `tests/browser/micropass.js`, which drives Chromium through Playwright.
//!
//! It needs Node.js with Playwright and a Chromium for it, so it only runs when asked:
//!
//! ```text
//! XCR_BROWSER_TESTS=1 cargo test -p xcr-gateway --test micropass_browser -- --nocapture
//! ```
//!
//! See `tests/browser/README.md`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

use xcr_cli::{WalletFile, cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::GatewayListeners;
use xcr_gateway::http_exchange;
use xcr_gateway::live_wallet::serve_live_wallet_gateway;
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::{json_escape, json_string_field};

const DEVNET: xcr_consensus::NetworkProfile = xcr_consensus::NetworkProfile::LocalDevnet;
const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_BROWSER_DAEMON_DATADIR";
const RUN_ENV: &str = "XCR_BROWSER_TESTS";
/// The wallet's fee for a private payment, in bits.
const FEE_BITS: u64 = 500;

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

/// The shop's gateway (a public listener, no wallet page) or the visitor's (a wallet listener).
fn start_gateway(wallet: &Path, node: SocketAddr, public: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let w = wallet.to_path_buf();
    let listeners = if public {
        GatewayListeners::public_only(listener)
    } else {
        GatewayListeners::wallet_only(listener)
    };
    thread::spawn(move || {
        serve_live_wallet_gateway(listeners, &w, node, "practice".into(), DEVNET)
    });
    addr
}

fn balance_bits(wallet: &Path, node: SocketAddr) -> u64 {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance.bits(),
        other => panic!("{other:?}"),
    }
}

/// A third-party site's page: the shop's micropass button, and a record of everything the page
/// is ever told (`window.events`, `window.messages`) for the browser script to read.
fn site_page(shop: SocketAddr, wallet: SocketAddr) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>A site with a micropass button</title></head>
<body>
<h1>Article</h1>
<script src="http://{shop}/embed/xcr-micropass.js"></script>
<xcr-micropass id="mp" wallet="http://{wallet}" amount="0.01" resource="/articles/1"></xcr-micropass>
<script>
  window.events = [];
  window.messages = [];
  window.addEventListener('message', (e) => {{
    window.messages.push({{ origin: e.origin, data: e.data }});
  }});
  document.addEventListener('xcr:micropass-paid', async (e) => {{
    const mp = document.getElementById('mp');
    // A site checks the proof on its own server, which asks its gateway.
    const r = await fetch('/verify', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        authorization: e.detail.authorization,
        resource: mp.getAttribute('resource'),
        amount: mp.getAttribute('amount')
      }})
    }});
    window.events.push({{ type: 'paid', detail: e.detail, verify: await r.json() }});
  }});
  document.addEventListener('xcr:micropass-closed', (e) => {{
    window.events.push({{ type: 'closed', detail: e.detail }});
  }});
</script>
</body></html>
"#
    )
}

/// A page that embeds nothing of the shop's and is scripted by the browser test to attack the
/// wallet.
const HOSTILE_PAGE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>A hostile page</title></head>
<body><h1>Hostile</h1><script>window.messages = [];
window.addEventListener('message', (e) => { window.messages.push({ origin: e.origin, data: e.data }); });
</script></body></html>
"#;

fn read_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
        if raw.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0)
        .min(64 * 1024);
    while raw.len() < head_end + length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let body = String::from_utf8_lossy(&raw[head_end..head_end + length]).into_owned();
    Some((method, target, body))
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

/// The site's own server asking the shop's gateway whether a proof is good. The payment is
/// private, so the gateway may need a few seconds to find it.
fn verify_with_shop(shop: SocketAddr, body: &str) -> String {
    let field = |k: &str| json_string_field(body, k).unwrap_or_default();
    let target = format!(
        "/api/402/verify?resource={}&amount={}",
        xcr_sdk::url_encode(&field("resource")),
        xcr_sdk::url_encode(&field("amount")),
    );
    let headers = format!("Authorization: {}\r\n", field("authorization"));
    let mut last =
        String::from(r#"{"authorized":false,"error":"the shop's gateway didn't answer"}"#);
    for _ in 0..20 {
        if let Ok((code, _, answer)) = http_exchange(shop, "GET", &target, &headers, b"") {
            last = answer;
            if code == 200 {
                break;
            }
        }
        thread::sleep(Duration::from_millis(400));
    }
    last
}

/// A third-party web server on its own port (so its own origin): `/` is the page with the
/// micropass button, `/hostile` the attacking page, `POST /verify` the site's own check.
fn start_site(shop: SocketAddr, wallet: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            thread::spawn(move || {
                let Some((method, target, body)) = read_request(&mut stream) else {
                    return;
                };
                let path = target.split('?').next().unwrap_or("/");
                match (method.as_str(), path) {
                    ("GET", "/") => respond(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        &site_page(shop, wallet),
                    ),
                    ("GET", "/hostile") => respond(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        HOSTILE_PAGE,
                    ),
                    ("POST", "/verify") => respond(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &verify_with_shop(shop, &body),
                    ),
                    _ => respond(&mut stream, "404 Not Found", "text/plain", "not found"),
                }
            });
        }
    });
    addr
}

#[test]
fn the_micropass_works_in_a_real_browser() {
    xcr_cli::set_cli_network(DEVNET);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    if env::var(RUN_ENV).map_or(true, |v| v.is_empty() || v == "0") {
        println!("skipped: set {RUN_ENV}=1 to run the browser test (see tests/browser/README.md)");
        return;
    }
    let dir: PathBuf =
        env::temp_dir().join(format!("xcr_gw_micropass_browser_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = spawn_daemon("the_micropass_works_in_a_real_browser", &dir);
    let node = d.addr;
    let shop_wallet = dir.join("shop.wallet");
    let visitor_wallet = dir.join("visitor.wallet");
    cli_init_wallet(&WalletFile::new(&shop_wallet), [0xD1; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&visitor_wallet), [0xD2; 32], node).unwrap();
    let shop = start_gateway(&shop_wallet, node, true);
    let wallet = start_gateway(&visitor_wallet, node, false);
    // The visitor signs in to their own wallet through a local page that sends the browser to
    // the login link (`xcr_gateway::operator`). `--open` writes such a page with a one-time
    // code only the running gateway knows; this test, outside that process, uses the operator
    // token's own login link instead.
    let token_path = xcr_gateway::operator::token_path_for_wallet(&visitor_wallet, DEVNET);
    let mut token = None;
    for _ in 0..2400 {
        if let Ok(t) = xcr_gateway::operator::OperatorToken::read(&token_path) {
            token = Some(t);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let launcher = dir.join("login.html");
    let login_url = token
        .expect("the visitor's gateway wrote no operator token")
        .login_url(wallet);
    fs::write(
        &launcher,
        format!(
            "<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><script>location.replace({login_url:?});</script>\n"
        ),
    )
    .unwrap();
    let sites: Vec<String> = (0..4)
        .map(|_| format!("http://{}", start_site(shop, wallet)))
        .collect();
    let start = balance_bits(&visitor_wallet, node);

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/browser/micropass.js");
    let summary = dir.join("summary.json");
    let status = Command::new(env::var("XCR_NODE_BIN").unwrap_or_else(|_| "node".into()))
        .arg(&script)
        .env("XCR_SHOP", format!("http://{shop}"))
        .env("XCR_WALLET", format!("http://{wallet}"))
        .env("XCR_WALLET_LAUNCHER", &launcher)
        .env("XCR_SITES", sites.join(","))
        .env("XCR_SUMMARY", &summary)
        .status()
        .expect("node is needed for the browser test");
    assert!(status.success(), "the browser script failed: {status}");

    // What the script says the visitor paid is what left the visitor's wallet: every payment
    // the browser made, the fee on each, and nothing for the declined or blocked requests.
    let summary = fs::read_to_string(&summary).unwrap();
    let number = |k: &str| -> u64 {
        json_string_field(&summary, k)
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("no {k} in {}", json_escape(&summary)))
    };
    let (payments, paid_bits) = (number("payments"), number("paid_bits"));
    assert!(payments > 0);
    assert_eq!(
        start - balance_bits(&visitor_wallet, node),
        paid_bits + payments * FEE_BITS
    );
    println!("browser: {payments} payments, {paid_bits} bits, and the wallet's balance agrees");
    drop(d);
    let _ = fs::remove_dir_all(&dir);
}
