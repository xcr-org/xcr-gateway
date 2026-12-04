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

//! The web micropass: a website's button asks the visitor's own wallet to pay a small `402`
//! challenge. These tests send what browsers send and check the promises in
//! `xcr_gateway::micropass`:
//!
//! - a website can open the wallet's micropass window but can't read it, frame it, or send the
//!   wallet a payment request, a confirmation or a budget of its own;
//! - nothing above the visitor's ceiling, outside their budget, or from a site without a budget
//!   is paid until the wallet's own window confirms it;
//! - a challenge is paid at most once;
//! - what the site gets back is the payment proof and nothing of the wallet's.
//!
//! The first tests need no node (the gateway points at a closed port); the last runs a real
//! daemon, a shop's gateway and a visitor's gateway, and checks the money.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

use xcr_cli::{WalletFile, cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::GatewayListeners;
use xcr_gateway::live_wallet::serve_live_wallet_gateway;
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::{json_escape, json_string_field};
use xcr_types::Amount;

const DEVNET: xcr_consensus::NetworkProfile = xcr_consensus::NetworkProfile::LocalDevnet;
const NEWS: &str = "https://news.example";

struct Reply {
    code: u16,
    head: String,
    body: String,
}

impl Reply {
    fn has_header(&self, name: &str) -> bool {
        self.head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with(name))
    }
    fn cors(&self) -> bool {
        self.has_header("access-control-")
    }
    fn decision(&self) -> String {
        json_string_field(&self.body, "decision").unwrap_or_default()
    }
}

fn send(addr: SocketAddr, method: &str, target: &str, headers: &str, body: &str) -> Reply {
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "{method} {target} HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        .unwrap_or(0);
    Reply {
        code,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = env::temp_dir().join(format!("xcr_gw_micropass_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// A visitor's gateway: their own wallet, on a loopback wallet listener.
fn start_gateway(wallet: &Path, node: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let w = wallet.to_path_buf();
    let listeners = GatewayListeners::wallet_only(listener);
    thread::spawn(move || {
        serve_live_wallet_gateway(listeners, &w, node, "practice".into(), DEVNET)
    });
    let token_file = xcr_gateway::operator::token_path_for_wallet(wallet, DEVNET);
    OPERATORS.lock().unwrap().push((addr, token_file, None));
    addr
}

/// The operator token file of each visitor's wallet listener, and its session cookie once
/// logged in (`xcr_gateway::operator`).
static OPERATORS: std::sync::Mutex<Vec<(SocketAddr, PathBuf, Option<String>)>> =
    std::sync::Mutex::new(Vec::new());

/// The `Cookie:` line of the visitor's own browser session on their wallet listener at `addr`
/// (logging in the first time). The wallet page and the micropass window both send it.
fn session_cookie(addr: SocketAddr) -> String {
    let (path, known) = OPERATORS
        .lock()
        .unwrap()
        .iter()
        .find(|(a, ..)| *a == addr)
        .map(|(_, p, c)| (p.clone(), c.clone()))
        .expect("not a wallet listener started by this test");
    if let Some(cookie) = known {
        return cookie;
    }
    let mut token = None;
    for _ in 0..2400 {
        if let Ok(t) = xcr_gateway::operator::OperatorToken::read(&path) {
            token = Some(t);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let token = token.expect("the gateway wrote no operator token");
    let r = send(
        addr,
        "POST",
        "/api/login",
        &format!(
            "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {}\r\n",
            host(addr),
            token.as_str()
        ),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let set = r
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("login sets a cookie");
    let cookie = format!("Cookie: {}\r\n", set.split(';').next().unwrap());
    for entry in OPERATORS.lock().unwrap().iter_mut() {
        if entry.0 == addr {
            entry.2 = Some(cookie.clone());
        }
    }
    cookie
}

/// A site's gateway: what it serves its visitors, on a public listener with no wallet page.
fn start_shop_gateway(wallet: &Path, node: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let w = wallet.to_path_buf();
    let listeners = GatewayListeners::public_only(listener);
    thread::spawn(move || {
        serve_live_wallet_gateway(listeners, &w, node, "practice".into(), DEVNET)
    });
    addr
}

/// A gateway on a fresh wallet with no node behind it.
fn start(tag: &str) -> (SocketAddr, PathBuf) {
    let dir = temp_dir(tag);
    let no_node = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    (start_gateway(&dir.join("visitor.wallet"), no_node), dir)
}

/// A site's gateway on a fresh wallet with no node behind it, to get `402` challenges from.
fn start_shop(dir: &Path) -> SocketAddr {
    let no_node = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    start_shop_gateway(&dir.join("shop.wallet"), no_node)
}

fn host(addr: SocketAddr) -> String {
    format!("Host: {addr}\r\n")
}

/// What a page on another site sends with `fetch()`.
fn from_other_site(addr: SocketAddr) -> String {
    format!(
        "{}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\n",
        host(addr)
    )
}

/// What a browser sends when a page on another site opens the wallet's window.
fn opened_by_other_site(addr: SocketAddr) -> String {
    format!(
        "{}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nSec-Fetch-User: ?1\r\n",
        host(addr)
    )
}

/// A request from the wallet's own pages (the wallet page, or the micropass window), in the
/// visitor's logged-in browser.
fn same_origin(addr: SocketAddr) -> String {
    format!(
        "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\n{}",
        host(addr),
        session_cookie(addr)
    )
}

fn token_in(page: &str, marker: &str) -> String {
    let start = page.find(marker).unwrap() + marker.len();
    page[start..start + 32].to_owned()
}

/// The wallet page's own token.
fn wallet_token(addr: SocketAddr) -> String {
    token_in(
        &send(addr, "GET", "/", &same_origin(addr), "").body,
        "const CSRF = \"",
    )
}

/// The micropass window's token.
fn micropass_token(addr: SocketAddr) -> String {
    let page = send(addr, "GET", "/micropass", &opened_by_other_site(addr), "");
    assert_eq!(page.code, 200, "{}", page.body);
    token_in(&page.body, "const TOKEN = \"")
}

fn stop(addr: SocketAddr, dir: PathBuf) {
    let r = send(
        addr,
        "POST",
        "/api/shutdown",
        &format!(
            "{}X-XCR-CSRF: {}\r\n",
            same_origin(addr),
            wallet_token(addr)
        ),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let _ = fs::remove_dir_all(dir);
}

/// The wallet page gives `origin` a budget.
fn set_budget(addr: SocketAddr, origin: &str, monthly: &str, ceiling: &str) -> Reply {
    send(
        addr,
        "POST",
        &format!(
            "/api/micropass/site?origin={}&monthly={monthly}&ceiling={ceiling}",
            xcr_sdk::url_encode(origin)
        ),
        &format!(
            "{}X-XCR-CSRF: {}\r\n",
            same_origin(addr),
            wallet_token(addr)
        ),
        "",
    )
}

/// A `402` challenge from a shop's gateway, as the site's script gets it.
fn challenge(shop: SocketAddr, resource: &str, amount: &str) -> String {
    let r = send(
        shop,
        "GET",
        &format!(
            "/api/402/challenge?resource={}&amount={amount}",
            xcr_sdk::url_encode(resource)
        ),
        "Host: shop.example\r\nOrigin: https://news.example\r\nSec-Fetch-Site: cross-site\r\n",
        "",
    );
    assert_eq!(r.code, 402, "{}", r.body);
    assert!(
        r.cors(),
        "the site's script reads the challenge cross-origin"
    );
    r.body
}

/// The request the wallet's micropass window sends for `challenge_json` from `origin`.
fn request_body(origin: &str, challenge_json: &str) -> String {
    let s = |k: &str| json_escape(&json_string_field(challenge_json, k).unwrap_or_default());
    let n = |k: &str| {
        let at = challenge_json.find(&format!("\"{k}\":")).unwrap() + k.len() + 3;
        challenge_json[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    };
    format!(
        r#"{{"origin":"{origin}","challenge_id":"{}","resource":"{}","recipient":"{}","amount_bits":"{}","network":"{}","expires_unix":"{}","mac":"{}"}}"#,
        s("challenge_id"),
        s("resource"),
        s("recipient"),
        n("amount_bits"),
        s("network"),
        n("expires_unix"),
        s("mac"),
    )
}

/// The micropass window posts to one of its two endpoints.
fn window_post(addr: SocketAddr, token: &str, path: &str, body: &str) -> Reply {
    send(
        addr,
        "POST",
        path,
        &format!(
            "{}X-XCR-Token: {token}\r\nContent-Type: application/json\r\n",
            same_origin(addr)
        ),
        body,
    )
}

#[test]
fn a_site_can_open_the_wallets_window_but_not_read_fetch_or_frame_it() {
    let (addr, dir) = start("window");

    // The script is a shop endpoint, like the checkout script: any site may load it from the
    // site's own gateway (its public listener, which has no wallet window to open).
    let shop = start_shop(&dir);
    let js = send(
        shop,
        "GET",
        "/embed/xcr-micropass.js",
        &from_other_site(shop),
        "",
    );
    assert_eq!(js.code, 200);
    assert!(js.cors());
    assert!(js.body.contains("customElements.define('xcr-micropass'"));
    let behind_proxy = send(
        shop,
        "GET",
        "/embed/xcr-micropass.js",
        "Host: shop.example\r\nOrigin: https://blog.example\r\n",
        "",
    );
    assert_eq!(behind_proxy.code, 200);
    for headers in [opened_by_other_site(shop), host(shop)] {
        let none = send(shop, "GET", "/micropass", &headers, "");
        assert_eq!(none.code, 404, "{}", none.body);
    }
    // The visitor's wallet does not hand the script, or anything else, to other sites.
    let js = send(
        addr,
        "GET",
        "/embed/xcr-micropass.js",
        &from_other_site(addr),
        "",
    );
    assert_eq!(js.code, 403);
    assert!(!js.cors());

    // Opening the window is a cross-site navigation to a document: served, with no CORS header,
    // no cookie, and headers that forbid framing it.
    let page = send(addr, "GET", "/micropass", &opened_by_other_site(addr), "");
    assert_eq!(page.code, 200, "{}", page.body);
    assert!(!page.cors());
    assert!(!page.has_header("set-cookie"));
    assert!(page.has_header("x-frame-options: deny"), "{}", page.head);
    assert!(
        page.head.contains("frame-ancestors 'none'"),
        "{}",
        page.head
    );
    assert!(
        page.head.contains("Referrer-Policy: no-referrer"),
        "{}",
        page.head
    );
    // Its token is not the wallet page's.
    assert_ne!(micropass_token(addr), wallet_token(addr));

    // Every other way a site could load it is refused, and gives away no token.
    let older_browser = format!("{}Origin: https://evil.example\r\n", host(addr));
    let framed = format!(
        "{}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n",
        host(addr)
    );
    let no_cors = format!(
        "{}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: script\r\n",
        host(addr)
    );
    let other_local_app = format!(
        "{}Origin: http://127.0.0.1:3000\r\nSec-Fetch-Site: same-site\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\n",
        host(addr)
    );
    let rebound = format!(
        "Host: evil.example:{0}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n",
        addr.port()
    );
    for headers in [
        from_other_site(addr),
        older_browser,
        framed,
        no_cors,
        other_local_app,
        rebound,
    ] {
        let r = send(addr, "GET", "/micropass", &headers, "");
        assert_eq!(r.code, 403, "{headers:?}: {}", r.body);
        assert!(!r.cors(), "{headers:?}");
        assert!(!r.body.contains("TOKEN"), "{headers:?}: the token leaked");
    }

    // Opening a window is all a site gets: the wallet's own page still can't be opened that way.
    for path in ["/", "/api/state", "/api/micropass/sites", "/api/history"] {
        let r = send(addr, "GET", path, &opened_by_other_site(addr), "");
        assert_eq!(r.code, 403, "{path}: {}", r.body);
        assert!(!r.body.contains("CSRF"), "{path}");
    }
    stop(addr, dir);
}

#[test]
fn other_sites_cannot_ask_for_a_payment_confirm_one_or_touch_budgets() {
    let (addr, dir) = start("hostile");
    let shop = start_shop(&dir);
    let ok = set_budget(addr, NEWS, "0.05", "0.02");
    assert!(ok.body.contains(r#""ok":true"#), "{}", ok.body);
    let window = micropass_token(addr);
    let wallet = wallet_token(addr);
    let body = request_body(NEWS, &challenge(shop, "/articles/1", "0.01"));

    // A page on another site, even one that somehow held both tokens and claims to be the
    // site with the budget: refused before anything runs, with no CORS header to read it by.
    for path in [
        "/api/micropass/request",
        "/api/micropass/confirm",
        "/api/micropass/site?origin=https%3A%2F%2Fevil.example&monthly=100&ceiling=100",
    ] {
        for token in [&window, &wallet] {
            let r = send(
                addr,
                "POST",
                path,
                &format!(
                    "{}X-XCR-Token: {token}\r\nX-XCR-CSRF: {token}\r\nContent-Type: application/json\r\n",
                    from_other_site(addr)
                ),
                &body,
            );
            assert_eq!(r.code, 403, "{path}: {}", r.body);
            assert!(!r.cors(), "{path}");
            assert!(!r.body.contains("decision"), "{path}: {}", r.body);
        }
        // A cross-site form post (no custom header is possible, so no preflight is needed).
        let form = send(
            addr,
            "POST",
            path,
            &format!(
                "{}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nContent-Type: text/plain\r\n",
                host(addr)
            ),
            &body,
        );
        assert_eq!(form.code, 403, "{path}: {}", form.body);
        let preflight = send(
            addr,
            "OPTIONS",
            path,
            &format!(
                "{}Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: x-xcr-token\r\n",
                from_other_site(addr)
            ),
            "",
        );
        assert_eq!(preflight.code, 403, "{path}");
        assert!(!preflight.cors(), "{path}");
    }
    // Budgets can't be read from another site, by fetch or by opening them in a window.
    for headers in [from_other_site(addr), opened_by_other_site(addr)] {
        let r = send(addr, "GET", "/api/micropass/sites", &headers, "");
        assert_eq!(r.code, 403, "{}", r.body);
        assert!(!r.cors());
        assert!(!r.body.contains("news.example"), "{}", r.body);
    }

    // A local program with no token gets nowhere either, nor one with only the window's token:
    // the window's requests need the visitor's own session too.
    let r = send(addr, "POST", "/api/micropass/request", &host(addr), &body);
    assert_eq!(r.code, 401, "{}", r.body);
    let r = send(
        addr,
        "POST",
        "/api/micropass/request",
        &format!(
            "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nX-XCR-Token: {window}\r\nContent-Type: application/json\r\n",
            host(addr)
        ),
        &body,
    );
    assert_eq!(r.code, 401, "{}", r.body);
    // The window's token is good for its two requests only: not for budgets, not for the wallet.
    for path in [
        "/api/micropass/site?origin=https%3A%2F%2Fevil.example&monthly=100&ceiling=100",
        "/api/pay?amount=1.00",
        "/api/wallet/lock",
        "/api/backup",
    ] {
        let r = window_post(addr, &window, path, "");
        assert_eq!(r.code, 403, "{path}: {}", r.body);
    }

    // After all that: one site has a budget, the one the visitor set, and nothing was spent.
    let sites = send(addr, "GET", "/api/micropass/sites", &same_origin(addr), "");
    assert_eq!(sites.code, 200);
    assert!(!sites.cors());
    assert!(
        sites.body.contains(r#""origin":"https://news.example""#),
        "{}",
        sites.body
    );
    assert!(!sites.body.contains("evil.example"), "{}", sites.body);
    assert_eq!(sites.body.matches(r#""origin""#).count(), 1);
    stop(addr, dir);
}

#[test]
fn nothing_over_the_ceiling_or_from_a_site_without_a_budget_is_paid_unasked() {
    let (addr, dir) = start("ceiling");
    let shop = start_shop(&dir);
    assert!(
        set_budget(addr, NEWS, "0.05", "0.02")
            .body
            .contains(r#""ok":true"#)
    );
    // The ceiling can't be above the month, and a budget needs a real site.
    assert!(
        set_budget(addr, NEWS, "0.01", "0.02")
            .body
            .contains(r#""ok":false"#)
    );
    assert!(
        set_budget(addr, "null", "1", "1")
            .body
            .contains(r#""ok":false"#)
    );
    assert!(
        set_budget(addr, "news.example", "1", "1")
            .body
            .contains(r#""ok":false"#)
    );
    let window = micropass_token(addr);
    let ask = |body: &str| window_post(addr, &window, "/api/micropass/request", body);

    // Over the ceiling (0.03 > 0.02): the wallet asks, and nothing is paid.
    let over = challenge(shop, "/articles/1", "0.03");
    let r = ask(&request_body(NEWS, &over));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.decision(), "confirm", "{}", r.body);
    assert!(
        r.body
            .contains("more than you let this site charge at once"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("authorization"), "{}", r.body);
    assert!(!r.cors() && !r.has_header("set-cookie"));
    let confirm_id = json_string_field(&r.body, "confirm_id").unwrap();
    assert_eq!(confirm_id.len(), 32);

    // A site with no budget is asked about even for the smallest amount. A hostile site can't
    // borrow another's budget: the budget belongs to the origin the browser reports.
    let small = challenge(shop, "/articles/2", "0.000001");
    let r = ask(&request_body("https://evil.example", &small));
    assert_eq!(r.decision(), "confirm", "{}", r.body);
    assert!(
        r.body.contains("haven't given this site a budget"),
        "{}",
        r.body
    );
    for lookalike in [
        "http://news.example",
        "https://news.example:8443",
        "https://news.example.evil.example",
        "https://sub.news.example",
    ] {
        let r = ask(&request_body(lookalike, &challenge(shop, "/a", "0.01")));
        assert_eq!(r.decision(), "confirm", "{lookalike}: {}", r.body);
    }

    // Requests the wallet refuses outright, whoever would approve them.
    let good = request_body(NEWS, &challenge(shop, "/articles/3", "0.01"));
    let recipient = json_string_field(&good, "recipient").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires = json_string_field(&good, "expires_unix").unwrap();
    for (what, bad) in [
        (
            "a sandboxed frame has no origin",
            good.replace(r#""origin":"https://news.example""#, r#""origin":"null""#),
        ),
        (
            "another network",
            good.replace("xcr-devnet-local", "xcr-mainnet-2027"),
        ),
        ("expired", good.replace(&expires, &(now - 1).to_string())),
        (
            "valid for a year",
            good.replace(&expires, &(now + 31_536_000).to_string()),
        ),
        (
            // A payment link carries its own amount, which would replace the one checked.
            "a payment link with its own amount",
            good.replace(&recipient, &format!("xcr:{recipient}?amount=999")),
        ),
        ("a contact name", good.replace(&recipient, "@alice")),
        (
            "no amount",
            good.replace(r#""amount_bits":"10000""#, r#""amount_bits":"0""#),
        ),
    ] {
        let r = ask(&bad);
        assert_eq!(r.decision(), "refused", "{what}: {}", r.body);
        assert!(!r.body.contains("confirm_id"), "{what}");
    }

    // A confirmation needs the id the wallet gave, and the id works once.
    let confirm = |id: &str| {
        window_post(
            addr,
            &window,
            "/api/micropass/confirm",
            &format!(r#"{{"confirm_id":"{id}"}}"#),
        )
    };
    assert_eq!(confirm("").decision(), "refused");
    assert_eq!(confirm(&"0".repeat(32)).decision(), "refused");
    // (No node here, so the confirmed payment fails; it still uses up the id and the challenge.)
    let first = confirm(&confirm_id);
    assert_eq!(first.decision(), "failed", "{}", first.body);
    assert!(!first.body.contains("authorization"), "{}", first.body);
    assert_eq!(confirm(&confirm_id).decision(), "refused");
    let replay = ask(&request_body(NEWS, &over));
    assert_eq!(replay.decision(), "refused", "{}", replay.body);
    assert!(replay.body.contains("already paid"), "{}", replay.body);

    // Nothing was spent by any of it.
    let sites = send(addr, "GET", "/api/micropass/sites", &same_origin(addr), "");
    assert_eq!(
        json_string_field(&sites.body, "left_this_month"),
        json_string_field(&sites.body, "monthly"),
        "{}",
        sites.body
    );
    // A budget of zero takes the site's budget away again.
    assert!(
        set_budget(addr, NEWS, "0", "")
            .body
            .contains(r#""ok":true"#)
    );
    let r = ask(&request_body(NEWS, &challenge(shop, "/articles/4", "0.01")));
    assert_eq!(r.decision(), "confirm", "{}", r.body);
    stop(addr, dir);
}

// ---- with a real daemon ----------------------------------------------------------------------

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_MICROPASS_DAEMON_DATADIR";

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

fn balance(wallet: &Path, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_site_is_paid_within_its_budget_and_the_visitor_is_asked_beyond_it() {
    xcr_cli::set_cli_network(DEVNET);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("paid");
    let d = spawn_daemon(
        "a_site_is_paid_within_its_budget_and_the_visitor_is_asked_beyond_it",
        &dir,
    );
    let node = d.addr;
    let shop_wallet = dir.join("shop.wallet");
    let visitor_wallet = dir.join("visitor.wallet");
    cli_init_wallet(&WalletFile::new(&shop_wallet), [0xC1; 32], node).unwrap();
    let (visitor_pocket, _) =
        cli_init_wallet(&WalletFile::new(&visitor_wallet), [0xC2; 32], node).unwrap();
    let shop = start_shop_gateway(&shop_wallet, node);
    let wallet = start_gateway(&visitor_wallet, node);
    let fee = 500u64; // the wallet's fee for a private payment
    let spent = |start: Amount| start.bits() - balance(&visitor_wallet, node).bits();

    // The visitor gives the news site 0.05 XCR a month, at most 0.02 at once.
    assert!(
        set_budget(wallet, NEWS, "0.05", "0.02")
            .body
            .contains(r#""ok":true"#)
    );
    let window = micropass_token(wallet);
    let ask = |origin: &str, ch: &str| {
        window_post(
            wallet,
            &window,
            "/api/micropass/request",
            &request_body(origin, ch),
        )
    };
    let confirm = |body: &str| window_post(wallet, &window, "/api/micropass/confirm", body);
    let start = balance(&visitor_wallet, node);

    // 1. Within the ceiling and the budget: paid at once, and the shop's gateway accepts the proof.
    let ch1 = challenge(shop, "/articles/1", "0.01");
    let paid = ask(NEWS, &ch1);
    assert_eq!(paid.decision(), "paid", "{}", paid.body);
    assert!(paid.body.contains(r#""auto":true"#), "{}", paid.body);
    assert!(!paid.cors() && !paid.has_header("set-cookie"));
    assert_eq!(spent(start), 10_000 + fee);
    let authorization = json_string_field(&paid.body, "authorization").unwrap();

    // What the site is handed: its own challenge back, the amount, and a random receipt id.
    // Nothing of the wallet's is in it.
    let cred = xcr_gateway::agent_pay::Http402Credential::parse_header(&authorization).unwrap();
    assert_eq!(
        cred.challenge_id,
        json_string_field(&ch1, "challenge_id").unwrap()
    );
    assert_eq!(cred.resource, "/articles/1");
    assert_eq!(cred.mac_hex, json_string_field(&ch1, "mac").unwrap());
    assert_eq!(cred.paid_bits, 10_000);
    let visitor_hex = xcr_types::Hash32(visitor_pocket.0).to_hex();
    let state = send(wallet, "GET", "/api/state", &same_origin(wallet), "").body;
    let visitor_stealth = json_string_field(&state, "stealth_uri").unwrap();
    for secret in [
        visitor_hex.as_str(),
        &visitor_hex[..12],
        visitor_stealth.as_str(),
        window.as_str(),
        "news.example",
    ] {
        assert!(!paid.body.contains(secret), "the answer names {secret}");
    }

    let verify = |auth: &str, resource: &str, amount: &str| {
        let mut last = String::new();
        for _ in 0..15 {
            let r = send(
                shop,
                "GET",
                &format!(
                    "/api/402/verify?resource={}&amount={amount}",
                    xcr_sdk::url_encode(resource)
                ),
                &format!("Host: shop.example\r\nAuthorization: {auth}\r\n"),
                "",
            );
            last = r.body.clone();
            if r.code == 200 {
                return last;
            }
            thread::sleep(Duration::from_millis(400));
        }
        panic!("the shop never saw the payment: {last}");
    };
    let ok = verify(&authorization, "/articles/1", "0.01");
    assert!(ok.contains(r#""authorized":true"#), "{ok}");

    // 2. The same challenge again is refused and costs nothing.
    let replay = ask(NEWS, &ch1);
    assert_eq!(replay.decision(), "refused", "{}", replay.body);
    assert!(replay.body.contains("already paid"), "{}", replay.body);
    assert_eq!(spent(start), 10_000 + fee);
    // Nor through another site with no budget of its own.
    assert_eq!(ask("https://evil.example", &ch1).decision(), "refused");

    // 3. Over the ceiling: the wallet asks. No money moves until its own window confirms.
    let ch2 = challenge(shop, "/articles/2", "0.03");
    let asked = ask(NEWS, &ch2);
    assert_eq!(asked.decision(), "confirm", "{}", asked.body);
    assert_eq!(spent(start), 10_000 + fee);
    let confirm_id = json_string_field(&asked.body, "confirm_id").unwrap();
    // The site can't confirm for the visitor, even holding the id.
    let forged = send(
        wallet,
        "POST",
        "/api/micropass/confirm",
        &format!(
            "{}X-XCR-Token: {window}\r\nContent-Type: application/json\r\n",
            from_other_site(wallet)
        ),
        &format!(r#"{{"confirm_id":"{confirm_id}"}}"#),
    );
    assert_eq!(forged.code, 403, "{}", forged.body);
    assert_eq!(spent(start), 10_000 + fee);
    // The visitor presses Pay.
    let confirmed = confirm(&format!(r#"{{"confirm_id":"{confirm_id}"}}"#));
    assert_eq!(confirmed.decision(), "paid", "{}", confirmed.body);
    assert!(
        confirmed.body.contains(r#""auto":false"#),
        "{}",
        confirmed.body
    );
    assert_eq!(spent(start), 40_000 + 2 * fee);
    // Pressing it twice pays once.
    assert_eq!(
        confirm(&format!(r#"{{"confirm_id":"{confirm_id}"}}"#)).decision(),
        "refused"
    );
    assert_eq!(spent(start), 40_000 + 2 * fee);
    let ok = verify(
        &json_string_field(&confirmed.body, "authorization").unwrap(),
        "/articles/2",
        "0.03",
    );
    assert!(ok.contains(r#""authorized":true"#), "{ok}");

    // 4. The month's budget: 0.04 of 0.05 is spent. 0.02 is within the ceiling but would go
    //    over, so the wallet asks; 0.01 fits exactly and is paid; then the budget is used up.
    let asked = ask(NEWS, &challenge(shop, "/articles/3", "0.02"));
    assert_eq!(asked.decision(), "confirm", "{}", asked.body);
    assert!(
        asked
            .body
            .contains("go over this site's budget for the month"),
        "{}",
        asked.body
    );
    assert_eq!(spent(start), 40_000 + 2 * fee);
    let last = ask(NEWS, &challenge(shop, "/articles/4", "0.01"));
    assert_eq!(last.decision(), "paid", "{}", last.body);
    assert_eq!(spent(start), 50_000 + 3 * fee);
    for amount in ["0.01", "0.000001"] {
        let r = ask(NEWS, &challenge(shop, "/articles/5", amount));
        assert_eq!(r.decision(), "confirm", "{amount}: {}", r.body);
    }
    assert_eq!(spent(start), 50_000 + 3 * fee);
    let sites = send(
        wallet,
        "GET",
        "/api/micropass/sites",
        &same_origin(wallet),
        "",
    )
    .body;
    assert!(sites.contains("0.05"), "{sites}");
    assert_eq!(
        json_string_field(&sites, "spent_this_month"),
        json_string_field(&sites, "monthly"),
        "{sites}"
    );

    // 5. Another site has no budget. The visitor pays it once and, in the same window, gives
    //    it one; the next small payment then goes through unasked, and a larger one does not.
    let blog = "https://blog.example";
    let asked = ask(blog, &challenge(shop, "/posts/1", "0.005"));
    assert_eq!(asked.decision(), "confirm", "{}", asked.body);
    let confirm_id = json_string_field(&asked.body, "confirm_id").unwrap();
    let confirmed = confirm(&format!(
        r#"{{"confirm_id":"{confirm_id}","ceiling":"0.005","monthly":"0.01"}}"#
    ));
    assert_eq!(confirmed.decision(), "paid", "{}", confirmed.body);
    let auto = ask(blog, &challenge(shop, "/posts/2", "0.005"));
    assert_eq!(auto.decision(), "paid", "{}", auto.body);
    assert!(auto.body.contains(r#""auto":true"#), "{}", auto.body);
    assert_eq!(
        ask(blog, &challenge(shop, "/posts/3", "0.005")).decision(),
        "confirm"
    );
    assert_eq!(spent(start), 60_000 + 5 * fee);
    // The news site's budget is its own: still used up.
    assert_eq!(
        ask(NEWS, &challenge(shop, "/articles/6", "0.001")).decision(),
        "confirm"
    );

    // 6. The budgets are sealed on disk: the files name no site.
    for ext in ["devnet.micropass", "devnet.notebook"] {
        let raw = fs::read(visitor_wallet.with_extension(ext)).unwrap();
        for site in ["news.example", "blog.example"] {
            assert!(
                !raw.windows(site.len()).any(|w| w == site.as_bytes()),
                "{ext} names {site}"
            );
        }
    }
    // A locked wallet pays nothing.
    let lock = send(
        wallet,
        "POST",
        "/api/wallet/lock",
        &format!(
            "{}X-XCR-CSRF: {}\r\n",
            same_origin(wallet),
            wallet_token(wallet)
        ),
        "",
    );
    assert_eq!(lock.code, 200);
    let r = ask(blog, &challenge(shop, "/posts/4", "0.001"));
    assert_eq!(r.decision(), "refused", "{}", r.body);
    assert_eq!(spent(start), 60_000 + 5 * fee);
}
