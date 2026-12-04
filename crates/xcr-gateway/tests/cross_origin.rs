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

//! Other websites open in the owner's browser must not be able to read or use the wallet.
//!
//! Before this was fixed, every `GET` answer carried `Access-Control-Allow-Origin: *` and
//! `GET /api/backup` returned the recovery words of an unlocked wallet, so any page could
//! `fetch("http://127.0.0.1:8080/api/backup")` and read them. These tests send the requests such a
//! page's browser sends and check the wallet refuses them, while the shop endpoints customers use
//! stay open to every site.
//!
//! The wallet and the shop endpoints are also on two different sockets
//! (`xcr_gateway::GatewayListeners`): the public one, which a shop puts behind its reverse proxy,
//! has no wallet routes at all, and the wallet one answers only this computer. A proxy makes
//! every request arrive from loopback, often with a loopback `Host`, so on a shared socket a
//! customer's request for `/` looked exactly like the owner's.
//!
//! No node runs: the gateway points at a closed local port. Nothing tested here needs the node.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use std::{env, fs, thread};

use xcr_gateway::GatewayListeners;
use xcr_gateway::live_wallet::{
    serve_live_wallet_gateway, serve_live_wallet_gateway_with_password,
};
use xcr_gateway::operator::{OperatorToken, token_path_for_wallet};

const DEVNET: xcr_consensus::NetworkProfile = xcr_consensus::NetworkProfile::LocalDevnet;

struct Reply {
    code: u16,
    head: String,
    body: String,
}

impl Reply {
    fn cors(&self) -> bool {
        self.head.lines().any(|l| {
            l.to_ascii_lowercase()
                .starts_with("access-control-allow-origin")
        })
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

/// A local UDP port with nothing listening, standing in for the node.
fn no_node() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = env::temp_dir().join(format!("xcr_gw_cross_origin_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Starts a personal wallet gateway (a wallet listener only) on a fresh wallet (with `password`,
/// if given) and returns its address.
fn start(tag: &str, password: Option<&'static str>) -> (SocketAddr, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = start_on(tag, password, GatewayListeners::wallet_only(listener));
    register(addr, &dir);
    (addr, dir)
}

/// Starts a shop's gateway: a public listener for customers and a wallet listener for the
/// owner. Returns `(public, wallet)` addresses.
fn start_shop(tag: &str) -> (SocketAddr, SocketAddr, PathBuf) {
    let public = TcpListener::bind("127.0.0.1:0").unwrap();
    let wallet = TcpListener::bind("127.0.0.1:0").unwrap();
    let (public_addr, wallet_addr) = (public.local_addr().unwrap(), wallet.local_addr().unwrap());
    let dir = start_on(tag, None, GatewayListeners::both(public, wallet));
    register(wallet_addr, &dir);
    (public_addr, wallet_addr, dir)
}

/// The operator token file of each wallet listener started here, and its session cookie once
/// logged in.
static OPERATORS: Mutex<Vec<(SocketAddr, PathBuf, Option<String>)>> = Mutex::new(Vec::new());

fn register(wallet: SocketAddr, dir: &std::path::Path) {
    let path = token_path_for_wallet(&dir.join("shop.wallet"), DEVNET);
    OPERATORS.lock().unwrap().push((wallet, path, None));
}

/// The operator token of the wallet listener at `addr`, as the gateway wrote it at startup.
fn operator_token(addr: SocketAddr) -> String {
    let path = OPERATORS
        .lock()
        .unwrap()
        .iter()
        .find(|(a, ..)| *a == addr)
        .map(|(_, p, _)| p.clone())
        .expect("not a wallet listener started by this test");
    for _ in 0..2400 {
        if let Ok(t) = OperatorToken::read(&path) {
            return t.as_str().to_owned();
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("no operator token at {}", path.display());
}

/// What a program the operator runs sends: the token as a bearer token.
fn as_operator(addr: SocketAddr) -> String {
    format!(
        "{}Authorization: Bearer {}\r\n",
        host(addr),
        operator_token(addr)
    )
}

/// The `Cookie:` line of the operator's browser session on the wallet listener at `addr`
/// (logging in the first time), or nothing for an address that is not a wallet listener.
fn session_cookie(addr: SocketAddr) -> String {
    let known = OPERATORS
        .lock()
        .unwrap()
        .iter()
        .find(|(a, ..)| *a == addr)
        .map(|(_, _, c)| c.clone());
    match known {
        None => String::new(),
        Some(Some(cookie)) => cookie,
        Some(None) => {
            let r = send(
                addr,
                "POST",
                "/api/login",
                &format!(
                    "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {}\r\n",
                    host(addr),
                    operator_token(addr)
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
    }
}

fn start_on(tag: &str, password: Option<&'static str>, listeners: GatewayListeners) -> PathBuf {
    let dir = temp_dir(tag);
    let wallet = dir.join("shop.wallet");
    let node = no_node();
    let w = wallet.clone();
    thread::spawn(move || match password {
        Some(pw) => serve_live_wallet_gateway_with_password(
            listeners,
            &w,
            Some(pw),
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
        ),
        None => serve_live_wallet_gateway(
            listeners,
            &w,
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
        ),
    });
    dir
}

fn stop(addr: SocketAddr, dir: PathBuf) {
    let tok = session_token(addr);
    let r = send(
        addr,
        "POST",
        "/api/shutdown",
        &format!("{}X-XCR-CSRF: {tok}\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let _ = fs::remove_dir_all(dir);
}

fn host(addr: SocketAddr) -> String {
    format!("Host: {addr}\r\n")
}

/// What a page on another site sends with `fetch()`.
fn from_other_site(addr: SocketAddr) -> String {
    format!(
        "{}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
        host(addr)
    )
}

/// What the wallet page itself sends, in the operator's logged-in browser.
fn from_wallet_page(addr: SocketAddr) -> String {
    format!(
        "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\n{}",
        host(addr),
        session_cookie(addr)
    )
}

fn session_token(addr: SocketAddr) -> String {
    let page = send(addr, "GET", "/", &from_wallet_page(addr), "");
    assert_eq!(page.code, 200);
    let start = page.body.find("const CSRF = \"").unwrap() + "const CSRF = \"".len();
    page.body[start..start + 32].to_owned()
}

const WALLET_GETS: [&str; 8] = [
    "/",
    "/api/backup",
    "/api/state",
    "/api/history",
    "/api/contacts",
    "/api/subs",
    "/api/light-verify",
    "/api/nonexistent",
];

#[test]
fn other_sites_cannot_read_the_wallet() {
    let (addr, dir) = start("read", None);

    // The original report: a cross-site `GET /api/backup` answered 200 with `*` and the words.
    let leak = send(addr, "GET", "/api/backup", &from_other_site(addr), "");
    assert_eq!(leak.code, 403, "{}", leak.body);
    assert!(!leak.cors());
    assert!(!leak.body.contains("words"), "{}", leak.body);

    // Every wallet endpoint, from a modern browser, an older one (Origin only) and a sandboxed
    // frame (Origin: null).
    let older_browser = format!("{}Origin: https://evil.example\r\n", host(addr));
    let sandboxed = format!("{}Origin: null\r\n", host(addr));
    let other_local_app = format!(
        "{}Origin: http://127.0.0.1:3000\r\nSec-Fetch-Site: same-site\r\n",
        host(addr)
    );
    for headers in [
        from_other_site(addr),
        older_browser,
        sandboxed,
        other_local_app,
    ] {
        for path in WALLET_GETS {
            let r = send(addr, "GET", path, &headers, "");
            assert_eq!(r.code, 403, "{path} {headers:?}: {}", r.body);
            assert!(!r.cors(), "{path}");
            assert!(!r.body.contains("CSRF"), "{path}: the page's token leaked");
        }
    }

    // Nothing that acts on the wallet runs either, token or not (a page from another site can't
    // have the token, but check the refusal doesn't depend on it).
    let token = session_token(addr);
    for path in [
        "/api/backup",
        "/api/wallet/lock",
        "/api/pay?amount=1",
        "/rpc",
    ] {
        let r = send(
            addr,
            "POST",
            path,
            &format!("{}X-XCR-Token: {token}\r\n", from_other_site(addr)),
            "",
        );
        assert_eq!(r.code, 403, "{path}: {}", r.body);
        assert!(!r.cors(), "{path}");
    }
    let preflight = send(
        addr,
        "OPTIONS",
        "/rpc",
        &format!(
            "{}Access-Control-Request-Method: POST\r\n",
            from_other_site(addr)
        ),
        "",
    );
    assert_eq!(preflight.code, 403);
    assert!(!preflight.cors());

    // The wallet is still unlocked: the refused lock never ran.
    let words = send(
        addr,
        "POST",
        "/api/backup",
        &format!("{}X-XCR-Token: {token}\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(words.code, 200, "{}", words.body);
    stop(addr, dir);
}

#[test]
fn dns_rebinding_pages_are_refused() {
    let (addr, dir) = start("rebind", None);
    // The attacker's name now points at 127.0.0.1, so the browser calls the page same-origin.
    let port = addr.port();
    let rebound = format!(
        "Host: evil.example:{port}\r\nOrigin: http://evil.example:{port}\r\nSec-Fetch-Site: same-origin\r\n"
    );
    for path in WALLET_GETS {
        let r = send(addr, "GET", path, &rebound, "");
        assert_eq!(r.code, 403, "{path}: {}", r.body);
        assert!(!r.body.contains("CSRF"), "{path}");
    }
    let r = send(addr, "POST", "/rpc", &rebound, "{}");
    assert_eq!(r.code, 403);

    // localhost and IP addresses can't be rebound, so they work.
    for h in [format!("localhost:{port}"), format!("127.0.0.1:{port}")] {
        let r = send(
            addr,
            "GET",
            "/api/contacts",
            &format!(
                "Host: {h}\r\nSec-Fetch-Site: none\r\nAuthorization: Bearer {}\r\n",
                operator_token(addr)
            ),
            "",
        );
        assert_eq!(r.code, 200, "{h}: {}", r.body);
        assert!(!r.cors());
    }
    stop(addr, dir);
}

#[test]
fn the_wallet_page_and_programs_still_work() {
    let (addr, dir) = start("same_origin", None);
    for path in ["/", "/api/history", "/api/contacts", "/api/subs"] {
        for headers in [from_wallet_page(addr), as_operator(addr)] {
            let r = send(addr, "GET", path, &headers, "");
            assert_eq!(r.code, 200, "{path}: {}", r.body);
            assert!(!r.cors(), "{path}: wallet answers carry no CORS header");
        }
    }
    let typed = send(
        addr,
        "GET",
        "/",
        &format!(
            "{}Sec-Fetch-Site: none\r\n{}",
            host(addr),
            session_cookie(addr)
        ),
        "",
    );
    assert_eq!(typed.code, 200);
    stop(addr, dir);
}

/// Another program on this computer (local malware, or a forged request from some other local
/// service) sends what the owner's own scripts would: loopback `Host`, no `Origin`. Without the
/// operator token it gets nothing of the wallet: not the page, not its CSRF token, not a
/// read-only route.
#[test]
fn only_the_operator_gets_the_wallet_page_or_its_token() {
    let (addr, dir) = start("operator", None);
    let token = operator_token(addr);

    // The token file is the operator's alone.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = token_path_for_wallet(&dir.join("shop.wallet"), DEVNET);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }

    let wrong = format!("{}Authorization: Bearer {}\r\n", host(addr), "0".repeat(64));
    let cookie_from_elsewhere = format!(
        "{}Cookie: xcr_wallet_{}={token}\r\n",
        host(addr),
        addr.port()
    );
    for headers in [
        host(addr),
        format!("{}Sec-Fetch-Site: none\r\n", host(addr)),
        wrong.clone(),
        cookie_from_elsewhere,
    ] {
        for path in WALLET_GETS.into_iter().chain([
            "/api/receipts",
            "/api/micropass/sites",
            "/api/receipt-key",
        ]) {
            let r = send(addr, "GET", path, &headers, "");
            assert_eq!(r.code, 401, "{path} with {headers:?}: {}", r.body);
            assert!(
                !r.body.contains("const CSRF"),
                "{path}: the page's token leaked"
            );
        }
        for path in ["/api/wallet/lock", "/api/shutdown", "/rpc", "/mcp"] {
            let r = send(addr, "POST", path, &headers, "{}");
            assert_eq!(r.code, 401, "{path} with {headers:?}: {}", r.body);
        }
    }

    // A wrong token cannot log in.
    let r = send(
        addr,
        "POST",
        "/api/login",
        &format!(
            "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {}\r\n",
            host(addr),
            "1".repeat(64)
        ),
        "",
    );
    assert_eq!(r.code, 401, "{}", r.body);
    assert!(!r.head.contains("Set-Cookie"));

    // The login page is served (also when opened from the local launcher file, which browsers
    // count as another site) and holds no secret; another site still cannot fetch or frame it.
    let opened = format!(
        "{}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n",
        host(addr)
    );
    let login = send(addr, "GET", "/login", &opened, "");
    assert_eq!(login.code, 200, "{}", login.body);
    assert!(!login.body.contains(&token) && !login.body.contains("const CSRF"));
    assert!(
        login.head.contains("frame-ancestors 'none'"),
        "{}",
        login.head
    );
    let fetched = send(addr, "GET", "/login", &from_other_site(addr), "");
    assert_eq!(fetched.code, 403);

    // The token, by a program; the session cookie the right token buys, by the browser.
    let page = send(addr, "GET", "/", &as_operator(addr), "");
    assert_eq!(page.code, 200);
    assert!(page.body.contains("const CSRF"));
    let r = send(
        addr,
        "POST",
        "/api/login",
        &format!(
            "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\n",
            host(addr)
        ),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let set_cookie = r
        .head
        .lines()
        .find(|l| l.starts_with("Set-Cookie: "))
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"), "{set_cookie}");
    assert!(!set_cookie.contains(&token), "the cookie is not the token");
    let page = send(addr, "GET", "/", &from_wallet_page(addr), "");
    assert_eq!(page.code, 200);
    assert!(page.body.contains("const CSRF"));
    let r = send(addr, "GET", "/api/state", &from_wallet_page(addr), "");
    assert_eq!(r.code, 200, "{}", r.body);

    // A program with the token needs no CSRF token; a wrong token is refused for that too.
    let r = send(addr, "POST", "/api/wallet/lock", &wrong, "");
    assert_eq!(r.code, 401, "{}", r.body);
    let r = send(addr, "POST", "/api/wallet/lock", &as_operator(addr), "");
    assert_eq!(r.code, 200, "{}", r.body);
    stop(addr, dir);
}

#[test]
fn shop_endpoints_stay_open_to_every_site() {
    let (addr, wallet_addr, dir) = start_shop("shop");
    for path in [
        "/embed/xcr-checkout.js",
        "/api/invoice-uri?amount=4.95&memo=Coffee",
        "/api/qr.svg?data=hello",
        "/api/pay-button?amount=5.00&label=Coffee",
        "/api/receipt-key",
        "/.well-known/xcr-pay.json",
    ] {
        let r = send(addr, "GET", path, &from_other_site(addr), "");
        assert_eq!(r.code, 200, "{path}: {}", r.body);
        assert!(r.cors(), "{path}: the pay button needs CORS");
        // Served under the shop's own domain, behind a proxy.
        let r = send(
            addr,
            "GET",
            path,
            "Host: shop.example\r\nOrigin: https://blog.example\r\n",
            "",
        );
        assert_eq!(r.code, 200, "{path}: {}", r.body);
    }
    // `GET /api/reserves` (404 before a report is published, not 403!) and `POST /api/receipt`
    // must also work cross-origin and behind a shop domain (`Endpoint::Shop`).
    let res_check = send(
        addr,
        "GET",
        "/api/reserves",
        "Host: shop.example\r\nOrigin: https://blog.example\r\nSec-Fetch-Site: cross-site\r\n",
        "",
    );
    assert_eq!(res_check.code, 404, "{}", res_check.body);
    assert!(res_check.cors());

    let rec_check = send(
        addr,
        "POST",
        "/api/receipt",
        "Host: shop.example\r\nOrigin: https://blog.example\r\nSec-Fetch-Site: cross-site\r\n",
        "xcrreceipt1_00",
    );
    assert_eq!(rec_check.code, 200, "{}", rec_check.body);
    assert!(rec_check.cors());
    stop(wallet_addr, dir);
}

/// The routes of the wallet, as a proxy or a program would ask for them.
const WALLET_POSTS: [&str; 12] = [
    "/rpc",
    "/mcp",
    "/api/pay?amount=1.00",
    "/api/backup",
    "/api/export-mnemonic",
    "/api/recover?words=abandon",
    "/api/wallet/unlock",
    "/api/wallet/lock",
    "/api/cold/sign",
    "/api/refund?id=1",
    "/api/micropass/confirm",
    "/api/shutdown",
];

#[test]
fn a_reverse_proxy_in_front_of_the_public_listener_cannot_reach_the_wallet() {
    let (public, wallet, dir) = start_shop("proxy");
    let token = session_token(wallet);

    // A request passed on by a reverse proxy on the same machine: it arrives from 127.0.0.1,
    // and the proxy has set `Host` to the address it forwards to (nginx's default). The second
    // names the wallet's own address; the third is the wallet page's own request, session
    // token and all. None of it matters: the public socket has no wallet behind it.
    let as_proxied = [
        host(public),
        host(wallet),
        format!("{}Sec-Fetch-Site: none\r\n", host(public)),
        format!(
            "{}X-XCR-CSRF: {token}\r\nX-XCR-Token: {token}\r\n",
            from_wallet_page(public)
        ),
        format!(
            "{}X-XCR-CSRF: {token}\r\nX-XCR-Token: {token}\r\n",
            from_wallet_page(wallet)
        ),
    ];
    for headers in &as_proxied {
        for path in WALLET_GETS
            .into_iter()
            .chain(["/micropass", "/api/receipts"])
        {
            let r = send(public, "GET", path, headers, "");
            assert_eq!(r.code, 404, "GET {path} with {headers:?}: {}", r.body);
            assert!(!r.cors(), "{path}");
            assert!(
                !r.body.contains("CSRF") && !r.body.contains(&token),
                "{path}"
            );
        }
        for path in WALLET_POSTS {
            let r = send(public, "POST", path, headers, "{}");
            assert_eq!(r.code, 404, "POST {path} with {headers:?}: {}", r.body);
        }
    }

    // The same requests on the wallet's own socket are the owner's, and work.
    for path in ["/", "/api/state", "/api/history", "/api/receipts"] {
        let r = send(
            wallet,
            "GET",
            path,
            &format!("{}X-XCR-CSRF: {token}\r\n", as_operator(wallet)),
            "",
        );
        assert_eq!(r.code, 200, "{path}: {}", r.body);
    }
    // And the gateway was not shut down by any of the POSTs above.
    let r = send(
        public,
        "GET",
        "/api/qr.svg?data=still-here",
        &host(public),
        "",
    );
    assert_eq!(r.code, 200);

    // An owner who points a proxy at the wallet's socket by mistake is told so.
    for proxy_header in [
        "X-Forwarded-For: 203.0.113.9",
        "Forwarded: for=203.0.113.9",
        "Via: 1.1 p",
    ] {
        let r = send(
            wallet,
            "GET",
            "/",
            &format!("{}{proxy_header}\r\n", host(wallet)),
            "",
        );
        assert_eq!(r.code, 403, "{proxy_header}: {}", r.body);
        assert!(r.body.contains("proxy"), "{}", r.body);
        assert!(!r.body.contains("const CSRF"));
    }
    stop(wallet, dir);
}

#[test]
fn a_gateway_with_no_wallet_listener_has_no_wallet_page() {
    let public = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = public.local_addr().unwrap();
    let dir = start_on("public_only", None, GatewayListeners::public_only(public));
    for path in WALLET_GETS {
        let r = send(addr, "GET", path, &host(addr), "");
        assert_eq!(r.code, 404, "{path}: {}", r.body);
    }
    for path in WALLET_POSTS {
        let r = send(addr, "POST", path, &host(addr), "{}");
        assert_eq!(r.code, 404, "{path}: {}", r.body);
    }
    let r = send(
        addr,
        "GET",
        "/api/pay-button?amount=5.00",
        &from_other_site(addr),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(r.cors());
    // Nothing can stop it over HTTP either; the thread ends with the test process.
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_wallet_listener_that_is_not_on_loopback_is_refused() {
    let dir = temp_dir("exposed_wallet");
    let exposed = TcpListener::bind("0.0.0.0:0").unwrap();
    let res = serve_live_wallet_gateway(
        GatewayListeners::wallet_only(exposed),
        &dir.join("shop.wallet"),
        no_node(),
        "practice".into(),
        xcr_consensus::NetworkProfile::LocalDevnet,
    );
    let err = res.expect_err("a wallet page on every interface must not be served");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("loopback"), "{err}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn other_sites_get_nothing_from_a_personal_wallet_not_even_a_shop_endpoint() {
    let (addr, dir) = start("personal", None);
    // On a personal wallet these would tell any web page the owner's receive code.
    for path in [
        "/api/invoice-uri?amount=4.95&invoice=WEB-1",
        "/api/receipt-key",
        "/api/pay-button?amount=5.00",
        "/.well-known/xcr-pay.json",
        "/api/qr.svg",
    ] {
        let r = send(addr, "GET", path, &from_other_site(addr), "");
        assert_eq!(r.code, 403, "{path}: {}", r.body);
        assert!(!r.cors(), "{path}");
        // The wallet page itself, and the operator's programs, still use them.
        for headers in [from_wallet_page(addr), as_operator(addr)] {
            let r = send(addr, "GET", path, &headers, "");
            assert_eq!(r.code, 200, "{path}: {}", r.body);
            assert!(
                !r.cors(),
                "{path}: the wallet listener never sends a CORS header"
            );
        }
    }
    stop(addr, dir);
}

#[test]
fn recovery_words_need_the_wallet_page() {
    let (addr, dir) = start("backup_plain", None);
    let token = session_token(addr);

    let get = send(addr, "GET", "/api/backup", &from_wallet_page(addr), "");
    assert_eq!(get.code, 405);
    assert!(!get.body.contains("words\":"), "{}", get.body);

    // Another program, the operator's own program without the page's token, and a wrong token.
    let r = send(addr, "POST", "/api/backup", &host(addr), "");
    assert_eq!(r.code, 401, "{}", r.body);
    let r = send(addr, "POST", "/api/backup", &as_operator(addr), "");
    assert_eq!(r.code, 403, "{}", r.body);
    assert!(!r.body.contains("words\":"), "{}", r.body);
    let r = send(
        addr,
        "POST",
        "/api/backup",
        &format!("{}X-XCR-Token: 0000\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(r.code, 403, "{}", r.body);

    let r = send(
        addr,
        "POST",
        "/api/backup",
        &format!("{}X-XCR-Token: {token}\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(!r.cors());
    let words = r.body.split('"').nth(3).unwrap();
    assert_eq!(words.split_whitespace().count(), 24, "{}", r.body);
    stop(addr, dir);
}

#[test]
fn recovery_words_need_the_password_even_when_unlocked() {
    let (addr, dir) = start("backup_password", Some("correct horse battery"));
    let token = session_token(addr);
    let headers = format!(
        "{}X-XCR-Token: {token}\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        from_wallet_page(addr)
    );

    let r = send(addr, "POST", "/api/backup", &headers, "");
    assert_eq!(r.code, 403, "{}", r.body);
    assert!(r.body.contains("password_required"), "{}", r.body);

    let r = send(addr, "POST", "/api/backup", &headers, "password=wrong");
    assert_eq!(r.code, 403, "{}", r.body);
    assert!(!r.body.contains("words"), "{}", r.body);

    let r = send(
        addr,
        "POST",
        "/api/backup",
        &headers,
        "password=correct%20horse%20battery",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let words = r.body.split('"').nth(3).unwrap();
    assert_eq!(words.split_whitespace().count(), 24, "{}", r.body);

    // Locked, the password still opens the words: it is checked against the wallet file.
    let lock = send(
        addr,
        "POST",
        "/api/wallet/lock",
        &format!("{}X-XCR-Token: {token}\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(lock.code, 200);
    let again = send(
        addr,
        "POST",
        "/api/backup",
        &headers,
        "password=correct%20horse%20battery",
    );
    assert_eq!(again.code, 200, "{}", again.body);
    assert_eq!(again.body, r.body);
    stop(addr, dir);
}

#[test]
fn curl_style_posts_without_origin_require_csrf_and_public_ip_hosts_are_refused() {
    let (addr, dir) = start("curl_csrf", None);

    // Omitting Origin and Sec-Fetch-Site (`curl` attack) must NOT bypass CSRF on wallet POSTs:
    for path in [
        "/api/pay?amount=1.00",
        "/api/wallet/lock",
        "/api/shamir/split?k=2&n=3",
        "/api/export-mnemonic",
        "/api/recover?words=abandon",
        "/api/shutdown",
    ] {
        let r = send(addr, "POST", path, &host(addr), "");
        assert_eq!(
            r.code, 401,
            "{path} without the operator token should be 401: {}",
            r.body
        );
        // The operator's browser session alone is not enough either: the page's token is needed.
        let r = send(addr, "POST", path, &from_wallet_page(addr), "");
        assert_eq!(
            r.code, 403,
            "{path} without CSRF token should be 403: {}",
            r.body
        );
    }

    // Public or LAN IP literals in Host header must NEVER be accepted as local:
    for bad_host in ["8.8.8.8:8080", "192.168.1.20:8080", "[2001:db8::1]:8080"] {
        let r = send(
            addr,
            "GET",
            "/api/state",
            &format!("Host: {bad_host}\r\n"),
            "",
        );
        assert_eq!(r.code, 403, "{bad_host}: {}", r.body);
    }

    // Vault queue on a fresh zero-balance live wallet must NOT fabricate a 500 XCR demo balance:
    let token = session_token(addr);
    let vq = send(
        addr,
        "POST",
        "/api/vault/queue?credits=50",
        &format!("{}X-XCR-CSRF: {token}\r\n", from_wallet_page(addr)),
        "",
    );
    assert_eq!(vq.code, 200);
    assert!(vq.body.contains(r#""queued":false"#), "{}", vq.body);

    stop(addr, dir);
}

#[test]
fn shamir_split_export_mnemonic_and_recover_protect_encrypted_wallets_and_rate_limit_unlock() {
    let (addr, dir) = start("enc_hardening", Some("vault-pass-99"));
    let token = session_token(addr);
    let wallet_file = dir.join("shop.wallet");
    assert!(xcr_sdk::is_encrypted_wallet_bytes(
        &fs::read(&wallet_file).unwrap()
    ));
    let auth_json_hdr = format!(
        "{}X-XCR-CSRF: {token}\r\nContent-Type: application/json\r\n",
        from_wallet_page(addr)
    );

    // 1. Shamir split & export-mnemonic require passphrase in JSON body when encrypted on disk:
    let no_pw_split = send(
        addr,
        "POST",
        "/api/shamir/split",
        &auth_json_hdr,
        r#"{"k":2,"n":3}"#,
    );
    assert_eq!(no_pw_split.code, 403, "{}", no_pw_split.body);
    assert!(no_pw_split.body.contains("password_required"));

    let bad_pw_split = send(
        addr,
        "POST",
        "/api/shamir/split",
        &auth_json_hdr,
        r#"{"k":2,"n":3,"password":"wrong"}"#,
    );
    assert_eq!(bad_pw_split.code, 403);

    let ok_split = send(
        addr,
        "POST",
        "/api/shamir/split",
        &auth_json_hdr,
        r#"{"k":2,"n":3,"password":"vault-pass-99"}"#,
    );
    assert_eq!(ok_split.code, 200, "{}", ok_split.body);
    assert!(ok_split.body.contains("xcrshare1_"), "{}", ok_split.body);

    let no_pw_exp = send(addr, "POST", "/api/export-mnemonic", &auth_json_hdr, "{}");
    assert_eq!(no_pw_exp.code, 403);
    let ok_exp = send(
        addr,
        "POST",
        "/api/export-mnemonic",
        &auth_json_hdr,
        r#"{"password":"vault-pass-99"}"#,
    );
    assert_eq!(ok_exp.code, 200, "{}", ok_exp.body);
    let mnemonic = xcr_sdk::checkout::json_string_field(&ok_exp.body, "mnemonic").unwrap();
    assert_eq!(mnemonic.split_whitespace().count(), 24);

    // 2. Recover & Shamir combine refuse to silently downgrade an encrypted wallet file to plaintext:
    let downgrade_rec = send(
        addr,
        "POST",
        "/api/recover",
        &auth_json_hdr,
        &format!(r#"{{"words":"{mnemonic}"}}"#),
    );
    assert_eq!(downgrade_rec.code, 403, "{}", downgrade_rec.body);
    assert!(xcr_sdk::is_encrypted_wallet_bytes(
        &fs::read(&wallet_file).unwrap()
    ));

    let safe_rec = send(
        addr,
        "POST",
        "/api/recover",
        &auth_json_hdr,
        &format!(r#"{{"words":"{mnemonic}","password":"new-pass-88"}}"#),
    );
    assert_eq!(safe_rec.code, 200, "{}", safe_rec.body);
    assert!(xcr_sdk::is_encrypted_wallet_bytes(
        &fs::read(&wallet_file).unwrap()
    ));

    // 3. Lock and verify per-IP unlock failure rate-limiting triggers 429 Too Many Requests:
    let _ = send(addr, "POST", "/api/wallet/lock", &auth_json_hdr, "");
    for _ in 0..5 {
        let bad = send(
            addr,
            "POST",
            "/api/wallet/unlock?password=wrong",
            &auth_json_hdr,
            "",
        );
        assert_eq!(bad.code, 403);
    }
    let throttled = send(
        addr,
        "POST",
        "/api/wallet/unlock?password=new-pass-88",
        &auth_json_hdr,
        "",
    );
    assert_eq!(throttled.code, 429, "{}", throttled.body);

    stop(addr, dir);
}

#[test]
fn mainnet_gateway_refuses_unmarked_clock_derived_seed() {
    let dir = temp_dir("mainnet_seed_gate");
    let bad_wallet = dir.join("old_clock.wallet");
    let mut plain = Vec::from(&xcr_sdk::PLAIN_WALLET_MAGIC[..]);
    plain.extend_from_slice(&[0x42; 32]); // unmarked pre-Nov-29 style seed
    assert!(!xcr_sdk::is_current_seed(&[0x42; 32]));
    fs::write(&bad_wallet, plain).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let res = serve_live_wallet_gateway(
        GatewayListeners::wallet_only(listener),
        &bad_wallet,
        no_node(),
        "Mainnet".into(),
        xcr_consensus::NetworkProfile::Mainnet,
    );
    assert!(
        res.is_err(),
        "Mainnet must refuse unmarked pre-Nov-29 wallet seed"
    );
    let _ = fs::remove_dir_all(dir);
}
