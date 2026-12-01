//! Other websites open in the owner's browser must not be able to read or use the wallet.
//!
//! Before this was fixed, every `GET` answer carried `Access-Control-Allow-Origin: *` and
//! `GET /api/backup` returned the recovery words of an unlocked wallet, so any page could
//! `fetch("http://127.0.0.1:8080/api/backup")` and read them. These tests send the requests such a
//! page's browser sends and check the wallet refuses them, while the shop endpoints customers use
//! stay open to every site.
//!
//! No node runs: the gateway points at a closed local port. Nothing tested here needs the node.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::{env, fs, thread};

use xcr_gateway::live_wallet::{
    serve_live_wallet_gateway, serve_live_wallet_gateway_with_password,
};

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

/// Starts a gateway on a fresh wallet (with `password`, if given) and returns its address.
fn start(tag: &str, password: Option<&'static str>) -> (SocketAddr, PathBuf) {
    let dir = temp_dir(tag);
    let wallet = dir.join("shop.wallet");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let node = no_node();
    let w = wallet.clone();
    thread::spawn(move || match password {
        Some(pw) => serve_live_wallet_gateway_with_password(
            listener,
            &w,
            Some(pw),
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
        ),
        None => serve_live_wallet_gateway(
            listener,
            &w,
            node,
            "practice".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
        ),
    });
    (addr, dir)
}

fn stop(addr: SocketAddr, dir: PathBuf) {
    let r = send(addr, "POST", "/api/shutdown", &host(addr), "");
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

/// What the wallet page itself sends.
fn from_wallet_page(addr: SocketAddr) -> String {
    format!(
        "{}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\n",
        host(addr)
    )
}

fn session_token(addr: SocketAddr) -> String {
    let page = send(addr, "GET", "/", &host(addr), "");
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
            &format!("Host: {h}\r\nSec-Fetch-Site: none\r\n"),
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
        for headers in [from_wallet_page(addr), host(addr)] {
            let r = send(addr, "GET", path, &headers, "");
            assert_eq!(r.code, 200, "{path}: {}", r.body);
            assert!(!r.cors(), "{path}: wallet answers carry no CORS header");
        }
    }
    let typed = send(
        addr,
        "GET",
        "/",
        &format!("{}Sec-Fetch-Site: none\r\n", host(addr)),
        "",
    );
    assert_eq!(typed.code, 200);
    stop(addr, dir);
}

#[test]
fn shop_endpoints_stay_open_to_every_site() {
    let (addr, dir) = start("shop", None);
    for path in [
        "/embed/xcr-checkout.js",
        "/api/invoice-uri?amount=4.95&invoice=WEB-1&memo=Coffee",
        "/api/qr.svg?data=hello",
        "/api/pay-button?amount=5.00&label=Coffee",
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
    stop(addr, dir);
}

#[test]
fn recovery_words_need_the_wallet_page() {
    let (addr, dir) = start("backup_plain", None);
    let token = session_token(addr);

    let get = send(addr, "GET", "/api/backup", &from_wallet_page(addr), "");
    assert_eq!(get.code, 405);
    assert!(!get.body.contains("words\":"), "{}", get.body);

    // A program without the page's token, and a wrong token.
    let r = send(addr, "POST", "/api/backup", &host(addr), "");
    assert_eq!(r.code, 403, "{}", r.body);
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
