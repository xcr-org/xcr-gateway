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

//! Who may call which gateway endpoint, and from where.
//!
//! The gateway holds a wallet. Two kinds of caller reach it, and they come in by two different
//! sockets (`crate::server::GatewayListeners`):
//!
//! - **Shop endpoints** ([`Endpoint::Shop`]) are meant for customers: the pay-button script, payment
//!   requests, QR codes, checkout status, the pay button, `/.well-known/xcr-pay.json`, covered
//!   fees, customer receipts (`POST /api/receipt`, `GET /api/receipt-key`), proof of reserves
//!   (`GET /api/reserves`), plus the relay desk (`POST /api/relay`, `GET /api/relay-status`), which
//!   passes on payments other people signed and holds no keys. They show only what a shop already
//!   gives its customers. On the **public listener** any site may call them, and they answer to
//!   any `Host`, because a shop serves them under its own domain, usually through a reverse proxy.
//! - **Wallet endpoints** ([`Endpoint::Wallet`]) are everything else: the wallet page, balances,
//!   history, contacts, recovery words, sending, `/rpc` and `/mcp`. They exist only on the
//!   **wallet listener**, which is bound to loopback. The public listener has no route to them
//!   ([`admit`] answers `404` before anything is looked at), so nothing a request says about
//!   itself, and nothing a proxy rewrites, can reach the wallet through it.
//!
//! The wallet listener is on the same computer as the owner's web browser, and binding to
//! `127.0.0.1` keeps other computers out but not other web pages: any page open in the browser
//! can send requests to `http://127.0.0.1:<port>`. So every request on the wallet listener, for
//! a shop endpoint too, must come from this computer, name loopback or `localhost` in its `Host`
//! ([`host_is_local`], which stops DNS rebinding), not come from another site ([`cross_site`]),
//! and not have passed through a proxy ([`came_through_a_proxy`]). It never carries a CORS
//! header, and every mutating wallet `POST` requires the server's `X-XCR-CSRF` / `X-XCR-Token`
//! header. None of that tells the owner from another program on the same computer: after
//! [`admit`], `crate::operator` lets only the operator through.

use crate::server::Surface;

/// The kind of endpoint a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// For a shop's customers. `cors` says whether responses carry
    /// `Access-Control-Allow-Origin: *`.
    Shop { cors: bool },
    /// For the wallet's owner only.
    Wallet,
    /// The wallet's micropass window (`GET /micropass`, `crate::micropass`): a wallet page that
    /// other sites may *open* (a top-level navigation, in a window of its own) but never read,
    /// fetch or frame. What it asks of the wallet goes through wallet endpoints.
    Popup,
}

/// The `GET` endpoints a shop's customers (or `HTTP 402` API callers) call from other sites.
const SHOP_GETS: [&str; 11] = [
    "/embed/xcr-checkout.js",
    "/embed/xcr-micropass.js",
    "/api/invoice-uri",
    "/api/qr.svg",
    "/api/checkout-status",
    "/api/pay-button",
    "/api/receipt-key",
    "/api/reserves",
    "/api/402/challenge",
    "/api/402/verify",
    "/.well-known/xcr-pay.json",
];

/// What a buyer of a metered stream calls (`crate::agent_stream`).
const STREAM_GETS: [&str; 3] = [
    "/api/402/stream/challenge",
    "/api/402/stream",
    "/api/402/stream/status",
];
const STREAM_POSTS: [&str; 4] = [
    "/api/402/stream/open",
    "/api/402/stream/voucher",
    "/api/402/stream",
    "/api/402/stream/close",
];

/// Sorts a request into a shop or wallet endpoint. Anything not listed is a wallet endpoint.
pub(crate) fn endpoint(method: &str, path: &str) -> Endpoint {
    match method {
        "GET" if SHOP_GETS.contains(&path) => Endpoint::Shop { cors: true },
        // The operator's login page (`crate::operator`) holds no secret, and `--open` reaches it
        // from a local file, which browsers count as another site.
        "GET" if path == "/micropass" || path == "/login" => Endpoint::Popup,
        // A customer's wallet app or cross-origin checkout posts its encrypted receipt here.
        "POST" if path == "/api/receipt" => Endpoint::Shop { cors: true },
        // A customer's wallet app (not a browser) posts its signed payment here.
        "POST" if path == "/api/cover-fee" => Endpoint::Shop { cors: false },
        // The relay desk passes on payments signed elsewhere and spends nothing of the wallet's
        // (`crate::relay`).
        "POST" if path == "/api/relay" => Endpoint::Shop { cors: false },
        "GET" if path == "/api/relay-status" => Endpoint::Shop { cors: false },
        // Metered streams (`crate::agent_stream`) are bought by programs, not by web pages, so
        // they are open to any caller but carry no CORS header. A session id is the only key to
        // a session, and a voucher is worth something only to this gateway.
        "GET" if STREAM_GETS.contains(&path) => Endpoint::Shop { cors: false },
        "POST" if STREAM_POSTS.contains(&path) => Endpoint::Shop { cors: false },
        _ => Endpoint::Wallet,
    }
}

/// Decides whether a request may be served at all: `Ok` with the kind of endpoint it is for,
/// or `Err` with the status and reason to answer instead.
///
/// On the public listener only shop endpoints exist. Everything else is `404`, the same answer
/// as for a path the gateway has never heard of, and no header, `Host` or source address is
/// consulted: there is no wallet behind that socket to argue one's way into.
///
/// On the wallet listener every request, for a shop endpoint too, must pass
/// [`refuse_wallet_request_from`] (the micropass window: [`refuse_popup_request_from`]).
pub(crate) fn admit(
    surface: Surface,
    method: &str,
    path: &str,
    raw_http: &str,
    peer_ip: std::net::IpAddr,
) -> Result<Endpoint, (&'static str, &'static str)> {
    let kind = endpoint(method, path);
    match (surface, kind) {
        (Surface::Public, Endpoint::Shop { .. }) => Ok(kind),
        (Surface::Public, Endpoint::Wallet | Endpoint::Popup) => {
            Err(("404 Not Found", "not found"))
        }
        (Surface::Wallet, Endpoint::Popup) => {
            match refuse_popup_request_from(raw_http, Some(peer_ip)) {
                Some(why) => Err(("403 Forbidden", why)),
                None => Ok(kind),
            }
        }
        (Surface::Wallet, Endpoint::Shop { .. } | Endpoint::Wallet) => {
            match refuse_wallet_request_from(raw_http, Some(peer_ip)) {
                Some(why) => Err(("403 Forbidden", why)),
                None => Ok(kind),
            }
        }
    }
}

/// Extra response headers for `endpoint` served on `surface`. Only the public listener ever
/// sends `Access-Control-Allow-Origin`.
pub(crate) fn response_headers(surface: Surface, endpoint: Endpoint) -> &'static str {
    match (surface, endpoint) {
        (Surface::Public, Endpoint::Shop { cors: true }) => {
            "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        }
        (_, Endpoint::Shop { .. } | Endpoint::Wallet) => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        }
        // No page may frame the micropass window (a framed Pay button can be clicked through),
        // it loads nothing from anywhere, talks only to this gateway, and sends no referrer.
        (_, Endpoint::Popup) => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nReferrer-Policy: no-referrer\r\n"
        }
    }
}

/// The value of header `name` in a raw HTTP request, trimmed.
pub(crate) fn header<'a>(raw_http: &'a str, name: &str) -> Option<&'a str> {
    let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// True if the request comes from a web page on another site.
///
/// Browsers send `Sec-Fetch-Site` on every request: only `same-origin` (the wallet page) and
/// `none` (the owner typed the address or used a bookmark) are this wallet. `same-site` is
/// refused too: on `localhost` it means a different program on another port. Browsers that don't
/// send `Sec-Fetch-Site` still send `Origin` on cross-origin fetches and on every `POST`, and it
/// must be this gateway's own origin. A request with neither header is from a program, not a
/// browser.
pub(crate) fn cross_site(raw_http: &str) -> bool {
    if let Some(site) = header(raw_http, "sec-fetch-site")
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return true;
    }
    let Some(origin) = header(raw_http, "origin") else {
        return false;
    };
    let Some(host) = header(raw_http, "host") else {
        return true;
    };
    let own = |scheme: &str| {
        origin.len() == scheme.len() + host.len()
            && origin[..scheme.len()].eq_ignore_ascii_case(scheme)
            && origin[scheme.len()..].eq_ignore_ascii_case(host)
    };
    !(own("http://") || own("https://"))
}

/// True if the `Host` header is present and names this computer strictly via loopback
/// (`127.0.0.1` / `[::1]`) or `localhost`.
///
/// Missing `Host` headers, public or LAN IPv4/IPv6 literals (including IPv4-mapped IPv6
/// `[::ffff:127.0.0.1]` when non-loopback), and arbitrary hostnames are NEVER treated as local,
/// preventing HTTP/1.0 Host-omission bypasses, DNS-rebinding attacks, and accidental exposure.
pub(crate) fn host_is_local(raw_http: &str) -> bool {
    let Some(host) = header(raw_http, "host") else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        // `[::1]:8080`
        match rest.split_once(']') {
            Some((v6, port)) if port.is_empty() || port.strip_prefix(':').is_some_and(is_port) => {
                return v6
                    .parse::<std::net::Ipv6Addr>()
                    .is_ok_and(|ip| ip.to_canonical().is_loopback());
            }
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if is_port(port) => name,
            Some(_) => return false,
            None => host,
        }
    };
    if let Ok(ip) = name.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback();
    }
    name.eq_ignore_ascii_case("localhost")
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

/// The headers a reverse proxy adds to what it passes on.
const PROXY_HEADERS: [&str; 7] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "via",
];

/// True if the request says it was passed on by a proxy.
///
/// Behind a proxy on this computer every request arrives from loopback, and many proxies set
/// `Host` to the address they forward to, so such a request looks exactly like the owner's.
/// What keeps the wallet from a proxy is that it has a listener of its own
/// (`crate::server::GatewayListeners`). This is a second line for an owner who points a proxy
/// at that listener anyway: not every proxy adds these headers, so it catches a mistake, not an
/// attacker, and nothing relies on it.
pub(crate) fn came_through_a_proxy(raw_http: &str) -> bool {
    PROXY_HEADERS.iter().any(|h| header(raw_http, h).is_some())
}

/// Whether a request on the wallet listener must be refused: it must come from this computer
/// (the TCP peer, when provided), name loopback in `Host`, not come through a proxy, and not
/// come from another site.
pub(crate) fn refuse_wallet_request_from(
    raw_http: &str,
    peer_ip: Option<std::net::IpAddr>,
) -> Option<&'static str> {
    if let Some(ip) = peer_ip
        && !ip.to_canonical().is_loopback()
    {
        return Some(
            "Wallet owner endpoints only accept loopback connections on this machine (127.0.0.1 / ::1).",
        );
    }
    if !host_is_local(raw_http) {
        return Some(
            "The wallet answers only at loopback or localhost, for example http://127.0.0.1:8080.",
        );
    }
    if came_through_a_proxy(raw_http) {
        return Some(PROXIED);
    }
    if cross_site(raw_http) {
        return Some("Only the wallet's own page can use this. Other websites can't.");
    }
    None
}

const PROXIED: &str = "The wallet is not served through a proxy. Open it on this computer at its own address (--wallet-http), and point the proxy at the public address (--http).";

/// Whether a request for the micropass window ([`Endpoint::Popup`]) must be refused.
///
/// Like every wallet page it is served only to this computer, at a loopback `Host` (so a
/// rebound DNS name gets nothing). Unlike the others it may be *opened* from another site: a
/// browser marks that as a cross-site navigation to a document. Every other cross-site request
/// for it (`fetch`, a frame, an image, a script) is refused, though none could read the answer
/// anyway: it carries no CORS header.
pub(crate) fn refuse_popup_request_from(
    raw_http: &str,
    peer_ip: Option<std::net::IpAddr>,
) -> Option<&'static str> {
    if let Some(ip) = peer_ip
        && !ip.to_canonical().is_loopback()
    {
        return Some("The wallet answers only on this machine (127.0.0.1 / ::1).");
    }
    if !host_is_local(raw_http) {
        return Some(
            "The wallet answers only at loopback or localhost, for example http://127.0.0.1:8080.",
        );
    }
    if came_through_a_proxy(raw_http) {
        return Some(PROXIED);
    }
    if !cross_site(raw_http) {
        return None;
    }
    let is = |name: &str, want: &str| {
        header(raw_http, name).is_some_and(|v| v.eq_ignore_ascii_case(want))
    };
    if header(raw_http, "origin").is_none()
        && is("sec-fetch-mode", "navigate")
        && is("sec-fetch-dest", "document")
    {
        return None;
    }
    Some("Other websites can open the wallet's micropass window, but not load it any other way.")
}

/// True if the request carries this session's `X-XCR-CSRF` (or `X-XCR-Token`) header matching
/// `expected` in constant time.
pub(crate) fn has_session_token(raw_http: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    header(raw_http, "x-xcr-csrf")
        .or_else(|| header(raw_http, "x-xcr-token"))
        .is_some_and(|t| xcr_crypto::ct_eq_slice(t.as_bytes(), expected.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &str) -> String {
        format!("GET /api/backup HTTP/1.1\r\n{headers}\r\n")
    }

    #[test]
    fn only_listed_customer_endpoints_are_shop_endpoints() {
        for p in SHOP_GETS {
            assert_eq!(endpoint("GET", p), Endpoint::Shop { cors: true }, "{p}");
            assert_eq!(endpoint("POST", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(
            endpoint("POST", "/api/receipt"),
            Endpoint::Shop { cors: true }
        );
        assert_eq!(endpoint("GET", "/api/receipt"), Endpoint::Wallet);
        for (m, p) in [
            ("POST", "/api/cover-fee"),
            ("POST", "/api/relay"),
            ("GET", "/api/relay-status"),
        ] {
            assert_eq!(endpoint(m, p), Endpoint::Shop { cors: false }, "{m} {p}");
        }
        for p in STREAM_GETS {
            assert_eq!(endpoint("GET", p), Endpoint::Shop { cors: false }, "{p}");
        }
        for p in STREAM_POSTS {
            assert_eq!(endpoint("POST", p), Endpoint::Shop { cors: false }, "{p}");
        }
        assert_eq!(endpoint("GET", "/api/402/stream/open"), Endpoint::Wallet);
        assert_eq!(endpoint("GET", "/api/relay"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relay-status"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relayx"), Endpoint::Wallet);
        for p in [
            "/",
            "/api/backup",
            "/api/export-mnemonic",
            "/api/state",
            "/api/history",
            "/api/contacts",
            "/api/subs",
            "/api/receipts",
            "/api/light-verify",
            "/rpc",
            "/api/checkout-status/",
            "/API/STATE",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(endpoint("GET", "/micropass"), Endpoint::Popup);
        assert_eq!(endpoint("GET", "/login"), Endpoint::Popup);
        assert_eq!(endpoint("POST", "/login"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/login"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/micropass"), Endpoint::Wallet);
        for p in [
            "/api/micropass/request",
            "/api/micropass/confirm",
            "/api/micropass/site",
            "/api/micropass/sites",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Wallet, "{p}");
            assert_eq!(endpoint("POST", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(endpoint("OPTIONS", "/rpc"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/mcp"), Endpoint::Wallet);
        for surface in [Surface::Public, Surface::Wallet] {
            let popup = response_headers(surface, Endpoint::Popup);
            assert!(!popup.contains("Access-Control"));
            assert!(popup.contains("frame-ancestors 'none'"));
            assert!(!response_headers(surface, Endpoint::Wallet).contains("Access-Control"));
            assert!(
                !response_headers(surface, Endpoint::Shop { cors: false })
                    .contains("Access-Control")
            );
        }
        // Only the public listener tells other sites they may read an answer.
        let cors = Endpoint::Shop { cors: true };
        assert!(response_headers(Surface::Public, cors).contains("Access-Control-Allow-Origin: *"));
        assert!(!response_headers(Surface::Wallet, cors).contains("Access-Control"));
    }

    /// Every way a request can dress itself up as the owner's.
    fn owner_lookalikes() -> Vec<String> {
        let mut out = vec![String::new()];
        for host in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "127.0.0.1",
        ] {
            let h = format!("Host: {host}\r\n");
            out.push(h.clone());
            out.push(format!("{h}Sec-Fetch-Site: same-origin\r\n"));
            out.push(format!("{h}Sec-Fetch-Site: none\r\n"));
            out.push(format!(
                "{h}Origin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nX-XCR-CSRF: 00000000000000000000000000000000\r\n"
            ));
        }
        out
    }

    #[test]
    fn the_public_listener_has_no_route_to_the_wallet_whatever_the_request_says() {
        let wallet_routes = [
            ("GET", "/"),
            ("GET", "/api/state"),
            ("GET", "/api/history"),
            ("GET", "/api/contacts"),
            ("GET", "/api/receipts"),
            ("GET", "/api/subs"),
            ("GET", "/api/backup"),
            ("GET", "/api/light-verify"),
            ("GET", "/api/micropass/sites"),
            ("GET", "/micropass"),
            ("POST", "/rpc"),
            ("POST", "/mcp"),
            ("POST", "/api/pay"),
            ("POST", "/api/pay-multi"),
            ("POST", "/api/backup"),
            ("POST", "/api/export-mnemonic"),
            ("POST", "/api/recover"),
            ("POST", "/api/wallet/unlock"),
            ("POST", "/api/wallet/lock"),
            ("POST", "/api/cold/sign"),
            ("POST", "/api/multisig/sign"),
            ("POST", "/api/shamir/split"),
            ("POST", "/api/htlc/lock"),
            ("POST", "/api/refund"),
            ("POST", "/api/voucher/create"),
            ("POST", "/api/micropass/confirm"),
            ("POST", "/api/shutdown"),
            ("OPTIONS", "/rpc"),
            ("GET", "/no/such/path"),
            ("DELETE", "/api/invoice-uri"),
        ];
        // From this computer (as every request behind a reverse proxy is) and from elsewhere.
        for peer in ["127.0.0.1", "::1", "203.0.113.9"] {
            let peer = peer.parse().unwrap();
            for headers in owner_lookalikes() {
                for (method, path) in wallet_routes {
                    let raw = format!("{method} {path} HTTP/1.1\r\n{headers}\r\n");
                    assert_eq!(
                        admit(Surface::Public, method, path, &raw, peer),
                        Err(("404 Not Found", "not found")),
                        "{method} {path} from {peer} with {headers:?}"
                    );
                }
            }
        }
        // What customers use is served there to anyone, under any Host.
        let anyone = "203.0.113.9".parse().unwrap();
        let raw = "GET /api/invoice-uri HTTP/1.1\r\nHost: shop.example\r\nOrigin: https://blog.example\r\nSec-Fetch-Site: cross-site\r\nX-Forwarded-For: 198.51.100.4\r\n\r\n";
        for p in SHOP_GETS.iter().chain(&STREAM_GETS) {
            assert!(admit(Surface::Public, "GET", p, raw, anyone).is_ok(), "{p}");
        }
        for p in ["/api/receipt", "/api/cover-fee", "/api/relay"]
            .iter()
            .chain(&STREAM_POSTS)
        {
            assert!(
                admit(Surface::Public, "POST", p, raw, anyone).is_ok(),
                "{p}"
            );
        }
    }

    #[test]
    fn the_wallet_listener_serves_this_computer_only_and_never_through_a_proxy() {
        let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let h = "Host: 127.0.0.1:8081\r\n";
        let admit_get = |path: &str, headers: &str, peer| {
            let raw = format!("GET {path} HTTP/1.1\r\n{headers}\r\n");
            admit(Surface::Wallet, "GET", path, &raw, peer)
        };
        // The owner: the wallet page, a program on this computer, and the shop endpoints the
        // page itself uses.
        for path in [
            "/",
            "/api/state",
            "/api/qr.svg",
            "/api/invoice-uri",
            "/micropass",
        ] {
            assert!(admit_get(path, h, local).is_ok(), "{path}");
            let same = format!("{h}Sec-Fetch-Site: same-origin\r\n");
            assert!(admit_get(path, &same, local).is_ok(), "{path}");
        }
        // Another site in the owner's browser gets nothing, not even a shop endpoint: on a
        // personal wallet that would tell any web page the owner's receive code.
        let other_site =
            format!("{h}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n");
        for path in [
            "/",
            "/api/state",
            "/api/qr.svg",
            "/api/invoice-uri",
            "/api/receipt-key",
        ] {
            assert_eq!(
                admit_get(path, &other_site, local).map_err(|e| e.0),
                Err("403 Forbidden"),
                "{path}"
            );
        }
        // A rebound DNS name, another machine, and a request a proxy passed on.
        assert!(admit_get("/api/state", "Host: evil.example:8081\r\n", local).is_err());
        assert!(admit_get("/api/qr.svg", "Host: shop.example\r\n", local).is_err());
        assert!(admit_get("/api/state", h, "192.168.1.9".parse().unwrap()).is_err());
        for proxy_header in [
            "X-Forwarded-For: 203.0.113.9",
            "x-forwarded-for: 203.0.113.9",
            "X-Forwarded-Host: shop.example",
            "X-Forwarded-Proto: https",
            "X-Forwarded-Port: 443",
            "X-Real-IP: 203.0.113.9",
            "Forwarded: for=203.0.113.9;proto=https",
            "Via: 1.1 proxy",
        ] {
            for path in ["/", "/api/state", "/api/qr.svg", "/micropass"] {
                let err = admit_get(path, &format!("{h}{proxy_header}\r\n"), local).unwrap_err();
                assert_eq!(err.0, "403 Forbidden", "{proxy_header} {path}");
                assert!(err.1.contains("proxy"), "{proxy_header} {path}");
            }
        }
    }

    #[test]
    fn other_sites_are_cross_site_and_the_wallet_page_is_not() {
        let h = "Host: 127.0.0.1:8080\r\n";
        // Programs (curl, scripts) send neither header.
        assert!(!cross_site(&req(h)));
        // The wallet page, and the owner typing the address.
        assert!(!cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: same-origin\r\n"
        ))));
        assert!(!cross_site(&req(&format!("{h}Sec-Fetch-Site: none\r\n"))));
        assert!(!cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:8080\r\nSec-Fetch-Site: same-origin\r\n"
        ))));
        // Another site, another local program, a sandboxed page, a page with no Host to match.
        assert!(cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: cross-site\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: same-site\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Origin: https://evil.example\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:3000\r\n"
        ))));
        assert!(cross_site(&req(&format!("{h}Origin: null\r\n"))));
        assert!(cross_site(&req("Origin: http://127.0.0.1:8080\r\n")));
        // An origin that merely starts with ours.
        assert!(cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:8080.evil.example\r\n"
        ))));
    }

    #[test]
    fn the_micropass_window_can_be_opened_from_another_site_but_not_fetched_or_framed() {
        let popup = |headers: &str| {
            refuse_popup_request_from(
                &format!("GET /micropass HTTP/1.1\r\n{headers}\r\n"),
                Some("127.0.0.1".parse().unwrap()),
            )
        };
        let h = "Host: 127.0.0.1:8080\r\n";
        // Typed, opened by the wallet page, opened by a program, or opened by another site.
        assert!(popup(h).is_none());
        assert!(popup(&format!("{h}Sec-Fetch-Site: none\r\n")).is_none());
        assert!(popup(&format!("{h}Sec-Fetch-Site: same-origin\r\n")).is_none());
        assert!(
            popup(&format!(
                "{h}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
            ))
            .is_none()
        );
        // Fetched, framed, loaded as a script or image, or posted to by a form.
        for (mode, dest) in [
            ("cors", "empty"),
            ("no-cors", "empty"),
            ("navigate", "iframe"),
            ("navigate", "frame"),
            ("navigate", "embed"),
            ("no-cors", "script"),
            ("no-cors", "image"),
        ] {
            assert!(
                popup(&format!(
                    "{h}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: {mode}\r\nSec-Fetch-Dest: {dest}\r\n"
                ))
                .is_some(),
                "{mode} {dest}"
            );
        }
        assert!(popup(&format!("{h}Origin: https://evil.example\r\n")).is_some());
        assert!(
            popup(&format!(
                "{h}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
            ))
            .is_some()
        );
        // A rebound name, and another machine.
        assert!(popup("Host: evil.example:8080\r\n").is_some());
        assert!(
            refuse_popup_request_from(
                &format!("GET /micropass HTTP/1.1\r\n{h}\r\n"),
                Some("192.168.1.9".parse().unwrap()),
            )
            .is_some()
        );
    }

    #[test]
    fn host_must_be_strictly_loopback_or_localhost() {
        for ok in [
            "127.0.0.1:8080",
            "127.0.0.1",
            "[::1]:8080",
            "[::1]",
            "localhost:8080",
            "LOCALHOST",
            "LocalHost:8080",
            "localhost",
            "[0:0:0:0:0:0:0:1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "127.8.9.10:8080",
        ] {
            assert!(host_is_local(&req(&format!("Host: {ok}\r\n"))), "{ok}");
        }
        for bad in [
            "8.8.8.8:8080",
            "8.8.8.8",
            "192.168.1.20:8080",
            "10.0.0.1:8080",
            "[2001:db8::1]:8080",
            "[2606:4700:4700::1111]",
            "[::]:8080",
            "0.0.0.0:8080",
            "wallet.localhost:8080",
            "evil.example:8080",
            "evil.example",
            "127.0.0.1.evil.example:8080",
            "localhost.evil.example",
            // Only the exact name: a trailing dot, a port that is not one, a user part.
            "localhost.",
            "localhost.:8080",
            "127.0.0.1.",
            "127.0.0.1.:8080",
            "localhost:99999999",
            "localhost:80a",
            "evil.example@127.0.0.1:8080",
            "127.0.0.1:8080@evil.example",
            // Other spellings of an address, which a resolver might read differently.
            "127.1",
            "0x7f.0.0.1",
            "2130706433",
            "::1",
            "[::1]:",
            "[::1]:8080:1",
            "[::ffff:8.8.8.8]:8080",
            "127.0.0.1:80:80",
            "127.0.0.1:",
            "[::1]x",
            "[nonsense]:8080",
            "",
        ] {
            assert!(!host_is_local(&req(&format!("Host: {bad}\r\n"))), "{bad}");
        }
        assert!(!host_is_local(&req("")));
    }

    #[test]
    fn session_token_accepts_x_xcr_csrf_and_x_xcr_token() {
        assert!(has_session_token(&req("X-XCR-CSRF: abc123\r\n"), "abc123"));
        assert!(has_session_token(&req("X-XCR-Token: abc123\r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: abc124\r\n"), "abc123"));
        assert!(!has_session_token(
            &req("X-XCR-Token: abc124\r\n"),
            "abc123"
        ));
        assert!(!has_session_token(&req(""), "abc123"));
        // Header names in any case; a token that only starts like the real one, or is longer.
        assert!(has_session_token(&req("x-xcr-csrf: abc123\r\n"), "abc123"));
        assert!(has_session_token(&req("X-Xcr-Token:abc123\r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: abc12\r\n"), "abc123"));
        assert!(!has_session_token(
            &req("X-XCR-CSRF: abc1234\r\n"),
            "abc123"
        ));
        assert!(!has_session_token(&req("X-XCR-CSRF: \r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: \r\n"), ""));
    }

    #[test]
    fn the_access_checks_read_header_names_in_any_case() {
        let local = Some("127.0.0.1".parse().unwrap());
        for (host, site, origin) in [
            ("Host", "Sec-Fetch-Site", "Origin"),
            ("host", "sec-fetch-site", "origin"),
            ("HOST", "SEC-FETCH-SITE", "ORIGIN"),
            ("hOsT", "sEc-FeTcH-sItE", "oRiGiN"),
        ] {
            let h = format!("{host}: 127.0.0.1:8080\r\n");
            assert!(host_is_local(&req(&h)), "{host}");
            assert!(refuse_wallet_request_from(&req(&h), local).is_none());
            assert!(
                cross_site(&req(&format!("{h}{site}: cross-site\r\n"))),
                "{site}"
            );
            assert!(
                cross_site(&req(&format!("{h}{origin}: https://evil.example\r\n"))),
                "{origin}"
            );
            assert!(
                refuse_wallet_request_from(&req(&format!("{h}{site}: CROSS-SITE\r\n")), local)
                    .is_some()
            );
            assert!(
                !cross_site(&req(&format!("{h}{origin}: HTTP://127.0.0.1:8080\r\n"))),
                "{origin}"
            );
        }
    }
}
