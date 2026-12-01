//! Who may call which gateway endpoint, and from where.
//!
//! The gateway holds a wallet, and it listens on the same computer as the owner's web browser.
//! Binding to `127.0.0.1` keeps other computers out, but not other web pages: any page open in
//! the browser can send requests to `http://127.0.0.1:<port>`. So every request is sorted into one
//! of two kinds:
//!
//! - **Shop endpoints** ([`Endpoint::Shop`]) are meant for customers: the pay-button script, payment
//!   requests, QR codes, checkout status, the pay button, `/.well-known/xcr-pay.json` and covered
//!   fees, plus the relay desk (`POST /api/relay`, `GET /api/relay-status`), which passes on
//!   payments other people signed and holds no keys. They show only what a shop already gives its
//!   customers, so any site may call them. The shop's own `GET`s carry
//!   `Access-Control-Allow-Origin: *` so the pay button works on the shop's own site; the
//!   others are called by wallet apps and SMS gateways, not browsers, and carry none. They answer
//!   to any `Host`, because a shop may serve them under its own domain.
//! - **Wallet endpoints** ([`Endpoint::Wallet`]) are everything else: the wallet page, balances,
//!   history, contacts, recovery words, sending, and `/rpc`. Only the wallet page itself (same
//!   origin) and programs that aren't browsers may use them. They never carry a CORS header, a
//!   browser request from another site is refused before anything runs ([`cross_site`]), and the
//!   `Host` header must name this computer ([`host_is_local`]) so a DNS-rebinding page can't pose
//!   as the wallet's own origin.

/// The kind of endpoint a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// For a shop's customers. `cors` says whether responses carry
    /// `Access-Control-Allow-Origin: *`.
    Shop { cors: bool },
    /// For the wallet's owner only.
    Wallet,
}

/// The `GET` endpoints a shop's customers call from other sites.
const SHOP_GETS: [&str; 6] = [
    "/embed/xcr-checkout.js",
    "/api/invoice-uri",
    "/api/qr.svg",
    "/api/checkout-status",
    "/api/pay-button",
    "/.well-known/xcr-pay.json",
];

/// Sorts a request into a shop or wallet endpoint. Anything not listed is a wallet endpoint.
pub(crate) fn endpoint(method: &str, path: &str) -> Endpoint {
    match method {
        "GET" if SHOP_GETS.contains(&path) => Endpoint::Shop { cors: true },
        // A customer's wallet app (not a browser) posts its signed payment here.
        "POST" if path == "/api/cover-fee" => Endpoint::Shop { cors: false },
        // The relay desk passes on payments signed elsewhere and spends nothing of the wallet's
        // (`crate::relay`).
        "POST" if path == "/api/relay" => Endpoint::Shop { cors: false },
        "GET" if path == "/api/relay-status" => Endpoint::Shop { cors: false },
        _ => Endpoint::Wallet,
    }
}

/// Extra response headers for `endpoint`.
pub(crate) fn response_headers(endpoint: Endpoint) -> &'static str {
    match endpoint {
        Endpoint::Shop { cors: true } => {
            "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        }
        Endpoint::Shop { cors: false } | Endpoint::Wallet => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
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

/// True if the `Host` header names this computer by address: an IP address or `localhost`.
///
/// A DNS-rebinding attack points the attacker's own domain at `127.0.0.1`, so the browser treats
/// the wallet as part of the attacker's site and sends `Host: attacker.example`. Names can be
/// rebound, IP addresses and `localhost` can't, so only those are accepted. The port isn't
/// compared with the bound port: it can't be used for rebinding, and port forwarding (SSH,
/// containers) legitimately changes it. A request with no `Host` is from a program (browsers
/// always send one).
pub(crate) fn host_is_local(raw_http: &str) -> bool {
    let Some(host) = header(raw_http, "host") else {
        return true;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        // `[::1]:8080`
        match rest.split_once(']') {
            Some((v6, port)) if port.is_empty() || port.strip_prefix(':').is_some_and(is_port) => {
                return v6.parse::<std::net::Ipv6Addr>().is_ok();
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
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Why a wallet request was refused, or `None` if it may go ahead.
pub(crate) fn refuse_wallet_request(raw_http: &str) -> Option<&'static str> {
    if !host_is_local(raw_http) {
        return Some(
            "The wallet answers only at an IP address or localhost, for example http://127.0.0.1:8080.",
        );
    }
    if cross_site(raw_http) {
        return Some("Only the wallet's own page can use this. Other websites can't.");
    }
    None
}

/// True if the request carries this session's `X-XCR-Token`, which only the wallet page has.
pub(crate) fn has_session_token(raw_http: &str, expected: &str) -> bool {
    header(raw_http, "x-xcr-token")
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
            assert_eq!(endpoint("GET", p), Endpoint::Shop { cors: true });
            assert_eq!(endpoint("POST", p), Endpoint::Wallet);
        }
        for (m, p) in [
            ("POST", "/api/cover-fee"),
            ("POST", "/api/relay"),
            ("GET", "/api/relay-status"),
        ] {
            assert_eq!(endpoint(m, p), Endpoint::Shop { cors: false }, "{m} {p}");
        }
        assert_eq!(endpoint("GET", "/api/relay"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relay-status"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relayx"), Endpoint::Wallet);
        for p in [
            "/",
            "/api/backup",
            "/api/state",
            "/api/history",
            "/api/contacts",
            "/api/subs",
            "/api/light-verify",
            "/rpc",
            "/api/checkout-status/",
            "/API/STATE",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(endpoint("OPTIONS", "/rpc"), Endpoint::Wallet);
        assert!(!response_headers(Endpoint::Wallet).contains("Access-Control"));
        assert!(!response_headers(Endpoint::Shop { cors: false }).contains("Access-Control"));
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
    fn host_must_be_an_address_or_localhost() {
        for ok in [
            "127.0.0.1:8080",
            "127.0.0.1",
            "192.168.1.20:8080",
            "[::1]:8080",
            "[::1]",
            "localhost:8080",
            "LOCALHOST",
            "wallet.localhost:8080",
        ] {
            assert!(host_is_local(&req(&format!("Host: {ok}\r\n"))), "{ok}");
        }
        for bad in [
            "evil.example:8080",
            "evil.example",
            "127.0.0.1.evil.example:8080",
            "localhost.evil.example",
            "127.0.0.1:80:80",
            "127.0.0.1:",
            "[::1]x",
            "[nonsense]:8080",
            "",
        ] {
            assert!(!host_is_local(&req(&format!("Host: {bad}\r\n"))), "{bad}");
        }
        assert!(host_is_local(&req("")));
    }

    #[test]
    fn session_token_must_match() {
        let r = req("X-XCR-Token: abc123\r\n");
        assert!(has_session_token(&r, "abc123"));
        assert!(!has_session_token(&r, "abc124"));
        assert!(!has_session_token(&req(""), "abc123"));
    }
}
