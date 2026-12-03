// SPDX-License-Identifier: Apache-2.0

//! The gateway's own HTTP/1.1: reading a whole request off a socket (strictly), writing a
//! response, query and JSON string helpers, the session CSRF token, and a small test client.

use std::io::{self, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};

use xcr_crypto::domain_hash;

use crate::http_guard;

/// Streams HTTP/1.1 response headers + body through a stack `BufWriter` without formatting/copying
/// large HTML or SVG payloads into an intermediate `String`.
pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let mut bw = BufWriter::with_capacity(512, stream);
    let _ = write!(
        bw,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = bw.write_all(body);
    let _ = bw.flush();
}

/// Helper for tests and local scripts to issue an HTTP/1.1 request to `addr`.
pub fn http_request(addr: SocketAddr, method: &str, target: &str) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    let req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((code, body.to_owned()))
}

/// Issues an authenticated HTTP/1.1 request carrying the gateway's `X-XCR-CSRF` session token.
pub fn http_request_with_token(
    addr: SocketAddr,
    method: &str,
    target: &str,
    csrf_token: &str,
) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nX-XCR-CSRF: {csrf_token}\r\nX-XCR-Token: {csrf_token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((code, body.to_owned()))
}

pub(crate) fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        } else if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn generate_csrf_token() -> String {
    let h = domain_hash("XCR.GW.CSRF_TOKEN.V1", &[&xcr_crypto::os_random_32()]);
    h.to_hex()[..32].to_owned()
}

/// Enforces both cross-site browser isolation AND mandatory `X-XCR-CSRF` / `X-XCR-Token`
/// verification on mutating wallet `POST` requests, regardless of whether `Origin` or
/// `Sec-Fetch-Site` headers are present (closing local `curl` / SSRF bypasses).
pub(crate) fn check_csrf_request_allowed(raw_http: &str, expected_token: &str) -> bool {
    if http_guard::cross_site(raw_http) {
        return false;
    }
    http_guard::has_session_token(raw_http, expected_token)
}

#[inline]
fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn parse_usize_ascii(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HttpReadOutcome {
    Empty,
    Request(String),
    Reject(&'static str, &'static str),
}

/// Reads a complete HTTP/1.1 request (headers + full `Content-Length` body across split TCP
/// segments, including `Expect: 100-continue` clients such as `curl` and `.NET HttpClient`),
/// strictly rejecting `Transfer-Encoding`, invalid/conflicting `Content-Length`, and oversized
/// or truncated payloads.
pub(crate) fn read_http_request(stream: &mut TcpStream, max_bytes: usize) -> HttpReadOutcome {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut raw = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 4_096];
    let mut expected_total: Option<usize> = None;
    let mut sent_continue = false;

    loop {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            raw.truncate(total);
            break;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let _ = stream.set_read_timeout(Some(
            deadline
                .saturating_duration_since(now)
                .max(std::time::Duration::from_millis(20)),
        ));
        let prev_len = raw.len();
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let room = max_bytes.saturating_sub(prev_len);
        raw.extend_from_slice(&chunk[..n.min(room)]);

        if expected_total.is_none() {
            let scan_from = prev_len.saturating_sub(3);
            if let Some(rel_end) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr_end = scan_from + rel_end;
                let body_start = hdr_end + 4;
                let head_bytes = &raw[..hdr_end];
                let mut seen_content_len: Option<usize> = None;
                let mut wants_continue = false;
                for line in head_bytes.split(|&b| b == b'\n').skip(1) {
                    if let Some(colon) = line.iter().position(|&b| b == b':') {
                        let k = trim_ascii_bytes(&line[..colon]);
                        let v = trim_ascii_bytes(&line[colon + 1..]);
                        if k.eq_ignore_ascii_case(b"transfer-encoding") {
                            return HttpReadOutcome::Reject(
                                "501 Not Implemented",
                                "Transfer-Encoding is not supported; send Content-Length",
                            );
                        } else if k.eq_ignore_ascii_case(b"content-length") {
                            let Some(parsed_len) = parse_usize_ascii(v) else {
                                return HttpReadOutcome::Reject(
                                    "400 Bad Request",
                                    "invalid Content-Length header",
                                );
                            };
                            if let Some(prev) = seen_content_len
                                && prev != parsed_len
                            {
                                return HttpReadOutcome::Reject(
                                    "400 Bad Request",
                                    "conflicting duplicate Content-Length headers",
                                );
                            }
                            seen_content_len = Some(parsed_len);
                        } else if k.eq_ignore_ascii_case(b"expect")
                            && v.eq_ignore_ascii_case(b"100-continue")
                        {
                            wants_continue = true;
                        }
                    }
                }
                let content_len = seen_content_len.unwrap_or(0);
                let Some(target_total) = body_start.checked_add(content_len) else {
                    return HttpReadOutcome::Reject(
                        "413 Payload Too Large",
                        "Content-Length overflow",
                    );
                };
                if target_total > max_bytes {
                    return HttpReadOutcome::Reject(
                        "413 Payload Too Large",
                        "request exceeds gateway size limit",
                    );
                }
                if target_total > raw.len() {
                    raw.reserve(target_total - raw.len());
                }
                if wants_continue && !sent_continue && raw.len() < target_total {
                    let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                    let _ = stream.flush();
                    sent_continue = true;
                }
                expected_total = Some(target_total);
                if raw.len() >= target_total {
                    raw.truncate(target_total);
                    break;
                }
            } else if prev_len + n > max_bytes || raw.len() >= max_bytes {
                return HttpReadOutcome::Reject(
                    "413 Payload Too Large",
                    "HTTP headers exceed 16 KiB limit",
                );
            }
        }
    }

    if raw.is_empty() {
        return HttpReadOutcome::Empty;
    }
    let Some(total) = expected_total else {
        return HttpReadOutcome::Reject("400 Bad Request", "incomplete HTTP headers");
    };
    if raw.len() < total {
        return HttpReadOutcome::Reject("400 Bad Request", "incomplete HTTP request body");
    }
    HttpReadOutcome::Request(match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(&e.into_bytes()).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn fragmented_tcp_post_body_and_100_continue_are_reassembled() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            match read_http_request(&mut s, 16_384) {
                HttpReadOutcome::Request(req) => req,
                other => panic!("expected complete request, got {other:?}"),
            }
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"xcr_chainInfo"}"#;
        cli.write_all(
            format!(
                "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        cli.flush().unwrap();
        thread::sleep(std::time::Duration::from_millis(15));
        cli.write_all(body.as_bytes()).unwrap();
        cli.flush().unwrap();

        let reassembled = srv.join().unwrap();
        assert!(reassembled.ends_with(body));
    }

    #[test]
    fn rejects_chunked_smuggling_conflicting_cl_oversized_body_and_escapes_ctrl_chars() {
        assert_eq!(json_escape("a\x00b\tc\x1f"), "a\\u0000b\\tc\\u001f");

        let probe = |raw_req: &str| -> HttpReadOutcome {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                read_http_request(&mut s, 1_024)
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            cli.write_all(raw_req.as_bytes()).unwrap();
            drop(cli);
            srv.join().unwrap()
        };

        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            HttpReadOutcome::Reject("501 Not Implemented", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: abc\r\n\r\n"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 9999\r\n\r\n{}"),
            HttpReadOutcome::Reject("413 Payload Too Large", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 50\r\n\r\ntruncated"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
    }
}
