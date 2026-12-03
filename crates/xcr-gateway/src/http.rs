// SPDX-License-Identifier: Apache-2.0

//! The gateway's own HTTP/1.1: reading a whole request off a socket (strictly), writing a
//! response (whole, or streamed with `Transfer-Encoding: chunked`), query and JSON string
//! helpers, the session CSRF token, and a small client that reads a response as it arrives.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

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

/// A response sent piece by piece with HTTP/1.1 `Transfer-Encoding: chunked`.
///
/// [`Self::finish`] writes the terminating zero-length chunk. A response dropped without it ends
/// when the socket closes, which every HTTP client reports as a truncated body: that is how a
/// stream cut short (for example because payment stopped) differs from one that ran to its end.
pub(crate) struct ChunkedResponse {
    stream: TcpStream,
}

impl ChunkedResponse {
    /// Sends the status line and headers. `extra_headers` is whole `Name: value\r\n` lines.
    pub(crate) fn begin(
        mut stream: TcpStream,
        status: &str,
        content_type: &str,
        extra_headers: &str,
    ) -> io::Result<Self> {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        Ok(Self { stream })
    }

    /// Sends `data` as one chunk, flushed at once. Empty data sends nothing (an empty chunk
    /// would end the response).
    pub(crate) fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(data.len() + 20);
        write!(frame, "{:x}\r\n", data.len())?;
        frame.extend_from_slice(data);
        frame.extend_from_slice(b"\r\n");
        self.stream.write_all(&frame)?;
        self.stream.flush()
    }

    /// Ends the response cleanly.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.stream.write_all(b"0\r\n\r\n")?;
        self.stream.flush()
    }
}

/// True if the request line names HTTP/1.1 (the only version that can receive a chunked response).
pub(crate) fn is_http_1_1(raw_http: &str) -> bool {
    raw_http
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"))
}

/// Largest response head [`HttpResponseStream`] reads.
const MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;

enum BodyFraming {
    /// `Transfer-Encoding: chunked`; `left` bytes remain in the current chunk.
    Chunked { left: u64, first: bool },
    /// `Content-Length`; `left` bytes remain.
    Length(u64),
    /// Neither: the body runs until the server closes the connection.
    UntilClose,
}

/// An HTTP/1.1 response read as it arrives: the head first, then the body through [`Read`],
/// whichever way the server framed it (chunked, `Content-Length`, or until close).
///
/// `read` returns `Ok(0)` only at a clean end of the body. A chunked or `Content-Length` body
/// cut short is `ErrorKind::UnexpectedEof`.
pub struct HttpResponseStream {
    reader: BufReader<TcpStream>,
    /// The status code.
    pub status: u16,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    finished: bool,
}

/// Splits `http://host[:port]/path` into `host[:port]` and `/path`.
pub fn parse_http_url(url: &str) -> io::Result<(String, String)> {
    let bad = |m: &'static str| io::Error::new(io::ErrorKind::InvalidInput, m);
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| bad("only http:// URLs are supported (this gateway has no TLS)"))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty()
        || host_port.contains(['@', ' ', '\r', '\n'])
        || path.contains([' ', '\r', '\n'])
    {
        return Err(bad("malformed http:// URL"));
    }
    Ok((host_port.to_owned(), path.to_owned()))
}

impl HttpResponseStream {
    /// Sends one request to `addr` and reads the response head. `headers` is whole
    /// `Name: value\r\n` lines; `Host`, `Content-Length` and `Connection: close` are added.
    pub fn start(
        addr: SocketAddr,
        host: &str,
        method: &str,
        target: &str,
        headers: &str,
        body: &[u8],
        timeout: Duration,
    ) -> io::Result<Self> {
        let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let _ = stream.set_nodelay(true);
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        Self::read_head(stream)
    }

    /// [`Self::start`] for an `http://host[:port]/path` URL.
    pub fn start_url(
        url: &str,
        method: &str,
        headers: &str,
        body: &[u8],
        timeout: Duration,
    ) -> io::Result<Self> {
        let (host_port, path) = parse_http_url(url)?;
        let spec = if host_port
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            host_port.clone()
        } else {
            format!("{host_port}:80")
        };
        let addr = spec
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host lookup failed"))?;
        Self::start(addr, &host_port, method, &path, headers, body, timeout)
    }

    fn read_head(stream: TcpStream) -> io::Result<Self> {
        let bad = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
        let mut reader = BufReader::with_capacity(16 * 1024, stream);
        let mut total = 0usize;
        let mut read_line = |reader: &mut BufReader<TcpStream>| -> io::Result<String> {
            let mut line = Vec::new();
            let n = reader
                .by_ref()
                .take((MAX_RESPONSE_HEAD_BYTES - total) as u64 + 1)
                .read_until(b'\n', &mut line)?;
            total += n;
            if n == 0 || total > MAX_RESPONSE_HEAD_BYTES || line.last() != Some(&b'\n') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete or oversized HTTP response head",
                ));
            }
            Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
        };
        let status_line = read_line(&mut reader)?;
        let status = status_line
            .strip_prefix("HTTP/1.")
            .and_then(|r| r.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| bad("malformed HTTP status line"))?;
        let mut headers = Vec::new();
        loop {
            let line = read_line(&mut reader)?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let find = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let framing = if find("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            BodyFraming::Chunked {
                left: 0,
                first: true,
            }
        } else if let Some(len) = find("content-length") {
            BodyFraming::Length(
                len.parse::<u64>()
                    .map_err(|_| bad("invalid Content-Length in response"))?,
            )
        } else {
            BodyFraming::UntilClose
        };
        Ok(Self {
            reader,
            status,
            headers,
            framing,
            finished: false,
        })
    }

    /// The value of response header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    /// True once the body has been read to its clean end.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Reads the rest of the body, refusing more than `max_bytes`.
    pub fn read_to_end_limited(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            if out.len() + n > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response body exceeds limit",
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    fn chunk_line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        let n = self
            .reader
            .by_ref()
            .take(1024)
            .read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunked response ended without its terminating chunk",
            ));
        }
        Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
    }
}

impl Read for HttpResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        let cut = || io::Error::new(io::ErrorKind::UnexpectedEof, "response body cut short");
        match self.framing {
            BodyFraming::UntilClose => {
                let n = self.reader.read(buf)?;
                if n == 0 {
                    self.finished = true;
                }
                Ok(n)
            }
            BodyFraming::Length(left) => {
                if left == 0 {
                    self.finished = true;
                    return Ok(0);
                }
                let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(cut());
                }
                self.framing = BodyFraming::Length(left - n as u64);
                if left == n as u64 {
                    self.finished = true;
                }
                Ok(n)
            }
            BodyFraming::Chunked { left, first } => {
                let mut left = left;
                if left == 0 {
                    if !first {
                        // The CRLF that closes the previous chunk's data.
                        let sep = self.chunk_line()?;
                        if !sep.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "malformed chunk terminator",
                            ));
                        }
                    }
                    let size_line = self.chunk_line()?;
                    let hex = size_line.split(';').next().unwrap_or("").trim();
                    left = u64::from_str_radix(hex, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "malformed chunk size")
                    })?;
                    if left == 0 {
                        // Trailers, if any, up to the blank line.
                        while !self.chunk_line()?.is_empty() {}
                        self.finished = true;
                        return Ok(0);
                    }
                }
                let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(cut());
                }
                self.framing = BodyFraming::Chunked {
                    left: left - n as u64,
                    first: false,
                };
                Ok(n)
            }
        }
    }
}

/// Makes one HTTP/1.1 request to `addr` and returns `(status, response head, body)`. `headers` is
/// whole `Name: value\r\n` lines. For local programs and tests; the body is capped at 1 MiB.
pub fn http_exchange(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<(u16, String, String)> {
    let mut resp = HttpResponseStream::start(
        addr,
        &addr.to_string(),
        method,
        target,
        headers,
        body,
        Duration::from_secs(20),
    )?;
    let raw = resp.read_to_end_limited(1024 * 1024)?;
    let head = resp
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\r\n");
    Ok((
        resp.status,
        head,
        String::from_utf8_lossy(&raw).into_owned(),
    ))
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
