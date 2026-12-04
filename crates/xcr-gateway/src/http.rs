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

//! The gateway's own HTTP/1.1: reading a whole request off a socket (strictly), writing a
//! response (whole, or streamed with `Transfer-Encoding: chunked`), query and JSON string
//! helpers, the session CSRF token, and a small client that reads a response as it arrives.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use xcr_crypto::domain_hash;

use crate::http_guard;

/// How long a client has to take a whole response (or one chunk of a streamed one).
pub(crate) const WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// The most [`write_all_within`] hands the kernel in one call.
const WRITE_PIECE: usize = 64 * 1024;

/// Writes all of `bytes` within `within`, however slowly the other side reads: the limit is on
/// the whole write, not on each part of it, so a reader that takes a byte now and then cannot
/// hold the writer for longer.
pub(crate) fn write_all_within(
    stream: &mut TcpStream,
    bytes: &[u8],
    within: Duration,
) -> io::Result<()> {
    let start = std::time::Instant::now();
    let mut written = 0;
    while written < bytes.len() {
        let left = within.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(left))?;
        // One bounded piece at a time. Windows takes a single write of any size into kernel
        // memory at once, whether or not the other side is reading, so a whole large answer
        // handed over in one call would never meet the deadline there.
        let end = bytes.len().min(written + WRITE_PIECE);
        match stream.write(&bytes[written..end]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A whole HTTP/1.1 response as bytes. `extra_headers` is whole `Name: value\r\n` lines.
pub(crate) fn http_response_bytes(
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + extra_headers.len() + 128);
    let _ = write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    out.extend_from_slice(body);
    out
}

/// Writes a whole HTTP/1.1 response, giving up after [`WRITE_DEADLINE`].
pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let bytes = http_response_bytes(status, content_type, extra_headers, body);
    let _ = write_all_within(stream, &bytes, WRITE_DEADLINE);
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
        write_all_within(&mut stream, head.as_bytes(), WRITE_DEADLINE)?;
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
        write_all_within(&mut self.stream, &frame, WRITE_DEADLINE)
    }

    /// Ends the response cleanly.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        write_all_within(&mut self.stream, b"0\r\n\r\n", WRITE_DEADLINE)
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

/// Largest request head (request line and headers) the gateway reads.
pub(crate) const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Most header lines a request may carry. Every access check scans the headers, so their number
/// is bounded on its own as well as by [`MAX_HEAD_BYTES`]; browsers and proxies send a few dozen.
pub(crate) const MAX_HEADER_LINES: usize = 100;
/// How long a client has to send its whole request head, from the moment it connects.
pub(crate) const HEADER_DEADLINE: Duration = Duration::from_secs(5);
/// How long a client has to send its whole request, body included, from the moment it connects.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// Headers the gateway's access checks and framing rely on. A request that carries one of them
/// twice is refused: which copy counts must never depend on who reads the request (this gateway,
/// or a proxy in front of it).
const SINGLE_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "x-xcr-csrf",
    "x-xcr-token",
    "authorization",
    "x-xcr-payment",
];

/// Optional whitespace around a header value: space and horizontal tab only (RFC 9110).
fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// A `Content-Length` value: decimal digits and nothing else (no sign, no list, no overflow).
fn parse_content_length(bytes: &[u8]) -> Option<usize> {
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

/// A header name character (`tchar`, RFC 9110).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The lines of a request head, or `None` if any CR or LF is not part of a CRLF pair.
fn head_lines(head: &[u8]) -> Option<Vec<&[u8]>> {
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
        lines.push(&rest[..i]);
        rest = &rest[i + 2..];
    }
    lines.push(rest);
    lines
        .iter()
        .all(|l| !l.contains(&b'\r') && !l.contains(&b'\n'))
        .then_some(lines)
}

/// What the request head says about the body.
#[derive(Debug, PartialEq, Eq)]
struct RequestHead {
    content_length: usize,
    wants_continue: bool,
}

type Rejection = (&'static str, &'static str);

/// Checks a request head (everything before the blank line) and reads its framing.
///
/// The gateway reads one request per connection and closes it, so nothing a client sends after
/// its request is ever read as a second one. This check is what keeps the *first* one unambiguous:
/// a head that two HTTP readers could understand differently is refused, not interpreted. Lines
/// end in CRLF, the request line is `METHOD /target HTTP/1.x`, every header is `name: value` with
/// no space before the colon and no folded lines, only printable ASCII appears, any
/// `Transfer-Encoding` is refused, and `Content-Length` is plain digits, given once.
fn parse_request_head(head: &[u8]) -> Result<RequestHead, Rejection> {
    const BAD: &str = "400 Bad Request";
    if head
        .iter()
        .any(|&b| !(b == b'\r' || b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)))
    {
        return Err((
            BAD,
            "request head contains bytes that are not printable ASCII",
        ));
    }
    let Some(lines) = head_lines(head) else {
        return Err((BAD, "request lines must end in CRLF"));
    };
    if lines.len() > MAX_HEADER_LINES + 1 {
        return Err((
            "431 Request Header Fields Too Large",
            "too many header lines",
        ));
    }
    let mut seen = [false; SINGLE_HEADERS.len()];
    let mut content_length = None;
    let mut wants_continue = false;
    for (i, line) in lines.into_iter().enumerate() {
        if i == 0 {
            let mut parts = line.split(|&b| b == b' ');
            let (Some(method), Some(target), Some(version), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err((BAD, "malformed request line"));
            };
            if method.is_empty()
                || method.len() > 16
                || !method.iter().all(u8::is_ascii_uppercase)
                || !target.starts_with(b"/")
                || target.contains(&b'\t')
                || !(version == b"HTTP/1.1" || version == b"HTTP/1.0")
            {
                return Err((BAD, "malformed request line"));
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err((BAD, "malformed header line"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_token_byte(b)) {
            // Also a folded line (leading space) and a space before the colon.
            return Err((BAD, "malformed header name"));
        }
        let value = trim_ows(&line[colon + 1..]);
        if let Some(idx) = SINGLE_HEADERS
            .iter()
            .position(|h| name.eq_ignore_ascii_case(h.as_bytes()))
        {
            if seen[idx] {
                return Err((BAD, "a header that must appear once appears twice"));
            }
            seen[idx] = true;
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err((
                "501 Not Implemented",
                "Transfer-Encoding is not supported; send Content-Length",
            ));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let Some(n) = parse_content_length(value) else {
                return Err((BAD, "invalid Content-Length header"));
            };
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"expect")
            && value.eq_ignore_ascii_case(b"100-continue")
        {
            wants_continue = true;
        }
    }
    Ok(RequestHead {
        content_length: content_length.unwrap_or(0),
        wants_continue,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HttpReadOutcome {
    Empty,
    Request(String),
    Reject(&'static str, &'static str),
}

/// [`read_http_request_within`] with the gateway's deadlines ([`HEADER_DEADLINE`],
/// [`REQUEST_DEADLINE`]).
#[cfg(test)]
pub(crate) fn read_http_request(stream: &mut TcpStream, max_bytes: usize) -> HttpReadOutcome {
    read_http_request_within(stream, max_bytes, HEADER_DEADLINE, REQUEST_DEADLINE)
}

/// Reads one complete HTTP/1.1 request (the head, then the whole `Content-Length` body across
/// split TCP segments, including `Expect: 100-continue` clients such as `curl` and `.NET
/// HttpClient`) of at most `max_bytes`.
///
/// The head must be there within `header_within` and the whole request within `request_within`.
/// Both run from the call, however the bytes are spaced: a client that sends one byte at a time
/// gets no extra time for it. The head is checked by [`parse_request_head`]. Bytes after the
/// body are discarded.
pub(crate) fn read_http_request_within(
    stream: &mut TcpStream,
    max_bytes: usize,
    header_within: Duration,
    request_within: Duration,
) -> HttpReadOutcome {
    let start = std::time::Instant::now();
    let head_cap = MAX_HEAD_BYTES.min(max_bytes);
    let mut raw = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 4_096];
    let mut expected_total: Option<usize> = None;
    let mut timed_out = false;

    loop {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            raw.truncate(total);
            break;
        }
        let within = if expected_total.is_none() {
            header_within
        } else {
            request_within
        };
        let left = within.saturating_sub(start.elapsed());
        if left.is_zero() {
            timed_out = true;
            break;
        }
        let _ = stream.set_read_timeout(Some(left));
        let prev_len = raw.len();
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                timed_out = true;
                break;
            }
            Err(_) => break,
        };
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_some() {
            continue;
        }

        let scan_from = prev_len.saturating_sub(3);
        let Some(rel_end) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") else {
            if raw.len() > head_cap {
                return HttpReadOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "HTTP headers exceed 16 KiB limit",
                );
            }
            continue;
        };
        let hdr_end = scan_from + rel_end;
        if hdr_end > head_cap {
            return HttpReadOutcome::Reject(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed 16 KiB limit",
            );
        }
        let head = match parse_request_head(&raw[..hdr_end]) {
            Ok(head) => head,
            Err((status, why)) => return HttpReadOutcome::Reject(status, why),
        };
        let target_total = (hdr_end + 4).checked_add(head.content_length);
        let Some(target_total) = target_total.filter(|&t| t <= max_bytes) else {
            return HttpReadOutcome::Reject(
                "413 Payload Too Large",
                "request exceeds gateway size limit",
            );
        };
        if target_total > raw.len() {
            raw.reserve(target_total - raw.len());
            if head.wants_continue {
                let _ = stream.set_write_timeout(Some(WRITE_DEADLINE));
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                let _ = stream.flush();
            }
        }
        expected_total = Some(target_total);
    }

    if raw.is_empty() {
        return HttpReadOutcome::Empty;
    }
    let complete = expected_total.is_some_and(|total| raw.len() >= total);
    if !complete {
        return match (timed_out, expected_total) {
            (true, _) => {
                HttpReadOutcome::Reject("408 Request Timeout", "the request did not arrive in time")
            }
            (false, None) => HttpReadOutcome::Reject("400 Bad Request", "incomplete HTTP headers"),
            (false, Some(_)) => {
                HttpReadOutcome::Reject("400 Bad Request", "incomplete HTTP request body")
            }
        };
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
        // So is a head of many small header lines, at the line limit.
        let many = |n: usize| {
            let mut req = String::from("GET / HTTP/1.1\r\n");
            for i in 0..n {
                req.push_str(&format!("X-H{i}: v\r\n"));
            }
            req + "\r\n"
        };
        assert!(matches!(
            probe(&many(MAX_HEADER_LINES)),
            HttpReadOutcome::Request(_)
        ));
        assert!(matches!(
            probe(&many(MAX_HEADER_LINES + 1)),
            HttpReadOutcome::Reject("431 Request Header Fields Too Large", _)
        ));
        // A head that never ends is cut off at the head limit, not read forever.
        assert!(matches!(
            probe(&format!(
                "GET / HTTP/1.1\r\nX-Pad: {}\r\n",
                "a".repeat(MAX_HEAD_BYTES)
            )),
            HttpReadOutcome::Reject("431 Request Header Fields Too Large", _)
        ));
    }

    fn head(text: &str) -> Result<RequestHead, Rejection> {
        parse_request_head(text.as_bytes())
    }

    #[test]
    fn a_plain_request_head_is_read_whatever_the_case_of_its_header_names() {
        for name in [
            "Content-Length",
            "content-length",
            "CONTENT-LENGTH",
            "cOnTeNt-LeNgTh",
        ] {
            assert_eq!(
                head(&format!("POST /rpc HTTP/1.1\r\nHost: a\r\n{name}: 12")),
                Ok(RequestHead {
                    content_length: 12,
                    wants_continue: false
                }),
                "{name}"
            );
        }
        // Optional space or tab around the value, and none at all.
        for value in [":7", ": 7", ":\t7\t", ":   7  "] {
            assert_eq!(
                head(&format!("POST /rpc HTTP/1.0\r\nContent-Length{value}"))
                    .map(|h| h.content_length),
                Ok(7),
                "{value:?}"
            );
        }
        assert_eq!(
            head("GET /api/state?x=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nEXPECT: 100-Continue"),
            Ok(RequestHead {
                content_length: 0,
                wants_continue: true
            })
        );
    }

    #[test]
    fn a_request_head_two_readers_could_understand_differently_is_refused() {
        let refused = |text: &str, status: &str| match head(text) {
            Err((s, _)) => assert_eq!(s, status, "{text:?}"),
            Ok(h) => panic!("{text:?} was accepted as {h:?}"),
        };
        for content_length in [
            "Content-Length: +5",
            "Content-Length: -5",
            "Content-Length: 5, 5",
            "Content-Length: 5 5",
            "Content-Length: 0x5",
            "Content-Length: 5.0",
            "Content-Length: ",
            "Content-Length: 5\x0c",
            // More than a usize holds.
            "Content-Length: 99999999999999999999999999",
            // Twice, even with the same value.
            "Content-Length: 5\r\nContent-Length: 5",
            "Content-Length: 5\r\ncontent-length: 6",
            // A space before the colon, which some readers take as a different header.
            "Content-Length : 5",
        ] {
            refused(
                &format!("POST /rpc HTTP/1.1\r\n{content_length}"),
                "400 Bad Request",
            );
        }
        // Any Transfer-Encoding, in any case, with or without a Content-Length.
        for te in [
            "Transfer-Encoding: chunked",
            "transfer-encoding: identity",
            "TRANSFER-ENCODING: gzip, chunked",
            "Content-Length: 5\r\nTransfer-Encoding: chunked",
        ] {
            refused(
                &format!("POST /rpc HTTP/1.1\r\n{te}"),
                "501 Not Implemented",
            );
        }
        for bad in [
            // The headers the access checks read, given twice.
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nHost: evil.example",
            "GET / HTTP/1.1\r\nHost: a\r\nhOsT: a",
            "GET / HTTP/1.1\r\nOrigin: http://a\r\nOrigin: http://b",
            "GET / HTTP/1.1\r\nSec-Fetch-Site: none\r\nsec-fetch-site: cross-site",
            "POST / HTTP/1.1\r\nX-XCR-CSRF: a\r\nX-Xcr-Csrf: b",
            "POST / HTTP/1.1\r\nX-XCR-Token: a\r\nx-xcr-token: b",
            // A folded header line, a line with no colon, an empty name.
            "GET / HTTP/1.1\r\nX-A: 1\r\n Transfer-Encoding: chunked",
            "GET / HTTP/1.1\r\nX-A: 1\r\n\tHost: a",
            "GET / HTTP/1.1\r\nno colon here",
            "GET / HTTP/1.1\r\n: empty",
            "GET / HTTP/1.1\r\nHost : a",
            // Line ends that are not CRLF.
            "GET / HTTP/1.1\nHost: a",
            "GET / HTTP/1.1\r\nHost: a\nContent-Length: 5",
            "GET / HTTP/1.1\r\nHost: a\rContent-Length: 5",
            // Bytes that are not printable ASCII.
            "GET / HTTP/1.1\r\nHost: a\0b",
            "GET / HTTP/1.1\r\nHost: caf\u{e9}",
            // Request lines.
            "",
            "GET /",
            "GET  / HTTP/1.1",
            "GET / HTTP/1.1 extra",
            "get / HTTP/1.1",
            "GET http://evil.example/ HTTP/1.1",
            "GET * HTTP/1.1",
            "GET / HTTP/2.0",
            "GET / HTTP/0.9",
            "GET\t/\tHTTP/1.1",
            " GET / HTTP/1.1",
        ] {
            refused(bad, "400 Bad Request");
        }
    }

    /// A server that reads one request with the given deadlines, and a client connected to it.
    fn read_with(
        max_bytes: usize,
        header_within: Duration,
        request_within: Duration,
    ) -> (TcpStream, thread::JoinHandle<(HttpReadOutcome, Duration)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let t = std::time::Instant::now();
            let out = read_http_request_within(&mut s, max_bytes, header_within, request_within);
            (out, t.elapsed())
        });
        (TcpStream::connect(addr).unwrap(), srv)
    }

    #[test]
    fn bytes_after_the_request_are_never_read_as_another_request() {
        let ms = Duration::from_millis;
        let (mut cli, srv) = read_with(4_096, ms(2_000), ms(2_000));
        let first = "POST /api/receipt HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody";
        cli.write_all(
            format!("{first}GET /api/backup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(
            srv.join().unwrap().0,
            HttpReadOutcome::Request(first.to_owned())
        );

        // The same for a request with no body at all.
        let (mut cli, srv) = read_with(4_096, ms(2_000), ms(2_000));
        let first = "GET /api/qr.svg HTTP/1.1\r\nHost: a\r\n\r\n";
        cli.write_all(format!("{first}POST /api/pay HTTP/1.1\r\n\r\n").as_bytes())
            .unwrap();
        assert_eq!(
            srv.join().unwrap().0,
            HttpReadOutcome::Request(first.to_owned())
        );
    }

    #[test]
    fn a_slow_request_is_cut_off_at_its_deadline_however_its_bytes_are_spaced() {
        let ms = Duration::from_millis;

        // Connected, then silent: nothing to answer.
        let (cli, srv) = read_with(4_096, ms(150), ms(300));
        let (out, took) = srv.join().unwrap();
        assert_eq!(out, HttpReadOutcome::Empty);
        assert!(took < ms(1_500), "{took:?}");
        drop(cli);

        // A head sent one byte at a time: each byte arrives well within any per-read timeout,
        // and the head as a whole still has to be there by its deadline.
        let (mut cli, srv) = read_with(4_096, ms(200), ms(5_000));
        let trickle = thread::spawn(move || {
            for b in b"GET / HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
                if cli.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(ms(20));
            }
        });
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_500), "{took:?}");
        trickle.join().unwrap();

        // A full head, then a body that stops short.
        let (mut cli, srv) = read_with(4_096, ms(1_000), ms(250));
        cli.write_all(b"POST /rpc HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial")
            .unwrap();
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_500), "{took:?}");
        drop(cli);
    }

    #[test]
    fn a_response_nobody_reads_is_given_up_on_at_its_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Connects and never reads.
        let cli = TcpStream::connect(addr).unwrap();
        let (mut srv, _) = listener.accept().unwrap();
        let big = vec![b'x'; 64 * 1024 * 1024];
        let t = std::time::Instant::now();
        let err = write_all_within(&mut srv, &big, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            t.elapsed() < Duration::from_millis(2_000),
            "{:?}",
            t.elapsed()
        );
        drop(cli);

        // One that is read arrives whole.
        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut srv, _) = listener.accept().unwrap();
        let reader = thread::spawn(move || {
            let mut got = Vec::new();
            cli.read_to_end(&mut got).unwrap();
            got.len()
        });
        write_all_within(&mut srv, &big[..4 * 1024 * 1024], Duration::from_secs(20)).unwrap();
        drop(srv);
        assert_eq!(reader.join().unwrap(), 4 * 1024 * 1024);
    }
}
