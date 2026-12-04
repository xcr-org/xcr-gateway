// SPDX-License-Identifier: Apache-2.0

//! Taking connections off the gateway's listener.
//!
//! The gateway answers its requests one at a time, on one thread, because they all work on one
//! wallet. That thread must never wait for a client: one that connects and then sends its
//! request slowly, or asks for something and then does not read the answer, would hold up
//! everyone else for as long as it liked (a "slowloris").
//!
//! So each connection gets a thread of its own that does all the waiting. It reads the request
//! within the deadlines of [`crate::http::read_http_request_within`], hands the complete request
//! to the gateway's thread through [`Intake::next`], takes the finished answer back, and writes
//! it within a deadline too. A request that is malformed, too large or too slow is answered and
//! dropped by its own thread and never reaches the gateway.
//!
//! The number of connections open at once is limited ([`IntakeLimits`]), in all and for each
//! remote address, so the threads cannot be used up either. A connection over the limit is
//! answered `503` at once and closed.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::http::{
    HEADER_DEADLINE, HttpReadOutcome, REQUEST_DEADLINE, WRITE_DEADLINE, http_response_bytes,
    read_http_request_within, write_all_within,
};

/// How many connections a listener serves at once, and how long each may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IntakeLimits {
    /// Largest request (head and body) in bytes.
    pub max_request_bytes: usize,
    /// Connections open at once, in all.
    pub max_connections: usize,
    /// Connections open at once from one address that is not this computer. A proxy on this
    /// computer speaks for many clients, so loopback is only held to `max_connections`.
    pub max_connections_per_remote_ip: usize,
    /// See [`crate::http::read_http_request_within`].
    pub header_within: Duration,
    pub request_within: Duration,
    /// See [`crate::http::write_all_within`].
    pub write_within: Duration,
}

impl IntakeLimits {
    /// The gateway's limits, for requests of up to `max_request_bytes`.
    pub(crate) fn new(max_request_bytes: usize) -> Self {
        Self {
            max_request_bytes,
            max_connections: 128,
            max_connections_per_remote_ip: 16,
            header_within: HEADER_DEADLINE,
            request_within: REQUEST_DEADLINE,
            write_within: WRITE_DEADLINE,
        }
    }
}

/// How long a closed connection is still read from, so the answer is not lost.
///
/// Closing a socket that still has unread bytes resets the connection, and a reset can destroy
/// an answer the client has not read yet (an early `413`, for one). So the write side is closed
/// first and what the client still sends is thrown away for a moment.
const LINGER: Duration = Duration::from_millis(500);
const LINGER_MAX_BYTES: usize = 256 * 1024;

/// The answer to a connection over the limit.
fn busy_response() -> Vec<u8> {
    http_response_bytes(
        "503 Service Unavailable",
        "application/json",
        "Retry-After: 2\r\n",
        br#"{"accepted":false,"error":"too many open connections"}"#,
    )
}

/// The open connections of one listener, counted.
struct Slots {
    max: usize,
    max_per_remote_ip: usize,
    counts: Mutex<SlotCounts>,
    changed: Condvar,
}

#[derive(Default)]
struct SlotCounts {
    total: usize,
    per_remote_ip: HashMap<IpAddr, usize>,
}

/// One counted connection; dropping it frees the slot.
struct Permit {
    slots: Arc<Slots>,
    remote_ip: Option<IpAddr>,
}

impl Slots {
    fn new(limits: &IntakeLimits) -> Arc<Self> {
        Arc::new(Self {
            max: limits.max_connections,
            max_per_remote_ip: limits.max_connections_per_remote_ip,
            counts: Mutex::new(SlotCounts::default()),
            changed: Condvar::new(),
        })
    }

    fn acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<Permit> {
        let ip = peer_ip.to_canonical();
        let remote_ip = (!ip.is_loopback()).then_some(ip);
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if c.total >= self.max {
            return None;
        }
        if let Some(ip) = remote_ip {
            let n = c.per_remote_ip.entry(ip).or_insert(0);
            if *n >= self.max_per_remote_ip {
                return None;
            }
            *n += 1;
        }
        c.total += 1;
        Some(Permit {
            slots: Arc::clone(self),
            remote_ip,
        })
    }

    #[cfg(test)]
    fn open(&self) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    /// Waits until no connection is open, for at most `within`.
    fn wait_until_idle(&self, within: Duration) {
        let c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .changed
            .wait_timeout_while(c, within, |c| c.total > 0)
            .unwrap_or_else(|e| e.into_inner());
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut c = self.slots.counts.lock().unwrap_or_else(|e| e.into_inner());
        c.total = c.total.saturating_sub(1);
        if let Some(ip) = self.remote_ip
            && let Some(n) = c.per_remote_ip.get_mut(&ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.per_remote_ip.remove(&ip);
            }
        }
        self.slots.changed.notify_all();
    }
}

/// What the gateway's thread sends back to a connection's thread.
enum Reply {
    /// A whole response, to write and close.
    Response(Vec<u8>),
    /// The connection itself, for an answer that is written over time (a metered stream).
    TakeOver(Box<dyn FnOnce(TcpStream) + Send>),
}

/// The way to answer one request. Dropping it without an answer closes the connection.
pub(crate) struct Conn {
    reply: Option<mpsc::Sender<Reply>>,
}

impl Conn {
    /// Answers the request. Returns at once: the connection's own thread does the writing.
    /// `extra_headers` is whole `Name: value\r\n` lines. Only the first answer counts.
    pub(crate) fn respond(
        &mut self,
        status: &str,
        content_type: &str,
        extra_headers: &str,
        body: &[u8],
    ) {
        if let Some(reply) = self.reply.take() {
            let bytes = http_response_bytes(status, content_type, extra_headers, body);
            let _ = reply.send(Reply::Response(bytes));
        }
    }

    /// Hands the connection to `serve`, which runs on the connection's own thread and writes
    /// the answer itself.
    pub(crate) fn take_over(mut self, serve: impl FnOnce(TcpStream) + Send + 'static) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Reply::TakeOver(Box::new(serve)));
        }
    }
}

/// A complete, well-formed request, and the way to answer it.
pub(crate) struct Incoming {
    /// The raw request: head, blank line, body.
    pub request: String,
    pub peer: SocketAddr,
    pub conn: Conn,
}

#[derive(Default)]
struct QueueState {
    waiting: VecDeque<Incoming>,
    closed: bool,
}

/// Requests read and waiting for the gateway's thread. Never longer than the connection limit.
#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl Queue {
    /// Queues a request. One queued after the gateway stopped is dropped, which closes it.
    fn push(&self, incoming: Incoming) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !s.closed {
            s.waiting.push_back(incoming);
            self.ready.notify_one();
        }
    }

    fn pop(&self) -> Incoming {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(incoming) = s.waiting.pop_front() {
                return incoming;
            }
            s = self.ready.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = true;
        s.waiting.clear();
    }
}

/// A listener being served: its connections are read on their own threads, and the complete
/// requests come out of [`Self::next`]. Dropping it stops listening and closes the listener.
pub(crate) struct Intake {
    queue: Arc<Queue>,
    stop: Arc<AtomicBool>,
    slots: Arc<Slots>,
    wake_addr: SocketAddr,
    acceptor: Option<thread::JoinHandle<()>>,
}

impl Intake {
    /// Starts serving `listener` with the gateway's limits ([`IntakeLimits::new`]).
    pub(crate) fn start(listener: TcpListener, max_request_bytes: usize) -> io::Result<Self> {
        Self::start_with(listener, IntakeLimits::new(max_request_bytes))
    }

    pub(crate) fn start_with(listener: TcpListener, limits: IntakeLimits) -> io::Result<Self> {
        // The listener may have been made non-blocking by whoever bound it.
        listener.set_nonblocking(false)?;
        let wake_addr = wake_address(listener.local_addr()?);
        let queue = Arc::new(Queue::default());
        let stop = Arc::new(AtomicBool::new(false));
        let slots = Slots::new(&limits);
        let acceptor = {
            let (queue, stop, slots) = (Arc::clone(&queue), Arc::clone(&stop), Arc::clone(&slots));
            thread::Builder::new()
                .name("xcr-http-accept".into())
                .spawn(move || accept_loop(&listener, limits, &queue, &stop, &slots))?
        };
        Ok(Self {
            queue,
            stop,
            slots,
            wake_addr,
            acceptor: Some(acceptor),
        })
    }

    /// The next complete request, waiting for one if need be.
    pub(crate) fn next(&self) -> Incoming {
        self.queue.pop()
    }

    /// Connections open right now.
    #[cfg(test)]
    fn open_connections(&self) -> usize {
        self.slots.open()
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.queue.close();
        // The accept thread is waiting in `accept`: a connection of our own wakes it, and it
        // then sees `stop` and closes the listener.
        let woke = TcpStream::connect_timeout(&self.wake_addr, Duration::from_secs(1)).is_ok();
        if let Some(acceptor) = self.acceptor.take()
            && woke
        {
            let _ = acceptor.join();
        }
        // Let answers already on their way (the one to `POST /api/shutdown`, say) be written.
        self.slots.wait_until_idle(Duration::from_secs(2));
    }
}

/// Where to connect to reach a listener bound to `local`: itself, or loopback if it is bound to
/// every address.
fn wake_address(local: SocketAddr) -> SocketAddr {
    let ip = match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, local.port())
}

fn accept_loop(
    listener: &TcpListener,
    limits: IntakeLimits,
    queue: &Arc<Queue>,
    stop: &AtomicBool,
    slots: &Arc<Slots>,
) {
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok((mut stream, peer)) = accepted else {
            // Out of file descriptors, most likely: wait for some to be freed.
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Some(permit) = slots.acquire(peer.ip()) else {
            // A few bytes into an empty send buffer: this cannot wait.
            let _ = stream.set_nonblocking(true);
            let _ = stream.write(&busy_response());
            continue;
        };
        let queue = Arc::clone(queue);
        // If no thread can be started the connection is dropped, and its slot with it.
        let _ = thread::Builder::new()
            .name("xcr-http-conn".into())
            .spawn(move || {
                let _permit = permit;
                serve_connection(stream, peer, limits, &queue);
            });
    }
}

/// One connection, on its own thread: read the request, queue it, write the answer.
fn serve_connection(mut stream: TcpStream, peer: SocketAddr, limits: IntakeLimits, queue: &Queue) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let request = match read_http_request_within(
        &mut stream,
        limits.max_request_bytes,
        limits.header_within,
        limits.request_within,
    ) {
        HttpReadOutcome::Empty => return,
        HttpReadOutcome::Reject(status, why) => {
            let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
            let bytes = http_response_bytes(status, "application/json", "", body.as_bytes());
            if write_all_within(&mut stream, &bytes, limits.write_within).is_ok() {
                close_politely(stream);
            }
            return;
        }
        HttpReadOutcome::Request(request) => request,
    };
    let (reply, answer) = mpsc::channel();
    queue.push(Incoming {
        request,
        peer,
        conn: Conn { reply: Some(reply) },
    });
    // Waits for the gateway's thread, which may be busy with the requests before this one.
    match answer.recv() {
        Ok(Reply::Response(bytes)) => {
            if write_all_within(&mut stream, &bytes, limits.write_within).is_ok() {
                close_politely(stream);
            }
        }
        Ok(Reply::TakeOver(serve)) => serve(stream),
        // Dropped unanswered.
        Err(_) => {}
    }
}

/// Closes a connection whose answer has been written without resetting it (see [`LINGER`]).
fn close_politely(mut stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let end = Instant::now() + LINGER;
    let mut sink = [0u8; 4_096];
    let mut thrown_away = 0usize;
    while thrown_away < LINGER_MAX_BYTES {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => thrown_away += n,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn limits() -> IntakeLimits {
        IntakeLimits {
            max_request_bytes: 8_192,
            max_connections: 8,
            max_connections_per_remote_ip: 8,
            header_within: MS(400),
            request_within: MS(800),
            write_within: MS(400),
        }
    }

    /// A gateway that answers every request with its request line (or, for `/big`, with 64 MiB),
    /// until it is asked for `/stop`. Returns its address and its thread, which gives back how
    /// long the slowest answer took to hand over.
    fn echo_gateway(limits: IntakeLimits) -> (SocketAddr, thread::JoinHandle<Duration>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let intake = Intake::start_with(listener, limits).unwrap();
        let gateway = thread::spawn(move || {
            let mut slowest = Duration::ZERO;
            loop {
                let Incoming {
                    request, mut conn, ..
                } = intake.next();
                let line = request.lines().next().unwrap_or("").to_owned();
                let t = Instant::now();
                if line.contains(" /big ") {
                    conn.respond("200 OK", "text/plain", "", &vec![b'x'; 64 << 20]);
                } else {
                    conn.respond("200 OK", "text/plain", "", line.as_bytes());
                }
                slowest = slowest.max(t.elapsed());
                if line.contains(" /stop ") {
                    // Every connection is closed and counted out before the gateway returns.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while intake.open_connections() > 0 && Instant::now() < deadline {
                        thread::sleep(MS(10));
                    }
                    assert_eq!(intake.open_connections(), 0);
                    return slowest;
                }
            }
        });
        (addr, gateway)
    }

    fn get(addr: SocketAddr, target: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn slow_clients_do_not_hold_up_anyone_else() {
        let (addr, gateway) = echo_gateway(limits());

        // Three clients that connect and stall: one silent, one mid-head, one mid-body.
        let silent = TcpStream::connect(addr).unwrap();
        let mut mid_head = TcpStream::connect(addr).unwrap();
        mid_head.write_all(b"GET / HTTP/1.1\r\nHost: a").unwrap();
        let mut mid_body = TcpStream::connect(addr).unwrap();
        mid_body
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc")
            .unwrap();
        // And one that asks for a large answer and never reads it.
        let mut no_reader = TcpStream::connect(addr).unwrap();
        no_reader
            .write_all(b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        thread::sleep(MS(50));

        // Everyone else is answered at once, well before any of those deadlines.
        for i in 0..20 {
            let t = Instant::now();
            let answer = get(addr, &format!("/quick-{i}"));
            assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
            assert!(answer.ends_with(&format!("GET /quick-{i} HTTP/1.1")));
            assert!(t.elapsed() < MS(300), "{:?}", t.elapsed());
        }

        // The stalled ones are told so and closed at their deadlines.
        let read_all = |mut s: TcpStream| {
            let mut out = String::new();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.read_to_string(&mut out);
            out
        };
        assert_eq!(read_all(silent), "");
        let answer = read_all(mid_head);
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout"),
            "{answer}"
        );
        let answer = read_all(mid_body);
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout"),
            "{answer}"
        );

        // `/stop` waits for every connection to be gone, the unread one included: its writer
        // gave up at the write deadline. Handing over an answer never made the gateway wait.
        assert!(get(addr, "/stop").starts_with("HTTP/1.1 200 OK"));
        let slowest_hand_over = gateway.join().unwrap();
        assert!(slowest_hand_over < MS(300), "{slowest_hand_over:?}");
        drop(no_reader);
    }

    #[test]
    fn connections_over_the_limit_are_turned_away_at_once() {
        let (addr, gateway) = echo_gateway(IntakeLimits {
            max_connections: 3,
            header_within: Duration::from_secs(3),
            request_within: Duration::from_secs(3),
            ..limits()
        });
        // Three connections that sit there, holding every slot.
        let holders: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
        thread::sleep(MS(100));
        for _ in 0..5 {
            let t = Instant::now();
            let answer = get(addr, "/");
            assert!(
                answer.starts_with("HTTP/1.1 503 Service Unavailable"),
                "{answer}"
            );
            assert!(answer.contains("Retry-After: 2"));
            assert!(t.elapsed() < MS(500), "{:?}", t.elapsed());
        }
        // A slot is free again as soon as one of them leaves.
        drop(holders);
        thread::sleep(MS(100));
        assert!(get(addr, "/after").starts_with("HTTP/1.1 200 OK"));
        assert!(get(addr, "/stop").starts_with("HTTP/1.1 200 OK"));
        gateway.join().unwrap();
    }

    #[test]
    fn one_remote_address_cannot_take_every_slot() {
        let slots = Slots::new(&IntakeLimits {
            max_connections: 6,
            max_connections_per_remote_ip: 2,
            ..limits()
        });
        let remote: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let a = slots.acquire(remote).unwrap();
        let _b = slots.acquire(remote).unwrap();
        // A third from the same address is refused, however the address is written.
        assert!(slots.acquire(remote).is_none());
        assert!(slots.acquire(mapped).is_none());
        // Others still get in, and so does this computer (a proxy speaks for many clients).
        let _c = slots.acquire(other).unwrap();
        let local: Vec<Permit> = (0..3)
            .map(|_| slots.acquire("127.0.0.1".parse().unwrap()).unwrap())
            .collect();
        // Until the listener as a whole is full.
        assert_eq!(slots.open(), 6);
        assert!(slots.acquire("127.0.0.1".parse().unwrap()).is_none());
        assert!(slots.acquire(other).is_none());
        drop(local);
        drop(a);
        assert_eq!(slots.open(), 2);
        assert!(slots.acquire(remote).is_some());
    }

    #[test]
    fn a_malformed_request_is_answered_without_reaching_the_gateway() {
        let (addr, gateway) = echo_gateway(limits());
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 501 Not Implemented"),
            "{answer}"
        );

        // Too large: the answer arrives although the client was still sending.
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n")
            .unwrap();
        let _ = s.write_all(&[b'x'; 50_000]);
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{answer}"
        );

        assert!(get(addr, "/stop").ends_with("GET /stop HTTP/1.1"));
        gateway.join().unwrap();
    }

    #[test]
    fn a_connection_can_be_taken_over_and_stopping_closes_the_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let intake = Intake::start_with(listener, limits()).unwrap();
        let client = thread::spawn(move || get(addr, "/stream"));
        let Incoming { conn, peer, .. } = intake.next();
        assert!(peer.ip().is_loopback());
        conn.take_over(|mut stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstreamed");
        });
        assert!(client.join().unwrap().ends_with("streamed"));

        // A request the gateway drops unanswered is closed, not left hanging.
        let client = thread::spawn(move || get(addr, "/dropped"));
        drop(intake.next());
        assert_eq!(client.join().unwrap(), "");

        drop(intake);
        assert!(TcpStream::connect_timeout(&addr, MS(500)).is_err());
        // The port is free again.
        TcpListener::bind(addr).unwrap();
    }
}
