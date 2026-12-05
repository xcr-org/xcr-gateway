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

//! **Webhook outbox**: every `payment.settled` event the shop must hear about, kept until the
//! shop's server answers `2xx`.
//!
//! An event gets its id and its body once, when it is queued ([`WebhookOutbox::enqueue`]).
//! Every delivery sends that same body, so the same event id, signed again at the time it is
//! sent (`super::send_signed_webhook`). A failed delivery is tried again after 30 seconds,
//! 2 minutes, 8 minutes, 32 minutes, about 2 hours and then every 6 hours, for up to
//! [`DELIVERY_WINDOW_SECS`] (3 days). While the shop's server cannot be reached at all, the
//! whole queue waits on the same schedule instead of trying every event.
//!
//! The queue is kept beside the wallet, sealed (ChaCha20-Poly1305) with a key derived from the
//! webhook secret, so a restart loses nothing and the file shows nothing of the shop's sales.
//! It is written through a temporary file that is flushed to disk before it replaces the old one.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::Duration;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::os_random_fill;

use super::{
    DeliveryError, PaymentEvent, new_event_id, now_unix, payment_event_json, send_signed_webhook,
};
use crate::hmac::hmac_sha256;

/// How long the gateway keeps trying to deliver one event: 3 days.
pub const DELIVERY_WINDOW_SECS: u64 = 3 * 86_400;

/// The wait after the first failed delivery: 30 seconds. Each later wait is four times longer,
/// up to [`MAX_RETRY_SECS`].
pub const FIRST_RETRY_SECS: u64 = 30;

/// The longest wait between two deliveries of one event: 6 hours.
pub const MAX_RETRY_SECS: u64 = 6 * 3_600;

/// The most events kept waiting. When the queue is full the oldest is dropped (and logged).
pub const MAX_PENDING: usize = 10_000;

/// The first bytes of a sealed outbox file.
const FILE_MAGIC: [u8; 8] = *b"XCRWHQ01";

/// How long to wait after `failures` failed deliveries in a row (`failures` >= 1).
pub fn retry_delay(failures: u32) -> u64 {
    FIRST_RETRY_SECS
        .saturating_mul(4u64.saturating_pow(failures.saturating_sub(1)))
        .min(MAX_RETRY_SECS)
}

/// One event waiting to be delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    id: String,
    /// The JSON body, the same for every delivery. It is one line: `json_escape` escapes every
    /// control character.
    body: String,
    /// When the event was queued (unix seconds).
    created: u64,
    /// Failed deliveries so far.
    failures: u32,
    /// The earliest time of the next delivery.
    next_at: u64,
}

#[derive(Debug, Default)]
struct State {
    /// Oldest first.
    pending: VecDeque<Pending>,
    /// Deliveries in a row that could not reach the shop's server at all.
    unreachable: u32,
    /// No delivery is tried before this time while the server cannot be reached.
    paused_until: u64,
    /// Something was queued since the worker last looked.
    kicked: bool,
}

#[derive(Debug)]
struct Inner {
    url: String,
    secret: String,
    path: Option<PathBuf>,
    state: Mutex<State>,
    wake: Condvar,
}

/// The gateway's queue of webhook deliveries (see the module documentation). Cloning it shares
/// the same queue.
#[derive(Clone, Debug)]
pub struct WebhookOutbox {
    inner: Arc<Inner>,
}

impl WebhookOutbox {
    /// Opens the queue for `url`, signed with `secret`, kept at `path` (or only in memory), with
    /// no worker: [`Self::deliver_due`] sends what is due. A queue file that cannot be opened
    /// with this secret (the secret changed, or the file is damaged) is moved aside, with a
    /// message, and the queue starts empty.
    pub fn open(url: &str, secret: &str, path: Option<PathBuf>) -> Self {
        let pending = path
            .as_deref()
            .map(|p| load_or_set_aside(p, secret))
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                url: url.trim().to_owned(),
                secret: secret.to_owned(),
                path,
                state: Mutex::new(State {
                    pending,
                    kicked: true,
                    ..State::default()
                }),
                wake: Condvar::new(),
            }),
        }
    }

    /// [`Self::open`], with a worker thread that delivers each event when it is due, for as
    /// long as the queue is in use.
    pub fn start(url: &str, secret: &str, path: Option<PathBuf>) -> io::Result<Self> {
        let outbox = Self::open(url, secret, path);
        let weak = Arc::downgrade(&outbox.inner);
        thread::Builder::new()
            .name("xcr-webhook-outbox".into())
            .spawn(move || worker(weak))?;
        Ok(outbox)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues a `payment.settled` webhook for `event` and returns its event id. The id and the
    /// body are fixed here, so every delivery of the event says the same.
    pub fn enqueue(&self, event: &PaymentEvent) -> String {
        let now = now_unix();
        let id = new_event_id();
        let body = payment_event_json(event, now, &id);
        let mut st = self.lock();
        st.pending.push_back(Pending {
            id: id.clone(),
            body,
            created: now,
            failures: 0,
            next_at: now,
        });
        while st.pending.len() > MAX_PENDING {
            if let Some(old) = st.pending.pop_front() {
                eprintln!(
                    "webhook {}: dropped undelivered, the queue holds at most {MAX_PENDING} events",
                    old.id
                );
            }
        }
        self.save(&st);
        st.kicked = true;
        drop(st);
        self.inner.wake.notify_all();
        id
    }

    /// The ids of the events still waiting, oldest first.
    pub fn pending_ids(&self) -> Vec<String> {
        self.lock().pending.iter().map(|p| p.id.clone()).collect()
    }

    /// When the next delivery is due, if anything is waiting.
    pub fn next_due(&self) -> Option<u64> {
        let st = self.lock();
        let next = st.pending.iter().map(|p| p.next_at).min()?;
        Some(next.max(st.paused_until))
    }

    /// Sends every event that is due at `now`, oldest first, and drops the ones older than
    /// [`DELIVERY_WINDOW_SECS`] (with a message). Returns how many were delivered.
    pub fn deliver_due(&self, now: u64) -> usize {
        let mut delivered = 0;
        let mut changed = self.drop_expired(now);
        loop {
            let (id, body) = {
                let st = self.lock();
                if st.paused_until > now {
                    break;
                }
                match st.pending.iter().find(|p| p.next_at <= now) {
                    Some(p) => (p.id.clone(), p.body.clone()),
                    None => break,
                }
            };
            let outcome = send_signed_webhook(&self.inner.url, &self.inner.secret, &body);
            let mut st = self.lock();
            changed = true;
            match outcome {
                Ok(_) => {
                    st.pending.retain(|p| p.id != id);
                    st.unreachable = 0;
                    st.paused_until = 0;
                    delivered += 1;
                }
                Err(e) => {
                    if let Some(p) = st.pending.iter_mut().find(|p| p.id == id) {
                        p.failures = p.failures.saturating_add(1);
                        p.next_at = now.saturating_add(retry_delay(p.failures));
                        eprintln!(
                            "webhook {id}: delivery {} failed ({e}); trying again in {} s",
                            p.failures,
                            p.next_at - now
                        );
                    }
                    if let DeliveryError::Transport(_) = e {
                        // The server is down: the rest of the queue waits too.
                        st.unreachable = st.unreachable.saturating_add(1);
                        st.paused_until = now.saturating_add(retry_delay(st.unreachable));
                        break;
                    }
                }
            }
        }
        if changed {
            let st = self.lock();
            self.save(&st);
        }
        delivered
    }

    /// Drops events older than the delivery window. Returns whether any was dropped.
    fn drop_expired(&self, now: u64) -> bool {
        let mut st = self.lock();
        let before = st.pending.len();
        st.pending.retain(|p| {
            let keep = now < p.created.saturating_add(DELIVERY_WINDOW_SECS);
            if !keep {
                eprintln!(
                    "webhook {}: not delivered after {} attempts in 3 days; giving up (the payment is still in the wallet's history and /api/checkout-status)",
                    p.id, p.failures
                );
            }
            keep
        });
        st.pending.len() != before
    }

    /// Writes the queue to its file, if it has one. A failure is logged: the events are still
    /// in memory and are written again with the next change.
    fn save(&self, st: &State) {
        let Some(path) = self.inner.path.as_deref() else {
            return;
        };
        let text: String = st
            .pending
            .iter()
            .map(|p| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    p.id, p.created, p.failures, p.next_at, p.body
                )
            })
            .collect();
        if let Err(e) = write_durably(path, &seal(&self.inner.secret, text.into_bytes())) {
            eprintln!("webhook queue {}: could not be saved: {e}", path.display());
        }
    }
}

/// Delivers what is due until the queue is no longer in use. It sleeps until the next event is
/// due, or something is queued, or a minute has passed.
fn worker(weak: Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let outbox = WebhookOutbox { inner };
        outbox.deliver_due(now_unix());
        let wait = outbox
            .next_due()
            .map_or(60, |t| t.saturating_sub(now_unix()))
            .clamp(1, 60);
        let st = outbox.lock();
        let mut st = if st.kicked {
            st
        } else {
            outbox
                .inner
                .wake
                .wait_timeout(st, Duration::from_secs(wait))
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0)
        };
        st.kicked = false;
    }
}

/// The key that seals the queue file: HMAC-SHA256 of a fixed label under the webhook secret.
fn queue_key(secret: &str) -> [u8; 32] {
    hmac_sha256(secret.as_bytes(), b"xcr-webhook-outbox.v1")
}

fn seal(secret: &str, mut data: Vec<u8>) -> Vec<u8> {
    let key = queue_key(secret);
    let mut nonce = [0u8; 12];
    os_random_fill(&mut nonce);
    let tag = seal_in_place(&key, &nonce, &FILE_MAGIC, &mut data);
    let mut out = Vec::with_capacity(8 + 12 + data.len() + 16);
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&data);
    out.extend_from_slice(&tag);
    out
}

fn open_sealed(secret: &str, raw: &[u8]) -> Option<VecDeque<Pending>> {
    if raw.len() < 8 + 12 + 16 || raw[..8] != FILE_MAGIC {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
    let mut data = raw[20..raw.len() - 16].to_vec();
    if !open_in_place(&queue_key(secret), &nonce, &FILE_MAGIC, &mut data, &tag) {
        return None;
    }
    let text = String::from_utf8(data).ok()?;
    text.lines()
        .map(|line| {
            let mut f = line.splitn(5, '\t');
            Some(Pending {
                id: f.next()?.to_owned(),
                created: f.next()?.parse().ok()?,
                failures: f.next()?.parse().ok()?,
                next_at: f.next()?.parse().ok()?,
                body: f.next()?.to_owned(),
            })
        })
        .collect()
}

/// Reads the queue at `path`. A missing file is an empty queue; one that cannot be opened with
/// `secret` is renamed `<path>.unreadable-<unix time>`, so nothing is overwritten unseen.
fn load_or_set_aside(path: &Path, secret: &str) -> VecDeque<Pending> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return VecDeque::new(),
        Err(e) => {
            eprintln!("webhook queue {}: could not be read: {e}", path.display());
            return VecDeque::new();
        }
    };
    if let Some(pending) = open_sealed(secret, &raw) {
        return pending;
    }
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unreadable-{}", now_unix()));
    let aside = PathBuf::from(aside);
    eprintln!(
        "webhook queue {}: cannot be opened with this webhook secret (was it changed?); moved to {} and starting empty",
        path.display(),
        aside.display()
    );
    let _ = fs::rename(path, &aside);
    VecDeque::new()
}

/// Writes `bytes` to `path` whole or not at all: to a temporary file (readable by its owner
/// only), flushed to disk, then renamed over `path`.
pub(crate) fn write_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = dir {
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use xcr_types::Amount;

    fn event() -> PaymentEvent {
        PaymentEvent {
            invoice: Some(String::from("ORDER-7")),
            expected_bits: Some(1_000_000),
            received_bits: 1_000_000,
            amount: Amount::from_chips(100).unwrap(),
            from: String::from("address:payer"),
            memo: String::from("ORDER-7: tea\twith\nnewlines"),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-webhook-outbox-{name}-{}-{}",
            std::process::id(),
            new_event_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A receiver on this computer that answers each request with the next status in `codes`
    /// and hands back what it was sent.
    fn receiver(codes: Vec<u16>) -> (String, thread::JoinHandle<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hooks/xcr", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut got = Vec::new();
            for code in codes {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = sock.write_all(
                    format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                );
                let (head, body) = raw.split_once("\r\n\r\n").unwrap();
                let sig = head
                    .lines()
                    .find_map(|l| l.strip_prefix("X-XCR-Signature: "))
                    .unwrap()
                    .to_owned();
                got.push((sig, body.to_owned()));
            }
            got
        });
        (url, handle)
    }

    #[test]
    fn retries_follow_the_schedule() {
        assert_eq!(retry_delay(1), 30);
        assert_eq!(retry_delay(2), 120);
        assert_eq!(retry_delay(3), 480);
        assert_eq!(retry_delay(4), 1_920);
        assert_eq!(retry_delay(5), 7_680);
        assert_eq!(retry_delay(6), MAX_RETRY_SECS);
        assert_eq!(retry_delay(u32::MAX), MAX_RETRY_SECS);
    }

    /// A delivery the shop's server refuses is sent again later with the same body, so the same
    /// event id, and a fresh signature; once it answers 2xx the event leaves the queue.
    #[test]
    fn a_refused_delivery_is_retried_with_the_same_event_id() {
        let secret = "whsec_outbox_test_secret";
        let (url, rx) = receiver(vec![500, 200]);
        let outbox = WebhookOutbox::open(&url, secret, None);
        let id = outbox.enqueue(&event());
        let now = now_unix();

        assert_eq!(outbox.deliver_due(now), 0);
        assert_eq!(outbox.pending_ids(), vec![id.clone()]);
        // Not due again until the first retry delay has passed.
        assert_eq!(outbox.next_due(), Some(now + FIRST_RETRY_SECS));
        assert_eq!(outbox.deliver_due(now + FIRST_RETRY_SECS - 1), 0);
        assert_eq!(outbox.deliver_due(now + FIRST_RETRY_SECS), 1);
        assert!(outbox.pending_ids().is_empty());

        let got = rx.join().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, got[1].1, "every delivery sends the same body");
        for (sig, body) in &got {
            let v = super::super::verify_webhook(secret, body, sig, now_unix(), 300).unwrap();
            assert_eq!(v.event_id, id);
        }
        // The memo's tab and newline are escaped, so the body stays one line on disk.
        assert!(!got[0].1.contains('\n') && !got[0].1.contains('\t'));
    }

    /// While the server cannot be reached the whole queue waits, and the queue survives a
    /// restart: the same events, with the same ids, are delivered afterwards.
    #[test]
    fn an_unreachable_server_pauses_the_queue_and_a_restart_keeps_it() {
        let secret = "whsec_outbox_test_secret";
        let dir = temp_dir("restart");
        let path = dir.join("shop.webhooks");
        // A port nobody listens on.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let down = format!("http://{}/hook", closed.local_addr().unwrap());
        drop(closed);

        let outbox = WebhookOutbox::open(&down, secret, Some(path.clone()));
        let a = outbox.enqueue(&event());
        let b = outbox.enqueue(&event());
        assert_ne!(a, b);
        let now = now_unix();
        assert_eq!(outbox.deliver_due(now), 0);
        // Only the first was tried; the second waits with the queue.
        assert_eq!(outbox.next_due(), Some(now + FIRST_RETRY_SECS));
        drop(outbox);

        // The file is sealed: it shows nothing of the sale.
        let raw = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("ORDER-7"));

        let (url, rx) = receiver(vec![200, 200]);
        let reopened = WebhookOutbox::open(&url, secret, Some(path.clone()));
        assert_eq!(reopened.pending_ids(), vec![a.clone(), b.clone()]);
        assert_eq!(reopened.deliver_due(now + FIRST_RETRY_SECS), 2);
        let ids: Vec<String> = rx
            .join()
            .unwrap()
            .iter()
            .map(|(_, body)| super::super::webhook_event_id(body).unwrap().to_owned())
            .collect();
        assert_eq!(ids, vec![a, b]);
        assert!(
            WebhookOutbox::open(&url, secret, Some(path.clone()))
                .pending_ids()
                .is_empty()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_queue_sealed_with_another_secret_is_set_aside_not_overwritten() {
        let dir = temp_dir("aside");
        let path = dir.join("shop.webhooks");
        let old = WebhookOutbox::open(
            "http://127.0.0.1:1/x",
            "whsec_old_secret_value",
            Some(path.clone()),
        );
        old.enqueue(&event());
        drop(old);
        let new = WebhookOutbox::open(
            "http://127.0.0.1:1/x",
            "whsec_new_secret_value",
            Some(path.clone()),
        );
        assert!(new.pending_ids().is_empty());
        assert!(!path.exists());
        let aside = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".unreadable-"));
        assert!(aside);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn events_are_given_up_after_the_delivery_window() {
        let outbox = WebhookOutbox::open("http://127.0.0.1:1/x", "whsec_outbox_test_secret", None);
        outbox.enqueue(&event());
        let now = now_unix();
        assert_eq!(outbox.deliver_due(now + DELIVERY_WINDOW_SECS + 1), 0);
        assert!(outbox.pending_ids().is_empty());
    }

    #[test]
    fn the_worker_delivers_what_is_queued() {
        let secret = "whsec_outbox_test_secret";
        let (url, rx) = receiver(vec![204]);
        let outbox = WebhookOutbox::start(&url, secret, None).unwrap();
        let id = outbox.enqueue(&event());
        let got = rx.join().unwrap();
        assert_eq!(super::super::webhook_event_id(&got[0].1), Some(id.as_str()));
        for _ in 0..100 {
            if outbox.pending_ids().is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("the delivered event stayed in the queue");
    }
}
