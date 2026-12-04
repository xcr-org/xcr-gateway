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

//! **Relay desk**: passes signed payments on to the network for wallets that can't reach it
//! themselves (`docs/OFFLINE.md`).
//!
//! - `POST /api/relay` takes a relayed payment (`xcrrelay1_…`), a payment made offline
//!   (`xcroffline1_…`), or numbered parts of either (`xcrpart1_…`, one or more per request, in
//!   any order: for example one text message each). The body is the text itself, or a form
//!   with a `Body` field, which is what SMS gateways post. Each complete code is checked (only
//!   correctly signed payments are passed on) and sent to the node.
//! - When the node can't be reached the code is queued, on disk, and sent again every 30
//!   seconds: store and forward.
//! - `GET /api/relay-status?id=<64 hex>` says whether a payment has settled.
//!
//! The desk holds no keys and can't change anything it forwards: the payment is signed in full,
//! and a changed byte makes the network refuse it. Anyone may post to it, so it is exempt from
//! the gateway's cross-site checks; it spends nothing of the gateway's own.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::offline::{RelayOutcome, is_settled, read_relay_code, submit_relay};
use xcr_sdk::text_parts::{PartCollector, PartProgress, parse_part};
use xcr_types::Hash32;

use crate::server::{Incoming, Intake};
use crate::{json_escape, percent_decode, query_param};

/// Codes being joined from parts at once; the oldest is dropped beyond this.
const MAX_PARTIAL_CODES: usize = 512;
/// Parts of a code that haven't all arrived within this are dropped.
const PARTIAL_CODE_TTL_SECS: u64 = 86_400;
/// Most codes waiting for the node.
const MAX_QUEUED: usize = 4_096;
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_EVERY: Duration = Duration::from_secs(30);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What happened to one code posted to the desk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeskResult {
    Accepted { tx_id: Hash32, message: String },
    Refused { tx_id: Hash32, message: String },
    Queued { tx_id: Hash32 },
    WaitingForParts { have: usize, of: usize },
    Invalid(String),
}

impl DeskResult {
    fn to_json(&self) -> String {
        match self {
            Self::Accepted { tx_id, message } => format!(
                r#"{{"status":"accepted","tx_id":"{}","message":"{}"}}"#,
                tx_id.to_hex(),
                json_escape(message)
            ),
            Self::Refused { tx_id, message } => format!(
                r#"{{"status":"refused","tx_id":"{}","message":"{}"}}"#,
                tx_id.to_hex(),
                json_escape(message)
            ),
            Self::Queued { tx_id } => format!(
                r#"{{"status":"queued","tx_id":"{}","message":"the network can't be reached; it will be sent as soon as it can"}}"#,
                tx_id.to_hex()
            ),
            Self::WaitingForParts { have, of } => {
                format!(r#"{{"status":"waiting_for_parts","have":{have},"of":{of}}}"#)
            }
            Self::Invalid(m) => format!(r#"{{"status":"invalid","message":"{}"}}"#, json_escape(m)),
        }
    }
}

/// The desk's state: codes being joined and codes waiting for the node.
pub struct RelayDesk {
    node: SocketAddr,
    partial: BTreeMap<String, (PartCollector, u64)>,
    queue: Vec<String>,
    queue_path: Option<PathBuf>,
}

impl RelayDesk {
    /// A desk forwarding to `node`. With `queue_path`, codes waiting for the node survive a
    /// restart.
    pub fn new(node: SocketAddr, queue_path: Option<PathBuf>) -> Self {
        let queue = queue_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| {
                s.lines()
                    .map(str::to_owned)
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            node,
            partial: BTreeMap::new(),
            queue,
            queue_path,
        }
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    fn save_queue(&self) {
        if let Some(p) = &self.queue_path {
            let tmp = p.with_extension("tmp");
            if fs::write(&tmp, self.queue.join("\n")).is_ok() {
                let _ = fs::rename(&tmp, p);
            }
        }
    }

    /// Handles one posted body: every code and part in it.
    pub fn post(&mut self, body: &str) -> Vec<DeskResult> {
        let text = form_body_text(body);
        let now = now_unix();
        self.partial
            .retain(|_, (_, t)| now.saturating_sub(*t) < PARTIAL_CODE_TTL_SECS);
        let mut out = Vec::new();
        for piece in text.split_whitespace() {
            if let Some(part) = parse_part(piece) {
                if !self.partial.contains_key(&part.id) && self.partial.len() >= MAX_PARTIAL_CODES {
                    let oldest = self
                        .partial
                        .iter()
                        .min_by_key(|(_, (_, t))| *t)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.partial.remove(&k);
                    }
                }
                let entry = self
                    .partial
                    .entry(part.id.clone())
                    .or_insert_with(|| (PartCollector::new(), now));
                entry.1 = now;
                match entry.0.add(piece) {
                    PartProgress::Complete(code) => {
                        self.partial.remove(&part.id);
                        out.push(self.forward(&code));
                    }
                    PartProgress::Partial { have, count } => {
                        out.push(DeskResult::WaitingForParts { have, of: count })
                    }
                    PartProgress::Whole(code) => out.push(self.forward(&code)),
                }
            } else {
                out.push(self.forward(piece));
            }
        }
        if out.is_empty() {
            out.push(DeskResult::Invalid("nothing to pass on".into()));
        }
        // Only the latest progress of each code matters to the sender.
        let mut compact: Vec<DeskResult> = Vec::new();
        for r in out {
            if matches!(r, DeskResult::WaitingForParts { .. })
                && matches!(compact.last(), Some(DeskResult::WaitingForParts { .. }))
            {
                compact.pop();
            }
            compact.push(r);
        }
        compact
    }

    fn forward(&mut self, code: &str) -> DeskResult {
        let r = match read_relay_code(code) {
            Ok(r) => r,
            Err(e) => return DeskResult::Invalid(e),
        };
        match submit_relay(self.node, &r, SUBMIT_TIMEOUT) {
            RelayOutcome::Accepted { tx_id, message } => DeskResult::Accepted { tx_id, message },
            RelayOutcome::Refused { tx_id, message } => DeskResult::Refused { tx_id, message },
            RelayOutcome::Unreachable { tx_id } => {
                let code = code.trim().to_owned();
                if !self.queue.contains(&code) && self.queue.len() < MAX_QUEUED {
                    self.queue.push(code);
                    self.save_queue();
                }
                DeskResult::Queued { tx_id }
            }
        }
    }

    /// Sends queued codes again. Stops at the first that still can't reach the node.
    pub fn retry_queue(&mut self) -> usize {
        let mut sent = 0;
        while let Some(code) = self.queue.first().cloned() {
            let Ok(r) = read_relay_code(&code) else {
                self.queue.remove(0);
                continue;
            };
            match submit_relay(self.node, &r, SUBMIT_TIMEOUT) {
                RelayOutcome::Unreachable { .. } => break,
                _ => {
                    self.queue.remove(0);
                    sent += 1;
                }
            }
        }
        if sent > 0 {
            self.save_queue();
        }
        sent
    }

    /// `{"id":…,"settled":true|false,"queued":…}`; `settled` is `null` when the node can't be
    /// reached.
    pub fn status_json(&self, id_hex: &str) -> String {
        let Some(id) = xcr_sdk::hex_decode_array::<32>(id_hex.trim()).map(Hash32::from_bytes)
        else {
            return r#"{"error":"id must be 64 hex characters"}"#.to_owned();
        };
        let queued = self
            .queue
            .iter()
            .any(|c| read_relay_code(c).is_ok_and(|r| r.tx_id == id));
        let settled = match is_settled(self.node, &id) {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        format!(
            r#"{{"id":"{}","settled":{settled},"queued":{queued}}}"#,
            id.to_hex()
        )
    }
}

/// The text of a posted body: a form's `Body` field (as SMS gateways post), or the raw body.
pub fn form_body_text(body: &str) -> String {
    let b = body.trim();
    let field = b.split('&').find_map(|kv| {
        kv.strip_prefix("Body=")
            .or_else(|| kv.strip_prefix("body="))
    });
    match field {
        Some(v) => percent_decode(&v.replace('+', " ")),
        None => b.to_owned(),
    }
}

/// Answers the relay routes; `None` for any other path.
pub fn handle(
    desk: &Mutex<RelayDesk>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<(&'static str, String)> {
    let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
    match (method, path) {
        ("POST", "/api/relay") => {
            let results = d.post(body);
            let refused_all = results.iter().all(|r| matches!(r, DeskResult::Invalid(_)));
            let json = format!(
                r#"{{"results":[{}]}}"#,
                results
                    .iter()
                    .map(DeskResult::to_json)
                    .collect::<Vec<_>>()
                    .join(",")
            );
            Some((
                if refused_all {
                    "400 Bad Request"
                } else {
                    "200 OK"
                },
                json,
            ))
        }
        ("GET", "/api/relay-status") => {
            let id = query_param(query, "id")
                .map(percent_decode)
                .unwrap_or_default();
            Some(("200 OK", d.status_json(&id)))
        }
        _ => None,
    }
}

/// Starts the thread that sends queued codes again every 30 seconds.
pub fn spawn_retry_thread(desk: Arc<Mutex<RelayDesk>>) {
    let _ = thread::Builder::new()
        .name("xcr-relay-retry".into())
        .spawn(move || {
            loop {
                thread::sleep(RETRY_EVERY);
                let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
                if d.queued() > 0 {
                    d.retry_queue();
                }
            }
        });
}

/// Runs a relay-only gateway: just the relay routes, forwarding to `node`, with its queue in
/// `data_dir`. Needs no wallet.
pub fn serve_relay(
    listener: TcpListener,
    node: SocketAddr,
    data_dir: &std::path::Path,
) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let desk = Arc::new(Mutex::new(RelayDesk::new(
        node,
        Some(data_dir.join("relay-queue.txt")),
    )));
    spawn_retry_thread(Arc::clone(&desk));
    let intake = Intake::start(listener, 64 * 1024)?;
    loop {
        let Incoming {
            request: req_text,
            mut conn,
            ..
        } = intake.next();
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let (status, json) = handle(&desk, method, path, query, body).unwrap_or((
            "404 Not Found",
            r#"{"error":"this gateway only relays payments: POST /api/relay, GET /api/relay-status?id="}"#.to_owned(),
        ));
        conn.respond(status, "application/json", "", json.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_bodies_from_sms_gateways_are_read() {
        assert_eq!(
            form_body_text("From=%2B4412&Body=xcrpart1_ab+cd&To=1"),
            "xcrpart1_ab cd"
        );
        assert_eq!(form_body_text("  xcrrelay1_abc \n"), "xcrrelay1_abc");
    }

    #[test]
    fn junk_is_refused_and_parts_wait_for_the_rest() {
        let mut d = RelayDesk::new("127.0.0.1:9".parse().unwrap(), None);
        assert!(matches!(d.post("hello")[0], DeskResult::Invalid(_)));
        let parts = xcr_sdk::text_parts::split_into_parts(&"A".repeat(1_000), 300).unwrap();
        assert_eq!(
            d.post(&parts[1]),
            vec![DeskResult::WaitingForParts { have: 1, of: 4 }]
        );
        // Complete, but not a payment: refused, not queued.
        let res = d.post(&format!("{} {} {}", parts[0], parts[2], parts[3]));
        assert!(
            matches!(res.last(), Some(DeskResult::Invalid(_))),
            "{res:?}"
        );
        assert_eq!(d.queued(), 0);
    }
}
