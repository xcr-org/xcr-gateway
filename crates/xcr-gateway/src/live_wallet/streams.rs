// SPDX-License-Identifier: Apache-2.0

//! The seller's side of metered streams (`crate::agent_stream`) on the live gateway: the
//! challenge, opening a session on a payment channel, taking vouchers, closing and status.

use std::sync::Arc;

use xcr_sdk::EncryptedActivityLog;

use super::LiveWalletGateway;
use crate::agent_stream::{StreamChallenge, StreamHub, StreamOpenRequest, VoucherError, now_unix};
use crate::json_escape;
use crate::webhook::dispatch_signed_webhook;

const NO_STREAMS: (&str, &str) = (
    "404 Not Found",
    r#"{"ok":false,"error":"this gateway sells no streams (start it with --stream), or its wallet is locked"}"#,
);

fn refusal(status: &'static str, why: &str) -> (&'static str, String) {
    (
        status,
        format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why)),
    )
}

impl LiveWalletGateway {
    /// The hub of this gateway's stream sessions: made the first time it is needed, once the
    /// wallet is unlocked (the payee is the wallet's pocket). `None` if no stream is configured
    /// and no earlier run left channels or vouchers to see to.
    pub(super) fn stream_hub(&mut self) -> Option<Arc<StreamHub>> {
        if self.stream_hub.is_none() && self.unlocked_seed.is_some() {
            let store = self.sidecar_path("stream-vouchers");
            if self.stream_resources.is_empty() && !store.is_dir() {
                return None;
            }
            let hub = StreamHub::new(
                self.stream_resources.clone(),
                self.pocket_addr,
                self.network.chain_id(),
                self.node_addr,
                Some(store),
            );
            hub.spawn_housekeeping();
            self.stream_hub = Some(hub);
        }
        self.stream_hub.clone()
    }

    /// Writes what settled stream vouchers paid into the wallet's history, as other income is,
    /// and tells the shop's webhook. Called on every request: the hub settles on its own
    /// threads but has no wallet key, so the entries wait there until the unlocked gateway
    /// collects them. This also starts the hub of a gateway that has just been unlocked, so
    /// vouchers and channels left by an earlier run are settled and closed without waiting for
    /// a buyer.
    pub(super) fn record_stream_income(&mut self) {
        let Some(seed) = self.unlocked_seed.as_ref().map(|s| *s.as_bytes()) else {
            return;
        };
        let Some(hub) = self.stream_hub() else {
            return;
        };
        let history = self.sidecar_path("history");
        hub.drain_income(|paid| {
            let from = format!("channel {}", &paid.channel_id.to_hex()[..12]);
            let memo = format!("stream {}", paid.resource);
            EncryptedActivityLog::append_and_persist(
                &history,
                &seed,
                "received",
                paid.amount,
                from.as_str(),
                memo.as_str(),
            );
            if let Some(url) = self.webhook_url.clone() {
                let (secret, amount) = (self.webhook_secret.clone(), paid.amount);
                std::thread::spawn(move || {
                    let _ = dispatch_signed_webhook(&url, &secret, amount, &from, &memo);
                });
            }
        });
    }

    /// `GET /api/402/stream/challenge?resource=NAME`.
    pub(super) fn stream_challenge(&mut self, resource: &str) -> Option<StreamChallenge> {
        self.stream_hub()?.issue_challenge(resource, now_unix())
    }

    /// `POST /api/402/stream/open` with a [`StreamOpenRequest`] as JSON.
    pub(super) fn handle_stream_open(&mut self, body: &str) -> (&'static str, String) {
        let Some(hub) = self.stream_hub() else {
            return (NO_STREAMS.0, NO_STREAMS.1.to_owned());
        };
        let Some(req) = StreamOpenRequest::from_json(body) else {
            return refusal("400 Bad Request", "malformed stream open request");
        };
        match hub.open_session(&req, now_unix()) {
            Ok(id) => ("200 OK", hub.session_opened_json(&id)),
            Err(why) if why.contains("try again later") => refusal("503 Service Unavailable", &why),
            Err(why) => refusal("402 Payment Required", &why),
        }
    }

    /// `POST /api/402/stream/voucher?session=ID` with an `xcrchan1_…` voucher as the body.
    pub(super) fn handle_stream_voucher(
        &mut self,
        session: &str,
        body: &str,
    ) -> (&'static str, String) {
        let Some(hub) = self.stream_hub() else {
            return (NO_STREAMS.0, NO_STREAMS.1.to_owned());
        };
        match hub.accept_voucher(session, body.trim(), now_unix()) {
            Ok(paid) => ("200 OK", format!(r#"{{"ok":true,"paid_bits":{paid}}}"#)),
            Err(VoucherError::UnknownSession) => {
                refusal("404 Not Found", VoucherError::UnknownSession.as_str())
            }
            Err(VoucherError::Malformed) => {
                refusal("400 Bad Request", VoucherError::Malformed.as_str())
            }
            Err(VoucherError::Storage) => {
                refusal("503 Service Unavailable", VoucherError::Storage.as_str())
            }
            Err(e) => refusal("402 Payment Required", e.as_str()),
        }
    }

    /// `POST /api/402/stream/close?session=ID`.
    pub(super) fn handle_stream_close(&mut self, session: &str) -> (&'static str, String) {
        match self.stream_hub() {
            Some(hub) => ("200 OK", hub.request_close(session)),
            None => (NO_STREAMS.0, NO_STREAMS.1.to_owned()),
        }
    }

    /// `GET /api/402/stream/status?session=ID`.
    pub(super) fn handle_stream_status(&mut self, session: &str) -> (&'static str, String) {
        match self.stream_hub() {
            Some(hub) => ("200 OK", hub.status_json(session)),
            None => (NO_STREAMS.0, NO_STREAMS.1.to_owned()),
        }
    }
}
