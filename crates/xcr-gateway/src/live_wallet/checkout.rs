// SPDX-License-Identifier: Apache-2.0

//! Merchant checkout: whether an order has been paid, and covering a customer's network fee.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::EncryptedActivityLog;
use xcr_types::Amount;

use super::LiveWalletGateway;
use crate::json_escape;
use crate::webhook::dispatch_signed_webhook;

/// Smallest payment the shop covers the network fee for (0.01 XCR).
pub(super) const COVER_FEE_MIN_PAYMENT_BITS: u64 = 10_000;

impl LiveWalletGateway {
    pub(super) fn checkout_status_json(&mut self, inv: &str, min_bits: u64) -> String {
        if inv.len() < 4 || inv.len() > 128 {
            return r#"{"paid":false}"#.to_owned();
        }
        let _ = self.sweep_gateway_stealth_outputs(false);
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"paid":false}"#.to_owned();
        };
        let required_bits = self
            .issued_invoices
            .get(inv)
            .copied()
            .unwrap_or(0)
            .max(min_bits)
            .max(1);
        let log = EncryptedActivityLog::load(&self.sidecar_path("history"), seed.as_bytes());
        let settled_bits = paid_towards_reference(&log, inv);
        if settled_bits >= required_bits {
            return format!(
                r#"{{"paid":true,"amount":"{}","invoice":"{}"}}"#,
                Amount::from_bits(settled_bits).format_symbolic(),
                json_escape(inv)
            );
        }
        r#"{"paid":false}"#.to_owned()
    }

    /// Covers the network fee of a customer's payment to this shop (`POST /api/cover-fee` with
    /// an `xcrfeecover1_…` body) and submits it. Only payments to this gateway's own address of
    /// at least [`COVER_FEE_MIN_PAYMENT_BITS`] are covered, so a covered fee never costs the shop
    /// more than the payment brings in.
    pub(super) fn handle_cover_fee(&mut self, code: &str) -> String {
        let fail = |e: &str| format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e));
        let Some(ref seed) = self.unlocked_seed else {
            return fail("The shop's wallet is locked. Ask the shop to unlock it.");
        };
        let seed = *seed.as_bytes();
        let Some(req) = xcr_sdk::checkout::FeeCoverRequest::from_code(code) else {
            return fail("That isn't a covered-fee request.");
        };
        if req.recipient != self.pocket_addr {
            return fail("This shop only covers fees for payments to itself.");
        }
        if req.amount.bits() < COVER_FEE_MIN_PAYMENT_BITS {
            return fail("This shop covers fees for payments of 0.01 XCR or more.");
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match xcr_cli::payments::cover_fee_with_seed(&seed, &req, now, self.node_addr) {
            Ok(msg) => {
                let memo = if req.invoice.is_empty() {
                    String::from("fee covered")
                } else {
                    format!("{} (fee covered)", req.invoice)
                };
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    &seed,
                    "received",
                    req.amount,
                    req.payer().short_hex(),
                    memo.as_str(),
                );
                if let Some(ref wh_url) = self.webhook_url {
                    let (u, sec, amt) = (wh_url.clone(), self.webhook_secret.clone(), req.amount);
                    let from = req.payer().short_hex();
                    std::thread::spawn(move || {
                        let _ = dispatch_signed_webhook(&u, &sec, amt, &from, &memo);
                    });
                }
                format!(
                    r#"{{"accepted":true,"message":"{}","amount":"{}","tx":"{}"}}"#,
                    json_escape(&msg),
                    req.amount.format_symbolic(),
                    req.spend_id()
                )
            }
            Err(e) => fail(&e),
        }
    }
}

/// History kind of the network's claim fee on a payment received through a one-time address.
pub(super) const CLAIM_FEE_KIND: &str = "claim fee";

/// What payers have paid towards `reference`, in bits: every amount this wallet received for it
/// plus the claim fee the network took out of each on the way in. This is the figure to compare
/// with a price, exactly; a payment short by one bit is short.
pub(super) fn paid_towards_reference(log: &EncryptedActivityLog, reference: &str) -> u64 {
    log.entries()
        .iter()
        .filter(|e| {
            (e.kind == "received" || e.kind == CLAIM_FEE_KIND)
                && memo_names_reference(&e.memo, reference)
        })
        .map(|e| e.amount.bits())
        .fold(0u64, u64::saturating_add)
}

/// True if a received payment's memo is for order `reference`, exactly: `ORDER-1` never matches
/// a payment for `ORDER-10`. Wallets write the reference alone, as `<reference>: <memo>` when the
/// payment request also had a memo (`xcr_sdk::resolve_stealth_target`), and this gateway records
/// covered-fee payments as `<reference> (fee covered)`.
pub(super) fn memo_names_reference(memo: &str, reference: &str) -> bool {
    !reference.is_empty()
        && memo.strip_prefix(reference).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(": ") || rest == " (fee covered)"
        })
}

#[cfg(test)]
mod tests {
    use super::{CLAIM_FEE_KIND, memo_names_reference, paid_towards_reference};
    use xcr_sdk::EncryptedActivityLog;
    use xcr_types::Amount;

    #[test]
    fn a_payment_counts_for_what_the_payer_paid_and_not_a_bit_more() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-paid-towards-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.history");
        let seed = [7u8; 32];
        let add = |kind: &str, bits: u64, memo: &str| {
            EncryptedActivityLog::append_and_persist(
                &path,
                &seed,
                kind,
                Amount::from_bits(bits),
                "peer".to_owned(),
                memo,
            );
        };
        // 10,000 paid for ORDER-1: 9,990 arrived and the network kept a 10-bit claim fee.
        add("received", 9_990, "ORDER-1");
        add(CLAIM_FEE_KIND, 10, "ORDER-1");
        // One bit paid for ORDER-2, all of it eaten by nothing: it is still one bit.
        add("received", 1, "ORDER-2");
        // Money sent out, and another order's fee, never count.
        add("sent", 5_000, "ORDER-1");
        add(CLAIM_FEE_KIND, 10, "ORDER-10");
        let log = EncryptedActivityLog::load(&path, &seed);
        assert_eq!(paid_towards_reference(&log, "ORDER-1"), 10_000);
        assert_eq!(paid_towards_reference(&log, "ORDER-2"), 1);
        assert_eq!(paid_towards_reference(&log, "ORDER-10"), 10);
        assert_eq!(paid_towards_reference(&log, ""), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkout_status_matches_the_reference_exactly() {
        assert!(memo_names_reference("ORDER-1", "ORDER-1"));
        assert!(memo_names_reference("ORDER-1: Coffee", "ORDER-1"));
        assert!(memo_names_reference("ORDER-1 (fee covered)", "ORDER-1"));
        assert!(memo_names_reference("ORDER-10", "ORDER-10"));

        // Substring collisions (`ORDER-100` vs `ORDER-10`, `ORDER-10` vs `ORDER-1`) must NOT match:
        assert!(!memo_names_reference("ORDER-100", "ORDER-10"));
        assert!(!memo_names_reference("ORDER-100: Coffee", "ORDER-10"));
        assert!(!memo_names_reference("ORDER-10", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-10: Coffee", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-10 (fee covered)", "ORDER-1"));
        assert!(!memo_names_reference("RE-ORDER-1", "ORDER-1"));
        assert!(!memo_names_reference("Coffee for ORDER-1", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-1", "ORDER-10"));
        assert!(!memo_names_reference("order-1", "ORDER-1"));
        assert!(!memo_names_reference(
            "ORDER-1 (fee covered) extra",
            "ORDER-1"
        ));
        assert!(!memo_names_reference("", ""));
        assert!(!memo_names_reference("fee covered", ""));
    }
}
