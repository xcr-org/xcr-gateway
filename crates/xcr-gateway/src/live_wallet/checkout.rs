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

//! Merchant checkout: whether an order has been paid, and covering a customer's network fee.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::EncryptedActivityLog;
use xcr_types::Amount;

use super::LiveWalletGateway;
use super::invoices::reference_of;
use crate::json_escape;
use crate::server::Surface;
use crate::webhook::{CheckoutIntent, PaymentEvent, dispatch_signed_webhook};

/// Smallest payment the shop covers the network fee for (0.01 XCR).
pub(super) const COVER_FEE_MIN_PAYMENT_BITS: u64 = 10_000;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn error_json(why: &str) -> String {
    format!(r#"{{"error":"{}"}}"#, json_escape(why))
}

/// The checkout's answer for invoice `inv`: paid once what was paid towards it reaches the price
/// the shop set (`expected_bits`). An invoice with no price from the shop is never paid, whatever
/// arrived for it.
pub(super) fn checkout_answer(inv: &str, expected_bits: Option<u64>, settled_bits: u64) -> String {
    match expected_bits {
        Some(expected) if settled_bits >= expected => format!(
            r#"{{"paid":true,"amount":"{}","invoice":"{}"}}"#,
            Amount::from_bits(settled_bits).format_symbolic(),
            json_escape(inv)
        ),
        _ => r#"{"paid":false}"#.to_owned(),
    }
}

impl LiveWalletGateway {
    /// Opens the invoice a `GET /api/invoice-uri` asks for and returns its name and price, or
    /// the status and JSON to refuse it with.
    ///
    /// On the public listener the price comes only from a checkout intent the shop's server
    /// signed (`crate::webhook::CheckoutIntent`); a link that names no invoice opens nothing. On
    /// the wallet listener (the shop's own terminal, its operator only) the query's `amount`
    /// opens it. Either way an invoice that exists is never given another price.
    pub(super) fn open_invoice(
        &mut self,
        surface: Surface,
        query: &str,
    ) -> Result<(String, Amount), (&'static str, String)> {
        let now = now_unix();
        let named = crate::query_param(query, "invoice")
            .map(crate::percent_decode)
            .unwrap_or_default();
        if let Some(intent) = CheckoutIntent::from_query(query) {
            intent
                .verify(&self.webhook_secret, now)
                .map_err(|e| ("403 Forbidden", error_json(e)))?;
            self.invoices
                .register(
                    &intent.invoice,
                    intent.amount_bits,
                    Some(intent.expires_unix),
                    now,
                )
                .map_err(|e| ("409 Conflict", error_json(e)))?;
            return Ok((intent.invoice, Amount::from_bits(intent.amount_bits)));
        }
        let amount = super::request::parse_amount_or_chips(query, 100);
        if named.is_empty() {
            return Ok((named, amount));
        }
        if named.len() > 128 {
            return Err((
                "400 Bad Request",
                error_json("an invoice is at most 128 characters"),
            ));
        }
        match surface {
            Surface::Public => Err((
                "403 Forbidden",
                error_json(
                    "an invoice on the public checkout needs a checkout intent signed by the shop's server (invoice, amount_bits, expires, sig)",
                ),
            )),
            Surface::Wallet => {
                if amount.bits() > 0 {
                    self.invoices
                        .register(&named, amount.bits(), None, now)
                        .map_err(|e| ("409 Conflict", error_json(e)))?;
                }
                Ok((named, amount))
            }
        }
    }

    /// `GET /api/checkout-status?inv=…`, with the order's checkout intent if the page has it
    /// (which opens an invoice this gateway does not know yet, after a restart).
    pub(super) fn checkout_status_json(&mut self, inv: &str, query: &str) -> String {
        if inv.len() < 4 || inv.len() > 128 {
            return r#"{"paid":false}"#.to_owned();
        }
        if self.invoices.expected(inv).is_none()
            && let Some(intent) = CheckoutIntent::from_query(query)
            && intent.invoice == inv
            && intent.verify(&self.webhook_secret, now_unix()).is_ok()
        {
            let _ = self.invoices.register(
                inv,
                intent.amount_bits,
                Some(intent.expires_unix),
                now_unix(),
            );
        }
        // Look for new payments once this answer is out (`super::serve…` loop).
        self.sweep_wanted = true;
        let mut status = checkout_answer(
            inv,
            self.invoices.expected(inv),
            self.index.paid_towards(inv),
        );
        // Say whether the customer's receipt arrived. Travel-rule details stay in the shop's
        // receipt book: a public poll does not hint at them.
        if let Some(r) = self.index.receipt_for(inv) {
            status.pop();
            status.push_str(&format!(
                r#","receipt":true,"receipt_id":"{}","refundable":{}}}"#,
                r.id_hex, r.refundable
            ));
        }
        status
    }

    /// Passes the receipt worker the wallet's key (or tells it the wallet is locked) and takes
    /// the receipts it accepted into the checkout index (`super::receipt_desk`).
    pub(super) fn sync_receipts(&mut self, desk: &mut super::receipt_desk::ReceiptDesk) {
        desk.set_seed(self.unlocked_seed.as_ref().map(|s| s.as_bytes()));
        for row in desk.take_accepted() {
            self.index.record_receipt(&row);
        }
    }

    /// Reads the receipt book into the checkout index again, after the shop refunded one.
    pub(super) fn reload_receipt_index(&mut self) {
        if let Some(seed) = self.unlocked_seed.as_ref() {
            self.index.reload_receipts(
                &crate::merchant::receipts_path(&self.wallet_path),
                seed.as_bytes(),
            );
        }
    }

    /// Writes money paid in to the wallet's history and to the checkout index.
    pub(super) fn record_income(
        &mut self,
        seed: &[u8; 32],
        kind: &str,
        amount: Amount,
        from: String,
        memo: &str,
    ) {
        EncryptedActivityLog::append_and_persist(
            &self.sidecar_path("history"),
            seed,
            kind,
            amount,
            from,
            memo,
        );
        self.index.record_payment(kind, memo, amount.bits());
    }

    /// Tells the shop's webhook, if it has one, that `amount` arrived from `from` with `memo`.
    /// For a checkout payment (`checkout`), the event names the invoice the memo names, its
    /// price and everything received for it so far.
    pub(super) fn notify_webhook(
        &self,
        amount: Amount,
        from: String,
        memo: String,
        checkout: bool,
    ) {
        let Some(url) = self.webhook_url.clone() else {
            return;
        };
        let (invoice, expected_bits) = match self.invoices.named_by(&memo) {
            Some((inv, bits)) if checkout => (Some(inv.to_owned()), Some(bits)),
            _ if checkout => (reference_of(&memo), None),
            _ => (None, None),
        };
        let received_bits = invoice
            .as_deref()
            .map_or(amount.bits(), |inv| self.index.paid_towards(inv));
        let event = PaymentEvent {
            invoice,
            expected_bits,
            received_bits,
            amount,
            from,
            memo,
        };
        let secret = self.webhook_secret.clone();
        std::thread::spawn(move || {
            let _ = dispatch_signed_webhook(&url, &secret, &event);
        });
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
        let now = now_unix();
        match xcr_cli::payments::cover_fee_with_seed(&seed, &req, now, self.node_addr) {
            Ok(msg) => {
                let memo = if req.invoice.is_empty() {
                    String::from("fee covered")
                } else {
                    format!("{} (fee covered)", req.invoice)
                };
                self.record_income(
                    &seed,
                    "received",
                    req.amount,
                    req.payer().short_hex(),
                    &memo,
                );
                self.notify_webhook(req.amount, req.payer().short_hex(), memo, true);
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
/// with a price, exactly; a payment short by one bit is short. The checkout gets the same figure
/// from memory (`super::checkout_index`); this is what that is checked against.
#[cfg(test)]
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
#[cfg(test)]
pub(super) fn memo_names_reference(memo: &str, reference: &str) -> bool {
    !reference.is_empty()
        && memo.strip_prefix(reference).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(": ") || rest == " (fee covered)"
        })
}

#[cfg(test)]
mod tests {
    use super::{CLAIM_FEE_KIND, checkout_answer, memo_names_reference, paid_towards_reference};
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

    /// Before checkout intents, anyone could reopen an order at one bit through the public
    /// invoice link, and a one-bit payment then counted as paid.
    #[test]
    fn a_tiny_payment_does_not_pay_an_order() {
        let price = 4_950_000;
        assert!(checkout_answer("ORDER-1", Some(price), price).contains(r#""paid":true"#));
        assert!(checkout_answer("ORDER-1", Some(price), price + 1).contains(r#""paid":true"#));
        assert_eq!(
            checkout_answer("ORDER-1", Some(price), price - 1),
            r#"{"paid":false}"#
        );
        assert_eq!(
            checkout_answer("ORDER-1", Some(price), 1),
            r#"{"paid":false}"#
        );
        // An order the shop never priced is not paid by whatever arrives for it.
        assert_eq!(checkout_answer("ORDER-1", None, price), r#"{"paid":false}"#);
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
