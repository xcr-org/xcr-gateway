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

//! What the public checkout answers from: everything paid towards each order and the newest
//! receipt for it, kept in memory.
//!
//! `GET /api/checkout-status` is public and polled by every open checkout. It used to read and
//! decrypt the wallet's whole history and receipt book on every poll, so anyone could make the
//! gateway do work in proportion to its history as fast as they could send requests. Now the
//! two files are read once, when the wallet is unlocked ([`CheckoutIndex::build`]), and the
//! index is kept up to date as payments are claimed and receipts accepted. A poll reads no file.
//!
//! The index outlives locking the wallet (it holds no key, only what the checkout shows its
//! customers anyway), so a poll answers the same whether the wallet is locked or not.

use std::collections::BTreeMap;
use std::path::Path;

use xcr_cli::merchant::{ReceiptBook, ReceiptRow};
use xcr_sdk::EncryptedActivityLog;

use super::checkout::CLAIM_FEE_KIND;

/// The newest receipt for an order, as the checkout shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReceiptSummary {
    pub(super) id_hex: String,
    pub(super) refundable: bool,
    received_unix: u64,
}

/// Payments and receipts by order, for the checkout.
#[derive(Debug, Default)]
pub(super) struct CheckoutIndex {
    /// Bits paid in (received, and the claim fees the network took on the way), by the memo the
    /// payment carried.
    paid_by_memo: BTreeMap<String, u64>,
    /// The newest receipt for each invoice.
    receipts: BTreeMap<String, ReceiptSummary>,
}

impl CheckoutIndex {
    /// Reads the wallet's history and receipt book, once.
    pub(super) fn build(history: &Path, receipts: &Path, seed: &[u8; 32]) -> Self {
        let mut index = Self::default();
        for e in EncryptedActivityLog::load(history, seed).entries() {
            index.record_payment(&e.kind, &e.memo, e.amount.bits());
        }
        for row in ReceiptBook::load(receipts, seed).rows() {
            index.record_receipt(&row);
        }
        index
    }

    /// Notes a history entry: only money paid in (`received` and the claim fee on it) counts.
    pub(super) fn record_payment(&mut self, kind: &str, memo: &str, bits: u64) {
        if kind == "received" || kind == CLAIM_FEE_KIND {
            let total = self.paid_by_memo.entry(memo.to_owned()).or_insert(0);
            *total = total.saturating_add(bits);
        }
    }

    /// What payers have paid towards `reference`, in bits: the same figure as
    /// `super::checkout::paid_towards_reference` over the whole history, without reading it.
    /// A memo names the reference alone, as `<reference>: <memo>`, or as
    /// `<reference> (fee covered)` (`super::checkout::memo_names_reference`).
    pub(super) fn paid_towards(&self, reference: &str) -> u64 {
        if reference.is_empty() {
            return 0;
        }
        let exact = self.paid_by_memo.get(reference).copied().unwrap_or(0);
        let covered = self
            .paid_by_memo
            .get(&format!("{reference} (fee covered)"))
            .copied()
            .unwrap_or(0);
        let prefix = format!("{reference}: ");
        self.paid_by_memo
            .range(prefix.clone()..)
            .take_while(|(memo, _)| memo.starts_with(&prefix))
            .map(|(_, bits)| *bits)
            .fold(exact.saturating_add(covered), u64::saturating_add)
    }

    /// Notes a receipt the shop accepted (or refunded): the newest one per invoice is shown.
    pub(super) fn record_receipt(&mut self, row: &ReceiptRow) {
        if row.invoice.is_empty() {
            return;
        }
        let summary = ReceiptSummary {
            id_hex: row.id.to_hex(),
            refundable: row.can_refund,
            received_unix: row.received_unix,
        };
        match self.receipts.get(&row.invoice) {
            Some(have)
                if have.received_unix > summary.received_unix && have.id_hex != summary.id_hex => {}
            _ => {
                self.receipts.insert(row.invoice.clone(), summary);
            }
        }
    }

    /// The newest receipt for `invoice`.
    pub(super) fn receipt_for(&self, invoice: &str) -> Option<&ReceiptSummary> {
        self.receipts.get(invoice)
    }

    /// Takes the receipts from the book again (after a refund changed one).
    pub(super) fn reload_receipts(&mut self, receipts: &Path, seed: &[u8; 32]) {
        self.receipts.clear();
        for row in ReceiptBook::load(receipts, seed).rows() {
            self.record_receipt(&row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::checkout::paid_towards_reference;
    use super::*;
    use xcr_types::Amount;

    #[test]
    fn the_index_counts_exactly_what_the_history_does() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-checkout-index-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let history = dir.join("w.history");
        let seed = [9u8; 32];
        let entries: [(&str, u64, &str); 10] = [
            ("received", 9_990, "ORDER-1"),
            (CLAIM_FEE_KIND, 10, "ORDER-1"),
            ("received", 5, "ORDER-1: Coffee"),
            ("received", 7, "ORDER-1 (fee covered)"),
            ("received", 1, "ORDER-10"),
            ("received", 3, "ORDER-100: Tea"),
            ("sent", 5_000, "ORDER-1"),
            ("voucher_in", 50, "ORDER-1"),
            ("received", 11, "ORDER-1 (fee covered) extra"),
            ("received", 13, "A: B: c"),
        ];
        let mut live = CheckoutIndex::default();
        for (kind, bits, memo) in entries {
            EncryptedActivityLog::append_and_persist(
                &history,
                &seed,
                kind,
                Amount::from_bits(bits),
                "peer".to_owned(),
                memo,
            );
            live.record_payment(kind, memo, bits);
        }
        let built = CheckoutIndex::build(&history, &dir.join("none.receipts"), &seed);
        let log = EncryptedActivityLog::load(&history, &seed);
        for reference in [
            "ORDER-1",
            "ORDER-10",
            "ORDER-100",
            "ORDER-2",
            "A",
            "A: B",
            "",
            "ORDER",
        ] {
            let want = paid_towards_reference(&log, reference);
            assert_eq!(built.paid_towards(reference), want, "{reference}");
            assert_eq!(live.paid_towards(reference), want, "{reference}");
        }
        assert_eq!(built.paid_towards("ORDER-1"), 9_990 + 10 + 5 + 7);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
