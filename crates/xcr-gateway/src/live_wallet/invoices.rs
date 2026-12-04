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

//! The shop's open invoices: the price of each order, as the shop set it.
//!
//! A price gets here only from the shop: a checkout intent its server signed
//! (`crate::webhook::CheckoutIntent`, on the public listener), the shop's own terminal (the
//! wallet listener, which serves only the operator), or an `HTTP 402` challenge this gateway
//! issued. An invoice is never changed once it is here: before this, anyone could ask the public
//! `GET /api/invoice-uri` for an existing order at a price of their choosing, and the checkout
//! then called a tiny payment "paid".
//!
//! The book lives as long as the process, across locking and unlocking the wallet.

use std::collections::BTreeMap;

/// Invoices kept at once.
const MAX_INVOICES: usize = 8_192;
/// How long an invoice is kept after its intent expires, so a checkout paid at the last moment
/// can still see it settle.
const KEEP_AFTER_EXPIRY_SECS: u64 = 86_400;
/// How long an invoice with no expiry (made at the shop's own terminal) is kept.
const KEEP_UNDATED_SECS: u64 = 30 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Invoice {
    expected_bits: u64,
    expires_unix: Option<u64>,
    created_unix: u64,
}

impl Invoice {
    fn stale(&self, now_unix: u64) -> bool {
        match self.expires_unix {
            Some(e) => now_unix > e.saturating_add(KEEP_AFTER_EXPIRY_SECS),
            None => now_unix > self.created_unix.saturating_add(KEEP_UNDATED_SECS),
        }
    }
}

/// The book of open invoices.
#[derive(Debug, Default)]
pub(super) struct Invoices {
    map: BTreeMap<String, Invoice>,
}

impl Invoices {
    /// Opens `invoice` at `expected_bits`. Opening it again at the same price changes nothing
    /// (a checkout page may ask twice); at another price it is refused.
    pub(super) fn register(
        &mut self,
        invoice: &str,
        expected_bits: u64,
        expires_unix: Option<u64>,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if invoice.is_empty() || invoice.len() > 128 || expected_bits == 0 {
            return Err("an invoice needs a name of 1 to 128 characters and a price");
        }
        if let Some(existing) = self.map.get(invoice) {
            return if existing.expected_bits == expected_bits {
                Ok(())
            } else {
                Err(
                    "that invoice already exists at another price; an invoice's price never changes",
                )
            };
        }
        if self.map.len() >= MAX_INVOICES {
            self.map.retain(|_, inv| !inv.stale(now_unix));
        }
        if self.map.len() >= MAX_INVOICES {
            return Err("too many open invoices; try again later");
        }
        self.map.insert(
            invoice.to_owned(),
            Invoice {
                expected_bits,
                expires_unix,
                created_unix: now_unix,
            },
        );
        Ok(())
    }

    /// The price of `invoice`, if it is open.
    pub(super) fn expected(&self, invoice: &str) -> Option<u64> {
        self.map.get(invoice).map(|i| i.expected_bits)
    }

    /// The open invoice a payment's memo names, with its price. Wallets write the reference
    /// alone, as `<reference>: <memo>`, or this gateway as `<reference> (fee covered)`
    /// (`super::checkout::memo_names_reference`).
    pub(super) fn named_by(&self, memo: &str) -> Option<(&str, u64)> {
        references_in(memo)
            .find_map(|r| self.map.get_key_value(r))
            .map(|(k, v)| (k.as_str(), v.expected_bits))
    }
}

/// Every reference a payment's memo may be naming, longest first.
pub(super) fn references_in(memo: &str) -> impl Iterator<Item = &str> {
    let fee_covered = memo.strip_suffix(" (fee covered)");
    let mut cuts: Vec<&str> = memo.match_indices(": ").map(|(i, _)| &memo[..i]).collect();
    cuts.reverse();
    std::iter::once(memo)
        .chain(fee_covered)
        .chain(cuts)
        .filter(|r| !r.is_empty())
}

/// The order a payment's memo names, for a webhook when the gateway has no intent for it: the
/// memo up to `": "`, or without `" (fee covered)"`.
pub(super) fn reference_of(memo: &str) -> Option<String> {
    let r = memo
        .strip_suffix(" (fee covered)")
        .unwrap_or_else(|| memo.split_once(": ").map_or(memo, |(r, _)| r));
    (!r.is_empty()).then(|| r.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invoice_is_never_reopened_at_another_price() {
        let mut book = Invoices::default();
        book.register("ORDER-1", 4_950_000, Some(2_000), 1_000)
            .unwrap();
        // The same intent again (a page asking twice) is fine.
        assert_eq!(
            book.register("ORDER-1", 4_950_000, Some(2_000), 1_001),
            Ok(())
        );
        // A tiny price for the same order is refused, and the price stays.
        assert!(book.register("ORDER-1", 1, Some(2_000), 1_002).is_err());
        assert!(book.register("ORDER-1", 0, None, 1_002).is_err());
        assert_eq!(book.expected("ORDER-1"), Some(4_950_000));
        assert_eq!(book.expected("ORDER-2"), None);
    }

    #[test]
    fn a_full_book_drops_only_stale_invoices() {
        let mut book = Invoices::default();
        for i in 0..MAX_INVOICES {
            book.register(&format!("INV-{i}"), 10, Some(100), 0)
                .unwrap();
        }
        // Still open: nothing is dropped, so nobody can push an open invoice out.
        assert!(book.register("NEW-1", 10, Some(500), 50).is_err());
        assert_eq!(book.expected("INV-0"), Some(10));
        // A day after they expired, they make room.
        let later = 100 + KEEP_AFTER_EXPIRY_SECS + 1;
        book.register("NEW-1", 10, Some(later + 100), later)
            .unwrap();
        assert_eq!(book.expected("INV-0"), None);
        assert_eq!(book.expected("NEW-1"), Some(10));
    }

    #[test]
    fn a_memo_names_the_invoice_it_was_paid_for() {
        let mut book = Invoices::default();
        book.register("ORDER-1", 5, None, 0).unwrap();
        book.register("A: B", 7, None, 0).unwrap();
        assert_eq!(book.named_by("ORDER-1"), Some(("ORDER-1", 5)));
        assert_eq!(book.named_by("ORDER-1: Coffee"), Some(("ORDER-1", 5)));
        assert_eq!(book.named_by("ORDER-1 (fee covered)"), Some(("ORDER-1", 5)));
        assert_eq!(book.named_by("A: B: note"), Some(("A: B", 7)));
        assert_eq!(book.named_by("ORDER-10"), None);
        assert_eq!(book.named_by(""), None);
        assert_eq!(reference_of("ORDER-9: Tea").as_deref(), Some("ORDER-9"));
        assert_eq!(
            reference_of("ORDER-9 (fee covered)").as_deref(),
            Some("ORDER-9")
        );
        assert_eq!(reference_of(""), None);
    }
}
