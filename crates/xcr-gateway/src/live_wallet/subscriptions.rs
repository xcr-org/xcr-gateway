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

//! Recurring payments: the subscription book and running what is due.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::SubscriptionBook;
use xcr_types::Amount;

use super::LiveWalletGateway;
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn subs_json(&self) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"mandates":[]}"#.to_owned();
        };
        let book = SubscriptionBook::load(&self.sidecar_path("subs"), seed.as_bytes());
        let items: Vec<String> = book
            .mandates()
            .iter()
            .map(|m| {
                format!(
                    r#"{{"id":{},"label":"{}","recipient":"{}","amount":"{}","interval_secs":{},"cycles":{},"active":{}}}"#,
                    m.id,
                    json_escape(&m.label),
                    json_escape(&m.recipient),
                    m.amount.format_symbolic(),
                    m.interval_secs,
                    m.completed_cycles,
                    m.active
                )
            })
            .collect();
        format!(r#"{{"mandates":[{}]}}"#, items.join(","))
    }

    pub(super) fn handle_sub_add(
        &self,
        label: &str,
        to: &str,
        amount: Amount,
        interval_secs: u64,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"wallet locked"}"#.to_owned();
        };
        if amount.is_zero() || label.trim().is_empty() || to.trim().is_empty() {
            return r#"{"ok":false,"error":"invalid subscription parameters"}"#.to_owned();
        }
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sub_path = self.sidecar_path("subs");
        let mut book = SubscriptionBook::load(&sub_path, seed.as_bytes());
        let id = book.add_mandate(label.trim(), to.trim(), amount, interval_secs, now_unix);
        let _ = book.save(&sub_path, seed.as_bytes());
        format!(r#"{{"ok":true,"id":{id}}}"#)
    }

    pub(super) fn handle_sub_cancel(&self, id: u64) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false}"#.to_owned();
        };
        let sub_path = self.sidecar_path("subs");
        let mut book = SubscriptionBook::load(&sub_path, seed.as_bytes());
        let ok = book.cancel(id);
        if ok {
            let _ = book.save(&sub_path, seed.as_bytes());
        }
        format!(r#"{{"ok":{ok}}}"#)
    }

    pub(super) fn handle_sub_run(&mut self) -> String {
        let Some(seed_bytes) = self.unlocked_seed.as_ref().map(|s| *s.as_bytes()) else {
            return r#"{"paid":0}"#.to_owned();
        };
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sub_path = self.sidecar_path("subs");
        let mut book = SubscriptionBook::load(&sub_path, &seed_bytes);
        let mut paid_count = 0usize;
        for m in book.due_mandates(now_unix) {
            let memo = format!("SUB#{}: {}", m.id, m.label);
            let res = self.handle_pay(m.amount, &memo, &m.recipient, false);
            if res.contains(r#""accepted":true"#) {
                book.mark_cycle_paid(m.id, now_unix);
                paid_count += 1;
            }
        }
        if paid_count > 0 {
            let _ = book.save(&sub_path, &seed_bytes);
        }
        format!(r#"{{"paid":{paid_count}}}"#)
    }
}
