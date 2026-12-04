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

//! Per-address rate limit on wallet unlock attempts, so a passphrase can't be brute-forced over HTTP.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(super) const MAX_UNLOCK_FAILURES_PER_WINDOW: u32 = 5;

pub(super) const UNLOCK_FAILURE_WINDOW: Duration = Duration::from_secs(60);

pub(super) const UNLOCK_LOCKOUT_DURATION: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct UnlockRateLimiter {
    attempts: HashMap<IpAddr, (u32, Instant)>,
}

impl UnlockRateLimiter {
    pub(super) fn check_allowed(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(&(fails, until)) = self.attempts.get(&ip) {
            if now < until {
                return fails < MAX_UNLOCK_FAILURES_PER_WINDOW;
            }
            self.attempts.remove(&ip);
        }
        true
    }

    pub(super) fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        if self.attempts.len() >= 1_024 {
            self.attempts.retain(|_, &mut (_, until)| now < until);
        }
        let entry = self
            .attempts
            .entry(ip)
            .or_insert((0, now + UNLOCK_FAILURE_WINDOW));
        if now >= entry.1 {
            *entry = (0, now + UNLOCK_FAILURE_WINDOW);
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_UNLOCK_FAILURES_PER_WINDOW {
            entry.1 = now + UNLOCK_LOCKOUT_DURATION;
        }
    }

    pub(super) fn record_success(&mut self, ip: IpAddr) {
        self.attempts.remove(&ip);
    }
}
