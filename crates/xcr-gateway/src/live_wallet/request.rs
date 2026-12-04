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

//! Reading parameters out of a request: form or JSON body fields, the `Host:` header, and amounts.

use xcr_sdk::parse_decimal_xcr;
use xcr_types::Amount;

use crate::{percent_decode, query_param};

pub(super) fn body_string_param(body: &str, key: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        xcr_sdk::checkout::json_string_field(trimmed, key)
    } else {
        query_param(trimmed, key).map(percent_decode)
    }
}

pub(super) fn body_u8_param(body: &str, key: &str) -> Option<u8> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let needle = format!("\"{key}\"");
        let idx = trimmed.find(&needle)?;
        let rest = trimmed[idx + needle.len()..]
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u8>().ok()
    } else {
        query_param(trimmed, key).and_then(|v| v.parse::<u8>().ok())
    }
}

/// The `Host:` header of a raw HTTP request, if it's a plain host or host:port.
pub(super) fn request_host(raw_http: &str) -> Option<String> {
    let head = raw_http.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim().eq_ignore_ascii_case("host")
            && !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
        .then(|| v.to_owned())
    })
}

pub(super) fn parse_amount_or_chips(query: &str, default_chips: u64) -> Amount {
    if let Some(amt_str) = query_param(query, "amount") {
        let dec = percent_decode(amt_str);
        if let Some(parsed) = parse_decimal_xcr(&dec) {
            return parsed;
        }
    }
    let chips = query_param(query, "chips")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_chips);
    Amount::from_chips(chips).unwrap_or(Amount::ZERO)
}
