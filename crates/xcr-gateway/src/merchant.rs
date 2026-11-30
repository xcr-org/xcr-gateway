//! Proof of reserves for the live gateway. The wallet logic is `xcr_cli::merchant`, shared
//! with the apps.
//!
//! - `GET /api/reserves`: the published proof-of-reserves report, for anyone to check.
//! - `POST /api/reserves/publish?label=…&pad=…` (POS token, body: `customer,balance` lines):
//!   builds a report proving this wallet's pocket covers the listed balances.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::merchant::build_reserves;

use crate::json_escape;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fail(e: &str) -> String {
    format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e))
}

/// The published reserves report, next to the wallet file. `xcr-cli reserves-build --out` can
/// write it too, for lists too long to upload through the browser.
pub fn reserves_path(wallet: &Path) -> PathBuf {
    wallet.with_extension("reserves")
}

/// `GET /api/reserves`: the report, or `None` before one is published.
pub fn reserves_report(wallet: &Path) -> Option<String> {
    fs::read_to_string(reserves_path(wallet)).ok()
}

/// `POST /api/reserves/publish`.
pub fn handle_reserves_publish(
    seed: Option<&[u8; 32]>,
    wallet: &Path,
    node: SocketAddr,
    label: &str,
    pad: usize,
    csv: &str,
) -> String {
    let Some(seed) = seed else {
        return fail("Unlock the wallet first.");
    };
    match build_reserves(label, csv, &[*seed], pad, now(), node) {
        Ok(built) => {
            if let Err(e) = fs::write(reserves_path(wallet), built.report.to_text()) {
                return fail(&format!("Couldn't save the report: {e}"));
            }
            let entries: Vec<String> = built
                .entries
                .iter()
                .map(|(id, code)| {
                    format!(r#"{{"customer":"{}","entry":"{}"}}"#, json_escape(id), code)
                })
                .collect();
            format!(
                r#"{{"accepted":true,"assets":"{}","customers":{},"leaves":{},"entries":[{}]}}"#,
                built.assets_total.format_symbolic(),
                built.entries.len(),
                built.report.leaves.len(),
                entries.join(",")
            )
        }
        Err(e) => fail(&e),
    }
}
