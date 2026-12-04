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

//! Backing up and restoring the wallet seed: recovery words, Shamir shares, and rewriting the
//! wallet file without dropping its encryption.

use std::time::Instant;
use std::{fs, io};

use xcr_consensus::NetworkProfile;
use xcr_crypto::domain_hash;
use xcr_sdk::{
    ShamirShare, ZeroizingSeed, combine_secret_shamir, decode_mnemonic_24, encode_mnemonic_24,
    is_encrypted_wallet_bytes, open_wallet_bytes, split_secret_shamir,
};

use super::LiveWalletGateway;
use super::session::{
    back_up_replaced_wallet, seal_wallet, write_plain_seed_file, write_wallet_file,
};
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn is_wallet_encrypted_on_disk(&self) -> bool {
        self.encrypted_on_disk
            || fs::read(&self.wallet_path)
                .map(|b| is_encrypted_wallet_bytes(&b))
                .unwrap_or(false)
    }

    pub(super) fn persist_seed_preserving_encryption(
        &self,
        seed: &[u8; 32],
        password: Option<&str>,
    ) -> Result<bool, (&'static str, String)> {
        if self.network == NetworkProfile::Mainnet && !xcr_sdk::is_current_seed(seed) {
            return Err((
                "403 Forbidden",
                r#"{"recovered":false,"ok":false,"error":"refusing to load a pre-2026-11-29 unmarked seed on Mainnet — move funds to a fresh wallet first"}"#.to_owned(),
            ));
        }
        let existing_encrypted = self.is_wallet_encrypted_on_disk();
        let fail = |status: &'static str, e: io::Error| {
            (
                status,
                format!(
                    r#"{{"recovered":false,"ok":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                ),
            )
        };
        // Recovering a different wallet over this one keeps the old file beside it.
        let same_wallet = self
            .unlocked_seed
            .as_ref()
            .is_some_and(|s| xcr_crypto::ct_eq_slice(s.master(), seed));
        let will_write = password.is_some_and(|p| !p.is_empty()) || !existing_encrypted;
        if !same_wallet && will_write && self.wallet_path.exists() {
            back_up_replaced_wallet(&self.wallet_path)
                .map_err(|e| fail("500 Internal Server Error", e))?;
        }
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            let sealed = seal_wallet(seed, pw).map_err(|e| fail("400 Bad Request", e))?;
            write_wallet_file(&self.wallet_path, &sealed).map_err(|e| {
                (
                    "500 Internal Server Error",
                    format!(
                        r#"{{"recovered":false,"ok":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                )
            })?;
            Ok(true)
        } else if existing_encrypted {
            Err((
                "403 Forbidden",
                r#"{"recovered":false,"ok":false,"error":"existing wallet file is encrypted — supply a passphrase so it is not downgraded to plaintext","password_required":true}"#.to_owned(),
            ))
        } else {
            write_plain_seed_file(&self.wallet_path, seed).map_err(|e| {
                (
                    "500 Internal Server Error",
                    format!(
                        r#"{{"recovered":false,"ok":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                )
            })?;
            Ok(false)
        }
    }

    pub(super) fn handle_recover(
        &mut self,
        phrase: &str,
        password: Option<&str>,
    ) -> (&'static str, String) {
        let seed = match decode_mnemonic_24(phrase) {
            Ok(s) => s,
            Err(e) => {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"recovered":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                );
            }
        };
        let encrypted_on_disk = match self.persist_seed_preserving_encryption(&seed, password) {
            Ok(enc) => enc,
            Err(resp) => return resp,
        };
        match Self::from_unlocked(
            self.wallet_path.clone(),
            ZeroizingSeed::new(seed),
            encrypted_on_disk,
            self.node_addr,
            self.network_label.clone(),
            self.network,
            self.csrf_token.clone(),
            self.rendered_wallet_html.clone(),
        ) {
            Ok(mut reloaded) => {
                reloaded.webhook = self.webhook.clone();
                reloaded.webhook_secret = self.webhook_secret.clone();
                reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
                *self = reloaded;
                (
                    "200 OK",
                    format!(
                        r#"{{"recovered":true,"encrypted_on_disk":{encrypted_on_disk},"pocket_address":"{}"}}"#,
                        self.pocket_addr
                    ),
                )
            }
            Err(e) => (
                "403 Forbidden",
                format!(
                    r#"{{"recovered":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                ),
            ),
        }
    }

    /// The 24 recovery words, for `POST /api/backup` and `POST /api/export-mnemonic`. Being
    /// unlocked isn't enough: the request must carry the session CSRF token (`from_wallet_page`),
    /// and if the wallet file is encrypted its passphrase must be supplied in the request body.
    pub(super) fn handle_backup(
        &mut self,
        from_wallet_page: bool,
        password: &str,
    ) -> (&'static str, String) {
        let refuse = |status, msg: &str| {
            (
                status,
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg)),
            )
        };
        let ask_password = |msg: &str| {
            (
                "403 Forbidden",
                format!(r#"{{"ok":false,"error":"{msg}","password_required":true}}"#),
            )
        };
        let words = |seed: &[u8; 32]| {
            let m = encode_mnemonic_24(seed);
            (
                "200 OK",
                format!(r#"{{"words":"{m}","mnemonic":"{m}","ok":true}}"#),
            )
        };
        if !from_wallet_page {
            return refuse(
                "403 Forbidden",
                "Only the wallet page can show the recovery words.",
            );
        }
        let now = Instant::now();
        let peer_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        if !self.unlock_limiter.check_allowed(peer_ip, now) {
            return refuse(
                "429 Too Many Requests",
                "Too many failed password attempts — wait 30 seconds.",
            );
        }
        if !self.is_wallet_encrypted_on_disk() {
            return match self.unlocked_seed {
                Some(ref seed) => words(seed.master()),
                None => refuse("403 Forbidden", "Unlock the wallet first."),
            };
        }
        if password.is_empty() {
            return ask_password("Type the wallet password to see the recovery words.");
        }
        let Ok(raw) = fs::read(&self.wallet_path) else {
            return refuse(
                "500 Internal Server Error",
                "The wallet file can't be read.",
            );
        };
        match open_wallet_bytes(&raw, Some(password)) {
            Ok(seed) => {
                self.unlock_limiter.record_success(peer_ip);
                words(seed.as_bytes())
            }
            Err(_) => {
                self.unlock_limiter.record_failure(peer_ip, now);
                ask_password("That password isn't right.")
            }
        }
    }

    pub(super) fn handle_shamir_split(
        &mut self,
        k: u8,
        n: u8,
        password: &str,
    ) -> (&'static str, String) {
        let now = Instant::now();
        let peer_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        if !self.unlock_limiter.check_allowed(peer_ip, now) {
            return (
                "429 Too Many Requests",
                r#"{"ok":false,"error":"too many failed passphrase attempts — wait 30 seconds"}"#
                    .to_owned(),
            );
        }
        if self.unlocked_seed.is_none() {
            return (
                "403 Forbidden",
                r#"{"ok":false,"error":"unlock wallet first"}"#.to_owned(),
            );
        }
        let verified_seed: ZeroizingSeed = if self.is_wallet_encrypted_on_disk() {
            if password.is_empty() {
                return (
                    "403 Forbidden",
                    r#"{"ok":false,"error":"wallet is encrypted — supply passphrase in JSON body to split shares","password_required":true}"#.to_owned(),
                );
            }
            let Ok(raw) = fs::read(&self.wallet_path) else {
                return (
                    "500 Internal Server Error",
                    r#"{"ok":false,"error":"wallet file missing"}"#.to_owned(),
                );
            };
            match open_wallet_bytes(&raw, Some(password)) {
                Ok(s) => {
                    self.unlock_limiter.record_success(peer_ip);
                    s
                }
                Err(_) => {
                    self.unlock_limiter.record_failure(peer_ip, now);
                    return (
                        "403 Forbidden",
                        r#"{"ok":false,"error":"incorrect wallet passphrase","password_required":true}"#.to_owned(),
                    );
                }
            }
        } else {
            let Some(ref seed) = self.unlocked_seed else {
                return (
                    "403 Forbidden",
                    r#"{"ok":false,"error":"unlock wallet first"}"#.to_owned(),
                );
            };
            ZeroizingSeed::new(*seed.master())
        };

        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.SHAMIR.V1", &[&os_ent]).0;
        match split_secret_shamir(verified_seed.as_bytes(), k, n, &ent) {
            Ok(shares) => {
                let items: Vec<String> = shares
                    .iter()
                    .map(|s| format!("\"{}\"", json_escape(&s.to_uri())))
                    .collect();
                (
                    "200 OK",
                    format!(r#"{{"ok":true,"shares":[{}]}}"#, items.join(",")),
                )
            }
            Err(e) => (
                "400 Bad Request",
                format!(
                    r#"{{"ok":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                ),
            ),
        }
    }

    pub(super) fn handle_shamir_combine(
        &mut self,
        raw_list: &str,
        password: Option<&str>,
    ) -> (&'static str, String) {
        let mut parsed = Vec::new();
        for tok in raw_list
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|t| !t.is_empty())
        {
            match ShamirShare::from_uri(tok) {
                Ok(s) => parsed.push(s),
                Err(e) => {
                    return (
                        "400 Bad Request",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    );
                }
            }
        }
        match combine_secret_shamir(&parsed) {
            Ok(seed) => {
                let encrypted_on_disk =
                    match self.persist_seed_preserving_encryption(seed.as_bytes(), password) {
                        Ok(enc) => enc,
                        Err(resp) => return resp,
                    };
                match Self::from_unlocked(
                    self.wallet_path.clone(),
                    seed,
                    encrypted_on_disk,
                    self.node_addr,
                    self.network_label.clone(),
                    self.network,
                    self.csrf_token.clone(),
                    self.rendered_wallet_html.clone(),
                ) {
                    Ok(mut reloaded) => {
                        reloaded.webhook = self.webhook.clone();
                        reloaded.webhook_secret = self.webhook_secret.clone();
                        reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
                        *self = reloaded;
                        (
                            "200 OK",
                            format!(
                                r#"{{"ok":true,"encrypted_on_disk":{encrypted_on_disk},"pocket_address":"{}"}}"#,
                                self.pocket_addr
                            ),
                        )
                    }
                    Err(e) => (
                        "403 Forbidden",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    ),
                }
            }
            Err(e) => (
                "400 Bad Request",
                format!(
                    r#"{{"ok":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                ),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-recover-{tag}-{}-{}",
            std::process::id(),
            &xcr_types::Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open(path: &std::path::Path, pass: Option<&str>) -> LiveWalletGateway {
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        LiveWalletGateway::open(path, pass, node, "test".into(), NetworkProfile::LocalDevnet)
            .unwrap()
    }

    fn backups(dir: &std::path::Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".replaced-"))
            .collect();
        out.sort();
        out
    }

    /// Recovering a different wallet over the gateway's wallet file keeps the old file beside
    /// it, byte for byte; recovering the same wallet again makes no backup. Every file is
    /// written whole (temporary file and rename) and readable by the owner only.
    #[test]
    fn recovering_another_wallet_keeps_the_old_file() {
        for pass in [None, Some("a long passphrase")] {
            let dir = scratch(if pass.is_some() { "sealed" } else { "plain" });
            let path = dir.join("shop.wallet");
            let mut gw = open(&path, pass);
            let original = fs::read(&path).unwrap();
            assert_eq!(
                is_encrypted_wallet_bytes(&original),
                pass.is_some(),
                "a new wallet is sealed when a passphrase is given"
            );
            let same = encode_mnemonic_24(gw.unlocked_seed.as_ref().unwrap().master());
            let (status, _) = gw.handle_recover(&same, pass);
            assert_eq!(status, "200 OK");
            assert!(backups(&dir).is_empty(), "the same wallet needs no backup");

            // Re-sealing the same wallet picks a new salt, so compare with the file as it is now.
            let original = fs::read(&path).unwrap();
            let other = encode_mnemonic_24(&xcr_sdk::new_master_seed());
            let (status, body) = gw.handle_recover(&other, pass);
            assert_eq!(status, "200 OK", "{body}");
            let kept = backups(&dir);
            assert_eq!(kept.len(), 1, "{kept:?}");
            assert_eq!(fs::read(&kept[0]).unwrap(), original);
            #[cfg(unix)]
            for p in [&path, &kept[0]] {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{}", p.display());
            }
            assert_ne!(fs::read(&path).unwrap(), original);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A one-slot `XCRENC03` file, as earlier gateways wrote, still opens with its passphrase,
    /// at start-up or from the locked page, and is then written again as the current two-slot
    /// file, the old file kept beside it until the next open in the current format.
    #[test]
    fn an_xcrenc03_wallet_opens_and_is_rewritten_sealed() {
        let pass = "an older passphrase";
        let seed = xcr_sdk::new_master_seed();
        let legacy = xcr_sdk::seal_legacy_xcrenc03(&seed, pass, [7; 16], 1).unwrap();
        let migrated_backups = |dir: &std::path::Path| -> usize {
            fs::read_dir(dir)
                .unwrap()
                .filter(|e| {
                    let name = e.as_ref().unwrap().file_name();
                    let name = name.to_string_lossy();
                    name.starts_with("shop.wallet.v") && name.ends_with(".bak")
                })
                .count()
        };
        for at_start in [true, false] {
            let dir = scratch(if at_start {
                "enc03-start"
            } else {
                "enc03-page"
            });
            let path = dir.join("shop.wallet");
            write_wallet_file(&path, &legacy).unwrap();
            let gw = if at_start {
                open(&path, Some(pass))
            } else {
                let mut gw = open(&path, None);
                assert!(gw.unlocked_seed.is_none(), "an encrypted file opens locked");
                let peer = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
                let (status, body) = gw.handle_unlock_or_encrypt(peer, pass);
                assert_eq!(status, "200 OK", "{body}");
                gw
            };
            assert_eq!(gw.unlocked_seed.as_ref().unwrap().master(), &seed);
            let now = fs::read(&path).unwrap();
            assert!(xcr_sdk::is_paired_wallet_bytes(&now), "rewritten sealed");
            assert!(!xcr_sdk::keystore_needs_upgrade(&now));
            assert_eq!(migrated_backups(&dir), 1);
            // The new file opens with the same passphrase, and that open drops the backup.
            drop(gw);
            let gw = open(&path, Some(pass));
            assert_eq!(gw.unlocked_seed.as_ref().unwrap().master(), &seed);
            assert_eq!(migrated_backups(&dir), 0);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
