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

//! Opening the wallet file and building the gateway around it: plain seeds and passphrase-sealed
//! wallet files (older formats are moved to the current two-slot file when they open), and the
//! lock, unlock and encrypt requests from the wallet page.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;
use std::{fs, io};

use xcr_cli::duress_pin::{read_wallet_file, unlock_and_pair};
use xcr_cli::open_wallet_file;
use xcr_consensus::NetworkProfile;
use xcr_crypto::{StealthKeypair, domain_hash};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{
    PLAIN_WALLET_MAGIC, UnlockedSeed, ZeroizingSeed, is_encrypted_wallet_bytes, seal_paired_wallet,
};
use xcr_types::{Address, Amount, DEFAULT_POCKET_DAILY_LIMIT, Hash32, VaultState};

use super::unlock_limiter::UnlockRateLimiter;
use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::ui::WALLET_AND_POS_HTML;
use crate::{generate_csrf_token, json_escape};

impl LiveWalletGateway {
    pub(super) fn open(
        wallet_path: &Path,
        initial_password: Option<&str>,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
    ) -> io::Result<Self> {
        let csrf_token = generate_csrf_token();
        let rendered_wallet_html = WALLET_AND_POS_HTML.replace("__XCR_CSRF_TOKEN__", &csrf_token);
        if wallet_path.exists() {
            // A file a newer version of Credits wrote is refused and left as it is.
            let raw = read_wallet_file(wallet_path)?;
            let encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
            let password = initial_password.filter(|p| !p.is_empty());
            match open_wallet_on_disk(wallet_path, &raw, password) {
                Ok(seed) => Self::from_unlocked(
                    wallet_path.to_path_buf(),
                    seed,
                    encrypted_on_disk,
                    node_addr,
                    network_label,
                    network,
                    csrf_token,
                    rendered_wallet_html,
                ),
                Err(_) if encrypted_on_disk && password.is_none() => Ok(Self {
                    wallet_path: wallet_path.to_path_buf(),
                    unlocked_seed: None,
                    encrypted_on_disk: true,
                    pocket_addr: Address::default(),
                    stealth_meta: StealthKeypair::from_seed(&[1u8; 32]).meta_address(),
                    published_short_code: None,
                    node_addr,
                    network_label,
                    network,
                    vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
                    csrf_token,
                    rendered_wallet_html,
                    scanned_non_mine: HashSet::new(),
                    last_stealth_sweep: None,
                    last_sweep_failed: false,
                    webhook: None,
                    webhook_secret: String::new(),
                    unlock_limiter: UnlockRateLimiter::default(),
                    invoices: super::invoices::Invoices::default(),
                    index: super::checkout_index::CheckoutIndex::default(),
                    sweep_wanted: false,
                    http402_gate: crate::agent_pay::Http402Gate::new(
                        StealthKeypair::from_seed(&[1u8; 32])
                            .meta_address()
                            .to_uri(),
                        network.chain_id(),
                    ),
                    agent_pocket: crate::agent_pay::ScopedAgentPocket::new(
                        None,
                        crate::agent_pay::ScopedAgentPolicy::default(),
                        network,
                        node_addr,
                    ),
                    stream_resources: Vec::new(),
                    stream_hub: None,
                    micropass: super::micropass::MicropassSession::new(),
                }),
                Err(e) => Err(e),
            }
        } else {
            if let Some(parent) = wallet_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let seed = xcr_sdk::new_master_seed();
            let encrypted_on_disk = if let Some(pw) = initial_password.filter(|p| !p.is_empty()) {
                write_wallet_file(wallet_path, &seal_wallet(&seed, pw)?)?;
                true
            } else {
                write_plain_seed_file(wallet_path, &seed)?;
                false
            };
            Self::from_unlocked(
                wallet_path.to_path_buf(),
                ZeroizingSeed::new(seed),
                encrypted_on_disk,
                node_addr,
                network_label,
                network,
                csrf_token,
                rendered_wallet_html,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_unlocked(
        wallet_path: PathBuf,
        seed: ZeroizingSeed,
        encrypted_on_disk: bool,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
        csrf_token: String,
        rendered_wallet_html: String,
    ) -> io::Result<Self> {
        if !xcr_sdk::is_current_seed(seed.as_bytes()) {
            if network == NetworkProfile::Mainnet {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to run on Mainnet with wallet {}: seed was made by an earlier pre-2026-11-29 build and can be guessed. Move funds with `xcr-cli move-wallet`.",
                        wallet_path.display()
                    ),
                ));
            }
            println!(
                "Warning: {} was made by an earlier build and its key can be guessed. Move its money with `xcr-cli move-wallet` before mainnet.",
                wallet_path.display()
            );
        }
        let seed = UnlockedSeed::new(seed, network);
        let sb = seed.as_bytes();
        let pocket_kp = xcr_sdk::pocket_keypair(sb);
        let pocket_addr = pocket_kp.address();

        if let Ok(NodeRpcResponse::PocketInfo { found: false, .. }) = rpc_call(
            node_addr,
            &NodeRpcRequest::GetPocket {
                address: pocket_addr,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            // Signed by the Pocket's own key for this network, with the protocol's default
            // daily limit, as `xcr-cli init` registers a new wallet.
            let grant_from_miner = Amount::from_credits(20).unwrap();
            let daily_limit = DEFAULT_POCKET_DAILY_LIMIT;
            let (address, public_key, signature) = xcr_sdk::sign_pocket_registration(
                &seed.chain_domain(),
                sb,
                daily_limit,
                grant_from_miner,
            );
            let _ = rpc_call(
                node_addr,
                &NodeRpcRequest::RegisterPocket {
                    address,
                    public_key,
                    grant_from_miner,
                    daily_limit,
                    signature,
                },
                LIVE_RPC_TIMEOUT,
            );
        }

        let stealth_meta = xcr_sdk::stealth_keypair(sb).meta_address();
        let vault = VaultState::new(
            Amount::ZERO,
            86_400_000,
            2,
            domain_hash("XCR.GW.LIVE_VAULT.V1", &[sb]),
        );

        let http402_gate =
            crate::agent_pay::Http402Gate::new(stealth_meta.to_uri(), network.chain_id());
        // The one time the checkout reads the history and the receipt book (`checkout_index`).
        let index = super::checkout_index::CheckoutIndex::build(
            &xcr_cli::sidecar_path_for_network(&wallet_path, network, "history"),
            &crate::merchant::receipts_path(&wallet_path),
            sb,
        );
        let derived_agent_seed = domain_hash("XCR.GW.SCOPED_AGENT_SEED.V1", &[sb]).0;
        // The owner's policy for the agent and what it spent today outlive a restart.
        let agent_pocket = crate::agent_pay::ScopedAgentPocket::new(
            Some(ZeroizingSeed::new(derived_agent_seed)),
            crate::agent_pay::ScopedAgentPolicy::default(),
            network,
            node_addr,
        )
        .with_state_file(xcr_cli::sidecar_path_for_network(
            &wallet_path,
            network,
            "agent-policy",
        ));

        Ok(Self {
            wallet_path,
            unlocked_seed: Some(seed),
            encrypted_on_disk,
            pocket_addr,
            stealth_meta,
            published_short_code: None,
            node_addr,
            network_label,
            network,
            vault,
            csrf_token,
            rendered_wallet_html,
            scanned_non_mine: HashSet::new(),
            last_stealth_sweep: None,
            last_sweep_failed: false,
            webhook: None,
            webhook_secret: String::new(),
            unlock_limiter: UnlockRateLimiter::default(),
            invoices: super::invoices::Invoices::default(),
            index,
            sweep_wanted: false,
            http402_gate,
            agent_pocket,
            stream_resources: Vec::new(),
            stream_hub: None,
            micropass: super::micropass::MicropassSession::new(),
        })
    }

    pub(super) fn handle_unlock_or_encrypt(
        &mut self,
        peer_ip: IpAddr,
        password: &str,
    ) -> (&'static str, String) {
        let now = Instant::now();
        if !self.unlock_limiter.check_allowed(peer_ip, now) {
            return (
                "429 Too Many Requests",
                r#"{"ok":false,"error":"too many failed unlock attempts — wait 30 seconds"}"#
                    .to_owned(),
            );
        }
        if password.is_empty() {
            return (
                "400 Bad Request",
                r#"{"ok":false,"error":"enter a non-empty passphrase"}"#.to_owned(),
            );
        }
        if let Some(ref current_seed) = self.unlocked_seed {
            // The same two-slot file `xcr-cli` and the apps write.
            match seal_wallet(current_seed.master(), password) {
                Ok(sealed) => {
                    if let Err(e) = write_wallet_file(&self.wallet_path, &sealed) {
                        return (
                            "500 Internal Server Error",
                            format!(
                                r#"{{"ok":false,"error":"{}"}}"#,
                                json_escape(&e.to_string())
                            ),
                        );
                    }
                    self.encrypted_on_disk = true;
                    (
                        "200 OK",
                        r#"{"ok":true,"message":"✓ Wallet encrypted at rest with the memory-hard two-slot keystore"}"#
                            .to_owned(),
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
        } else {
            let raw = match read_wallet_file(&self.wallet_path) {
                Ok(raw) => raw,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return (
                        "404 Not Found",
                        r#"{"ok":false,"error":"wallet file missing"}"#.to_owned(),
                    );
                }
                Err(e) => {
                    return (
                        "500 Internal Server Error",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    );
                }
            };
            match open_wallet_on_disk(&self.wallet_path, &raw, Some(password)) {
                Ok(seed) => {
                    match Self::from_unlocked(
                        self.wallet_path.clone(),
                        seed,
                        is_encrypted_wallet_bytes(&raw),
                        self.node_addr,
                        self.network_label.clone(),
                        self.network,
                        self.csrf_token.clone(),
                        self.rendered_wallet_html.clone(),
                    ) {
                        Ok(mut reloaded) => {
                            self.unlock_limiter.record_success(peer_ip);
                            reloaded.webhook = self.webhook.clone();
                            reloaded.webhook_secret = self.webhook_secret.clone();
                            // The shop's open invoices outlive a lock and unlock.
                            reloaded.invoices = std::mem::take(&mut self.invoices);
                            reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
                            reloaded.stream_resources = std::mem::take(&mut self.stream_resources);
                            reloaded.stream_hub = self.stream_hub.take();
                            // The micropass window may be open across an unlock: keep its token.
                            std::mem::swap(&mut reloaded.micropass, &mut self.micropass);
                            *self = reloaded;
                            (
                                "200 OK",
                                r#"{"ok":true,"message":"✓ Wallet unlocked"}"#.to_owned(),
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
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.unlock_limiter.record_failure(peer_ip, now);
                    (
                        "403 Forbidden",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    )
                }
                // Not a wrong passphrase (a file a newer version wrote, or one that can't be
                // rewritten): no failed attempt is counted.
                Err(e) => (
                    "500 Internal Server Error",
                    format!(
                        r#"{{"ok":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                ),
            }
        }
    }
}

/// Opens the wallet file at `path`, whose bytes `raw` were just read, the way `xcr-cli` and the
/// apps do. An encrypted file opens with `password` ([`unlock_and_pair`]): an older format
/// (such as a one-slot `XCRENC03` file earlier gateways wrote) is written again as the current
/// two-slot file once it has opened, and the old file is kept beside it as `<name>.v<old>.bak`
/// (owner-only) until the next open in the current format. A plain `XCRSEED1` file opens as it
/// is. A wrong passphrase is [`io::ErrorKind::PermissionDenied`]; a file a newer version wrote
/// is refused and left as it is.
pub(super) fn open_wallet_on_disk(
    path: &Path,
    raw: &[u8],
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    match password {
        Some(pw) if is_encrypted_wallet_bytes(raw) => unlock_and_pair(path, pw).map(|o| o.seed),
        _ => open_wallet_file(path).map(|o| o.seed),
    }
}

pub(super) fn write_plain_seed_file(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&PLAIN_WALLET_MAGIC);
    out.extend_from_slice(seed);
    let written = write_wallet_file(path, &out);
    xcr_crypto::zeroize_bytes(&mut out);
    written
}

/// Seals `seed` under `passphrase` as the two-slot wallet file `xcr-cli` and the apps write
/// (`xcr_sdk::seal_paired_wallet`: the newest format the pinned xcr-core writes).
pub(super) fn seal_wallet(seed: &[u8; 32], passphrase: &str) -> io::Result<Vec<u8>> {
    seal_paired_wallet(seed, passphrase)
        .map(|file| file.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Writes a wallet file so that a crash never leaves half of one and no other user can read
/// it, on Unix or Windows: an owner-only temporary file, `fsync`, then a rename over `path`
/// and a sync of its folder. A wallet file a newer version of Credits wrote is never replaced
/// (`xcr_cli::duress_pin::write_wallet_file`, the same write `xcr-cli` and the apps use).
pub(super) fn write_wallet_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    xcr_cli::duress_pin::write_wallet_file(path, bytes)
}

/// Before a recovery replaces the wallet file at `path` with a different wallet, copies the
/// file that is there to `<path>.replaced-<unix time>.bak` (owner-only), so a wallet whose
/// recovery words were never written down is not lost by recovering another one over it.
/// Returns the backup's path, if one was made.
pub(super) fn back_up_replaced_wallet(path: &Path) -> io::Result<Option<std::path::PathBuf>> {
    let Ok(old) = fs::read(path) else {
        return Ok(None);
    };
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".replaced-{secs}.bak"));
    let backup = std::path::PathBuf::from(name);
    if backup.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", backup.display()),
        ));
    }
    write_wallet_file(&backup, &old)?;
    Ok(Some(backup))
}
