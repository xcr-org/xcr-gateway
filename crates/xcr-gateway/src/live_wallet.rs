// SPDX-License-Identifier: Apache-2.0

//! Live Network-Connected Consumer Wallet & Merchant POS Gateway (`xcr-gateway --testnet --wallet <PATH>`).
//!
//! Includes CSRF session-token protection (`X-XCR-Token`), `XCRENC01` memory-hard wallet lock/unlock,
//! natural decimal `XCR` parsing, AEAD-encrypted local activity history (`<wallet>.history`),
//! zero-click stealth auto-sweeping, visual `@contacts`, QR checkout, and Bearer Cash Vouchers.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{
    Scalar, StealthKeypair, StealthMetaAddress, StealthOutput, decrypt_stealth_memo,
    derive_stealth_output_with_memo_key, domain_hash, encrypt_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2, rpc_call};
use xcr_sdk::{
    AtomicSwapOffer, BearerVoucher, DigitalCheck, EncryptedActivityLog, KeystoreError,
    LimitedKeyGrant, LocalHandleBook, PLAIN_WALLET_MAGIC, PayChanVoucher, PaymentRequestUri,
    QrCode, ShamirShare, SubscriptionBook, TokenIssue, UnlockedSeed, UnsignedColdTransfer,
    ZeroizingSeed, combine_secret_shamir, decode_mnemonic_24, encode_mnemonic_24,
    encrypt_wallet_seed, format_pay_button_json, format_well_known_pay_json, generate_htlc_secret,
    hex_decode_array, is_encrypted_wallet_bytes, multisig_sign_cold_transfer, open_wallet_bytes,
    parse_decimal_xcr, policy_from_uri, sign_check_cancel, sign_check_cash, sign_htlc_lock,
    sign_paychan_open, split_secret_shamir,
};
use xcr_types::{
    Address, Amount, EpochId, FeeSplit, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind,
    VaultState,
};
use xcr_zk::{
    AssociationTree, BlindedCommitment, BulletproofRange64, ProofOfInnocence, StateInclusionProof,
    StateLeaf,
};

use crate::http_guard::{self, Endpoint};
use crate::jsonrpc::handle_jsonrpc_post;
use crate::ui::WALLET_AND_POS_HTML;
use crate::webhook::{EMBED_CHECKOUT_JS, dispatch_signed_webhook};
use crate::{
    check_csrf_request_allowed, generate_csrf_token, json_escape, percent_decode, query_param,
    write_http_response,
};

const LIVE_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const STEALTH_SWEEP_DEBOUNCE: Duration = Duration::from_millis(1_000);
/// Smallest payment the shop covers the network fee for (0.01 XCR).
const COVER_FEE_MIN_PAYMENT_BITS: u64 = 10_000;
const MAX_UNLOCK_FAILURES_PER_WINDOW: u32 = 5;
const UNLOCK_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const UNLOCK_LOCKOUT_DURATION: Duration = Duration::from_secs(30);

#[derive(Default)]
struct UnlockRateLimiter {
    attempts: HashMap<IpAddr, (u32, Instant)>,
}

impl UnlockRateLimiter {
    fn check_allowed(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(&(fails, until)) = self.attempts.get(&ip) {
            if now < until {
                return fails < MAX_UNLOCK_FAILURES_PER_WINDOW;
            }
            self.attempts.remove(&ip);
        }
        true
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) {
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

    fn record_success(&mut self, ip: IpAddr) {
        self.attempts.remove(&ip);
    }
}

struct LiveWalletGateway {
    wallet_path: PathBuf,
    /// The unlocked wallet; its keys are the ones for `network` ([`UnlockedSeed`]).
    unlocked_seed: Option<UnlockedSeed>,
    encrypted_on_disk: bool,
    pocket_addr: Address,
    stealth_meta: StealthMetaAddress,
    node_addr: SocketAddr,
    /// Short code of `stealth_meta` once published to the node (`xcrsid1_`).
    published_short_code: Option<String>,
    network_label: String,
    /// The network this gateway serves, which picks the wallet's keys.
    network: NetworkProfile,
    vault: VaultState,
    clean_tree: AssociationTree,
    clean_note: BlindedCommitment,
    csrf_token: String,
    rendered_wallet_html: String,
    scanned_non_mine: HashSet<Address>,
    last_stealth_sweep: Option<Instant>,
    webhook_url: Option<String>,
    webhook_secret: String,
    unlock_limiter: UnlockRateLimiter,
    issued_invoices: std::collections::BTreeMap<String, u64>,
    http402_gate: crate::agent_pay::Http402Gate,
    agent_pocket: crate::agent_pay::ScopedAgentPocket,
}

impl LiveWalletGateway {
    fn open(
        wallet_path: &Path,
        initial_password: Option<&str>,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
    ) -> io::Result<Self> {
        let csrf_token = generate_csrf_token();
        let rendered_wallet_html = WALLET_AND_POS_HTML.replace("__XCR_CSRF_TOKEN__", &csrf_token);
        if wallet_path.exists() {
            let raw = fs::read(wallet_path)?;
            let encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
            match open_wallet_bytes(&raw, initial_password) {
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
                Err(KeystoreError::PasswordRequired) => Ok(Self {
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
                    clean_tree: AssociationTree::new(4),
                    clean_note: BlindedCommitment::commit(Amount::ZERO, &[0u8; 32]),
                    csrf_token,
                    rendered_wallet_html,
                    scanned_non_mine: HashSet::new(),
                    last_stealth_sweep: None,
                    webhook_url: None,
                    webhook_secret: String::new(),
                    unlock_limiter: UnlockRateLimiter::default(),
                    issued_invoices: std::collections::BTreeMap::new(),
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
                }),
                Err(e) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    e.to_string(),
                )),
            }
        } else {
            if let Some(parent) = wallet_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let seed = xcr_sdk::new_master_seed();
            let encrypted_on_disk = if let Some(pw) = initial_password.filter(|p| !p.is_empty()) {
                // Independent random salt: the salt is stored in clear, so it must never be seed bytes.
                let salt = xcr_crypto::os_random_16();
                let sealed = encrypt_wallet_seed(&seed, pw, salt, 1)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                fs::write(wallet_path, sealed)?;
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
    fn from_unlocked(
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
            let _ = rpc_call(
                node_addr,
                &NodeRpcRequest::RegisterPocket {
                    address: pocket_addr,
                    public_key: pocket_kp.public_key(),
                    grant_from_miner: Amount::from_credits(20).unwrap(),
                    daily_limit: Amount::from_credits(25).unwrap(),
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
        let mut clean_tree = AssociationTree::new(4);
        let clean_note = BlindedCommitment::commit(Amount::from_credits(25).unwrap(), sb);
        clean_tree.set_clean_leaf(0, clean_note);

        let http402_gate =
            crate::agent_pay::Http402Gate::new(stealth_meta.to_uri(), network.chain_id());
        let derived_agent_seed = domain_hash("XCR.GW.SCOPED_AGENT_SEED.V1", &[sb]).0;
        let agent_pocket = crate::agent_pay::ScopedAgentPocket::new(
            Some(ZeroizingSeed::new(derived_agent_seed)),
            crate::agent_pay::ScopedAgentPolicy::default(),
            network,
            node_addr,
        );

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
            clean_tree,
            clean_note,
            csrf_token,
            rendered_wallet_html,
            scanned_non_mine: HashSet::new(),
            last_stealth_sweep: None,
            webhook_url: None,
            webhook_secret: String::new(),
            unlock_limiter: UnlockRateLimiter::default(),
            issued_invoices: std::collections::BTreeMap::new(),
            http402_gate,
            agent_pocket,
        })
    }

    fn handle_unlock_or_encrypt(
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
            // Encrypt wallet on disk with `XCRENC03` (`16 MiB` memory-hard KDF)!
            let salt = xcr_crypto::os_random_16();
            match encrypt_wallet_seed(current_seed.master(), password, salt, 1) {
                Ok(sealed) => {
                    if let Err(e) = fs::write(&self.wallet_path, sealed) {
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
                        r#"{"ok":true,"message":"✓ Wallet encrypted at rest with XCRENC03 16 MiB memory-hard KDF"}"#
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
            let Ok(raw) = fs::read(&self.wallet_path) else {
                return (
                    "404 Not Found",
                    r#"{"ok":false,"error":"wallet file missing"}"#.to_owned(),
                );
            };
            match open_wallet_bytes(&raw, Some(password)) {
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
                            reloaded.webhook_url = self.webhook_url.clone();
                            reloaded.webhook_secret = self.webhook_secret.clone();
                            reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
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
                Err(e) => {
                    self.unlock_limiter.record_failure(peer_ip, now);
                    (
                        "403 Forbidden",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    )
                }
            }
        }
    }

    fn state_json(&self) -> String {
        let locked = self.unlocked_seed.is_none();
        let (epoch, supply, burned, root) =
            match rpc_call(self.node_addr, &NodeRpcRequest::GetStatus, LIVE_RPC_TIMEOUT) {
                Ok(NodeRpcResponse::Status {
                    epoch,
                    circulating_supply,
                    total_burned,
                    state_root,
                    ..
                }) => (epoch, circulating_supply, total_burned, state_root),
                _ => (EpochId(0), Amount::ZERO, Amount::ZERO, Hash32::ZERO),
            };

        let (balance, nonce, daily_limit) = if locked {
            (Amount::ZERO, 0, Amount::ZERO)
        } else {
            match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetPocket {
                    address: self.pocket_addr,
                },
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::PocketInfo {
                    found: true,
                    balance,
                    nonce,
                    daily_limit,
                }) => (balance, nonce, daily_limit),
                _ => (Amount::ZERO, 0, Amount::from_credits(250).unwrap()),
            }
        };

        let mut pending_items = String::new();
        for (idx, w) in self.vault.pending.iter().enumerate() {
            if idx > 0 {
                pending_items.push(',');
            }
            pending_items.push_str(&format!(
                r#"{{"id":{},"amount":"{}"}}"#,
                w.id,
                w.amount.format_symbolic()
            ));
        }

        format!(
            r#"{{"locked":{},"encrypted_on_disk":{},"epoch":{},"phase":"{}","circulating_supply":"{}","total_burned":"{}","state_root":"{}","pocket_address":"{}","stealth_uri":"{}","pocket_balance":"{}","pocket_daily_spent":"{}","pocket_daily_limit":"{}","pocket_nonce":{},"vault_balance":"{}","vault_pending":[{}]}}"#,
            locked,
            self.encrypted_on_disk,
            epoch.0,
            json_escape(&self.network_label),
            supply.format_symbolic(),
            burned.format_symbolic(),
            root,
            if locked {
                String::from("locked")
            } else {
                self.pocket_addr.to_string()
            },
            if locked {
                String::from("unlock-wallet-to-view")
            } else {
                self.stealth_meta.to_uri()
            },
            balance.format_symbolic(),
            Amount::ZERO.format_symbolic(),
            daily_limit.format_symbolic(),
            nonce,
            self.vault.balance.format_symbolic(),
            pending_items
        )
    }

    fn sidecar_path(&self, ext: &str) -> PathBuf {
        xcr_cli::sidecar_path_for_network(&self.wallet_path, self.network, ext)
    }

    fn history_json(&self) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"entries":[]}"#.to_owned();
        };
        let log = EncryptedActivityLog::load(&self.sidecar_path("history"), seed.as_bytes());
        let items: Vec<String> = log
            .entries()
            .iter()
            .map(|e| {
                format!(
                    r#"{{"ts":{},"kind":"{}","amount":"{}","reference":"{}","memo":"{}"}}"#,
                    e.timestamp_unix,
                    json_escape(&e.kind),
                    e.amount.format_symbolic(),
                    json_escape(&e.reference),
                    json_escape(&e.memo)
                )
            })
            .collect();
        format!(r#"{{"entries":[{}]}}"#, items.join(","))
    }

    fn contacts_json(&self) -> String {
        let book = LocalHandleBook::load(&self.sidecar_path("aliases"));
        let items: Vec<String> = book
            .entries()
            .iter()
            .map(|(a, u)| {
                format!(
                    r#"{{"alias":"{}","uri":"{}"}}"#,
                    json_escape(a),
                    json_escape(u)
                )
            })
            .collect();
        format!(r#"{{"contacts":[{}]}}"#, items.join(","))
    }

    fn handle_add_contact(&self, alias: &str, uri: &str) -> String {
        let clean_alias = alias.trim().trim_start_matches('@');
        if clean_alias.is_empty() {
            return r#"{"saved":false,"error":"enter a contact name"}"#.to_owned();
        }
        let book_path = self.sidecar_path("aliases");
        let mut book = LocalHandleBook::load(&book_path);
        let resolved_uri = if StealthMetaAddress::from_uri(uri.trim()).is_some() {
            uri.trim().to_owned()
        } else {
            // Never save a contact we can't resolve: it would point every later payment at
            // an address nobody can spend from.
            match self.resolve_target(uri, "") {
                Ok((meta, _, _)) => meta.to_uri(),
                Err(e) => {
                    return format!(r#"{{"saved":false,"error":"{}"}}"#, json_escape(&e));
                }
            }
        };
        if !book.upsert(clean_alias, &resolved_uri) {
            return r#"{"saved":false,"error":"invalid stealth destination"}"#.to_owned();
        }
        let _ = book.save(&book_path);
        format!(r#"{{"saved":true,"alias":"{}"}}"#, json_escape(clean_alias))
    }

    fn handle_light_verify(&self) -> String {
        if self.unlocked_seed.is_none() {
            return r#"{"verified":false,"proof_bytes":0,"root":"locked"}"#.to_owned();
        }
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetLightAccountProof {
                address: self.pocket_addr,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::LightAccountProof {
                found: true,
                authenticated_root,
                balance,
                nonce,
                inclusion_proof_bytes,
            }) => {
                let verified =
                    StateInclusionProof::from_bytes(&inclusion_proof_bytes).is_some_and(|branch| {
                        branch.verify(
                            &StateLeaf {
                                address: self.pocket_addr,
                                balance,
                                nonce,
                            },
                            &authenticated_root,
                        )
                    });
                format!(
                    r#"{{"verified":{},"proof_bytes":{},"root":"{}"}}"#,
                    verified,
                    inclusion_proof_bytes.len(),
                    authenticated_root
                )
            }
            _ => r#"{"verified":false,"proof_bytes":0,"root":"unavailable"}"#.to_owned(),
        }
    }

    /// Resolves a recipient (or, when it's blank, the invoice text) with the resolver every
    /// wallet shares, using this wallet's saved contacts and node. Unrecognised text is an
    /// error, never a hashed address.
    /// What this wallet asks payers to scan: its short code (`xcrsid1_`) once its stealth address
    /// is published to the node, giving a small QR code; otherwise the full address.
    fn receive_code(&mut self) -> String {
        let meta = self.stealth_meta.clone();
        if let Some(code) = &self.published_short_code
            && *code == meta.short_code()
        {
            return code.clone();
        }
        if let Ok(NodeRpcResponse::StealthAddressPublished { id }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::PublishStealthAddress {
                meta_bytes: meta.to_bytes(),
            },
            LIVE_RPC_TIMEOUT,
        ) && id == meta.id()
        {
            let code = meta.short_code();
            self.published_short_code = Some(code.clone());
            return code;
        }
        meta.to_uri()
    }

    fn resolve_target(
        &self,
        raw: &str,
        invoice_fallback: &str,
    ) -> Result<(StealthMetaAddress, Option<Amount>, Option<String>), String> {
        let target = if raw.trim().is_empty() {
            invoice_fallback
        } else {
            raw
        };
        xcr_cli::resolve_recipient_destination(Some(&self.wallet_path), target, self.node_addr)
            .map_err(|e| e.to_string())
    }

    fn handle_pay(
        &mut self,
        base_amount: Amount,
        invoice: &str,
        recipient: &str,
        regulated: bool,
    ) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked — enter passphrase first"}"#
                .to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if base_amount.is_zero() {
            return r#"{"accepted":false,"error":"invalid XCR amount"}"#.to_owned();
        }
        let fee = Amount::from_bits(500);

        let mut kp = xcr_sdk::pocket_keypair(master_seed);

        let Ok(NodeRpcResponse::PocketInfo {
            found: true, nonce, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetPocket {
                address: self.pocket_addr,
            },
            LIVE_RPC_TIMEOUT,
        )
        else {
            return r#"{"accepted":false,"error":"wallet Pocket not found on target node"}"#
                .to_owned();
        };

        let (target_meta, uri_amt, uri_memo) = match self.resolve_target(recipient, invoice) {
            Ok(t) => t,
            Err(e) => {
                return format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let amount = uri_amt.filter(|a| !a.is_zero()).unwrap_or(base_amount);
        let effective_memo = if !invoice.trim().is_empty() {
            invoice.trim().to_owned()
        } else {
            uri_memo.unwrap_or_default()
        };

        let eph_seed = domain_hash(
            "XCR.CLI.EPH.V1",
            &[
                master_seed,
                &nonce.to_le_bytes(),
                recipient.as_bytes(),
                effective_memo.as_bytes(),
            ],
        )
        .0;
        let Some((stealth_out, shared_secret, memo_key)) =
            derive_stealth_output_with_memo_key(&target_meta, &eph_seed)
        else {
            return r#"{"ok":false,"error":"recipient stealth address has an invalid ML-KEM key"}"#
                .to_owned();
        };

        let gamma = Scalar::hash_from_parts(
            "XCR.CLI.BP_GAMMA.V1",
            &[&shared_secret, &nonce.to_le_bytes()],
        );
        let bp_seed = domain_hash(
            "XCR.CLI.BP_SEED.V1",
            &[&shared_secret, &nonce.to_le_bytes()],
        )
        .0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
        };
        let bp_bytes = bp_proof.to_bytes();

        let (innocence_nullifier, zk_verified) = if regulated {
            let root = self.clean_tree.root();
            let path = self.clean_tree.inclusion_path(0).unwrap();
            let ctx = format!("{effective_memo}:{nonce}");
            if let Some(poi) =
                ProofOfInnocence::generate(master_seed, self.clean_note, path, root, ctx.as_bytes())
            {
                let ok = poi.verify(&root, ctx.as_bytes());
                (Some(poi.nullifier), ok)
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };

        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
        let kind = TransactionKind::FastTransfer {
            from: self.pocket_addr,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount,
            fee,
            nonce,
            commitment: commitment_hash,
            innocence_nullifier,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);

        let req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: sig_bytes,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes.clone(),
        };

        match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                ..
            }) => {
                let encrypted_memo = encrypt_stealth_memo(&memo_key, &effective_memo);
                let _ = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                );
                self.last_stealth_sweep = None;
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "sent",
                    amount,
                    tx_id.to_hex(),
                    &effective_memo,
                );
                let fs = FeeSplit::compute(fee);
                format!(
                    r#"{{"accepted":true,"tx_id":"{}","latency_ms":{},"bulletproof_bytes":{},"fee_worker":"{}","fee_endurance":"{}","fee_burned":"{}","zk_verified":{},"decrypted_invoice":"{}","state_root":"{}"}}"#,
                    tx_id,
                    finality_latency_ms,
                    bp_bytes.len(),
                    fee_worker,
                    fs.endurance_deposit,
                    fee_burned,
                    zk_verified,
                    json_escape(&effective_memo),
                    new_state_root
                )
            }
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: false,
                message,
                ..
            }) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&message)
            ),
            Ok(other) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"accepted":false,"error":"RPC error: {}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    fn sweep_gateway_stealth_outputs(&mut self, force: bool) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        };
        if !force
            && self
                .last_stealth_sweep
                .is_some_and(|t| t.elapsed() < STEALTH_SWEEP_DEBOUNCE)
        {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        }
        self.last_stealth_sweep = Some(Instant::now());

        let master_seed = *seed_guard.as_bytes();
        let pocket_kp = xcr_sdk::pocket_keypair(&master_seed);
        let stealth_kp = xcr_sdk::stealth_keypair(&master_seed);

        let outputs: Vec<StealthOutputRecordV2> = match xcr_net::fetch_all_stealth_outputs(
            self.node_addr,
            Duration::from_millis(2_500),
        ) {
            Ok(outputs) => outputs,
            Err(_) => match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetStealthOutputs,
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::StealthOutputs { outputs }) => outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                    .collect(),
                _ => {
                    return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#
                        .to_owned();
                }
            },
        };

        if self.scanned_non_mine.len() > 100_000 {
            self.scanned_non_mine.clear();
        }

        let scanned = outputs.len();
        let mut claimed_count = 0usize;
        let mut claimed_sum = Amount::ZERO;
        let mut memos_json = Vec::new();
        // Check every new output in parallel first, then claim the matches in order.
        let (fresh, memos): (Vec<StealthOutput>, Vec<Vec<u8>>) = outputs
            .into_iter()
            .filter(|o| !self.scanned_non_mine.contains(&o.0))
            .map(
                |(one_time_address, _, ephemeral_pub, view_tag, enc_memo, kem_ciphertext)| {
                    (
                        StealthOutput {
                            ephemeral_pub,
                            kem_ciphertext,
                            view_tag,
                            one_time_address,
                        },
                        enc_memo,
                    )
                },
            )
            .unzip();
        let opened = stealth_kp.scan_and_open_many_with_memo_key(&fresh);
        for ((cand, enc_memo), opened_keys) in fresh.iter().zip(memos).zip(opened) {
            let one_time_address = cand.one_time_address;
            if let Some((kdf, memo_key)) = opened_keys {
                let dec_memo = decrypt_stealth_memo(&memo_key, &enc_memo)
                    .or_else(|| decrypt_stealth_memo(&kdf, &enc_memo));
                let sig64 = stealth_kp.sign_claim(&one_time_address, &self.pocket_addr);
                if let Ok(NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    ..
                }) = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::ClaimStealthUtxo {
                        one_time_address,
                        claimant_pocket: self.pocket_addr,
                        claimant_pubkey: pocket_kp.public_key(),
                        spend_pub: stealth_kp.meta_address().spend_pub,
                        kdf,
                        claim_signature: sig64,
                    },
                    LIVE_RPC_TIMEOUT,
                ) {
                    claimed_count += 1;
                    claimed_sum = claimed_sum.saturating_add(claimed_amount);
                    EncryptedActivityLog::append_and_persist(
                        &self.sidecar_path("history"),
                        &master_seed,
                        "received",
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.as_deref().unwrap_or(""),
                    );
                    if let Some(ref wh_url) = self.webhook_url {
                        let u = wh_url.clone();
                        let sec = self.webhook_secret.clone();
                        let ot_s = one_time_address.short_hex();
                        let m_s = dec_memo.clone().unwrap_or_default();
                        std::thread::spawn(move || {
                            let _ = dispatch_signed_webhook(&u, &sec, claimed_amount, &ot_s, &m_s);
                        });
                    }
                    if let Some(m) = dec_memo {
                        memos_json.push(format!("\"{}\"", json_escape(&m)));
                    }
                }
            } else {
                self.scanned_non_mine.insert(one_time_address);
            }
        }
        format!(
            r#"{{"scanned":{},"claimed":{},"amount":"{}","memos":[{}]}}"#,
            scanned,
            claimed_count,
            claimed_sum.format_symbolic(),
            memos_json.join(",")
        )
    }

    fn handle_scan_stealth(&mut self) -> String {
        self.sweep_gateway_stealth_outputs(true)
    }

    fn handle_voucher_create(&self, amount: Amount, memo: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if amount.is_zero() {
            return r#"{"accepted":false,"error":"invalid XCR amount"}"#.to_owned();
        }
        let fee = Amount::from_bits(500);
        let mut kp = xcr_sdk::pocket_keypair(master_seed);

        let Ok(NodeRpcResponse::PocketInfo {
            found: true, nonce, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetPocket {
                address: self.pocket_addr,
            },
            LIVE_RPC_TIMEOUT,
        )
        else {
            return r#"{"accepted":false,"error":"Pocket not registered"}"#.to_owned();
        };

        let os_ent = xcr_crypto::os_random_32();
        let secret = domain_hash(
            "XCR.GW.VOUCHER_SK.V1",
            &[master_seed, &nonce.to_le_bytes(), &os_ent],
        )
        .0;
        let voucher = BearerVoucher::new(
            secret,
            Some(amount),
            if memo.trim().is_empty() {
                None
            } else {
                Some(memo.trim().to_owned())
            },
        );
        let (stealth_out, kdf, _, _) = voucher.derive_claim_material();

        let gamma =
            Scalar::hash_from_parts("XCR.CLI.VOUCHER_GAMMA.V1", &[&kdf, &nonce.to_le_bytes()]);
        let bp_seed = domain_hash("XCR.CLI.VOUCHER_BP.V1", &[&kdf, &nonce.to_le_bytes()]).0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
        };
        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
        let kind = TransactionKind::FastTransfer {
            from: self.pocket_addr,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount,
            fee,
            nonce,
            commitment: commitment_hash,
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id: tx_id,
                    kind,
                    signature_bytes: sig_bytes,
                },
                value_commitment: v_commit.to_bytes(),
                bulletproof_672: bp_proof.to_bytes(),
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            }) => {
                let uri = voucher.to_uri();
                let encrypted_memo = encrypt_stealth_memo(&kdf, memo);
                let _ = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                );
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_out",
                    amount,
                    &uri,
                    memo,
                );
                format!(
                    r#"{{"accepted":true,"uri":"{}","tx_id":"{}","latency_ms":{}}}"#,
                    json_escape(&uri),
                    tx_id,
                    finality_latency_ms
                )
            }
            Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => {
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"voucher RPC failed"}"#.to_owned(),
        }
    }

    fn handle_voucher_claim(&self, uri: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        let Some(voucher) = BearerVoucher::parse(uri) else {
            return r#"{"accepted":false,"error":"invalid xcr://claim# voucher URI"}"#.to_owned();
        };
        let pocket_kp = xcr_sdk::pocket_keypair(master_seed);
        let (one_time_address, spend_pub, kdf, claim_signature) =
            voucher.sign_claim_for(&self.pocket_addr);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket: self.pocket_addr,
                claimant_pubkey: pocket_kp.public_key(),
                spend_pub,
                kdf,
                claim_signature,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                ..
            }) => {
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_in",
                    claimed_amount,
                    one_time_address.short_hex(),
                    voucher.memo.as_deref().unwrap_or(""),
                );
                format!(
                    r#"{{"accepted":true,"amount":"{}"}}"#,
                    claimed_amount.format_symbolic()
                )
            }
            Ok(NodeRpcResponse::StealthClaimReceipt { message, .. }) => {
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"claim RPC failed"}"#.to_owned(),
        }
    }

    fn is_wallet_encrypted_on_disk(&self) -> bool {
        self.encrypted_on_disk
            || fs::read(&self.wallet_path)
                .map(|b| is_encrypted_wallet_bytes(&b))
                .unwrap_or(false)
    }

    fn persist_seed_preserving_encryption(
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
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            let sealed =
                encrypt_wallet_seed(seed, pw, xcr_crypto::os_random_16(), 1).map_err(|e| {
                    (
                        "400 Bad Request",
                        format!(
                            r#"{{"recovered":false,"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    )
                })?;
            fs::write(&self.wallet_path, sealed).map_err(|e| {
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

    fn handle_recover(&mut self, phrase: &str, password: Option<&str>) -> (&'static str, String) {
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
                reloaded.webhook_url = self.webhook_url.clone();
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
    fn handle_backup(&mut self, from_wallet_page: bool, password: &str) -> (&'static str, String) {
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

    fn handle_shamir_split(&mut self, k: u8, n: u8, password: &str) -> (&'static str, String) {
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

    fn handle_shamir_combine(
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
                        reloaded.webhook_url = self.webhook_url.clone();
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

    fn handle_cold_sign(&self, unsigned_uri: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"unlock wallet first"}"#.to_owned();
        };
        let Some(u) = UnsignedColdTransfer::from_uri(unsigned_uri) else {
            return r#"{"ok":false,"error":"invalid xcrunsigned1_ URI"}"#.to_owned();
        };
        match u.sign_offline(seed.as_bytes()) {
            Ok(signed) => format!(
                r#"{{"ok":true,"amount":"{}","nonce":{},"signed_uri":"{}"}}"#,
                u.amount.format_symbolic(),
                u.nonce,
                signed.to_uri()
            ),
            Err(e) => format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    fn subs_json(&self) -> String {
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

    fn handle_sub_add(&self, label: &str, to: &str, amount: Amount, interval_secs: u64) -> String {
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

    fn handle_sub_cancel(&self, id: u64) -> String {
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

    fn handle_sub_run(&mut self) -> String {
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

    fn handle_pay_multi(&mut self, batch_raw: &str) -> String {
        // Check every recipient before paying anyone, so a bad leg can't leave the batch
        // half sent.
        for leg in batch_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let dest = leg.split(':').next().unwrap_or("").trim();
            if let Err(e) = self.resolve_target(dest, "") {
                return format!(
                    r#"{{"ok":false,"error":"{}: nothing was sent"}}"#,
                    json_escape(&e)
                );
            }
        }
        let mut count = 0usize;
        for leg in batch_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut parts = leg.splitn(3, ':');
            let dest = parts.next().unwrap_or("").trim();
            let amt_s = parts.next().unwrap_or("").trim();
            let note = parts.next().unwrap_or("Batch");
            let Some(amt) = parse_decimal_xcr(amt_s).filter(|a| !a.is_zero()) else {
                return format!(
                    r#"{{"ok":false,"error":"invalid leg {}"}}"#,
                    json_escape(leg)
                );
            };
            let res = self.handle_pay(amt, note, dest, false);
            if !res.contains(r#""accepted":true"#) {
                return res;
            }
            count += 1;
        }
        format!(r#"{{"ok":true,"settled":{count}}}"#)
    }

    fn checkout_status_json(&mut self, inv: &str, min_bits: u64) -> String {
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
            .map(|issued| {
                // Stealth UTXO sweeps deduct the merchant's small on-chain claim fee (`10` bits)
                // from `claimed_amount`; allow up to `1,000` bits (`0.001 XCR`) of sweep fee while
                // still strictly rejecting dust/underpayment spoofing.
                issued
                    .saturating_sub(xcr_types::MIN_BASE_FEE_BITS.saturating_mul(100))
                    .max(issued / 2)
            })
            .unwrap_or(0)
            .max(min_bits)
            .max(1);
        let log = EncryptedActivityLog::load(&self.sidecar_path("history"), seed.as_bytes());
        let settled_bits: u64 = log
            .entries()
            .iter()
            .filter(|e| e.kind == "received" && memo_names_reference(&e.memo, inv))
            .map(|e| e.amount.bits())
            .fold(0u64, u64::saturating_add);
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
    fn handle_cover_fee(&mut self, code: &str) -> String {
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

    fn resolve_pocket_target(&self, s: &str) -> Option<Address> {
        let t = s.trim();
        if t.len() == 64
            && let Some(raw) = decode_hex32_gw(t)
        {
            return Some(Address::from_bytes(raw));
        }
        if let Ok(NodeRpcResponse::InspectResult {
            kind: 1, address, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::InspectQuery {
                query: t.to_owned(),
            },
            LIVE_RPC_TIMEOUT,
        ) {
            return Some(address);
        }
        None
    }

    /// Signs an `xcrunsigned1_` transfer from a multisig account as one member (this wallet),
    /// returning the `xcrshare1_` member signature for the combiner (`docs/QUANTUM_READINESS.md`
    /// item 10).
    fn handle_multisig_sign(&self, policy_uri: &str, unsigned_uri: &str) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(policy) = policy_from_uri(policy_uri) else {
            return r#"{"ok":false,"error":"invalid xcrmsig1_ policy"}"#.to_owned();
        };
        let Some(u) = UnsignedColdTransfer::from_uri(unsigned_uri) else {
            return r#"{"ok":false,"error":"invalid xcrunsigned1_ URI"}"#.to_owned();
        };
        match multisig_sign_cold_transfer(&policy, seed.as_bytes(), &u) {
            Ok(share) => format!(r#"{{"ok":true,"share_uri":"{}"}}"#, share.to_uri()),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    fn handle_htlc_lock_and_offer(
        &self,
        to_str: &str,
        amount: Amount,
        asset: &str,
        counter_amt: &str,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(recipient) = self.resolve_pocket_target(to_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable recipient handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.HTLC.V1", &[&os_ent]).0;
        let (preimage, hashlock) = generate_htlc_secret(&ent);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let exp = now.saturating_add(3_600);
        // Public salt must not reveal bytes of the HTLC preimage entropy.
        let salt = xcr_crypto::os_random_16();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
            seed.as_bytes(),
            &recipient,
            amount,
            fee,
            &hashlock,
            exp,
            salt,
        );
        if let Ok(offer) = AtomicSwapOffer::sign_new(
            seed.as_bytes(),
            amount,
            asset,
            counter_amt,
            hashlock,
            3_600,
            exp,
        ) {
            let _ = rpc_call(
                self.node_addr,
                &NodeRpcRequest::PostSwapOffer {
                    offer_bytes: offer.to_bytes(),
                },
                LIVE_RPC_TIMEOUT,
            );
        }
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::LockHtlc {
                escrow_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                fee,
                hashlock,
                expiry_unix: exp,
                salt,
                sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => format!(
                r#"{{"ok":true,"escrow_id":"{}","preimage":"{}","hashlock":"{}"}}"#,
                escrow_id,
                Hash32(preimage),
                hashlock
            ),
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"HTLC RPC failed"}"#.to_owned(),
        }
    }

    fn handle_paychan_open(&self, payee_str: &str, deposit: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(payee) = self.resolve_pocket_target(payee_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable payee handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.CHAN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (payer, payer_pubkey, channel_id, sig65) = sign_paychan_open(
            seed.as_bytes(),
            &payee,
            deposit,
            fee,
            now.saturating_add(3_600),
            salt,
        );
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee,
                deposit,
                fee,
                expiry_unix: now.saturating_add(3_600),
                salt,
                sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"channel_id":"{}"}}"#, channel_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"PayChan open RPC failed"}"#.to_owned(),
        }
    }

    fn handle_paychan_tick(&self, cid_hex: &str, cumulative: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(raw) = decode_hex32_gw(cid_hex.trim()) else {
            return r#"{"ok":false,"error":"Invalid 64-hex channel_id"}"#.to_owned();
        };
        let v = PayChanVoucher::sign_tick(seed.as_bytes(), Hash32::from_bytes(raw), cumulative);
        format!(r#"{{"ok":true,"voucher":"{}"}}"#, v.to_uri())
    }

    fn handle_paychan_close(&self, voucher_uri: &str) -> String {
        let Some(v) = PayChanVoucher::from_uri(voucher_uri) else {
            return r#"{"ok":false,"error":"Invalid xcrchan1_ voucher"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClosePayChannel {
                channel_id: v.channel_id,
                cumulative_amount: v.cumulative_amount,
                voucher_sig65: v.signature_65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"message":"PayChan close failed"}"#.to_owned(),
        }
    }

    fn handle_check_issue(&self, payee_str: &str, max_amount: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(payee) = self.resolve_pocket_target(payee_str) else {
            return r#"{"ok":false,"error":"Unknown or unresolvable payee handle/address"}"#
                .to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.CHK.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(86_400);
        match DigitalCheck::issue(seed.as_bytes(), payee, max_amount, exp, salt) {
            Ok(chk) => format!(
                r#"{{"ok":true,"check_id":"{}","uri":"{}"}}"#,
                chk.check_id,
                chk.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    fn handle_check_cash_or_cancel(&self, uri: &str, actual: Amount, cancel: bool) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(chk) = DigitalCheck::from_uri(uri) else {
            return r#"{"ok":false,"error":"Invalid xcrcheck1_ URI"}"#.to_owned();
        };
        let (actor_pubkey, actor_sig65, send_amt) = if cancel {
            let (_, pk, sig) = sign_check_cancel(seed.as_bytes(), &chk.check_id);
            (pk, sig, Amount::ZERO)
        } else {
            match sign_check_cash(seed.as_bytes(), &chk, actual) {
                Ok((pk, sig)) => (pk, sig, actual),
                Err(e) => return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
            }
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: cancel,
                check_bytes: chk.to_bytes().to_vec(),
                check_id: chk.check_id,
                actor_pubkey,
                actual_amount: send_amt,
                actor_sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"error":"Check RPC failed"}"#.to_owned(),
        }
    }

    fn handle_session_issue(&self, max_spend: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.SESS.V1", &[&os_ent]).0;
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(7_200);
        match LimitedKeyGrant::issue(seed.as_bytes(), max_spend, None, exp, ent) {
            Ok(g) => format!(
                r#"{{"ok":true,"session_id":"{}","uri":"{}"}}"#,
                g.session_id,
                g.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    fn handle_asset_mint(&self, ticker: &str, supply: u64) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.TOKEN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let Ok(mint) = TokenIssue::sign_new(seed.as_bytes(), ticker, supply, 0, fee, salt) else {
            return r#"{"ok":false,"error":"Invalid ticker or supply"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::IssueToken {
                asset_id: mint.asset_id,
                issuer: mint.issuer,
                issuer_pubkey: mint.issuer_pubkey,
                ticker: mint.ticker,
                total_supply: mint.total_supply,
                decimals: mint.decimals,
                fee: mint.fee,
                salt: mint.salt,
                sig65: mint.sig65,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"asset_id":"{}"}}"#, mint.asset_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"Mint RPC failed"}"#.to_owned(),
        }
    }
}

/// True if a received payment's memo is for order `reference`, exactly: `ORDER-1` never matches
/// a payment for `ORDER-10`. Wallets write the reference alone, as `<reference>: <memo>` when the
/// payment request also had a memo (`xcr_sdk::resolve_stealth_target`), and this gateway records
/// covered-fee payments as `<reference> (fee covered)`.
fn memo_names_reference(memo: &str, reference: &str) -> bool {
    !reference.is_empty()
        && memo.strip_prefix(reference).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(": ") || rest == " (fee covered)"
        })
}

fn decode_hex32_gw(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s)
}

fn body_string_param(body: &str, key: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        xcr_sdk::checkout::json_string_field(trimmed, key)
    } else {
        query_param(trimmed, key).map(percent_decode)
    }
}

fn body_u8_param(body: &str, key: &str) -> Option<u8> {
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

fn write_plain_seed_file(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&PLAIN_WALLET_MAGIC);
    out.extend_from_slice(seed);
    fs::write(path, out)
}

/// The `Host:` header of a raw HTTP request, if it's a plain host or host:port.
fn request_host(raw_http: &str) -> Option<String> {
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

fn parse_amount_or_chips(query: &str, default_chips: u64) -> Amount {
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

/// Serves the Browser Wallet & Merchant POS Terminal connected to a live UDP `xcr-node` on
/// `network`, whose keys the wallet uses ([`xcr_sdk::network_seed`]).
pub fn serve_live_wallet_gateway(
    listener: TcpListener,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_password(
        listener,
        wallet_path,
        None,
        node_addr,
        network_label,
        network,
    )
}

/// Serves the Browser Wallet & Merchant POS Terminal with an optional initial `XCRENC01` passphrase.
pub fn serve_live_wallet_gateway_with_password(
    listener: TcpListener,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_full(
        listener,
        wallet_path,
        initial_password,
        node_addr,
        network_label,
        network,
        None,
        String::new(),
    )
}

/// Serves the full Browser Wallet, Embeddable Checkout JS, and HMAC-Signed Webhook Merchant Gateway.
///
/// With a `webhook_url`, `webhook_secret` must pass [`crate::webhook::check_webhook_secret`]
/// (not the retired public default, at least 16 characters), or this returns `InvalidInput`
/// without serving anything.
#[allow(clippy::too_many_arguments)]
pub fn serve_live_wallet_gateway_full(
    listener: TcpListener,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    webhook_url: Option<String>,
    webhook_secret: String,
) -> io::Result<()> {
    if webhook_url.is_some() {
        crate::webhook::check_webhook_secret(&webhook_secret)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let mut gw = LiveWalletGateway::open(
        wallet_path,
        initial_password,
        node_addr,
        network_label,
        network,
    )?;
    gw.webhook_url = webhook_url;
    gw.webhook_secret = webhook_secret;
    let rendered_wallet_html = gw.rendered_wallet_html.clone();
    let relay_desk = std::sync::Arc::new(std::sync::Mutex::new(crate::relay::RelayDesk::new(
        node_addr,
        Some(xcr_cli::sidecar_path_for_network(
            wallet_path,
            network,
            "relay-queue",
        )),
    )));
    crate::relay::spawn_retry_thread(std::sync::Arc::clone(&relay_desk));

    loop {
        let Ok((mut stream, peer_addr)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let req_text = match crate::read_http_request(&mut stream, 32_768) {
            crate::HttpReadOutcome::Empty => continue,
            crate::HttpReadOutcome::Reject(status, why) => {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                write_http_response(&mut stream, status, "application/json", "", body.as_bytes());
                continue;
            }
            crate::HttpReadOutcome::Request(s) => s,
        };
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let full_target = parts.next().unwrap_or("/");
        let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

        let kind = http_guard::endpoint(method, path);
        let mut extra_hdrs = Cow::Borrowed(http_guard::response_headers(kind));
        if kind == Endpoint::Wallet
            && let Some(why) =
                http_guard::refuse_wallet_request_from(&req_text, Some(peer_addr.ip()))
        {
            let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                &extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }
        // Relaying signed payments spends nothing of this gateway's, so anyone may post: the
        // relay routes are public endpoints (`http_guard::endpoint`), passed by the check above.
        if path.starts_with("/api/relay") {
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            if let Some((status, json)) =
                crate::relay::handle(&relay_desk, method, path, query, body)
            {
                write_http_response(
                    &mut stream,
                    status,
                    "application/json",
                    &extra_hdrs,
                    json.as_bytes(),
                );
                continue;
            }
        }
        // `/rpc` is for programs as well as the wallet page (stateless read + raw signed tx), and
        // `Endpoint::Shop` `POST` routes (`/api/cover-fee`, `/api/receipt`) are customer-facing.
        // Every mutating `Endpoint::Wallet` `POST` route MUST carry the server's `X-XCR-CSRF` /
        // `X-XCR-Token` header regardless of whether `Origin` / `Sec-Fetch-Site` are omitted!
        if method == "POST"
            && kind == Endpoint::Wallet
            && path != "/rpc"
            && !check_csrf_request_allowed(&req_text, &gw.csrf_token)
        {
            let body = r#"{"accepted":false,"error":"blocked by CSRF / session token protection"}"#;
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                &extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }

        let mut should_shutdown = false;
        let (status, content_type, body): (&str, &str, Cow<'_, str>) = match (method, path) {
            ("POST", "/rpc") => {
                let http_body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post(http_body, gw.node_addr)),
                )
            }
            ("GET", "/") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(&rendered_wallet_html),
            ),
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_CHECKOUT_JS),
            ),
            ("GET", "/api/checkout-status") => {
                let inv = query_param(query, "inv")
                    .map(percent_decode)
                    .unwrap_or_default();
                let min_bits = query_param(query, "min_xcr")
                    .map(percent_decode)
                    .and_then(|s| xcr_sdk::parse_decimal_xcr(&s))
                    .map(|a| a.bits())
                    .unwrap_or(0);
                let mut status = gw.checkout_status_json(&inv, min_bits);
                // Receipts (crate::merchant): say whether the customer's receipt arrived.
                let extra = crate::merchant::receipt_status_fields(
                    gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                    &gw.wallet_path,
                    &inv,
                );
                if !extra.is_empty() && status.ends_with('}') {
                    status.pop();
                    status.push_str(&extra);
                    status.push('}');
                }
                ("200 OK", "application/json", Cow::Owned(status))
            }
            // Receipts, refunds and proof of reserves (crate::merchant).
            ("POST", "/api/receipt") => {
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_receipt_post(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        body,
                    )),
                )
            }
            ("GET", "/api/receipts") => {
                if check_csrf_request_allowed(&req_text, &gw.csrf_token) {
                    (
                        "200 OK",
                        "application/json",
                        Cow::Owned(crate::merchant::receipts_json(
                            gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                            &gw.wallet_path,
                        )),
                    )
                } else {
                    (
                        "403 Forbidden",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"error":"receipts are only shown on the shop's own terminal"}"#,
                        ),
                    )
                }
            }
            ("POST", "/api/refund") => {
                let id = query_param(query, "id")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = query_param(query, "amount")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_refund(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &id,
                        &amt,
                    )),
                )
            }
            ("GET", "/api/receipt-key") => {
                let key = gw.receive_code();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(r#"{{"key":"{}"}}"#, json_escape(&key))),
                )
            }
            ("GET", "/api/reserves") => match crate::merchant::reserves_report(&gw.wallet_path) {
                Some(text) => ("200 OK", "text/plain; charset=utf-8", Cow::Owned(text)),
                None => (
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    Cow::Borrowed("This shop hasn't published a reserves report."),
                ),
            },
            ("POST", "/api/reserves/publish") => {
                let label = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_default();
                let pad = query_param(query, "pad")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_reserves_publish(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &label,
                        pad,
                        body,
                    )),
                )
            }
            ("GET", "/api/subs") => ("200 OK", "application/json", Cow::Owned(gw.subs_json())),
            ("POST", "/api/subs/add") => {
                let lbl = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_else(|| "Sub".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 100);
                let iv = query_param(query, "interval")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2_592_000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_sub_add(&lbl, &to, amt, iv)),
                )
            }
            ("POST", "/api/subs/cancel") => {
                let id = query_param(query, "id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_sub_cancel(id)),
                )
            }
            ("POST", "/api/subs/run") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_sub_run()),
            ),
            ("POST", "/api/shamir/split") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let k = query_param(query, "k")
                    .and_then(|v| v.parse::<u8>().ok())
                    .or_else(|| body_u8_param(raw_body, "k"))
                    .unwrap_or(2);
                let n = query_param(query, "n")
                    .and_then(|v| v.parse::<u8>().ok())
                    .or_else(|| body_u8_param(raw_body, "n"))
                    .unwrap_or(3);
                let password = body_string_param(raw_body, "password").unwrap_or_default();
                let (st, json) = gw.handle_shamir_split(k, n, &password);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/shamir/combine") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let s = query_param(query, "shares")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "shares"))
                    .unwrap_or_default();
                let pw = body_string_param(raw_body, "password")
                    .or_else(|| query_param(query, "password").map(percent_decode));
                let (st, json) = gw.handle_shamir_combine(&s, pw.as_deref());
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/cold/sign") => {
                let u = query_param(query, "unsigned")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cold_sign(&u)),
                )
            }
            ("POST", "/api/pay-multi") => {
                let b = query_param(query, "batch")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_pay_multi(&b)),
                )
            }
            ("POST", "/api/multisig/sign") => {
                let p = query_param(query, "policy")
                    .map(percent_decode)
                    .unwrap_or_default();
                let u = query_param(query, "unsigned")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_multisig_sign(&p, &u)),
                )
            }
            ("POST", "/api/htlc/lock") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 100);
                let asset = query_param(query, "asset")
                    .map(percent_decode)
                    .unwrap_or_else(|| "BTC-LN".to_owned());
                let ca = query_param(query, "counter")
                    .map(percent_decode)
                    .unwrap_or_else(|| "0.001".to_owned());
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_htlc_lock_and_offer(&to, amt, &asset, &ca)),
                )
            }
            ("POST", "/api/paychan/open") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let dep = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_open(&to, dep)),
                )
            }
            ("POST", "/api/paychan/tick") => {
                let cid = query_param(query, "cid")
                    .map(percent_decode)
                    .unwrap_or_default();
                let cum = parse_amount_or_chips(query, 50);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_tick(&cid, cum)),
                )
            }
            ("POST", "/api/paychan/close") => {
                let v = query_param(query, "voucher")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_close(&v)),
                )
            }
            ("POST", "/api/check/issue") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 1000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_issue(&to, amt)),
                )
            }
            ("POST", "/api/check/cash") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_cash_or_cancel(&u, amt, false)),
                )
            }
            ("POST", "/api/check/cancel") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_check_cash_or_cancel(&u, Amount::ZERO, true)),
                )
            }
            ("POST", "/api/limited-key/issue") => {
                let amt = parse_amount_or_chips(query, 500);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_session_issue(amt)),
                )
            }
            ("POST", "/api/cover-fee") => {
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cover_fee(body)),
                )
            }
            ("POST", "/api/token/issue") => {
                let t = query_param(query, "ticker")
                    .map(percent_decode)
                    .unwrap_or_else(|| "VIP".to_owned());
                let s = query_param(query, "supply")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1_000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_asset_mint(&t, s)),
                )
            }
            ("GET", "/.well-known/xcr-pay.json") => {
                let user = query_param(query, "user")
                    .map(percent_decode)
                    .unwrap_or_else(|| "merchant".to_owned());
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format_well_known_pay_json(
                        &user,
                        &gw.stealth_meta,
                        &gw.network_label,
                    )),
                )
            }
            ("GET", "/api/qr.svg") => {
                let data = query_param(query, "data")
                    .map(percent_decode)
                    .unwrap_or_else(|| gw.receive_code());
                match QrCode::encode_str(&data) {
                    Ok(qr) => (
                        "200 OK",
                        "image/svg+xml; charset=utf-8",
                        Cow::Owned(qr.to_svg(4)),
                    ),
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Owned(format!(r#"{{"error":"{}"}}"#, json_escape(&e.to_string()))),
                    ),
                }
            }
            ("GET", "/api/invoice-uri") => {
                let amount = parse_amount_or_chips(query, 100);
                let inv = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_default();
                if !inv.is_empty() && inv.len() <= 128 && amount.bits() > 0 {
                    if gw.issued_invoices.len() >= 8_192 {
                        gw.issued_invoices.clear();
                    }
                    gw.issued_invoices.insert(inv.clone(), amount.bits());
                }
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                // `cover=1`: the shop pays the customer's network fee. Covered payments go to
                // the shop's public address (in full, never a short prefix), and the link says
                // where the wallet sends the signed payment.
                let cover = query_param(query, "cover").is_some_and(|v| v == "1");
                // `pocket=1`: an exchange's deposit link, paid to its public pocket.
                let pocket = query_param(query, "pocket").is_some_and(|v| v == "1");
                let target = if cover || pocket {
                    Hash32(gw.pocket_addr.0).to_hex()
                } else {
                    gw.stealth_meta.to_uri()
                };
                let req = PaymentRequestUri::new(target)
                    .with_amount(amount)
                    .with_invoice(inv.clone())
                    .with_memo(memo);
                let uri = match request_host(&req_text) {
                    Some(host) if cover => xcr_sdk::checkout::with_fee_cover(
                        &req.to_uri(),
                        &format!("http://{host}/api/cover-fee"),
                    ),
                    _ => req.to_uri(),
                };
                // Receipts (crate::merchant): `receipt=1` asks wallets to post a receipt here,
                // `tr=1` asks for travel-rule details, `vasp=` names the exchange. A public
                // pocket has no private address of its own, so the link carries the key.
                let uri = crate::merchant::add_receipt_params(
                    uri,
                    query_param(query, "receipt").is_some_and(|v| v == "1"),
                    query_param(query, "tr").is_some_and(|v| v == "1"),
                    &query_param(query, "vasp")
                        .map(percent_decode)
                        .unwrap_or_default(),
                    request_host(&req_text).as_deref(),
                    if cover || pocket {
                        Some(gw.receive_code())
                    } else {
                        None
                    }
                    .as_deref(),
                );
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(
                        r#"{{"uri":"{}","invoice":"{}"}}"#,
                        json_escape(&uri),
                        json_escape(&inv)
                    )),
                )
            }
            ("GET", "/api/state") => ("200 OK", "application/json", Cow::Owned(gw.state_json())),
            ("GET", "/api/pay-button") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_else(|| Hash32(gw.pocket_addr.0).to_hex());
                let amount = query_param(query, "amount")
                    .map(percent_decode)
                    .unwrap_or_else(|| "5.00".to_owned());
                let label = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_else(|| "Payment".to_owned());
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(format_pay_button_json(&to, &amount, &label)),
                )
            }
            ("GET", "/api/history") => {
                ("200 OK", "application/json", Cow::Owned(gw.history_json()))
            }
            ("GET", "/api/contacts") => {
                ("200 OK", "application/json", Cow::Owned(gw.contacts_json()))
            }
            ("POST", "/api/contacts/add") => {
                let alias = query_param(query, "alias")
                    .map(percent_decode)
                    .unwrap_or_default();
                let uri = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_add_contact(&alias, &uri)),
                )
            }
            ("POST", "/api/wallet/lock") => {
                gw.unlocked_seed = None; // Zeroizes master seed in RAM via Drop!
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"locked":true}"#),
                )
            }
            ("POST", "/api/wallet/unlock") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let pw = query_param(query, "password")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "password"))
                    .unwrap_or_default();
                let (st, json) = gw.handle_unlock_or_encrypt(peer_addr.ip(), &pw);
                (st, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/light-verify") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_light_verify()),
            ),
            ("POST", "/api/backup") | ("POST", "/api/export-mnemonic") => {
                let raw_body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                let password = body_string_param(raw_body, "password").unwrap_or_default();
                let from_wallet_page = http_guard::has_session_token(&req_text, &gw.csrf_token);
                let (status, json) = gw.handle_backup(from_wallet_page, &password);
                (status, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/backup") => (
                "405 Method Not Allowed",
                "application/json",
                Cow::Borrowed(crate::BACKUP_NEEDS_POST),
            ),
            ("POST", "/api/recover") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let words = query_param(query, "words")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "words"))
                    .unwrap_or_default();
                let pw = body_string_param(raw_body, "password")
                    .or_else(|| query_param(query, "password").map(percent_decode));
                let (st, json) = gw.handle_recover(&words, pw.as_deref());
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/pay") => {
                let amount = parse_amount_or_chips(query, 100);
                let invoice = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_else(|| "POS-0001".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let regulated = query_param(query, "regulated") != Some("0");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_pay(amount, &invoice, &to, regulated)),
                )
            }
            ("POST", "/api/voucher/create") => {
                let amount = parse_amount_or_chips(query, 100);
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_voucher_create(amount, &memo)),
                )
            }
            ("POST", "/api/voucher/claim") => {
                let uri = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_voucher_claim(&uri)),
                )
            }
            ("POST", "/api/scan-stealth") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_scan_stealth()),
            ),
            ("POST", "/api/mine-epoch") | ("POST", "/api/faucet") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(
                    r#"{"info":"live P2P network mines continuous 60s epochs automatically"}"#,
                ),
            ),
            ("POST", "/api/vault/queue") => {
                let credits = query_param(query, "credits")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(50);
                let res = match Amount::from_credits(credits).and_then(|amt| {
                    gw.vault
                        .queue_withdrawal(Address::from_bytes([0xee; 32]), amt, 1_000)
                        .ok()
                }) {
                    Some(wid) => Cow::Owned(format!(r#"{{"queued":true,"id":{wid}}}"#)),
                    None => Cow::Borrowed(r#"{"queued":false}"#),
                };
                ("200 OK", "application/json", res)
            }
            ("POST", "/api/vault/cancel") => {
                let id = query_param(query, "id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                let res = match gw.vault.emergency_cancel(id) {
                    Ok(restored) => {
                        Cow::Owned(format!(r#"{{"cancelled":true,"restored":"{}"}}"#, restored))
                    }
                    Err(_) => Cow::Borrowed(r#"{"cancelled":false}"#),
                };
                ("200 OK", "application/json", res)
            }
            ("POST", "/mcp") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let resp = crate::agent_pay::handle_mcp_jsonrpc(
                    raw_body,
                    &mut gw.agent_pocket,
                    &mut gw.http402_gate,
                );
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(resp),
                )
            }
            ("GET", "/api/402/challenge") => {
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_else(|| "/api/v1/resource".to_owned());
                let price = parse_amount_or_chips(query, 10);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let ch = gw.http402_gate.issue_challenge(&resource, price, now);
                gw.issued_invoices
                    .insert(ch.challenge_id.clone(), ch.amount.bits());
                extra_hdrs = Cow::Owned(format!(
                    "{}WWW-Authenticate: {}\r\n",
                    http_guard::response_headers(kind),
                    ch.to_www_authenticate_header()
                ));
                (
                    "402 Payment Required",
                    "application/json; charset=utf-8",
                    Cow::Owned(ch.to_json_body()),
                )
            }
            ("GET", "/api/402/verify") => {
                let auth = http_guard::header(&req_text, "authorization")
                    .or_else(|| http_guard::header(&req_text, "x-xcr-payment"))
                    .unwrap_or("");
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_else(|| "/api/v1/resource".to_owned());
                let min_price = parse_amount_or_chips(query, 1);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match crate::agent_pay::Http402Credential::parse_header(auth) {
                    Some(cred) => {
                        let _ = gw.sweep_gateway_stealth_outputs(false);
                        let settled_bits = gw
                            .unlocked_seed
                            .as_ref()
                            .map(|s| {
                                EncryptedActivityLog::load(
                                    &gw.sidecar_path("history"),
                                    s.as_bytes(),
                                )
                                .entries()
                                .iter()
                                .filter(|e| {
                                    e.kind == "received"
                                        && memo_names_reference(&e.memo, &cred.challenge_id)
                                })
                                .map(|e| e.amount.bits())
                                .fold(0u64, u64::saturating_add)
                            })
                            .unwrap_or(0);
                        let gross_settled = if settled_bits > 0 {
                            settled_bits
                                .saturating_add(xcr_types::MIN_BASE_FEE_BITS.saturating_mul(100))
                        } else {
                            0
                        };
                        match gw.http402_gate.verify_and_redeem(
                            &cred,
                            &resource,
                            min_price,
                            gross_settled,
                            now,
                        ) {
                            Ok(()) => (
                                "200 OK",
                                "application/json",
                                Cow::Owned(format!(
                                    r#"{{"authorized":true,"challenge_id":"{}","settled_bits":{settled_bits}}}"#,
                                    json_escape(&cred.challenge_id)
                                )),
                            ),
                            Err(e) => (
                                "402 Payment Required",
                                "application/json",
                                Cow::Owned(format!(
                                    r#"{{"authorized":false,"error":"{}"}}"#,
                                    json_escape(e)
                                )),
                            ),
                        }
                    }
                    None => (
                        "402 Payment Required",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"authorized":false,"error":"missing or malformed Authorization: XCR-402 header"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/shutdown") => {
                should_shutdown = true;
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"shutdown":true}"#),
                )
            }
            _ => (
                "404 Not Found",
                "application/json",
                Cow::Borrowed(r#"{"error":"not found"}"#),
            ),
        };

        write_http_response(
            &mut stream,
            status,
            content_type,
            &extra_hdrs,
            body.as_bytes(),
        );

        if should_shutdown {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memo_names_reference;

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
