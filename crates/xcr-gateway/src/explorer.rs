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

//! Read-Only Public Network Explorer (`xcr-gateway --explorer` / `--snapshot`).
//!
//! Dynamically discovers and polls live nodes over UDP (`GetPeers` + `GetNetworkTelemetry` /
//! `GetStatus`) with a 2-second in-memory cache so public web traffic never amplifies node load,
//! publishes aggregate **network-only** ledger state (`epoch`, `circulating_supply`,
//! `total_burned`, `finalized_tx_count`, `canonical_state_root`, `network_online`,
//! `consensus_synced`) with **zero per-device or server listings**, and serves `/api/inspect`
//! `<256B` Merkle inclusion proof verification.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, is_public_ip, rpc_call};
use xcr_sdk::{QrCode, format_pay_button_json};
use xcr_types::{Amount, Hash32};
use xcr_zk::{StateInclusionProof, StateLeaf};

use crate::jsonrpc::handle_jsonrpc_post;
use crate::server::{Incoming, Intake};
use crate::webhook::EMBED_CHECKOUT_JS;
use crate::{json_escape, percent_decode, query_param};

struct NodeSample {
    endpoint: SocketAddr,
    online: bool,
    epoch: u64,
    circulating_supply: Amount,
    total_burned: Amount,
    finalized_tx_count: u64,
    /// `None` while the node is offline. Kept as a hash, never as text a peer sent.
    state_root: Option<Hash32>,
}

/// True if `s`, a name or id a peer sent, is safe to pass on as it is: 1 to 140 letters,
/// digits and `_ @ . -`, which covers every address, transaction id and handle and cannot be
/// markup, a quote or a control character wherever the answer ends up.
fn is_plain_id(s: &str) -> bool {
    (1..=140).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@.-".contains(&b))
}

fn probe_single_node(ep: SocketAddr) -> NodeSample {
    if let Ok(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        finalized_tx_count,
        state_root,
        ..
    }) = rpc_call(
        ep,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(900),
    ) {
        return NodeSample {
            endpoint: ep,
            online: true,
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root: Some(state_root),
        };
    }

    match rpc_call(ep, &NodeRpcRequest::GetStatus, Duration::from_millis(1_000)) {
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            ..
        }) => NodeSample {
            endpoint: ep,
            online: true,
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root: Some(state_root),
        },
        _ => NodeSample {
            endpoint: ep,
            online: false,
            epoch: 0,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            finalized_tx_count: 0,
            state_root: None,
        },
    }
}

/// Probes initial introducer hints in parallel and dynamically expands to additional live mesh
/// nodes via `GetPeers`, so retiring any bootstrap IP never blinds network health checks.
fn sample_live_mesh(seeds: &[(String, SocketAddr)]) -> Vec<NodeSample> {
    let mut known: BTreeSet<SocketAddr> = seeds.iter().map(|(_, ep)| *ep).collect();
    let mut samples: Vec<NodeSample> = Vec::with_capacity(known.len() + 8);

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(known.len());
        for &ep in &known {
            handles.push(s.spawn(move || probe_single_node(ep)));
        }
        for h in handles {
            if let Ok(p) = h.join() {
                samples.push(p);
            }
        }
    });

    // Ask up to 3 reachable introducers for additional live nodes in the mesh:
    let online_introducers: Vec<SocketAddr> = samples
        .iter()
        .filter(|p| p.online)
        .take(3)
        .map(|p| p.endpoint)
        .collect();
    let mut discovered: Vec<SocketAddr> = Vec::new();
    for intro in online_introducers {
        if let Ok(NodeRpcResponse::Peers { peers }) = rpc_call(
            intro,
            &NodeRpcRequest::GetPeers { limit: 16 },
            Duration::from_millis(500),
        ) {
            for peer in peers {
                if is_public_ip(&peer.ip()) && known.insert(peer) {
                    discovered.push(peer);
                    if discovered.len() >= 12 {
                        break;
                    }
                }
            }
        }
        if discovered.len() >= 12 {
            break;
        }
    }

    if !discovered.is_empty() {
        thread::scope(|s| {
            let mut handles = Vec::with_capacity(discovered.len());
            for ep in discovered {
                handles.push(s.spawn(move || probe_single_node(ep)));
            }
            for h in handles {
                if let Ok(p) = h.join() {
                    samples.push(p);
                }
            }
        });
    }

    samples
}

/// Builds the network-only explorer JSON snapshot (`xcr-gateway --snapshot`) for `TestnetBeta`.
pub fn explorer_snapshot_json(seeds: &[(String, SocketAddr)]) -> String {
    explorer_snapshot_json_for_network(seeds, NetworkProfile::TestnetBeta)
}

/// Builds the network-only explorer JSON snapshot for `network` (`Mainnet` or `TestnetBeta`).
///
/// Publishes strictly aggregate network and ledger state — zero individual devices, server
/// regions, IP addresses, or machine counts.
pub fn explorer_snapshot_json_for_network(
    seeds: &[(String, SocketAddr)],
    network: NetworkProfile,
) -> String {
    build_explorer_json(seeds, network)
}

fn build_explorer_json(seeds: &[(String, SocketAddr)], network: NetworkProfile) -> String {
    let samples = sample_live_mesh(seeds);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    explorer_json_from(&samples, network, now_unix)
}

/// The snapshot for what the probed nodes answered.
///
/// Everything in it that comes from a peer is a number, an amount or a hash, each read into
/// its own type and written out again by this function: no text a peer sent is copied into the
/// snapshot. The scheduled job that publishes it (`.github/workflows/explorer.yml`) checks the
/// file once more before it goes anywhere.
fn explorer_json_from(samples: &[NodeSample], network: NetworkProfile, now_unix: u64) -> String {
    let countdown_secs =
        match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => seconds_remaining,
            _ => 0,
        };

    let online_samples: Vec<&NodeSample> = samples.iter().filter(|p| p.online).collect();
    let network_online = !online_samples.is_empty();
    let best = online_samples
        .iter()
        .copied()
        .max_by_key(|p| (p.epoch, p.finalized_tx_count));

    let (highest_epoch, circulating_str, burned_str, tx_count, canonical_root, consensus_synced) =
        if let Some(top) = best {
            let min_ep = online_samples.iter().map(|p| p.epoch).min().unwrap_or(0);
            let synced = top.epoch.saturating_sub(min_ep) <= 1;
            (
                top.epoch,
                top.circulating_supply.format_symbolic(),
                top.total_burned.format_symbolic(),
                top.finalized_tx_count,
                top.state_root
                    .map_or_else(|| String::from("offline"), |root| root.to_string()),
                synced,
            )
        } else {
            (
                0,
                Amount::ZERO.format_symbolic(),
                Amount::ZERO.format_symbolic(),
                0,
                String::from("offline"),
                false,
            )
        };

    format!(
        r#"{{"generated_unix":{},"network":"{}","mainnet_genesis_utc":"{}","seconds_to_mainnet_genesis":{},"network_online":{},"consensus_synced":{},"epoch":{},"circulating_supply":"{}","total_burned":"{}","finalized_tx_count":{},"canonical_state_root":"{}"}}"#,
        now_unix,
        network.chain_id(),
        MAINNET_GENESIS_ISO8601,
        countdown_secs,
        network_online,
        consensus_synced,
        highest_epoch,
        circulating_str,
        burned_str,
        tx_count,
        json_escape(&canonical_root),
    )
}

fn build_inspect_json(seeds: &[(String, SocketAddr)], raw_q: &str) -> String {
    let q = raw_q.trim();
    if q.len() < 6 || q.len() > 140 {
        return r#"{"found":false,"error":"enter at least 6 hex chars (`address:…` or `tx_id`)"}"#
            .to_owned();
    }

    let mut replies: Vec<NodeRpcResponse> = Vec::new();
    thread::scope(|s| {
        let mut handles = Vec::new();
        for (_, addr) in seeds {
            let ep = *addr;
            let qs = q.to_owned();
            handles.push(s.spawn(move || {
                rpc_call(
                    ep,
                    &NodeRpcRequest::InspectQuery { query: qs },
                    Duration::from_millis(1_100),
                )
                .ok()
            }));
        }
        for h in handles {
            if let Ok(Some(resp)) = h.join() {
                replies.push(resp);
            }
        }
    });

    let mut best_hit: Option<NodeRpcResponse> = None;
    for resp in replies {
        if let NodeRpcResponse::InspectResult { kind, .. } = &resp
            && *kind != 0
        {
            best_hit = Some(resp);
            break;
        }
    }

    let Some(NodeRpcResponse::InspectResult {
        kind,
        target_hex,
        address,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        epoch,
        authenticated_root,
        inclusion_proof_bytes,
    }) = best_hit
    else {
        return r#"{"found":false,"error":"not found in active Pocket ledger or finalized tx set"}"#
            .to_owned();
    };
    // The one piece of free text in a node's answer.
    if !is_plain_id(&target_hex) {
        return r#"{"found":false,"error":"the node's answer was not a plain address or id"}"#
            .to_owned();
    }

    if kind == 1 {
        let merkle_verified =
            StateInclusionProof::from_bytes(&inclusion_proof_bytes).is_some_and(|branch| {
                branch.verify(
                    &StateLeaf {
                        address,
                        balance,
                        nonce,
                        daily_limit,
                        daily_spent,
                        current_day,
                    },
                    &authenticated_root,
                )
            });
        format!(
            r#"{{"found":true,"type":"account","target":"{}","balance":"{}","nonce":{},"epoch":{},"merkle_verified":{},"proof_bytes":{},"authenticated_root":"{}"}}"#,
            json_escape(&target_hex),
            balance.format_symbolic(),
            nonce,
            epoch.0,
            merkle_verified,
            inclusion_proof_bytes.len(),
            authenticated_root,
        )
    } else {
        format!(
            r#"{{"found":true,"type":"transaction","target":"{}","epoch":{},"state_root":"{}"}}"#,
            json_escape(&target_hex),
            epoch.0,
            authenticated_root,
        )
    }
}

/// Optional initial Testnet introducer hints used to contact the mesh.
pub fn default_explorer_seeds() -> impl Iterator<Item = (&'static str, &'static str)> {
    explorer_seeds_for_network(NetworkProfile::TestnetBeta)
}

/// Optional initial introducer hints for `network` (`Mainnet` port `9500` or `TestnetBeta` port `9501`).
pub fn explorer_seeds_for_network(
    network: NetworkProfile,
) -> impl Iterator<Item = (&'static str, &'static str)> {
    xcr_consensus::SEED_NODE_REGIONS
        .iter()
        .copied()
        .zip(network.seed_nodes().iter().copied())
}

/// Runs the public read-only HTTP Testnet Explorer on `listener`.
pub fn serve_explorer(listener: TcpListener, seeds: Vec<(String, SocketAddr)>) -> io::Result<()> {
    serve_explorer_for_network(listener, seeds, NetworkProfile::TestnetBeta)
}

/// Runs the public read-only HTTP Explorer on `listener` for `network`.
pub fn serve_explorer_for_network(
    listener: TcpListener,
    seeds: Vec<(String, SocketAddr)>,
    network: NetworkProfile,
) -> io::Result<()> {
    let mut cached_snapshot: Option<(Instant, String)> = None;

    let intake = Intake::start(listener, 32_768)?;
    loop {
        let Incoming {
            request: req,
            mut conn,
            ..
        } = intake.next();
        let first_line = req.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let raw_target = parts.next().unwrap_or("/");
        let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

        let (status, content_type, body): (&str, &str, Cow<'static, str>) = match (method, path) {
            ("GET", "/") | ("GET", "/index.html") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(EXPLORER_HTML),
            ),
            ("GET", "/api/explorer") => {
                let fresh = if let Some((ts, ref json)) = cached_snapshot
                    && ts.elapsed() < Duration::from_millis(2_000)
                {
                    json.clone()
                } else {
                    let built = build_explorer_json(&seeds, network);
                    cached_snapshot = Some((Instant::now(), built.clone()));
                    built
                };
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(fresh),
                )
            }
            ("GET", "/api/inspect") => {
                let q = query_param(query, "q")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(build_inspect_json(&seeds, &q)),
                )
            }
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_CHECKOUT_JS),
            ),
            ("GET", "/api/qr.svg") => {
                let data = query_param(query, "data")
                    .map(percent_decode)
                    .unwrap_or_else(|| "xcr:explorer".to_owned());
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
            ("GET", "/api/checkout-status") => {
                let addr_str = query_param(query, "address")
                    .or_else(|| query_param(query, "inv"))
                    .map(percent_decode)
                    .unwrap_or_default();
                let min_chips = query_param(query, "min_chips")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                let min_amt = Amount::from_chips(min_chips).unwrap_or(Amount::ZERO);
                let mut paid_json: Cow<'static, str> = Cow::Borrowed(r#"{"paid":false}"#);
                if addr_str.trim().len() >= 6 {
                    for (_, ep) in &seeds {
                        if let Ok(NodeRpcResponse::InspectResult {
                            kind,
                            target_hex,
                            balance,
                            ..
                        }) = rpc_call(
                            *ep,
                            &NodeRpcRequest::InspectQuery {
                                query: addr_str.trim().to_owned(),
                            },
                            Duration::from_millis(800),
                        ) && kind != 0
                            && is_plain_id(&target_hex)
                        {
                            if kind == 2 || balance >= min_amt {
                                paid_json = Cow::Owned(format!(
                                    r#"{{"paid":true,"target":"{}","balance":"{}"}}"#,
                                    json_escape(&target_hex),
                                    balance.format_symbolic()
                                ));
                            }
                            break;
                        }
                    }
                }
                ("200 OK", "application/json; charset=utf-8", paid_json)
            }
            ("GET", "/api/pay-button") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_else(|| "@treasury.xcr".to_owned());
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
            ("OPTIONS", "/rpc") => ("200 OK", "application/json", Cow::Borrowed("")),
            ("POST", "/rpc") => {
                let http_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let primary_ep = seeds
                    .first()
                    .map(|(_, ep)| *ep)
                    .unwrap_or_else(|| "127.0.0.1:9501".parse().unwrap());
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post(http_body, primary_ep)),
                )
            }
            ("GET", "/healthz") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(r#"{"ok":true}"#),
            ),
            _ => (
                "404 Not Found",
                "application/json",
                Cow::Borrowed(r#"{"error":"read-only explorer endpoint"}"#),
            ),
        };

        conn.respond(
            status,
            content_type,
            "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nCache-Control: no-store\r\n",
            body.as_bytes(),
        );
    }
}

const EXPLORER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Credits (∀ / XCR) — Public Network Explorer</title>
<style>
  :root {
    --bg: #071324;
    --panel: #0d1d36;
    --border: #1e385c;
    --text: #eaf2fb;
    --muted: #9eb4cf;
    --accent: #4aa8de;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: radial-gradient(circle at top, #0d2342 0%, var(--bg) 60%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    min-height: 100vh;
    padding: 28px 18px 56px;
  }
  .wrap { max-width: 1100px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 14px; margin-bottom: 20px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
  }
  .brand h1 { font-size: 1.55rem; letter-spacing: -0.02em; }
  .brand p { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
  .pill {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 7px 14px; border-radius: 999px; font-size: 0.82rem; font-weight: 600;
    background: rgba(52, 211, 153, 0.12); color: var(--green); border: 1px solid rgba(52, 211, 153, 0.35);
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; box-shadow: 0 0 8px currentColor; }
  .search-bar {
    display: flex; gap: 10px; margin-bottom: 20px;
    background: rgba(13, 29, 54, 0.92); border: 1px solid var(--border); border-radius: 12px; padding: 12px;
  }
  .search-bar input {
    flex: 1; background: #06101f; border: 1px solid var(--border); color: var(--text);
    padding: 10px 14px; border-radius: 8px; font-size: 0.9rem;
  }
  .search-bar button {
    background: var(--accent); color: #06121f; border: none; border-radius: 8px;
    padding: 10px 18px; font-weight: 700; cursor: pointer;
  }
  .grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }
  .card {
    background: rgba(13, 29, 54, 0.88); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px;
  }
  .card .label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em; }
  .card .value { font-size: 1.38rem; font-weight: 700; margin-top: 8px; font-variant-numeric: tabular-nums; }
  .card .sub { color: var(--muted); font-size: 0.78rem; margin-top: 6px; }
  .section {
    background: rgba(13, 29, 54, 0.88); border: 1px solid var(--border);
    border-radius: 14px; padding: 20px; margin-bottom: 20px; overflow-x: auto;
  }
  .section h2 { font-size: 1.05rem; margin-bottom: 10px; display: flex; justify-content: space-between; align-items: center; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; word-break: break-all; }
  .ok { color: var(--green); font-weight: 600; }
  .bad { color: var(--red); font-weight: 600; }
  pre {
    background: #06101f; border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; color: var(--accent); overflow-x: auto; margin-top: 10px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>∀ Credits (XCR) — Public Network Explorer</h1>
      <p>Sub-Second Finality · Private by Default · Zero Premine (∀ 0.000000 XCR at Epoch 0)</p>
    </div>
    <div id="health-pill" class="pill"><span class="dot"></span><span id="health-text">Checking network…</span></div>
  </header>

  <div class="search-bar">
    <input id="qInput" class="mono" placeholder="Verify any Pocket (`address:…`) or Transaction ID (`<256B` Merkle Inclusion Proof)..." onkeydown="if(event.key==='Enter')runInspect()" />
    <button onclick="runInspect()">Verify Proof</button>
  </div>
  <div id="inspectBox" class="section" style="display:none"></div>

  <div class="grid">
    <div class="card">
      <div class="label">Current Epoch</div>
      <div class="value" id="m-epoch">—</div>
      <div class="sub">60-second settlement cadence</div>
    </div>
    <div class="card">
      <div class="label">Circulating Supply</div>
      <div class="value" id="m-supply">—</div>
      <div class="sub">100% earned from Epoch 0</div>
    </div>
    <div class="card">
      <div class="label">Total Fees Burned (15%)</div>
      <div class="value" id="m-burned">—</div>
      <div class="sub">70% Nodes · 15% Endurance · 15% Burned</div>
    </div>
    <div class="card">
      <div class="label">Finalized Transactions</div>
      <div class="value" id="m-txs">—</div>
      <div class="sub">Private amounts &amp; one-time addresses</div>
    </div>
  </div>

  <div class="section">
    <h2>
      <span>Canonical 256-Bit Ledger State Root</span>
      <span class="mono" style="color:var(--muted);font-size:0.78rem" id="m-genesis">Mainnet Gate: 2027-01-01T00:00:00Z</span>
    </h2>
    <p class="mono" id="m-root" style="color:var(--accent)">—</p>
  </div>

  <div class="section">
    <h2>Run a Node</h2>
    <p style="color:var(--muted);font-size:0.88rem">Join the practice network as a sovereign node in one command:</p>
    <pre class="mono">xcr-node peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node</pre>
  </div>
</div>

<script>
function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtCountdown(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return `Mainnet Genesis Standby: ${d}d ${h}h ${m}m (2027-01-01 00:00 UTC)`;
}
async function runInspect() {
  const q = document.getElementById('qInput').value.trim();
  if (!q) return;
  const box = document.getElementById('inspectBox');
  box.style.display = 'block';
  box.innerHTML = '<span style="color:var(--muted)">Verifying cryptographic Merkle proof against the ledger…</span>';
  const r = await fetch(`/api/inspect?q=${encodeURIComponent(q)}`).then(x => x.json());
  if (!r.found) {
    box.innerHTML = `<span class="bad">Not Found:</span> <span style="color:var(--muted)">${escapeHtml(r.error)}</span>`;
  } else if (r.type === 'account') {
    box.innerHTML = `
      <div class="ok" style="margin-bottom:6px">✓ Account Verified in Ledger State Root</div>
      <div>Pocket Address: <strong class="mono">${escapeHtml(r.target)}</strong> · Balance: <strong>${escapeHtml(r.balance)}</strong> · Nonce: <strong>${escapeHtml(r.nonce)}</strong></div>
      <div class="mono" style="color:var(--muted);margin-top:4px">Merkle Inclusion Verified: ${escapeHtml(r.merkle_verified)} (${escapeHtml(r.proof_bytes)} bytes · Root ${escapeHtml(r.authenticated_root)})</div>
    `;
  } else {
    box.innerHTML = `
      <div class="ok" style="margin-bottom:6px">✓ Finalized Transaction Confirmed</div>
      <div class="mono">Tx ID: <strong>${escapeHtml(r.target)}</strong></div>
      <div class="mono" style="color:var(--muted);margin-top:4px">Epoch ${escapeHtml(r.epoch)} · State Root: ${escapeHtml(r.state_root)}</div>
    `;
  }
}
async function refresh() {
  try {
    const r = await fetch('/api/explorer', { cache: 'no-store' });
    const d = await r.json();
    document.getElementById('m-epoch').textContent = d.network_online ? d.epoch : '—';
    document.getElementById('m-supply').textContent = d.network_online ? d.circulating_supply : '—';
    document.getElementById('m-burned').textContent = d.network_online ? d.total_burned : '—';
    document.getElementById('m-txs').textContent = d.network_online ? Number(d.finalized_tx_count || 0).toLocaleString() : '—';
    document.getElementById('m-root').textContent = d.canonical_state_root || '—';
    document.getElementById('m-genesis').textContent = fmtCountdown(d.seconds_to_mainnet_genesis);

    const pill = document.getElementById('health-pill');
    const htxt = document.getElementById('health-text');
    if (d.network_online && d.consensus_synced) {
      pill.style.color = 'var(--green)';
      htxt.textContent = 'Network Healthy · Confirming Payments';
    } else if (d.network_online) {
      pill.style.color = 'var(--amber)';
      htxt.textContent = 'Network Online · Syncing Epoch';
    } else {
      pill.style.color = 'var(--red)';
      htxt.textContent = 'Network Offline';
    }
  } catch (_) {}
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_request;

    #[test]
    fn explorer_serves_network_only_dashboard_and_omits_device_lists() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seeds = vec![(
            "LocalUnreachable".to_owned(),
            "127.0.0.1:9".parse().unwrap(),
        )];
        thread::spawn(move || {
            let _ = serve_explorer(listener, seeds);
        });

        let (code_html, html) = http_request(addr, "GET", "/").unwrap();
        assert_eq!(code_html, 200);
        assert!(html.contains("Public Network Explorer"));
        assert!(html.contains("function escapeHtml("));
        assert!(!html.contains("${r.error}"));
        assert!(!html.contains("Active Mesh Computers"));

        let (code_api, json) = http_request(addr, "GET", "/api/explorer").unwrap();
        assert_eq!(code_api, 200);
        assert!(json.contains(r#""network":"xcr-testnet-beta-2027""#));
        assert!(json.contains(r#""mainnet_genesis_utc":"2027-01-01T00:00:00Z""#));
        assert!(json.contains(r#""network_online":false"#));
        assert!(!json.contains(r#""validators""#));
        assert!(!json.contains(r#""nodes_online_now""#));
    }

    #[test]
    fn explorer_mainnet_mode_uses_mainnet_seeds_and_chain_id() {
        let mainnet_seeds: Vec<(&str, &str)> =
            explorer_seeds_for_network(NetworkProfile::Mainnet).collect();
        assert!(!mainnet_seeds.is_empty());
        assert!(mainnet_seeds.iter().all(|(_, ep)| ep.ends_with(":9500")));

        let snap = explorer_snapshot_json_for_network(
            &[("Local".into(), "127.0.0.1:9".parse().unwrap())],
            NetworkProfile::Mainnet,
        );
        assert!(snap.contains(r#""network":"xcr-mainnet-2027""#), "{snap}");
        assert!(!snap.contains(r#""validators""#), "{snap}");
    }

    #[test]
    fn the_snapshot_holds_only_numbers_amounts_and_hashes() {
        let sample = |online, epoch, root: Option<[u8; 32]>| NodeSample {
            endpoint: "203.0.113.7:9501".parse().unwrap(),
            online,
            epoch,
            circulating_supply: Amount::from_bits(u64::MAX),
            total_burned: Amount::from_bits(75),
            finalized_tx_count: u64::MAX,
            state_root: root.map(Hash32),
        };
        let cases = [
            vec![],
            vec![sample(false, 0, None)],
            vec![
                sample(true, u64::MAX, Some([0xab; 32])),
                sample(true, 3, Some([0x3c; 32])),
            ],
            vec![sample(true, 9, None)],
        ];
        for samples in &cases {
            for network in [NetworkProfile::TestnetBeta, NetworkProfile::Mainnet] {
                let json = explorer_json_from(samples, network, 1_800_000_000);
                // The same rule the publishing job applies: a small flat object whose text is
                // letters, digits, spaces, the Credits sign and `. , : + _ -`.
                assert!(json.len() <= 8_192, "{json}");
                assert!(json.starts_with('{') && json.ends_with('}'), "{json}");
                assert!(
                    json[1..json.len() - 1]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || " \u{2200}.,:+_-\"".contains(c)),
                    "{json}"
                );
                assert!(!json.contains("203.0.113.7"), "no node address: {json}");
                let root = json
                    .split(r#""canonical_state_root":""#)
                    .nth(1)
                    .and_then(|r| r.split('"').next())
                    .unwrap();
                assert!(
                    root == "offline"
                        || (root.len() == 64 && root.bytes().all(|b| b.is_ascii_hexdigit())),
                    "{root}"
                );
            }
        }
    }

    #[test]
    fn a_name_from_a_peer_is_passed_on_only_if_it_is_plain() {
        for ok in [
            "address:0123456789abcdef",
            &"ab".repeat(32),
            "@treasury.xcr",
            "shop-7.xcr",
            &"a".repeat(140),
        ] {
            assert!(is_plain_id(ok), "{ok}");
        }
        for bad in [
            "",
            &"a".repeat(141),
            "<script>alert(1)</script>",
            "a\"b",
            "a'b",
            "a&b",
            "a b",
            "a\nb",
            "a\\b",
            "a/b",
            "caf\u{e9}",
            "a\u{2028}b",
            "a\0b",
        ] {
            assert!(!is_plain_id(bad), "{bad:?}");
        }
    }
}
