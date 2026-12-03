// SPDX-License-Identifier: Apache-2.0

//! Read-Only Public Global Testnet Explorer (`xcr-gateway --explorer`).
//!
//! Polls live distributed validators over UDP (`NodeRpcRequest::GetNetworkTelemetry` with
//! `GetStatus` fallback) with a 2-second in-memory cache so public web traffic never amplifies
//! validator load, serves `/api/explorer` JSON telemetry including **Active Mesh Computers**,
//! and provides `/api/inspect?q=<xcr1_... | tx_id>` cryptographic `<256B` Merkle account proof
//! and multi-continent transaction finality verification.

use std::borrow::Cow;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{QrCode, format_pay_button_json};
use xcr_types::Amount;
use xcr_zk::{StateInclusionProof, StateLeaf};

use crate::jsonrpc::handle_jsonrpc_post;
use crate::webhook::EMBED_CHECKOUT_JS;
use crate::{json_escape, percent_decode, query_param, read_http_request, write_http_response};

struct SeedProbe {
    region: String,
    endpoint: SocketAddr,
    online: bool,
    rtt_ms: u64,
    validator_address: String,
    epoch: u64,
    circulating_supply: Amount,
    total_burned: Amount,
    finalized_tx_count: u64,
    state_root: String,
    // `None` when the validator only answered the older `GetStatus`, which has no peer counts.
    connected_peers: Option<u32>,
    active_miners: Option<u32>,
    peers_seen_24h: Option<u32>,
}

/// A count for JSON: the number, or `null` when unknown.
fn json_count(n: Option<u32>) -> String {
    n.map_or_else(|| String::from("null"), |v| v.to_string())
}

fn probe_single_seed(reg: String, ep: SocketAddr) -> SeedProbe {
    let t0 = Instant::now();
    if let Ok(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        finalized_tx_count,
        state_root,
        validator_address,
        connected_peers,
        active_miners,
        peers_seen_24h,
    }) = rpc_call(
        ep,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(900),
    ) {
        return SeedProbe {
            region: reg,
            endpoint: ep,
            online: true,
            rtt_ms: t0.elapsed().as_millis() as u64,
            validator_address: validator_address.to_string(),
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root: state_root.to_string(),
            connected_peers: Some(connected_peers),
            active_miners: Some(active_miners),
            peers_seen_24h: Some(peers_seen_24h),
        };
    }

    let t1 = Instant::now();
    match rpc_call(ep, &NodeRpcRequest::GetStatus, Duration::from_millis(1_000)) {
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
        }) => SeedProbe {
            region: reg,
            endpoint: ep,
            online: true,
            rtt_ms: t1.elapsed().as_millis() as u64,
            validator_address: validator_address.to_string(),
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root: state_root.to_string(),
            connected_peers: None,
            active_miners: None,
            peers_seen_24h: None,
        },
        _ => SeedProbe {
            region: reg,
            endpoint: ep,
            online: false,
            rtt_ms: 0,
            validator_address: String::from("-"),
            epoch: 0,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            finalized_tx_count: 0,
            state_root: String::from("offline"),
            connected_peers: None,
            active_miners: None,
            peers_seen_24h: None,
        },
    }
}

fn build_explorer_json(seeds: &[(String, SocketAddr)], network: NetworkProfile) -> String {
    build_explorer_json_opts(seeds, network, true)
}

/// The explorer JSON for publishing as a static file (`xcr-gateway --snapshot`): the same
/// figures, without the validators' network addresses. The apps and nodes already know
/// them, and a public page has no use for them.
pub fn explorer_snapshot_json(seeds: &[(String, SocketAddr)]) -> String {
    explorer_snapshot_json_for_network(seeds, NetworkProfile::TestnetBeta)
}

/// Builds the static explorer JSON snapshot for `network` (`Mainnet` or `TestnetBeta`).
pub fn explorer_snapshot_json_for_network(
    seeds: &[(String, SocketAddr)],
    network: NetworkProfile,
) -> String {
    build_explorer_json_opts(seeds, network, false)
}

fn build_explorer_json_opts(
    seeds: &[(String, SocketAddr)],
    network: NetworkProfile,
    show_endpoints: bool,
) -> String {
    let mut probes: Vec<SeedProbe> = Vec::with_capacity(seeds.len());
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(seeds.len());
        for (region, addr) in seeds {
            let reg = region.clone();
            let ep = *addr;
            handles.push(s.spawn(move || probe_single_seed(reg, ep)));
        }
        for h in handles {
            if let Ok(p) = h.join() {
                probes.push(p);
            }
        }
    });

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let countdown_secs =
        match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => seconds_remaining,
            _ => 0,
        };

    let online_probes: Vec<&SeedProbe> = probes.iter().filter(|p| p.online).collect();
    let best = online_probes
        .iter()
        .copied()
        .max_by_key(|p| (p.epoch, p.finalized_tx_count));

    // Computers in the network: each validator plus the peers it reports. Validators see
    // mostly the same peers, so the largest view is the best estimate without double counting.
    let nodes_online_now = online_probes
        .iter()
        .filter_map(|p| p.connected_peers)
        .max()
        .map(|n| n + 1);
    let nodes_seen_24h = online_probes
        .iter()
        .filter_map(|p| p.peers_seen_24h)
        .max()
        .map(|n| n + 1);

    let (highest_epoch, circulating_str, burned_str, tx_count, canonical_root, consensus_synced) =
        if let Some(top) = best {
            let min_ep = online_probes.iter().map(|p| p.epoch).min().unwrap_or(0);
            let synced = online_probes.len() >= 2 && (top.epoch.saturating_sub(min_ep) <= 1);
            (
                top.epoch,
                top.circulating_supply.format_symbolic(),
                top.total_burned.format_symbolic(),
                top.finalized_tx_count,
                top.state_root.clone(),
                synced,
            )
        } else {
            (
                0,
                Amount::ZERO.format_symbolic(),
                Amount::ZERO.format_symbolic(),
                0,
                String::from("awaiting-seeds"),
                false,
            )
        };

    let mut nodes_json = String::new();
    for (idx, p) in probes.iter().enumerate() {
        if idx > 0 {
            nodes_json.push(',');
        }
        nodes_json.push_str(&format!(
            r#"{{"region":"{}"{},"online":{},"rtt_ms":{},"validator":"{}","epoch":{},"circulating_supply":"{}","total_burned":"{}","finalized_txs":{},"connected_peers":{},"peers_seen_24h":{},"active_miners":{},"state_root":"{}"}}"#,
            json_escape(&p.region),
            if show_endpoints {
                format!(r#","endpoint":"{}""#, p.endpoint)
            } else {
                String::new()
            },
            p.online,
            p.rtt_ms,
            json_escape(&p.validator_address),
            p.epoch,
            p.circulating_supply.format_symbolic(),
            p.total_burned.format_symbolic(),
            p.finalized_tx_count,
            json_count(p.connected_peers),
            json_count(p.peers_seen_24h),
            json_count(p.active_miners),
            json_escape(&p.state_root),
        ));
    }

    format!(
        r#"{{"generated_unix":{},"network":"{}","mainnet_genesis_utc":"{}","seconds_to_mainnet_genesis":{},"online_validators":{},"total_validators":{},"nodes_online_now":{},"nodes_seen_24h":{},"consensus_synced":{},"epoch":{},"circulating_supply":"{}","total_burned":"{}","finalized_tx_count":{},"canonical_state_root":"{}","validators":[{}]}}"#,
        now_unix,
        network.chain_id(),
        MAINNET_GENESIS_ISO8601,
        countdown_secs,
        online_probes.len(),
        probes.len(),
        json_count(nodes_online_now),
        json_count(nodes_seen_24h),
        consensus_synced,
        highest_epoch,
        circulating_str,
        burned_str,
        tx_count,
        json_escape(&canonical_root),
        nodes_json
    )
}

fn build_inspect_json(seeds: &[(String, SocketAddr)], raw_q: &str) -> String {
    let q = raw_q.trim();
    if q.len() < 6 || q.len() > 140 {
        return r#"{"found":false,"error":"enter at least 6 hex chars (`xcr1_...` or `tx_id`)"}"#
            .to_owned();
    }

    let mut replies: Vec<(String, NodeRpcResponse)> = Vec::new();
    thread::scope(|s| {
        let mut handles = Vec::new();
        for (region, addr) in seeds {
            let reg = region.clone();
            let ep = *addr;
            let qs = q.to_owned();
            handles.push(s.spawn(move || {
                rpc_call(
                    ep,
                    &NodeRpcRequest::InspectQuery { query: qs },
                    Duration::from_millis(1_100),
                )
                .ok()
                .map(|r| (reg, r))
            }));
        }
        for h in handles {
            if let Ok(Some(pair)) = h.join() {
                replies.push(pair);
            }
        }
    });

    let mut confirming_regions = Vec::new();
    let mut best_hit: Option<NodeRpcResponse> = None;
    for (reg, resp) in replies {
        if let NodeRpcResponse::InspectResult { kind, .. } = &resp
            && *kind != 0
        {
            confirming_regions.push(reg);
            if best_hit.is_none() {
                best_hit = Some(resp);
            }
        }
    }

    let Some(NodeRpcResponse::InspectResult {
        kind,
        target_hex,
        address,
        balance,
        nonce,
        epoch,
        authenticated_root,
        inclusion_proof_bytes,
    }) = best_hit
    else {
        return r#"{"found":false,"error":"not found in active Pocket ledger or finalized tx set"}"#
            .to_owned();
    };

    let regions_str = confirming_regions
        .iter()
        .map(|r| format!("\"{}\"", json_escape(r)))
        .collect::<Vec<_>>()
        .join(",");

    if kind == 1 {
        let merkle_verified =
            StateInclusionProof::from_bytes(&inclusion_proof_bytes).is_some_and(|branch| {
                branch.verify(
                    &StateLeaf {
                        address,
                        balance,
                        nonce,
                    },
                    &authenticated_root,
                )
            });
        format!(
            r#"{{"found":true,"type":"account","target":"{}","balance":"{}","nonce":{},"epoch":{},"merkle_verified":{},"proof_bytes":{},"authenticated_root":"{}","confirmed_continents":{},"regions":[{}]}}"#,
            json_escape(&target_hex),
            balance.format_symbolic(),
            nonce,
            epoch.0,
            merkle_verified,
            inclusion_proof_bytes.len(),
            authenticated_root,
            confirming_regions.len(),
            regions_str
        )
    } else {
        format!(
            r#"{{"found":true,"type":"transaction","target":"{}","epoch":{},"state_root":"{}","confirmed_continents":{},"regions":[{}]}}"#,
            json_escape(&target_hex),
            epoch.0,
            authenticated_root,
            confirming_regions.len(),
            regions_str
        )
    }
}

/// The public Testnet seed nodes monitored by `--explorer`, labelled by region. Both lists come
/// from `xcr_consensus`, the only copy of the seed nodes.
pub fn default_explorer_seeds() -> impl Iterator<Item = (&'static str, &'static str)> {
    explorer_seeds_for_network(NetworkProfile::TestnetBeta)
}

/// Public seed nodes for `network` (`Mainnet` port `9500` or `TestnetBeta` port `9501`), labelled
/// by region.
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

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let req = match read_http_request(&mut stream, 32_768) {
            crate::HttpReadOutcome::Empty => continue,
            crate::HttpReadOutcome::Reject(status, why) => {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                write_http_response(&mut stream, status, "application/json", "", body.as_bytes());
                continue;
            }
            crate::HttpReadOutcome::Request(s) => s,
        };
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

        write_http_response(
            &mut stream,
            status,
            content_type,
            "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nCache-Control: no-store\r\n",
            body.as_bytes(),
        );
    }
    Ok(())
}

const EXPLORER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Credits (∀ / XCR) — Live Global Public Testnet Explorer</title>
<style>
  :root {
    --bg: #090d16;
    --panel: #111827;
    --border: #1f2937;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --accent: #38bdf8;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: radial-gradient(circle at top, #111b33 0%, var(--bg) 55%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    min-height: 100vh;
    padding: 28px 18px 56px;
  }
  .wrap { max-width: 1160px; margin: 0 auto; }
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
    background: rgba(17, 24, 39, 0.92); border: 1px solid var(--border); border-radius: 12px; padding: 12px;
  }
  .search-bar input {
    flex: 1; background: #070a12; border: 1px solid var(--border); color: var(--text);
    padding: 10px 14px; border-radius: 8px; font-size: 0.9rem;
  }
  .search-bar button {
    background: var(--green); color: #051b11; border: none; border-radius: 8px;
    padding: 10px 18px; font-weight: 700; cursor: pointer;
  }
  .grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }
  .card {
    background: rgba(17, 24, 39, 0.88); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px;
  }
  .card .label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em; }
  .card .value { font-size: 1.38rem; font-weight: 700; margin-top: 8px; font-variant-numeric: tabular-nums; }
  .card .sub { color: var(--muted); font-size: 0.78rem; margin-top: 6px; }
  .section {
    background: rgba(17, 24, 39, 0.88); border: 1px solid var(--border);
    border-radius: 14px; padding: 20px; margin-bottom: 20px; overflow-x: auto;
  }
  .section h2 { font-size: 1.05rem; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 11px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; word-break: break-all; }
  .ok { color: var(--green); font-weight: 600; }
  .bad { color: var(--red); font-weight: 600; }
  pre {
    background: #070a12; border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; color: var(--accent); overflow-x: auto; margin-top: 10px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>∀ Credits (XCR) — Global Public Testnet Explorer</h1>
      <p>1-RTT 672B Bulletproof Fast Path · Pool-Free PoNC Mining · Zero Premine (∀ 0.000000 XCR at Block 0)</p>
    </div>
    <div id="health-pill" class="pill"><span class="dot"></span><span id="health-text">Connecting to Seed Mesh…</span></div>
  </header>

  <div class="search-bar">
    <input id="qInput" class="mono" placeholder="Verify any Pocket (`xcr1_...`) or 1-RTT Transaction ID (`<256B` Merkle Inclusion Proof)..." onkeydown="if(event.key==='Enter')runInspect()" />
    <button onclick="runInspect()">Verify Proof</button>
  </div>
  <div id="inspectBox" class="section" style="display:none"></div>

  <div class="grid">
    <div class="card">
      <div class="label">Active Mesh Computers</div>
      <div class="value" id="m-nodes" style="color:var(--green)">—</div>
      <div class="sub">Seeds + home PoNC laptops (IP-private)</div>
    </div>
    <div class="card">
      <div class="label">Current PoNC Epoch</div>
      <div class="value" id="m-epoch">—</div>
      <div class="sub">60-second Share-DAG settlement cadence</div>
    </div>
    <div class="card">
      <div class="label">Circulating Supply</div>
      <div class="value" id="m-supply">—</div>
      <div class="sub">100% earned from Genesis Epoch 0</div>
    </div>
    <div class="card">
      <div class="label">Total Fees Burned (15%)</div>
      <div class="value" id="m-burned">—</div>
      <div class="sub">70% Miners · 15% Endurance · 15% Burned</div>
    </div>
    <div class="card">
      <div class="label">1-RTT Finalized Txs</div>
      <div class="value" id="m-txs">—</div>
      <div class="sub">672B Bulletproofs + 65B Schnorr</div>
    </div>
  </div>

  <div class="section">
    <h2>
      <span>Global Encrypted UDP/QUIC Seed Validators</span>
      <span class="mono" style="color:var(--muted);font-size:0.78rem" id="m-genesis">Mainnet Gate: 2027-01-01T00:00:00Z</span>
    </h2>
    <table>
      <thead>
        <tr>
          <th>Continent / Seed</th>
          <th>Status</th>
          <th>Validator ID</th>
          <th>Epoch</th>
          <th>Mesh Peers</th>
          <th>Finalized Txs</th>
          <th>UDP RTT</th>
          <th>256-Bit WAL State Root</th>
        </tr>
      </thead>
      <tbody id="v-rows"></tbody>
    </table>
  </div>

  <div class="section">
    <h2>Join the Public Testnet From Any Laptop (Zero Dependencies)</h2>
    <p style="color:var(--muted);font-size:0.88rem">Clone and run a sovereign validator + solo PoNC miner in one command:</p>
    <pre class="mono">git clone https://github.com/xcr-org/xcr-core.git && cd xcr-core
cargo run --release -p xcr-node -- peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node</pre>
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
  box.innerHTML = '<span style="color:var(--muted)">Querying 3-continent validator quorum &amp; verifying Merkle proof…</span>';
  const r = await fetch(`/api/inspect?q=${encodeURIComponent(q)}`).then(x => x.json());
  if (!r.found) {
    box.innerHTML = `<span class="bad">Not Found:</span> <span style="color:var(--muted)">${escapeHtml(r.error)}</span>`;
  } else if (r.type === 'account') {
    const regions = Array.isArray(r.regions) ? r.regions.map(escapeHtml).join(' · ') : '';
    box.innerHTML = `
      <div class="ok" style="margin-bottom:6px">✓ Account Verified Across ${escapeHtml(r.confirmed_continents)} Continents (${regions})</div>
      <div>Pocket Address: <strong class="mono">${escapeHtml(r.target)}</strong> · Balance: <strong>${escapeHtml(r.balance)}</strong> · Nonce: <strong>${escapeHtml(r.nonce)}</strong></div>
      <div class="mono" style="color:var(--muted);margin-top:4px">Merkle Inclusion Verified: ${escapeHtml(r.merkle_verified)} (${escapeHtml(r.proof_bytes)} bytes · Root ${escapeHtml(r.authenticated_root)})</div>
    `;
  } else {
    const regions = Array.isArray(r.regions) ? r.regions.map(escapeHtml).join(' · ') : '';
    box.innerHTML = `
      <div class="ok" style="margin-bottom:6px">✓ 1-RTT Finalized Transaction Confirmed Across ${escapeHtml(r.confirmed_continents)} Continents (${regions})</div>
      <div class="mono">Tx ID: <strong>${escapeHtml(r.target)}</strong></div>
      <div class="mono" style="color:var(--muted);margin-top:4px">Epoch ${escapeHtml(r.epoch)} · State Root: ${escapeHtml(r.state_root)}</div>
    `;
  }
}
async function refresh() {
  try {
    const r = await fetch('/api/explorer', { cache: 'no-store' });
    const d = await r.json();
    document.getElementById('m-nodes').textContent = `${d.nodes_online_now ?? ''} Online`;
    document.getElementById('m-epoch').textContent = d.epoch;
    document.getElementById('m-supply').textContent = d.circulating_supply;
    document.getElementById('m-burned').textContent = d.total_burned;
    document.getElementById('m-txs').textContent = d.finalized_tx_count.toLocaleString();
    document.getElementById('m-genesis').textContent = fmtCountdown(d.seconds_to_mainnet_genesis);

    const pill = document.getElementById('health-pill');
    const htxt = document.getElementById('health-text');
    if (d.consensus_synced) {
      pill.style.color = 'var(--green)';
      htxt.textContent = `BFT Quorum Healthy (${d.online_validators}/${d.total_validators} Seeds · ${d.nodes_online_now ?? '?'} online now)`;
    } else {
      pill.style.color = 'var(--amber)';
      htxt.textContent = `Syncing (${d.online_validators}/${d.total_validators} Seeds Online)`;
    }

    const tbody = document.getElementById('v-rows');
    tbody.innerHTML = d.validators.map(v => {
      const rootStr = String(v.state_root ?? '');
      const shortRoot = `${rootStr.slice(0, 18)}…${rootStr.slice(-10)}`;
      return `
      <tr>
        <td><strong>${escapeHtml(v.region)}</strong><div class="mono" style="color:var(--muted)">${escapeHtml(v.endpoint ?? '')}</div></td>
        <td class="${v.online ? 'ok' : 'bad'}">${v.online ? 'ONLINE' : 'OFFLINE'}</td>
        <td class="mono">${escapeHtml(v.validator)}</td>
        <td class="mono">${escapeHtml(v.epoch)}</td>
        <td class="mono">${v.online && v.connected_peers !== null ? escapeHtml(v.connected_peers) + ' online, ' + escapeHtml(v.peers_seen_24h) + ' today' : '—'}</td>
        <td class="mono">${Number(v.finalized_txs || 0).toLocaleString()}</td>
        <td class="mono">${v.online ? escapeHtml(v.rtt_ms) + ' ms' : '—'}</td>
        <td class="mono" title="${escapeHtml(rootStr)}">${escapeHtml(shortRoot)}</td>
      </tr>
    `;
    }).join('');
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
    fn explorer_serves_dashboard_html_and_cached_json_cleanly() {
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
        assert!(html.contains("Global Public Testnet Explorer"));
        assert!(html.contains("function escapeHtml("));
        assert!(!html.contains("${r.error}"));
        assert!(!html.contains("${v.region}"));

        let (code_api, json) = http_request(addr, "GET", "/api/explorer").unwrap();
        assert_eq!(code_api, 200);
        assert!(json.contains(r#""network":"xcr-testnet-beta-2027""#));
        assert!(json.contains(r#""mainnet_genesis_utc":"2027-01-01T00:00:00Z""#));
        assert!(json.contains(r#""nodes_online_now":"#));
        assert!(json.contains(r#""nodes_seen_24h":"#));
        assert!(json.contains(r#""validators":["#));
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
    }
}
