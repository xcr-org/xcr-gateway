//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

use std::env;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{self, Command};

use xcr_gateway::explorer::{
    explorer_seeds_for_network, explorer_snapshot_json_for_network, serve_explorer_for_network,
};
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::serve_gateway;

fn try_open_browser(url: &str) {
    if cfg!(target_os = "windows") {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    } else if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn main() {
    let mut bind_addr = String::from("127.0.0.1:8080");
    let mut data_dir = PathBuf::from("./gateway-data");
    let mut explorer_mode = false;
    let mut relay_mode = false;
    let mut open_browser = false;
    let mut live_node_addr: Option<SocketAddr> = None;
    // `--testnet` or `--mainnet` alone opens the live wallet on that network.
    let mut wallet_mode = false;
    let mut wallet_path: Option<PathBuf> = None;
    let mut password_opt: Option<String> = None;
    let mut webhook_url: Option<String> = None;
    // From `--webhook-secret`, or else `XCR_WEBHOOK_SECRET` (which keeps it out of the process list).
    let mut webhook_secret: Option<String> = env::var("XCR_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty());
    let mut network_label = String::from("Live P2P Mesh");
    // Which network the wallet is on: it picks the wallet's keys (`xcr_sdk::network_seed`).
    let mut network = xcr_consensus::NetworkProfile::Mainnet;
    let mut explicit_network: Option<xcr_consensus::NetworkProfile> = None;
    let mut custom_seeds: Vec<(String, SocketAddr)> = Vec::new();
    let mut snapshot_path: Option<PathBuf> = None;
    // Metered streams sold for channel vouchers (`xcr_gateway::agent_stream`), one per `--stream`.
    let mut stream_resources = Vec::new();

    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-gateway {}", xcr_types::FULL_VERSION);
        return;
    }
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--http" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--testnet" => {
                wallet_mode = true;
                network_label = String::from("Global Public Testnet");
                network = xcr_consensus::NetworkProfile::TestnetBeta;
                explicit_network = Some(xcr_consensus::NetworkProfile::TestnetBeta);
                i += 1;
            }
            "--devnet" => {
                network = xcr_consensus::NetworkProfile::LocalDevnet;
                explicit_network = Some(xcr_consensus::NetworkProfile::LocalDevnet);
                network_label = String::from("Local devnet");
                i += 1;
            }
            "--mainnet" => {
                wallet_mode = true;
                network = xcr_consensus::NetworkProfile::Mainnet;
                explicit_network = Some(xcr_consensus::NetworkProfile::Mainnet);
                network_label = String::from("Mainnet");
                i += 1;
            }
            "--open" => {
                open_browser = true;
                i += 1;
            }
            "--node" if i + 1 < args.len() => {
                let parsed: SocketAddr = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --node socket '{}': {e}", args[i + 1]);
                    process::exit(2);
                });
                live_node_addr = Some(parsed);
                i += 2;
            }
            "--wallet" if i + 1 < args.len() => {
                wallet_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password_opt = Some(args[i + 1].clone());
                i += 2;
            }
            "--webhook" if i + 1 < args.len() => {
                webhook_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--webhook-secret" if i + 1 < args.len() => {
                webhook_secret = Some(args[i + 1].clone());
                i += 2;
            }
            "--stream" if i + 1 < args.len() => {
                match xcr_gateway::agent_stream::StreamResource::parse_spec(&args[i + 1]) {
                    Ok(res) => stream_resources.push(res),
                    Err(e) => {
                        eprintln!(
                            "invalid --stream '{}': {e}\nExample: --stream v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/chat",
                            args[i + 1]
                        );
                        process::exit(2);
                    }
                }
                i += 2;
            }
            "--relay" => {
                relay_mode = true;
                i += 1;
            }
            "--explorer" => {
                explorer_mode = true;
                i += 1;
            }
            "--snapshot" if i + 1 < args.len() => {
                snapshot_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--seeds" if i + 1 < args.len() => {
                explorer_mode = true;
                for entry in args[i + 1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let (label, raw_addr) = entry.split_once('=').unwrap_or((entry, entry));
                    let parsed: SocketAddr = raw_addr.parse().unwrap_or_else(|e| {
                        eprintln!("invalid seed socket '{raw_addr}': {e}");
                        process::exit(2);
                    });
                    custom_seeds.push((label.to_owned(), parsed));
                }
                i += 2;
            }
            other => {
                eprintln!(
                    "Usage: xcr-gateway [--http 127.0.0.1:8080] [--testnet | --devnet | --mainnet] [--node IP:PORT] [--wallet PATH] [--password PASS] [--webhook http://HOST:PORT/PATH --webhook-secret SECRET] [--stream NAME,unit=byte|line|sse-event,price_pico=N,interval=N,credit=N,max_units=N,upstream=http://HOST:PORT/PATH]... [--open] [--data-dir PATH] [--relay] [--explorer] [--seeds Name=IP:PORT,...] [--snapshot FILE] (got '{other}')"
                );
                process::exit(2);
            }
        }
    }

    // Webhooks are signed with a secret only the shop knows. There is no default: the old one
    // was public, so anyone could have forged a "payment received" notification. No secret is
    // ever printed: terminal output often ends up in service logs.
    const MAKE_ONE: &str = "Use a long random value that your server also knows, for example the output of `openssl rand -hex 32`, and keep it private.";
    let webhook_secret = match (&webhook_url, webhook_secret) {
        (None, s) => s.unwrap_or_default(),
        (Some(_), None) => {
            eprintln!(
                "--webhook needs a secret to sign notifications with. Set --webhook-secret or XCR_WEBHOOK_SECRET. {MAKE_ONE}"
            );
            process::exit(2);
        }
        (Some(_), Some(s)) => {
            if let Err(e) = xcr_gateway::webhook::check_webhook_secret(&s) {
                eprintln!("--webhook-secret: {e}. {MAKE_ONE}");
                process::exit(2);
            }
            s
        }
    };

    // Explorer, snapshot, and relay honor `--mainnet` / `--testnet` / `--devnet` (defaulting to
    // `TestnetBeta` when no network flag was passed).
    let public_network = explicit_network.unwrap_or(xcr_consensus::NetworkProfile::TestnetBeta);

    // One-shot: probe the validators, write the public explorer JSON, exit. Used by the
    // scheduled GitHub Actions job that feeds the static explorer on GitHub Pages.
    if let Some(path) = snapshot_path {
        if custom_seeds.is_empty() {
            custom_seeds = explorer_seeds_for_network(public_network)
                .map(|(name, addr)| (name.to_owned(), addr.parse().unwrap()))
                .collect();
        }
        let json = explorer_snapshot_json_for_network(&custom_seeds, public_network);
        if let Err(e) = std::fs::write(&path, json.as_bytes()) {
            eprintln!("failed to write {}: {e}", path.display());
            process::exit(1);
        }
        println!("{json}");
        return;
    }

    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("failed to bind HTTP gateway at {bind_addr}: {e}");
        process::exit(1);
    });
    let actual = listener.local_addr().unwrap();
    let browser_url = format!("http://{actual}");

    if relay_mode {
        xcr_cli::set_cli_network(public_network);
        let target_node = live_node_addr.unwrap_or_else(|| {
            public_network
                .seed_nodes()
                .first()
                .copied()
                .unwrap_or("127.0.0.1:9500")
                .parse()
                .unwrap()
        });
        println!("==========================================================================");
        println!(
            "  Credits (∀ / XCR) — Payment relay ({})",
            public_network.chain_id()
        );
        println!("  Passes signed payments on to : {target_node}");
        println!("  POST {browser_url}/api/relay  (codes, parts or an SMS gateway's form)");
        println!("==========================================================================");
        if let Err(err) = xcr_gateway::relay::serve_relay(listener, target_node, &data_dir) {
            eprintln!("relay error: {err}");
            process::exit(1);
        }
        return;
    }

    if explorer_mode {
        if custom_seeds.is_empty() {
            custom_seeds = explorer_seeds_for_network(public_network)
                .map(|(name, addr)| (name.to_owned(), addr.parse().unwrap()))
                .collect();
        }
        println!("==========================================================================");
        println!(
            "  Credits (∀ / XCR) — Live Explorer ({})",
            public_network.chain_id()
        );
        println!("  Gateway Build: {}", xcr_types::FULL_VERSION);
        println!("  Listening on : {browser_url}");
        println!("==========================================================================");
        if open_browser {
            try_open_browser(&browser_url);
        }
        if let Err(err) = serve_explorer_for_network(listener, custom_seeds, public_network) {
            eprintln!("explorer error: {err}");
            process::exit(1);
        }
        return;
    }

    if !stream_resources.is_empty()
        && !(wallet_mode || live_node_addr.is_some() || wallet_path.is_some())
    {
        eprintln!(
            "--stream needs the live wallet gateway: add --testnet, --mainnet, --node or --wallet."
        );
        process::exit(2);
    }

    if wallet_mode || live_node_addr.is_some() || wallet_path.is_some() {
        let w_path = wallet_path.unwrap_or_else(|| PathBuf::from("./credit.wallet"));
        // Without --node, the wallet's own list of nodes, saved beside it: the built-in seeds
        // only introduce it to others (`xcr_net::PeerBook`).
        xcr_cli::set_cli_network(network);
        let target_node = live_node_addr.unwrap_or_else(|| match network {
            xcr_consensus::NetworkProfile::LocalDevnet => "127.0.0.1:9500".parse().unwrap(),
            _ => xcr_cli::cli_wallet_node(&w_path),
        });
        println!("==========================================================================");
        println!("  Credits (∀ / XCR) — Live Network Wallet & Merchant POS Terminal");
        println!("  Connected Node : {target_node} ({network_label})");
        println!("  Wallet Seed    : {}", w_path.display());
        println!("  Open in browser: {browser_url}");
        println!("==========================================================================");
        if open_browser {
            try_open_browser(&browser_url);
        }
        for res in &stream_resources {
            println!(
                "  Metered stream : {} ({} pico-XCR per {}, voucher every {}, credit {})",
                res.name,
                res.terms.price_pico_per_unit,
                res.terms.unit.as_str(),
                res.terms.voucher_interval_units,
                res.terms.credit_units
            );
        }
        if let Err(err) = serve_live_wallet_gateway_with_options(
            listener,
            &w_path,
            target_node,
            network_label,
            network,
            LiveGatewayOptions {
                initial_password: password_opt,
                webhook_url,
                webhook_secret,
                stream_resources,
            },
        ) {
            eprintln!("live wallet gateway error: {err}");
            process::exit(1);
        }
        return;
    }

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Consumer Wallet & Merchant POS Gateway");
    println!("  Open in browser: {browser_url}");
    println!("==========================================================================");
    if open_browser {
        try_open_browser(&browser_url);
    }

    if let Err(err) = serve_gateway(listener, &data_dir) {
        eprintln!("gateway error: {err}");
        process::exit(1);
    }
}
