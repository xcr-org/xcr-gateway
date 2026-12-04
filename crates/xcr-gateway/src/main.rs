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

use std::env;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{self, Command};

use xcr_gateway::explorer::{
    explorer_seeds_for_network, explorer_snapshot_json_for_network, serve_explorer_for_network,
};
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::operator::{OperatorToken, token_path_for_data_dir, token_path_for_wallet};
use xcr_gateway::{GatewayListeners, serve_gateway_with_token};

fn try_open_browser(url: &str) {
    if cfg!(target_os = "windows") {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    } else if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

/// Why a secret given as a command-line value is refused: every user of the computer can read
/// a process's command line (`ps`, `/proc/<pid>/cmdline`), and shells keep it in their history.
fn secret_flag_refused(flag: &str) -> String {
    let instead = if flag == "--password" {
        "--password-file FILE (a file only you can read) or --password-stdin (one line on standard input)"
    } else {
        "--webhook-secret-file FILE (a file only you can read) or the XCR_WEBHOOK_SECRET environment variable"
    };
    format!(
        "{flag} is not accepted: a secret on the command line can be read by every user of this computer in the process list. Use {instead}."
    )
}

/// The text of a secret file, without the line break at its end. Exits if it cannot be read or
/// is empty.
fn read_secret_file(flag: &str, path: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{flag} {path}: {e}");
        process::exit(2);
    });
    let secret = strip_line_break(&text).to_owned();
    if secret.is_empty() {
        eprintln!("{flag} {path}: the file is empty");
        process::exit(2);
    }
    secret
}

/// One line from standard input, without its line break (`--password-stdin`).
fn read_secret_line_from_stdin() -> String {
    let mut line = String::new();
    if let Err(e) = std::io::stdin().read_line(&mut line) {
        eprintln!("--password-stdin: {e}");
        process::exit(2);
    }
    let secret = strip_line_break(&line).to_owned();
    if secret.is_empty() {
        eprintln!("--password-stdin: standard input is empty");
        process::exit(2);
    }
    secret
}

/// `text` without one `\n` or `\r\n` at its end: editors add one, and it is not part of the
/// secret.
fn strip_line_break(text: &str) -> &str {
    let t = text.strip_suffix('\n').unwrap_or(text);
    t.strip_suffix('\r').unwrap_or(t)
}

/// Where the public listener binds when neither `--http` nor `--wallet-http` is given.
const DEFAULT_PUBLIC_ADDR: &str = "127.0.0.1:8080";

fn bind_or_exit(flag: &str, addr: &str) -> TcpListener {
    TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("failed to bind {flag} {addr}: {e}");
        process::exit(1);
    })
}

/// Why `--wallet-http ADDR` cannot be used, if it cannot: the wallet page is only ever served
/// on a loopback address, given as an IP address so no name lookup decides where it listens.
fn wallet_bind_problem(addr: &str) -> Option<String> {
    match addr.parse::<SocketAddr>() {
        Err(_) => Some(format!(
            "--wallet-http needs an IP address and port on this computer, for example 127.0.0.1:8081 (got '{addr}')."
        )),
        Ok(a) if !a.ip().is_loopback() => Some(format!(
            "--wallet-http {addr}: the wallet page is only served on this computer (127.0.0.1 or [::1]). \
             To use it from another machine, tunnel to it (for example `ssh -L 8081:127.0.0.1:8081 HOST`). \
             Customers reach the checkout API on --http, which never serves the wallet."
        )),
        Ok(_) => None,
    }
}

/// Binds what `--http` and `--wallet-http` ask for. With neither, only the public listener, on
/// [`DEFAULT_PUBLIC_ADDR`]: the wallet page is off unless `--wallet-http` turns it on.
fn bind_gateway_listeners(public: Option<&str>, wallet: Option<&str>) -> GatewayListeners {
    let Some(wallet) = wallet else {
        return GatewayListeners::public_only(bind_or_exit(
            "--http",
            public.unwrap_or(DEFAULT_PUBLIC_ADDR),
        ));
    };
    if let Some(problem) = wallet_bind_problem(wallet) {
        eprintln!("{problem}");
        process::exit(2);
    }
    let wallet = bind_or_exit("--wallet-http", wallet);
    match public {
        Some(public) => GatewayListeners::both(bind_or_exit("--http", public), wallet),
        None => GatewayListeners::wallet_only(wallet),
    }
}

/// Issues the wallet listener's operator token (`xcr_gateway::operator`) at `token_path`, if
/// there is a wallet listener, prints where each listener is, and returns the token, with the
/// page that logs a browser in when `open` (`--open`) asks for one. The token itself is never
/// printed: terminal output often ends up in service logs. It is in the file, which only this
/// user can read.
fn print_listeners(
    listeners: &GatewayListeners,
    token_path: &std::path::Path,
    open: bool,
) -> Option<(OperatorToken, Option<String>)> {
    let login = listeners.wallet_addr().map(|a| {
        let mut token = OperatorToken::issue(token_path).unwrap_or_else(|e| {
            eprintln!(
                "failed to write the operator token to {}: {e}",
                token_path.display()
            );
            process::exit(1);
        });
        // `--open` opens a launcher page holding a one-time login code, never a URL on the
        // command line, which every user of the computer can read. The page is deleted once
        // used, or after a minute.
        let launcher = open.then(|| {
            let launcher = std::path::PathBuf::from(format!("{}.html", token_path.display()));
            if let Err(e) = token.write_login_launcher(a, &launcher) {
                eprintln!("failed to write {}: {e}", launcher.display());
                process::exit(1);
            }
            launcher.display().to_string()
        });
        (token, launcher, a)
    });
    match &login {
        Some((_, _, a)) => {
            println!("  Wallet page    : http://{a}  (this computer only)");
            println!(
                "  Wallet login   : --open, or http://{a}/login#<token>  (token in {}; programs send Authorization: Bearer <token>)",
                token_path.display()
            );
        }
        None => {
            println!("  Wallet page    : off  (start with --wallet-http 127.0.0.1:PORT to open it)")
        }
    }
    match listeners.public_addr() {
        Some(a) => println!("  Public checkout: http://{a}  (shop endpoints only, no wallet)"),
        None => println!("  Public checkout: off  (add --http ADDR to serve customers)"),
    }
    login.map(|(token, launcher, _)| (token, launcher))
}

fn main() {
    let mut public_bind: Option<String> = None;
    let mut wallet_bind: Option<String> = None;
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
    // From `--webhook-secret-file`, or else `XCR_WEBHOOK_SECRET`. Never from the command line,
    // where every user of the computer can read it in the process list.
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
                public_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--wallet-http" if i + 1 < args.len() => {
                wallet_bind = Some(args[i + 1].clone());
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
            "--password" | "--webhook-secret" => {
                eprintln!("{}", secret_flag_refused(&args[i]));
                process::exit(2);
            }
            "--password-file" if i + 1 < args.len() => {
                password_opt = Some(read_secret_file("--password-file", &args[i + 1]));
                i += 2;
            }
            "--password-stdin" => {
                password_opt = Some(read_secret_line_from_stdin());
                i += 1;
            }
            "--webhook" if i + 1 < args.len() => {
                webhook_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--webhook-secret-file" if i + 1 < args.len() => {
                webhook_secret = Some(read_secret_file("--webhook-secret-file", &args[i + 1]));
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
                    "Usage: xcr-gateway [--http 127.0.0.1:8080] [--wallet-http 127.0.0.1:8081] [--testnet | --devnet | --mainnet] [--node IP:PORT] [--wallet PATH] [--password-file FILE | --password-stdin] [--webhook https://HOST/PATH] [--webhook-secret-file FILE] [--stream NAME,unit=byte|line|sse-event,price_pico=N,interval=N,credit=N,max_units=N,upstream=http://HOST:PORT/PATH]... [--open] [--data-dir PATH] [--relay] [--explorer] [--seeds Name=IP:PORT,...] [--snapshot FILE] (got '{other}')"
                );
                process::exit(2);
            }
        }
    }

    // Webhooks are signed with a secret only the shop knows. There is no default: the old one
    // was public, so anyone could have forged a "payment received" notification. No secret is
    // ever printed: terminal output often ends up in service logs.
    const MAKE_ONE: &str = "Use a long random value that your server also knows, for example the output of `openssl rand -hex 32`, and keep it private.";
    // The same secret checks the checkout intents the shop's server signs (`webhook`), so it
    // may be given without a webhook.
    if let Some(url) = &webhook_url
        && let Err(e) = xcr_gateway::webhook::check_webhook_url(url)
    {
        eprintln!("--webhook {url}: {e}");
        process::exit(2);
    }
    let webhook_secret = match (&webhook_url, webhook_secret) {
        (None, None) => String::new(),
        (Some(_), None) => {
            eprintln!(
                "--webhook needs a secret to sign notifications with. Set --webhook-secret-file FILE or XCR_WEBHOOK_SECRET. {MAKE_ONE}"
            );
            process::exit(2);
        }
        (_, Some(s)) => {
            if let Err(e) = xcr_gateway::webhook::check_webhook_secret(&s) {
                eprintln!("webhook secret: {e}. {MAKE_ONE}");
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

    // The relay and the explorer hold no wallet: one public listener.
    if relay_mode || explorer_mode {
        if wallet_bind.is_some() {
            eprintln!(
                "--wallet-http does not go with --relay or --explorer: they have no wallet. Use --http."
            );
            process::exit(2);
        }
        let listener = bind_or_exit(
            "--http",
            public_bind.as_deref().unwrap_or(DEFAULT_PUBLIC_ADDR),
        );
        let browser_url = format!("http://{}", listener.local_addr().unwrap());
        serve_relay_or_explorer(
            listener,
            &browser_url,
            relay_mode,
            public_network,
            live_node_addr,
            &data_dir,
            custom_seeds,
            open_browser,
        );
        return;
    }

    // `--open` opens the wallet page, which exists only on the wallet listener.
    if open_browser && wallet_bind.is_none() {
        eprintln!(
            "--open opens the wallet page, which is off. Add --wallet-http 127.0.0.1:PORT (the wallet page is never served on --http)."
        );
        process::exit(2);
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
        let listeners = bind_gateway_listeners(public_bind.as_deref(), wallet_bind.as_deref());
        let login = print_listeners(
            &listeners,
            &token_path_for_wallet(&w_path, network),
            open_browser,
        );
        if login.is_some() {
            println!(
                "  AI agents (MCP): POST /mcp with Authorization: Bearer <token in {}>  (opens /mcp only; set the agent's budget in the wallet page)",
                xcr_gateway::operator::agent_token_path_for_wallet(&w_path, network).display()
            );
        }
        println!("==========================================================================");
        if let Some((_, Some(launcher))) = &login {
            try_open_browser(launcher);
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
            listeners,
            &w_path,
            target_node,
            network_label,
            network,
            LiveGatewayOptions {
                initial_password: password_opt,
                webhook_url,
                webhook_secret,
                stream_resources,
                operator_token: login.map(|(token, _)| token),
            },
        ) {
            eprintln!("live wallet gateway error: {err}");
            process::exit(1);
        }
        return;
    }

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Consumer Wallet & Merchant POS Gateway");
    let listeners = bind_gateway_listeners(public_bind.as_deref(), wallet_bind.as_deref());
    let login = print_listeners(
        &listeners,
        &token_path_for_data_dir(&data_dir),
        open_browser,
    );
    println!("==========================================================================");
    if let Some((_, Some(launcher))) = &login {
        try_open_browser(launcher);
    }

    if let Err(err) = serve_gateway_with_token(listeners, &data_dir, login.map(|(token, _)| token))
    {
        eprintln!("gateway error: {err}");
        process::exit(1);
    }
}

/// Runs `--relay` or `--explorer` on its one public listener.
#[allow(clippy::too_many_arguments)]
fn serve_relay_or_explorer(
    listener: TcpListener,
    browser_url: &str,
    relay_mode: bool,
    public_network: xcr_consensus::NetworkProfile,
    live_node_addr: Option<SocketAddr>,
    data_dir: &std::path::Path,
    mut custom_seeds: Vec<(String, SocketAddr)>,
    open_browser: bool,
) {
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
        if let Err(err) = xcr_gateway::relay::serve_relay(listener, target_node, data_dir) {
            eprintln!("relay error: {err}");
            process::exit(1);
        }
        return;
    }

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
        try_open_browser(browser_url);
    }
    if let Err(err) = serve_explorer_for_network(listener, custom_seeds, public_network) {
        eprintln!("explorer error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wallet_page_binds_only_to_a_loopback_ip_address() {
        for ok in [
            "127.0.0.1:8081",
            "127.0.0.1:0",
            "127.9.9.9:8081",
            "[::1]:8081",
        ] {
            assert_eq!(wallet_bind_problem(ok), None, "{ok}");
        }
        for bad in [
            "0.0.0.0:8081",
            "[::]:8081",
            "192.168.1.20:8081",
            "10.0.0.5:8081",
            "203.0.113.9:8081",
            "[2001:db8::1]:8081",
            // IPv4 reached through IPv6 is not what `127.0.0.1` binds.
            "[::ffff:127.0.0.1]:8081",
            // Names are looked up, and a lookup can answer anything.
            "localhost:8081",
            "wallet.example:8081",
            "127.0.0.1",
            "8081",
            "",
        ] {
            assert!(wallet_bind_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn the_wallet_listener_is_off_unless_asked_for_and_never_the_public_one() {
        let only_public = bind_gateway_listeners(Some("127.0.0.1:0"), None);
        assert!(only_public.public_addr().is_some());
        assert_eq!(only_public.wallet_addr(), None);

        let only_wallet = bind_gateway_listeners(None, Some("127.0.0.1:0"));
        assert_eq!(only_wallet.public_addr(), None);
        assert!(only_wallet.wallet_addr().unwrap().ip().is_loopback());

        let both = bind_gateway_listeners(Some("0.0.0.0:0"), Some("127.0.0.1:0"));
        let (public, wallet) = (both.public_addr().unwrap(), both.wallet_addr().unwrap());
        assert!(wallet.ip().is_loopback());
        assert_ne!(public.port(), wallet.port());
    }

    /// Secrets are never taken from the command line, where every user of the computer can
    /// read them; a file or standard input carries them instead.
    #[test]
    fn secrets_are_never_taken_from_the_command_line() {
        for flag in ["--password", "--webhook-secret"] {
            let why = secret_flag_refused(flag);
            assert!(why.contains("process list"), "{why}");
        }
        assert!(secret_flag_refused("--password").contains("--password-file"));
        assert!(secret_flag_refused("--webhook-secret").contains("--webhook-secret-file"));
        assert_eq!(strip_line_break("s3cret\r\n"), "s3cret");
        assert_eq!(strip_line_break("s3cret\n"), "s3cret");
        assert_eq!(strip_line_break("two words "), "two words ");
        assert_eq!(strip_line_break("a\n\n"), "a\n");
        let path = std::env::temp_dir().join(format!("xcr-gw-secret-{}", process::id()));
        std::fs::write(&path, "correct horse battery staple\n").unwrap();
        assert_eq!(
            read_secret_file("--password-file", path.to_str().unwrap()),
            "correct horse battery staple"
        );
        let _ = std::fs::remove_file(&path);
    }
}
