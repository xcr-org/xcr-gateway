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

//! Metered streams paid by channel vouchers, end to end on a real daemon: a gateway sells three
//! streams fetched from a small upstream server, and an agent with a scoped pocket buys them.
//! The channel is opened and closed on chain, so what the seller settles is checked against the
//! node, not against the gateway's own word.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use xcr_cli::{WalletFile, cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::agent_pay::{ScopedAgentPocket, ScopedAgentPolicy};
use xcr_gateway::agent_stream::client::{
    close, fetch_challenge, open_session, post_voucher, run_paid_stream, status, wait_until_ended,
};
use xcr_gateway::agent_stream::{StreamResource, StreamTerms, StreamUnit, UnitFramer};
use xcr_gateway::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_gateway::{HttpResponseStream, http_exchange};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::json_string_field;
use xcr_sdk::{PayChanVoucher, ZeroizingSeed};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_STREAM_DAEMON_DATADIR";
const DEVNET: xcr_consensus::NetworkProfile = xcr_consensus::NetworkProfile::LocalDevnet;
const RPC: Duration = Duration::from_secs(8);

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_gateway_stream_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const LINES: u64 = 50;
const BYTES: usize = 3_000;

fn line(i: u64) -> String {
    format!("{{\"token\":{i}}}\n")
}

/// The seller's own service, behind the gateway: `/lines` answers 50 JSON lines with chunked
/// encoding (in chunks that split lines), `/bytes` 3,000 bytes with a `Content-Length`, and
/// `/sse` (a `POST`) one server-sent event per word of the request body, ending when it closes
/// the connection.
fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                let (head_end, body_len) = loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while raw.len() < head_end + body_len {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let body = String::from_utf8_lossy(&raw[head_end..]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                match target.as_str() {
                    "/lines" => {
                        let all: String = (0..LINES).map(line).collect();
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n",
                        );
                        for piece in all.as_bytes().chunks(37) {
                            let _ = s.write_all(format!("{:x}\r\n", piece.len()).as_bytes());
                            let _ = s.write_all(piece);
                            let _ = s.write_all(b"\r\n");
                            let _ = s.flush();
                        }
                        let _ = s.write_all(b"0\r\n\r\n");
                    }
                    "/bytes" => {
                        let data: Vec<u8> = (0..BYTES).map(|i| b'a' + (i % 26) as u8).collect();
                        let _ = s.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {BYTES}\r\n\r\n"
                            )
                            .as_bytes(),
                        );
                        let _ = s.write_all(&data);
                    }
                    "/sse" if head.starts_with("POST ") => {
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
                        );
                        for word in body.split_whitespace() {
                            let _ = s.write_all(format!("data: {word}\n\n").as_bytes());
                        }
                    }
                    _ => {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    }
                }
            });
        }
    });
    addr
}

fn resources(upstream: SocketAddr) -> Vec<StreamResource> {
    let res = |name: &str, path: &str, terms: StreamTerms| StreamResource {
        name: name.to_owned(),
        upstream_url: format!("http://{upstream}{path}"),
        terms,
        max_session_secs: 120,
        stall_timeout_secs: 2,
        settle_margin_secs: 300,
    };
    vec![
        res(
            "v1/lines",
            "/lines",
            StreamTerms {
                unit: StreamUnit::Line,
                price_pico_per_unit: 2_500_000, // 2.5 bits a line
                voucher_interval_units: 4,
                credit_units: 6,
                max_units: 1_000,
            },
        ),
        res(
            "v1/bytes",
            "/bytes",
            StreamTerms {
                unit: StreamUnit::Byte,
                price_pico_per_unit: 100_000, // 0.1 bit a byte
                voucher_interval_units: 500,
                credit_units: 700,
                max_units: 2_000, // fewer than the upstream has
            },
        ),
        res(
            "v1/chat",
            "/sse",
            StreamTerms {
                unit: StreamUnit::SseEvent,
                price_pico_per_unit: 1_000_000, // a bit an event
                voucher_interval_units: 2,
                credit_units: 3,
                max_units: 1_000,
            },
        ),
    ]
}

fn start_seller(shop: &Path, node: SocketAddr, upstream: SocketAddr) -> SocketAddr {
    start_seller_of(shop, node, resources(upstream))
}

fn start_seller_of(
    shop: &Path,
    node: SocketAddr,
    stream_resources: Vec<StreamResource>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw = listener.local_addr().unwrap();
    let shop_path = shop.to_path_buf();
    let options = LiveGatewayOptions {
        stream_resources,
        ..LiveGatewayOptions::default()
    };
    std::thread::spawn(move || {
        // The seller's gateway: streams are sold on the public listener, to anyone.
        let _ = serve_live_wallet_gateway_with_options(
            xcr_gateway::GatewayListeners::public_only(listener),
            &shop_path,
            node,
            "practice".into(),
            DEVNET,
            options,
        );
    });
    gw
}

/// A scoped agent pocket with its own key, registered and funded on the devnet.
fn funded_agent(seed: [u8; 32], node: SocketAddr) -> (ScopedAgentPocket, Address) {
    let kp = xcr_sdk::pocket_keypair(&seed);
    let address = kp.address();
    let grant_from_miner = Amount::from_credits(20).unwrap();
    let daily_limit = xcr_types::DEFAULT_POCKET_DAILY_LIMIT;
    let (_, public_key, signature) = xcr_sdk::sign_pocket_registration(
        &DEVNET.chain_domain(),
        &seed,
        daily_limit,
        grant_from_miner,
    );
    rpc_call(
        node,
        &NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner,
            daily_limit,
            signature,
        },
        RPC,
    )
    .unwrap();
    assert!(balance_of(address, node).bits() > 0);
    let pocket = ScopedAgentPocket::new(
        Some(ZeroizingSeed::new(seed)),
        ScopedAgentPolicy {
            max_per_call: Amount::from_bits(50_000),
            max_per_day: Amount::from_bits(200_000),
            allowed_recipients: BTreeSet::new(),
            paused: false,
            ..ScopedAgentPolicy::default()
        },
        DEVNET,
        node,
    );
    assert_eq!(pocket.pocket_address(), Some(address));
    (pocket, address)
}

fn balance_of(address: Address, node: SocketAddr) -> Amount {
    match rpc_call(node, &NodeRpcRequest::GetPocket { address }, RPC).unwrap() {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

/// `(escrow left, closed, settled)` of a channel, from the node.
fn channel_on_chain(channel_id: Hash32, node: SocketAddr) -> (Amount, bool, Amount) {
    match rpc_call(node, &NodeRpcRequest::GetPayChannels, RPC).unwrap() {
        NodeRpcResponse::PayChannelList { channels } => channels
            .into_iter()
            .find(|c| c.0 == channel_id)
            .map(|c| (c.4, c.6, c.7))
            .expect("channel is on chain"),
        other => panic!("{other:?}"),
    }
}

fn seller_address(shop_seed: &[u8; 32]) -> Address {
    xcr_sdk::pocket_keypair(&xcr_cli::cli_keys_seed(shop_seed)).address()
}

#[test]
fn agent_pays_for_streams_as_they_arrive_and_the_seller_settles_the_highest_voucher() {
    xcr_cli::set_cli_network(DEVNET);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("honest");
    let d = spawn_daemon(
        "agent_pays_for_streams_as_they_arrive_and_the_seller_settles_the_highest_voucher",
        &dir,
    );
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let shop_seed = [0xA1; 32];
    cli_init_wallet(&WalletFile::new(&shop), shop_seed, node).unwrap();
    let seller = seller_address(&shop_seed);
    let gw = start_seller(&shop, node, start_upstream());
    let (mut agent, agent_addr) = funded_agent([0xA2; 32], node);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    // The challenge states the price, the voucher interval, the credit window and the bound.
    let (code, head, body) = http_exchange(
        gw,
        "GET",
        "/api/402/stream/challenge?resource=v1%2Flines",
        "",
        b"",
    )
    .unwrap();
    assert_eq!(code, 402, "{body}");
    assert!(head.contains("www-authenticate: XCR-402-Stream "), "{head}");
    for field in [
        r#""unit":"line""#,
        r#""price_pico_per_unit":2500000"#,
        r#""voucher_interval_units":4"#,
        r#""credit_units":6"#,
        r#""max_unpaid_bits":15"#,
    ] {
        assert!(body.contains(field), "{field} missing from {body}");
    }
    assert!(!head.to_ascii_lowercase().contains("access-control"));
    let (code, _, _) = http_exchange(
        gw,
        "GET",
        "/api/402/stream/challenge?resource=nope",
        "",
        b"",
    )
    .unwrap();
    assert_eq!(code, 404);

    // 1. Lines: 50 lines at 2.5 bits, paid every 4 lines.
    let seller_start = balance_of(seller, node);
    let agent_start = balance_of(agent_addr, node);
    let deposit = Amount::from_bits(1_000);
    let run = run_paid_stream(&mut agent, gw, "v1/lines", deposit, None, None).unwrap();
    let expected: String = (0..LINES).map(line).collect();
    assert_eq!(String::from_utf8_lossy(&run.body), expected);
    assert!(run.complete);
    assert_eq!(run.stopped, None);
    assert_eq!(run.units_received, LINES);
    assert_eq!(run.signed_bits, 125);
    assert!(run.vouchers_sent >= LINES / 4, "{}", run.vouchers_sent);
    assert!(
        run.status.contains(r#""reason":"complete""#),
        "{}",
        run.status
    );
    assert!(
        run.status.contains(r#""delivered_units":50"#),
        "{}",
        run.status
    );
    assert!(run.status.contains(r#""paid_bits":125"#), "{}", run.status);
    assert!(run.status.contains(r#""settled":true"#), "{}", run.status);
    // On chain: exactly the highest voucher went to the seller; the rest is still the payer's
    // escrow, and the payer paid the deposit and the opening fee, nothing else.
    let (left, closed, settled) = channel_on_chain(run.channel_id, node);
    assert_eq!(settled.bits(), 125);
    assert_eq!(left.bits(), 875);
    assert!(!closed);
    assert_eq!(balance_of(seller, node).bits(), seller_start.bits() + 125);
    assert_eq!(
        balance_of(agent_addr, node).bits(),
        agent_start.bits() - deposit.bits() - fee.bits()
    );
    // The agent's budget counted the whole deposit when the channel opened.
    assert_eq!(agent.spent_today.bits(), deposit.bits() + fee.bits());

    // 2. Bytes: the upstream has 3,000, the seller sells at most 2,000 a session.
    let run = run_paid_stream(
        &mut agent,
        gw,
        "v1/bytes",
        Amount::from_bits(500),
        None,
        None,
    )
    .unwrap();
    assert_eq!(run.units_received, 2_000);
    assert_eq!(run.body.len(), 2_000);
    assert!(
        run.body
            .iter()
            .enumerate()
            .all(|(i, b)| *b == b'a' + (i % 26) as u8)
    );
    assert!(
        !run.complete,
        "a stream cut at max_units is not a clean end"
    );
    assert_eq!(run.signed_bits, 200);
    assert!(
        run.status.contains(r#""reason":"max_units""#),
        "{}",
        run.status
    );
    assert!(run.status.contains(r#""settled":true"#), "{}", run.status);
    assert_eq!(channel_on_chain(run.channel_id, node).2.bits(), 200);

    // 3. Server-sent events, with a request body for the upstream, stopped early by the buyer.
    let prompt = "one two three four five six seven eight nine ten eleven twelve";
    let run = run_paid_stream(
        &mut agent,
        gw,
        "v1/chat",
        Amount::from_bits(100),
        Some(("text/plain", prompt.as_bytes())),
        Some(5),
    )
    .unwrap();
    assert!(run.units_received >= 5 && run.units_received <= 12);
    assert!(String::from_utf8_lossy(&run.body).starts_with("data: one\n\ndata: two\n\n"));
    assert_eq!(run.signed_bits, run.units_received);
    assert!(run.status.contains(r#""settled":true"#), "{}", run.status);
    assert_eq!(
        channel_on_chain(run.channel_id, node).2.bits(),
        run.units_received
    );
    assert_eq!(
        balance_of(seller, node).bits(),
        seller_start.bits() + 125 + 200 + run.units_received
    );

    // 4. The same flow through the MCP tools of a second gateway: the buyer's.
    let buyer_wallet = dir.join("buyer.wallet");
    let buyer_seed = [0xA3; 32];
    cli_init_wallet(&WalletFile::new(&buyer_wallet), buyer_seed, node).unwrap();
    let agent_seed = xcr_crypto::domain_hash(
        "XCR.GW.SCOPED_AGENT_SEED.V1",
        &[&xcr_cli::cli_keys_seed(&buyer_seed)],
    )
    .0;
    let (_, mcp_agent_addr) = funded_agent(agent_seed, node);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let buyer_gw = listener.local_addr().unwrap();
    let token_path = xcr_gateway::operator::token_path_for_wallet(&buyer_wallet, DEVNET);
    std::thread::spawn(move || {
        let _ = xcr_gateway::live_wallet::serve_live_wallet_gateway(
            xcr_gateway::GatewayListeners::wallet_only(listener),
            &buyer_wallet,
            node,
            "practice".into(),
            DEVNET,
        );
    });
    // The buyer's agent is the wallet's operator: it sends the token the gateway wrote.
    let mut operator = None;
    for _ in 0..2400 {
        if let Ok(t) = xcr_gateway::operator::OperatorToken::read(&token_path) {
            operator = Some(t);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let token = operator.expect("no operator token").as_str().to_owned();
    let mcp = |tool: &str, args: &str| -> String {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#
        );
        let (code, _, body) = http_exchange(
            buyer_gw,
            "POST",
            "/mcp",
            &format!("Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"),
            req.as_bytes(),
        )
        .unwrap();
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""isError":false"#), "{tool}: {body}");
        json_string_field(&body, "text").unwrap()
    };
    let (_, _, tools) = http_exchange(
        buyer_gw,
        "POST",
        "/mcp",
        &format!("Authorization: Bearer {token}\r\n"),
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .unwrap();
    for tool in [
        "xcr_stream_parse_challenge",
        "xcr_stream_open",
        "xcr_stream_voucher",
        "xcr_stream_reclaim",
        "xcr_issue_stream_challenge",
    ] {
        assert!(tools.contains(tool), "{tool} missing from {tools}");
    }
    let challenge = fetch_challenge(gw, "v1/lines").unwrap();
    let hdr = xcr_sdk::checkout::json_escape(&challenge.to_www_authenticate_header());
    let parsed = mcp(
        "xcr_stream_parse_challenge",
        &format!(r#"{{"www_authenticate":"{hdr}","deposit_xcr":"0.0005"}}"#),
    );
    assert!(parsed.contains(r#""allowed":true"#), "{parsed}");
    assert!(
        parsed.contains(r#""seller_max_unpaid_bits":15"#),
        "{parsed}"
    );
    assert!(
        parsed.contains(r#""units_deposit_pays_for":200"#),
        "{parsed}"
    );
    // A deposit above the agent's per-call cap (0.50 XCR by default) is not allowed.
    let too_big = mcp(
        "xcr_stream_parse_challenge",
        &format!(r#"{{"www_authenticate":"{hdr}","deposit_xcr":"0.75"}}"#),
    );
    assert!(too_big.contains(r#""allowed":false"#), "{too_big}");

    let opened = mcp(
        "xcr_stream_open",
        &format!(r#"{{"www_authenticate":"{hdr}","deposit_xcr":"0.0005"}}"#),
    );
    let channel_hex = json_string_field(&opened, "channel_id").unwrap();
    let open_request = json_string_field(&opened, "open_request").unwrap();
    let (code, _, body) = http_exchange(
        gw,
        "POST",
        "/api/402/stream/open",
        "Content-Type: application/json\r\n",
        open_request.as_bytes(),
    )
    .unwrap();
    assert_eq!(code, 200, "{body}");
    let session = json_string_field(&body, "session").unwrap();
    assert_eq!(json_string_field(&body, "channel_id").unwrap(), channel_hex);

    // Read the stream; after every 4 lines ask the MCP server for a voucher and post it.
    let mut resp = HttpResponseStream::start(
        gw,
        &gw.to_string(),
        "GET",
        &format!("/api/402/stream?session={session}"),
        "",
        b"",
        Duration::from_secs(20),
    )
    .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("content-type"), Some("application/x-ndjson"));
    assert_eq!(resp.header("x-xcr-stream-unit"), Some("line"));
    let mut framer = UnitFramer::new(StreamUnit::Line);
    let (mut received, mut paid_for) = (0u64, 0u64);
    let mut buf = [0u8; 512];
    let pay = |received: u64| {
        let v = mcp(
            "xcr_stream_voucher",
            &format!(r#"{{"channel_id":"{channel_hex}","units_received":{received}}}"#),
        );
        post_voucher(gw, &session, &json_string_field(&v, "voucher").unwrap()).unwrap()
    };
    loop {
        let n = resp.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        received += framer.count(&buf[..n]);
        if received - paid_for >= 4 {
            pay(received);
            paid_for = received;
        }
    }
    assert_eq!(received, LINES);
    assert_eq!(pay(received), 125);
    close(gw, &session).unwrap();
    let st = wait_until_ended(gw, &session, Duration::from_secs(15));
    assert!(st.contains(r#""settled":true"#), "{st}");
    assert!(st.contains(r#""paid_bits":125"#), "{st}");
    let channel_id = Hash32::from_bytes(xcr_sdk::hex_decode_array::<32>(&channel_hex).unwrap());
    assert_eq!(channel_on_chain(channel_id, node).2.bits(), 125);
    assert!(balance_of(mcp_agent_addr, node).bits() > 0);
    // The MCP server will not sign for less than it already has, or for a channel it didn't open.
    let (_, _, again) = http_exchange(
        buyer_gw,
        "POST",
        "/mcp",
        &format!("Authorization: Bearer {token}\r\n"),
        format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"xcr_stream_voucher","arguments":{{"channel_id":"{channel_hex}","units_received":10}}}}}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(again.contains(r#""isError":true"#), "{again}");
}

#[test]
fn a_buyer_who_stops_paying_gets_the_credit_window_and_no_more() {
    xcr_cli::set_cli_network(DEVNET);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("unpaid");
    let d = spawn_daemon(
        "a_buyer_who_stops_paying_gets_the_credit_window_and_no_more",
        &dir,
    );
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let shop_seed = [0xB1; 32];
    cli_init_wallet(&WalletFile::new(&shop), shop_seed, node).unwrap();
    let seller = seller_address(&shop_seed);
    let gw = start_seller(&shop, node, start_upstream());
    let agent_seed = [0xB2; 32];
    let (mut agent, _) = funded_agent(agent_seed, node);
    let seller_start = balance_of(seller, node);

    /// Reads a stream to its end or its cut, counting lines. Returns `(lines, clean end)`.
    fn read_lines(mut resp: HttpResponseStream) -> (u64, bool) {
        let mut framer = UnitFramer::new(StreamUnit::Line);
        let mut n_lines = 0;
        let mut buf = [0u8; 256];
        loop {
            match resp.read(&mut buf) {
                Ok(0) => return (n_lines, true),
                Ok(n) => n_lines += framer.count(&buf[..n]),
                Err(_) => return (n_lines, false),
            }
        }
    }
    let start_stream = |session: &str| {
        HttpResponseStream::start(
            gw,
            &gw.to_string(),
            "GET",
            &format!("/api/402/stream?session={session}"),
            "",
            b"",
            Duration::from_secs(20),
        )
        .unwrap()
    };

    // 1. A buyer who never pays: exactly the 6 lines of credit, then the stream is cut.
    let challenge = fetch_challenge(gw, "v1/lines").unwrap();
    assert_eq!(challenge.max_unpaid_bits, 15);
    let open = agent
        .open_stream_channel(&challenge, Amount::from_bits(100), now())
        .unwrap();
    let session = open_session(gw, &open).unwrap();
    // The same challenge (and the same channel) can't open a second session.
    let replay = open_session(gw, &open).unwrap_err();
    assert!(replay.contains("402"), "{replay}");
    let resp = start_stream(&session);
    assert_eq!(resp.status, 200);
    let (got, clean) = read_lines(resp);
    assert_eq!(got, 6, "the credit window, no more");
    assert!(!clean, "an unpaid stream is cut, not ended");
    let st = wait_until_ended(gw, &session, Duration::from_secs(10));
    assert!(st.contains(r#""reason":"unpaid""#), "{st}");
    assert!(st.contains(r#""delivered_units":6"#), "{st}");
    assert!(st.contains(r#""paid_bits":0"#), "{st}");
    // What the seller lost is the bound in the challenge, and nothing was settled.
    assert!(st.contains(r#""owed_bits":15"#), "{st}");
    assert_eq!(balance_of(seller, node), seller_start);
    // A finished session streams nothing more and takes no voucher.
    let again = start_stream(&session);
    assert_eq!(again.status, 409);

    // 2. A buyer who pays once and then stops: what one voucher covers, plus the credit.
    let challenge = fetch_challenge(gw, "v1/lines").unwrap();
    let open = agent
        .open_stream_channel(&challenge, Amount::from_bits(100), now())
        .unwrap();
    let payee = Address::from_bytes(xcr_sdk::hex_decode_array::<32>(&challenge.payee).unwrap());
    let channel_id = open.channel_id(&DEVNET.chain_domain(), &payee);
    let session = open_session(gw, &open).unwrap();
    let sign = |bits: u64| {
        PayChanVoucher::sign_tick(
            &DEVNET.chain_domain(),
            &agent_seed,
            channel_id,
            Amount::from_bits(bits),
        )
        .to_uri()
    };

    // Vouchers the seller must refuse, each with the reason.
    let refused = |uri: &str, why: &str| {
        let err = post_voucher(gw, &session, uri).unwrap_err();
        assert!(err.contains(why), "expected `{why}`, got: {err}");
    };
    refused("xcrchan1_00", "malformed");
    refused(
        &PayChanVoucher::sign_tick(
            &DEVNET.chain_domain(),
            &agent_seed,
            Hash32::from_bytes([7; 32]),
            Amount::from_bits(10),
        )
        .to_uri(),
        "different channel",
    );
    refused(
        &PayChanVoucher::sign_tick(
            &DEVNET.chain_domain(),
            &[0xEE; 32],
            channel_id,
            Amount::from_bits(10),
        )
        .to_uri(),
        "invalid voucher signature",
    );
    refused(&sign(101), "exceeds the channel deposit");
    let mut tampered = PayChanVoucher::sign_tick(
        &DEVNET.chain_domain(),
        &agent_seed,
        channel_id,
        Amount::from_bits(10),
    );
    tampered.cumulative_amount = Amount::from_bits(60);
    refused(&tampered.to_uri(), "invalid voucher signature");
    assert!(
        post_voucher(gw, "00000000000000000000000000000000", &sign(10))
            .unwrap_err()
            .contains("404")
    );

    // 10 bits pay for 4 lines.
    assert_eq!(post_voucher(gw, &session, &sign(10)).unwrap(), 10);
    refused(&sign(10), "does not exceed");
    refused(&sign(9), "does not exceed");
    let (got, clean) = read_lines(start_stream(&session));
    assert_eq!(got, 4 + 6, "4 paid lines and 6 on credit");
    assert!(!clean);
    let st = wait_until_ended(gw, &session, Duration::from_secs(10));
    assert!(st.contains(r#""reason":"unpaid""#), "{st}");
    assert!(st.contains(r#""paid_bits":10"#), "{st}");
    assert!(st.contains(r#""owed_bits":25"#), "{st}");
    assert!(st.contains(r#""settled":true"#), "{st}");
    // The one voucher was settled; the seller is out 15 bits, the bound.
    assert_eq!(balance_of(seller, node).bits(), seller_start.bits() + 10);
    assert_eq!(channel_on_chain(channel_id, node).2.bits(), 10);
    // After the session ended its vouchers are worth nothing to it.
    assert!(
        post_voucher(gw, &session, &sign(50))
            .unwrap_err()
            .contains("404")
    );

    // 3. The same channel again: only what is paid above the 10 bits already settled counts.
    let challenge = fetch_challenge(gw, "v1/lines").unwrap();
    let mut reopen = open.clone();
    reopen.challenge_header = challenge.to_www_authenticate_header();
    let session = open_session(gw, &reopen).unwrap();
    let err = post_voucher(gw, &session, &sign(10)).unwrap_err();
    assert!(err.contains("does not exceed"), "{err}");
    assert_eq!(post_voucher(gw, &session, &sign(30)).unwrap(), 20);
    let st = close(gw, &session).unwrap();
    assert!(st.contains(r#""state":"ended""#), "{st}");
    let st = status(gw, &session).unwrap();
    assert!(st.contains(r#""settled":true"#), "{st}");
    assert_eq!(channel_on_chain(channel_id, node).2.bits(), 30);
    assert_eq!(balance_of(seller, node).bits(), seller_start.bits() + 30);

    // 4. A channel that pays someone else, and one too short-lived to settle, never open.
    let challenge = fetch_challenge(gw, "v1/lines").unwrap();
    let mut elsewhere = challenge.clone();
    elsewhere.payee = "44".repeat(32);
    let mut bad = agent
        .open_stream_channel(&elsewhere, Amount::from_bits(100), now())
        .unwrap();
    bad.challenge_header = challenge.to_www_authenticate_header();
    let err = open_session(gw, &bad).unwrap_err();
    assert!(err.contains("invalid channel open signature"), "{err}");
    // An HTTP/1.0 client can't be streamed to.
    let mut s = TcpStream::connect(gw).unwrap();
    s.write_all(b"GET /api/402/stream?session=x HTTP/1.0\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 505"), "{raw}");
}

/// A channel settled before its expiry keeps the rest of the deposit in escrow. Nobody can close
/// it with an empty voucher, the seller's gateway included: the rest goes back only through the
/// payer's signed reclaim, which the network takes from three days after the expiry
/// (`PAYCHAN_RECLAIM_GRACE_SECS`), so until then the seller's last voucher always wins. The
/// seller's history shows what the stream earned once, and the agent's budget keeps the deposit
/// counted until it is reclaimed.
#[test]
fn an_expired_channel_keeps_the_rest_until_the_payer_reclaims_it() {
    xcr_cli::set_cli_network(DEVNET);
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("refund");
    let d = spawn_daemon(
        "an_expired_channel_keeps_the_rest_until_the_payer_reclaims_it",
        &dir,
    );
    let node = d.addr;
    let shop = dir.join("shop.wallet");
    let shop_seed = [0xC1; 32];
    cli_init_wallet(&WalletFile::new(&shop), shop_seed, node).unwrap();
    let seller = seller_address(&shop_seed);
    // A stream whose channels need only last 8 seconds, so the test can see one expire.
    let short = StreamResource {
        name: "v1/short".to_owned(),
        upstream_url: format!("http://{}/lines", start_upstream()),
        terms: StreamTerms {
            unit: StreamUnit::Line,
            price_pico_per_unit: 2_500_000,
            voucher_interval_units: 4,
            credit_units: 6,
            max_units: 1_000,
        },
        max_session_secs: 6,
        stall_timeout_secs: 2,
        settle_margin_secs: 2,
    };
    let gw = start_seller_of(&shop, node, vec![short]);
    let (mut agent, agent_addr) = funded_agent([0xC2; 32], node);
    agent.stream_channel_extra_secs = 2;
    let fee = MIN_BASE_FEE_BITS;
    let seller_start = balance_of(seller, node).bits();
    let agent_start = balance_of(agent_addr, node).bits();

    // A. 50 lines for 125 bits, from a channel holding 1,000.
    let paid = run_paid_stream(
        &mut agent,
        gw,
        "v1/short",
        Amount::from_bits(1_000),
        None,
        None,
    )
    .unwrap();
    assert_eq!(paid.signed_bits, 125);
    assert!(paid.status.contains(r#""settled":true"#), "{}", paid.status);
    assert!(
        paid.status.contains(r#""payer_reclaims_from_unix":"#),
        "{}",
        paid.status
    );
    // Settled, and the other 875 still in escrow: the node keeps it until the channel expires.
    let (left, closed, settled) = channel_on_chain(paid.channel_id, node);
    assert_eq!((left.bits(), closed, settled.bits()), (875, false, 125));
    assert_eq!(
        balance_of(agent_addr, node).bits(),
        agent_start - 1_000 - fee
    );

    // B. A channel the buyer never pays from: opened, then closed without a voucher.
    let challenge = fetch_challenge(gw, "v1/short").unwrap();
    let open = agent
        .open_stream_channel(&challenge, Amount::from_bits(300), now())
        .unwrap();
    let payee = Address::from_bytes(xcr_sdk::hex_decode_array::<32>(&challenge.payee).unwrap());
    let idle_channel = open.channel_id(&DEVNET.chain_domain(), &payee);
    let idle_session = open_session(gw, &open).unwrap();
    let st = close(gw, &idle_session).unwrap();
    assert!(st.contains("nothing to settle"), "{st}");
    assert_eq!(
        channel_on_chain(idle_channel, node),
        (Amount::from_bits(300), false, Amount::ZERO)
    );
    assert_eq!(
        balance_of(agent_addr, node).bits(),
        agent_start - 1_300 - 2 * fee
    );
    // Both deposits are counted in the agent's budget, and nothing can be reclaimed yet.
    assert_eq!(agent.spent_today.bits(), 1_300 + 2 * fee);
    assert_eq!(agent.reclaim_stream_deposits(now()), Amount::ZERO);
    assert_eq!(agent.spent_today.bits(), 1_300 + 2 * fee);

    // The channels expire. The gateway sends nothing to close them, and could not: the rest of
    // each deposit stays in escrow, and each status says when the payer may reclaim it.
    let expiry = |session: &str| {
        let st = status(gw, session).unwrap();
        st.split(r#""channel_expiry_unix":"#)
            .nth(1)
            .map(|r| {
                r.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .and_then(|v| v.parse::<u64>().ok())
            .expect("status has the channel's expiry")
    };
    let last_expiry = expiry(&paid.session).max(expiry(&idle_session));
    while now() <= last_expiry + 2 {
        std::thread::sleep(Duration::from_millis(500));
    }
    for session in [&paid.session, &idle_session] {
        let st = status(gw, session).unwrap();
        assert!(
            st.contains(&format!(
                r#""payer_reclaims_from_unix":{}"#,
                xcr_sdk::paychan_reclaim_opens_at(expiry(session))
            )),
            "{st}"
        );
    }
    assert_eq!(
        channel_on_chain(paid.channel_id, node),
        (Amount::from_bits(875), false, Amount::from_bits(125))
    );
    assert_eq!(
        channel_on_chain(idle_channel, node),
        (Amount::from_bits(300), false, Amount::ZERO)
    );
    // No empty close ends a channel at its expiry, the payer's own included.
    match rpc_call(
        node,
        &NodeRpcRequest::ClosePayChannel {
            channel_id: idle_channel,
            cumulative_amount: Amount::ZERO,
            voucher_sig65: Vec::new(),
        },
        RPC,
    )
    .unwrap()
    {
        NodeRpcResponse::ContractReceipt { accepted, .. } => assert!(!accepted),
        other => panic!("{other:?}"),
    }
    // During the seller's grace period the payer's reclaim is refused, so the agent keeps both
    // channels and their deposits counted.
    match rpc_call(
        node,
        &NodeRpcRequest::ReclaimPayChannel {
            channel_id: idle_channel,
            sig65: xcr_sdk::sign_paychan_reclaim(
                &DEVNET.chain_domain(),
                &[0xC2; 32],
                &idle_channel,
            ),
        },
        RPC,
    )
    .unwrap()
    {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => {
            assert!(!accepted);
            assert!(message.contains("grace period"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(agent.reclaim_stream_deposits(now()), Amount::ZERO);
    assert!(agent.stream_channel(&paid.channel_id).is_some());
    assert_eq!(agent.spent_today.bits(), 1_300 + 2 * fee);
    // The payer is out the two deposits and fees; the seller has what the voucher paid.
    assert_eq!(
        balance_of(agent_addr, node).bits(),
        agent_start - 1_300 - 2 * fee
    );
    assert_eq!(balance_of(seller, node).bits(), seller_start + 125);

    // The seller's history has the stream's income, once.
    let history = xcr_sdk::EncryptedActivityLog::load(
        &xcr_cli::sidecar_path_for_network(&shop, DEVNET, "history"),
        &xcr_cli::cli_keys_seed(&shop_seed),
    );
    let income: Vec<_> = history
        .entries()
        .iter()
        .filter(|e| e.memo == "stream v1/short")
        .collect();
    assert_eq!(income.len(), 1, "{:?}", history.entries());
    assert_eq!(income[0].kind, "received");
    assert_eq!(income[0].amount.bits(), 125);
    // No voucher is left to settle; the gateway remembers the two channels until their payer
    // may reclaim them.
    let store = xcr_cli::sidecar_path_for_network(&shop, DEVNET, "stream-vouchers");
    let left: Vec<String> = fs::read_dir(&store)
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let channels = left.iter().filter(|f| f.ends_with(".channel")).count();
    assert_eq!(channels, 2, "{left:?}");
    assert!(!left.iter().any(|f| f.ends_with(".voucher")), "{left:?}");
}
