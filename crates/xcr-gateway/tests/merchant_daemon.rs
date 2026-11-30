//! Proof of reserves, end to end on a real daemon: an exchange publishes a report through the
//! gateway and a customer checks it with the same code Credits Desktop and Credits Mobile run
//! (`xcr_cli::merchant`).

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::merchant::check_reserves;
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_gateway::http_request;
use xcr_gateway::live_wallet::serve_live_wallet_gateway;
use xcr_node::run_node_daemon;
use xcr_types::Amount;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GATEWAY_MERCHANT_DAEMON_DATADIR";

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
    let dir = env::temp_dir().join(format!("xcr_gateway_{tag}_{}", std::process::id()));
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

fn start_gateway(shop: &Path, node: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw = listener.local_addr().unwrap();
    let shop_path = shop.to_path_buf();
    std::thread::spawn(move || {
        let _ = serve_live_wallet_gateway(listener, &shop_path, node, "practice".into());
    });
    gw
}

fn xcr(s: &str) -> Amount {
    xcr_sdk::parse_decimal_xcr(s).unwrap()
}

#[test]
fn reserves_report_is_checked_against_live_balances() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = temp_dir("reserves");
    let d = spawn_daemon("reserves_report_is_checked_against_live_balances", &dir);
    let node = d.addr;
    let exchange = dir.join("exchange.wallet");
    let exchange_seed = [0xF1; 32];
    cli_init_wallet(&exchange, exchange_seed, node).unwrap();
    cli_init_wallet(&dir.join("other.wallet"), [0xF2; 32], node).unwrap();
    let gw = start_gateway(&exchange, node);

    // Nothing published yet.
    let (code, _) = http_request(gw, "GET", "/api/reserves").unwrap();
    assert_eq!(code, 404);

    // The exchange owes 12.5 + 3 XCR and holds 20.
    let csv = "customer,balance\nalice@example,12.5\nbob@example,3\n";
    let built = xcr_cli::merchant::build_reserves(
        "Example Exchange",
        csv,
        &[exchange_seed],
        8,
        now(),
        node,
    )
    .unwrap();
    assert_eq!(built.report.leaves.len(), 8);
    let report_path = xcr_gateway::merchant::reserves_path(&exchange);
    fs::write(&report_path, built.report.to_text()).unwrap();

    // Anyone checks the published report; Alice checks her own entry.
    let url = format!("http://{gw}/api/reserves");
    let alice_entry = &built.entries[0].1;
    let ok = check_reserves(&url, alice_entry, node).unwrap();
    assert!(ok.ok, "{}", ok.message);
    assert_eq!(ok.your_balance, Some(xcr("12.5")));
    assert_eq!(ok.entries, 8);

    // An exchange that owes more than it holds can't make a report.
    let short = xcr_cli::merchant::build_reserves(
        "Example Exchange",
        "alice,500\n",
        &[exchange_seed],
        0,
        now(),
        node,
    );
    assert!(short.is_err());

    // Moving the reserves out after publishing is caught.
    let other_addr = xcr_sdk::pocket_keypair(&[0xF2; 32]).address();
    xcr_cli::cli_free_transfer_with_seed(
        &exchange_seed,
        &xcr_types::Hash32(other_addr.0).to_hex(),
        xcr("10"),
        now(),
        node,
    )
    .unwrap();
    let moved = check_reserves(&url, alice_entry, node).unwrap();
    assert!(!moved.ok);
    assert!(
        moved.message.contains("Ask for a fresh report"),
        "{}",
        moved.message
    );
}
