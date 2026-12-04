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

//! Who the wallet listener serves: the operator, and nobody else on this computer.
//!
//! Binding the wallet listener to loopback keeps other computers out, and the checks in
//! `crate::http_guard` keep other web sites out, but neither stops another program on the same
//! computer: any process (or a server-side request forgery in some other local service) can
//! connect to `127.0.0.1`, send a loopback `Host` and no `Origin`, and look exactly like the
//! owner. So every request on the wallet listener must also prove it is the operator's:
//!
//! - At startup the gateway writes a fresh random **operator token** to a file only the user
//!   who runs the gateway can read ([`OperatorToken::issue`], mode `0600` on Unix): beside the
//!   wallet file for the live gateway ([`token_path_for_wallet`]) and in `--data-dir` for the
//!   standalone one ([`token_path_for_data_dir`]). A new token replaces the old one at every
//!   start.
//! - Programs send it as `Authorization: Bearer <token>`.
//! - A browser opens `http://127.0.0.1:PORT/login#<token>` ([`OperatorToken::login_url`], what
//!   `--open` opens). The token is in the fragment, which browsers never send to a server or put
//!   in a `Referer`; the login page takes it out of the address bar and exchanges it, once, for
//!   an `HttpOnly; SameSite=Strict` session cookie (`POST /api/login`), then goes to the wallet.
//!
//! Without one of the two, the wallet listener answers `401` to everything but the login page
//! and the micropass window (`GET /micropass`, opened by other sites, which carries nothing of
//! the wallet's: what it asks for goes through routes that need the session too). In
//! particular the wallet page, and so its CSRF token, is served only to the operator.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{ct_eq_slice, os_random_32};
use xcr_types::Hash32;

/// Name of the token file in the standalone gateway's `--data-dir`.
pub const TOKEN_FILE_NAME: &str = "operator-token";

/// Where the live gateway keeps the operator token for `wallet` on `network`: beside the wallet
/// file, like its other sidecar files.
pub fn token_path_for_wallet(wallet: &Path, network: NetworkProfile) -> PathBuf {
    xcr_cli::sidecar_path_for_network(wallet, network, TOKEN_FILE_NAME)
}

/// Where the standalone gateway keeps the operator token: `--data-dir`/[`TOKEN_FILE_NAME`].
pub fn token_path_for_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(TOKEN_FILE_NAME)
}

/// The secret that admits the operator to the wallet listener: 256 random bits, as 64 hex digits.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorToken(String);

impl std::fmt::Debug for OperatorToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorToken(..)")
    }
}

impl OperatorToken {
    /// Makes a new token and writes it to `path`, replacing any earlier one. The file is
    /// readable and writable by its owner only (mode `0600` on Unix), and is written under a
    /// temporary name first, so a reader never sees half a token.
    pub fn issue(path: &Path) -> io::Result<Self> {
        let token = Self(Hash32(os_random_32()).to_hex());
        write_owner_only(path, format!("{}\n", token.0).as_bytes())?;
        Ok(token)
    }

    /// Writes a page to `path` (owner-only, like the token file) that sends the browser on to
    /// [`Self::login_url`]. `--open` opens this file rather than the login URL itself, so the
    /// token never appears on a command line, where other users of the computer could read it.
    pub fn write_login_launcher(&self, wallet_addr: SocketAddr, path: &Path) -> io::Result<()> {
        let url = self.login_url(wallet_addr);
        let page = format!(
            "<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>Credits wallet</title><script>location.replace({url:?});</script><p>Opening the wallet&hellip;</p>\n"
        );
        write_owner_only(path, page.as_bytes())
    }

    /// Reads the token a running gateway wrote to `path` (for scripts and tests).
    pub fn read(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        let t = text.trim();
        if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(t.to_owned()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "that file does not hold an operator token",
            ))
        }
    }

    /// The token itself, for an `Authorization: Bearer` header.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The address that logs a browser in to the wallet listener at `wallet_addr`. The token is
    /// in the fragment, so it never reaches a server log or a `Referer`. Hand it to a browser
    /// through [`Self::write_login_launcher`], not on a command line.
    pub fn login_url(&self, wallet_addr: SocketAddr) -> String {
        format!("http://{wallet_addr}/login#{}", self.0)
    }
}

/// One HTTP/1.1 request to the wallet listener at `addr`, as its operator
/// (`Authorization: Bearer`), with `headers` (whole `Name: value\r\n` lines) and `body`. Returns
/// `(status, body)`. For local scripts and tests; a program needs no CSRF token.
pub fn operator_request(
    addr: SocketAddr,
    token: &OperatorToken,
    method: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<(u16, String)> {
    let auth = format!("Authorization: Bearer {}\r\n{headers}", token.as_str());
    crate::http_exchange(addr, method, target, &auth, body).map(|(code, _, body)| (code, body))
}

/// Writes `contents` to `path`, replacing it, as a file only its owner can read or write
/// (mode `0600` on Unix; on other systems the file takes the folder's permissions). It is
/// written under a temporary name first, so a reader never sees half of it.
fn write_owner_only(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(format!(".{}.tmp", &Hash32(os_random_32()).to_hex()[..16]));
    let tmp = PathBuf::from(tmp_name);
    let written = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Browser sessions kept at once; logging in again past this forgets the oldest.
const MAX_SESSIONS: usize = 16;

/// The wallet listener's door: the operator token and the browser sessions it has opened.
pub(crate) struct OperatorGate {
    token: OperatorToken,
    /// The session cookie's name. Cookies are shared by every port of a host, so it names the
    /// port: two gateways on one computer keep their own sessions.
    cookie_name: String,
    sessions: VecDeque<String>,
}

/// What [`OperatorGate::check`] decided about a request on the wallet listener.
pub(crate) enum Admission {
    /// The operator, by `Authorization: Bearer` (`bearer: true`, a program, which needs no CSRF
    /// token) or by session cookie (a browser, whose `POST`s still need the page's CSRF token).
    Operator { bearer: bool },
    /// Served without the operator: the micropass window, whose requests need the session.
    Open,
    /// Answer this instead: `(status, content type, extra headers, body)`.
    Answer(&'static str, &'static str, String, String),
}

/// The login page (`GET /login`). It holds no secret: the token is in the address's fragment.
const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Credits wallet: sign in</title>
<style>body{background:#0f1215;color:#eef2f6;font:15px system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}main{max-width:30em;padding:24px}code{color:#c8a96e}</style>
</head><body><main><h1>Credits wallet</h1><p id="msg">Signing in&hellip;</p></main>
<script>
(async () => {
  const msg = document.getElementById('msg');
  const token = location.hash.slice(1);
  history.replaceState(null, '', '/login');
  if (!/^[0-9a-f]{64}$/.test(token)) {
    msg.textContent = 'Open the login link the gateway printed when it started (or start it with --open). Programs send the token from the operator-token file as "Authorization: Bearer <token>".';
    return;
  }
  const r = await fetch('/api/login', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }).catch(() => null);
  if (r && r.ok) { location.replace('/'); return; }
  msg.textContent = 'That login link is out of date: the gateway makes a new one each time it starts. Use the link it printed last.';
})();
</script></body></html>
"#;

/// What the wallet listener says to a request without the operator's token or session.
const NEEDS_LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Credits wallet: sign in</title></head>
<body style="background:#0f1215;color:#eef2f6;font:15px system-ui,sans-serif;padding:24px">
<h1>Sign in to this wallet</h1>
<p>Open the login link the gateway printed when it started, or start it with <code>--open</code>.
The link holds the token from the gateway's <code>operator-token</code> file (beside the wallet
file, or in <code>--data-dir</code>), which only the user running the gateway can read.</p>
</body></html>
"#;

const NEEDS_LOGIN_JSON: &str = r#"{"accepted":false,"error":"The wallet answers only its operator: send Authorization: Bearer <token from the operator-token file>, or sign in with the login link the gateway printed."}"#;

impl OperatorGate {
    /// The door of the wallet listener on `port`, opened by `token`.
    pub(crate) fn new(token: OperatorToken, port: u16) -> Self {
        Self {
            token,
            cookie_name: format!("xcr_wallet_{port}"),
            sessions: VecDeque::new(),
        }
    }

    /// True if the request carries `Authorization: Bearer <the operator token>`.
    fn bearer_ok(&self, raw_http: &str) -> bool {
        crate::http_guard::header(raw_http, "authorization")
            .and_then(|v| {
                let (scheme, rest) = v.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
            })
            .is_some_and(|t| ct_eq_slice(t.as_bytes(), self.token.as_str().as_bytes()))
    }

    /// True if the request carries a session cookie this gateway issued.
    fn session_ok(&self, raw_http: &str) -> bool {
        let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
        let presented = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim().eq_ignore_ascii_case("cookie").then_some(v)
            })
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                (k.trim() == self.cookie_name).then(|| v.trim())
            });
        let mut ok = false;
        for value in presented {
            for s in &self.sessions {
                ok |= ct_eq_slice(value.as_bytes(), s.as_bytes());
            }
        }
        ok
    }

    /// Decides a request that `crate::http_guard::admit` let in on the wallet listener.
    pub(crate) fn check(&mut self, method: &str, path: &str, raw_http: &str) -> Admission {
        match (method, path) {
            // A page with no secret in it, served like the micropass window
            // (`crate::http_guard::Endpoint::Popup`): `--open` reaches it from a local file.
            ("GET", "/login") => {
                return Admission::Answer(
                    "200 OK",
                    "text/html; charset=utf-8",
                    String::new(),
                    LOGIN_HTML.to_owned(),
                );
            }
            ("POST", "/api/login") => {
                if !self.bearer_ok(raw_http) {
                    return Admission::Answer(
                        "401 Unauthorized",
                        "application/json",
                        String::new(),
                        String::from(r#"{"ok":false,"error":"wrong or missing operator token"}"#),
                    );
                }
                let session = Hash32(os_random_32()).to_hex();
                if self.sessions.len() >= MAX_SESSIONS {
                    self.sessions.pop_front();
                }
                self.sessions.push_back(session.clone());
                return Admission::Answer(
                    "200 OK",
                    "application/json",
                    format!(
                        "Set-Cookie: {}={session}; Path=/; HttpOnly; SameSite=Strict\r\n",
                        self.cookie_name
                    ),
                    String::from(r#"{"ok":true}"#),
                );
            }
            ("GET", "/micropass") => return Admission::Open,
            _ => {}
        }
        if self.bearer_ok(raw_http) {
            return Admission::Operator { bearer: true };
        }
        if self.session_ok(raw_http) {
            return Admission::Operator { bearer: false };
        }
        if method == "GET" && path == "/" {
            Admission::Answer(
                "401 Unauthorized",
                "text/html; charset=utf-8",
                String::new(),
                NEEDS_LOGIN_HTML.to_owned(),
            )
        } else {
            Admission::Answer(
                "401 Unauthorized",
                "application/json",
                String::new(),
                NEEDS_LOGIN_JSON.to_owned(),
            )
        }
    }
}

/// Lets the operator through on the wallet listener: `Some(bearer)` to go on serving the
/// request (`bearer` as in [`Admission::Operator`]; `false` on the public listener, which has no
/// wallet routes), or `None` once the request has been answered here (the login page, or `401`).
///
/// `gate` is the wallet listener's door, `None` when there is no wallet listener.
pub(crate) fn admit_operator(
    gate: &mut Option<OperatorGate>,
    surface: crate::server::Surface,
    method: &str,
    path: &str,
    raw_http: &str,
    conn: &mut crate::server::Conn,
    base_headers: &str,
) -> Option<bool> {
    if surface == crate::server::Surface::Public {
        return Some(false);
    }
    let admission = match gate {
        Some(gate) => gate.check(method, path, raw_http),
        None => Admission::Answer(
            "401 Unauthorized",
            "application/json",
            String::new(),
            NEEDS_LOGIN_JSON.to_owned(),
        ),
    };
    match admission {
        Admission::Operator { bearer } => Some(bearer),
        Admission::Open => Some(false),
        Admission::Answer(status, content_type, headers, body) => {
            conn.respond(
                status,
                content_type,
                &format!("{base_headers}{headers}"),
                body.as_bytes(),
            );
            None
        }
    }
}

/// The door of a gateway's wallet listener, if it has one: opened by `token`, or else by a new
/// token written to `token_path` ([`OperatorToken::issue`]).
pub(crate) fn gate_for(
    wallet_addr: Option<SocketAddr>,
    token: Option<OperatorToken>,
    token_path: &Path,
) -> io::Result<Option<OperatorGate>> {
    let Some(addr) = wallet_addr else {
        return Ok(None);
    };
    let token = match token {
        Some(t) => t,
        None => OperatorToken::issue(token_path)?,
    };
    Ok(Some(OperatorGate::new(token, addr.port())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xcr_gw_operator_{tag}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn req(method: &str, path: &str, headers: &str) -> String {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n{headers}\r\n")
    }

    #[test]
    fn the_token_file_is_new_at_every_start_and_only_its_owner_can_read_it() {
        let dir = temp("file");
        let path = token_path_for_data_dir(&dir);
        let a = OperatorToken::issue(&path).unwrap();
        assert_eq!(OperatorToken::read(&path).unwrap(), a);
        assert_eq!(a.as_str().len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        }
        let b = OperatorToken::issue(&path).unwrap();
        assert_ne!(a, b);
        assert_eq!(OperatorToken::read(&path).unwrap(), b);
        // No temporary file is left behind, and the token never shows in debug output.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(!format!("{b:?}").contains(b.as_str()));
        let url = b.login_url("127.0.0.1:8081".parse().unwrap());
        assert_eq!(url, format!("http://127.0.0.1:8081/login#{}", b.as_str()));
        let launcher = dir.join("operator-token.html");
        b.write_login_launcher("127.0.0.1:8081".parse().unwrap(), &launcher)
            .unwrap();
        assert!(fs::read_to_string(&launcher).unwrap().contains(&url));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&launcher).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        }
        fs::remove_file(&launcher).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_token_or_a_session_it_opened_admits_a_request() {
        let dir = temp("gate");
        let token = OperatorToken::issue(&dir.join("t")).unwrap();
        let mut gate = OperatorGate::new(token.clone(), 8081);
        let tok = token.as_str();
        let admitted = |gate: &mut OperatorGate, headers: &str| {
            matches!(
                gate.check("GET", "/api/state", &req("GET", "/api/state", headers)),
                Admission::Operator { .. }
            )
        };

        // Nothing, a wrong token, another scheme, a near miss, a made-up cookie.
        assert!(!admitted(&mut gate, ""));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Bearer {}\r\n", "0".repeat(64))
        ));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Basic {tok}\r\n")
        ));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Bearer {}\r\n", &tok[..63])
        ));
        assert!(!admitted(&mut gate, "Cookie: xcr_wallet_8081=abc\r\n"));
        assert!(!admitted(
            &mut gate,
            &format!("Cookie: xcr_wallet_8081={tok}\r\n")
        ));

        // The token, as a program sends it.
        assert!(matches!(
            gate.check(
                "GET",
                "/",
                &req("GET", "/", &format!("Authorization: Bearer {tok}\r\n"))
            ),
            Admission::Operator { bearer: true }
        ));

        // A wrong token cannot log in; the right one gets an HttpOnly SameSite=Strict cookie.
        let bad = gate.check(
            "POST",
            "/api/login",
            &req("POST", "/api/login", "Authorization: Bearer nope\r\n"),
        );
        assert!(matches!(bad, Admission::Answer("401 Unauthorized", ..)));
        let Admission::Answer(status, _, headers, _) = gate.check(
            "POST",
            "/api/login",
            &req(
                "POST",
                "/api/login",
                &format!("Authorization: Bearer {tok}\r\n"),
            ),
        ) else {
            panic!("login must answer");
        };
        assert_eq!(status, "200 OK");
        assert!(headers.contains("HttpOnly"), "{headers}");
        assert!(headers.contains("SameSite=Strict"), "{headers}");
        let cookie = headers
            .strip_prefix("Set-Cookie: ")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert!(!cookie.contains(tok), "the cookie is not the token");
        assert!(matches!(
            gate.check(
                "GET",
                "/api/state",
                &req("GET", "/api/state", &format!("Cookie: a=b; {cookie}\r\n"))
            ),
            Admission::Operator { bearer: false }
        ));
        // Another port's gateway has its own cookie name.
        let other = cookie.replace("8081", "9999");
        assert!(!admitted(&mut gate, &format!("Cookie: {other}\r\n")));

        // The page without either is the sign-in notice, holding no token.
        let Admission::Answer(status, _, _, body) = gate.check("GET", "/", &req("GET", "/", ""))
        else {
            panic!()
        };
        assert_eq!(status, "401 Unauthorized");
        assert!(!body.contains("CSRF"));
        assert!(matches!(
            gate.check("GET", "/login", &req("GET", "/login", "")),
            Admission::Answer("200 OK", ..)
        ));
        assert!(matches!(
            gate.check("GET", "/micropass", &req("GET", "/micropass", "")),
            Admission::Open
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
