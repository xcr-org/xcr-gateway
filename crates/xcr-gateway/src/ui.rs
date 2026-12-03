// SPDX-License-Identifier: Apache-2.0

//! Self-contained, zero-CDN HTML/CSS/JS Consumer Wallet (`Pocket & Vault` + 4-Dot Credchip),
//! CSRF-Protected Keystore Lock/Unlock, Natural Decimal `XCR` Inputs, Automatic Stealth Sweep,
//! Visual Contacts Book, Encrypted Activity Feed, Live QR Merchant POS, and Bearer Cash Vouchers.
//!
//! The page lives in `web/` as real HTML, CSS and JS files and is stitched back together at
//! compile time, so the binary still serves one self-contained document with no file I/O.

/// The whole wallet and POS page: the markup in `web/wallet_*.html` with the stylesheet
/// (`web/wallet.css`) and the script (`web/wallet.js`) inlined where the page had them.
pub const WALLET_AND_POS_HTML: &str = concat!(
    include_str!("../web/wallet_head.html"),
    include_str!("../web/wallet.css"),
    include_str!("../web/wallet_body.html"),
    include_str!("../web/wallet.js"),
    include_str!("../web/wallet_tail.html"),
);
