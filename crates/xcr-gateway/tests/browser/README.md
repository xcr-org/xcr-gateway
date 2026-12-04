# Browser test for the web micropass

`micropass.js` drives the `<xcr-micropass>` button and the wallet's micropass window in a real
Chromium, through [Playwright](https://playwright.dev). It is started by the Rust test
`tests/micropass_browser.rs`, which brings up everything the browser talks to:

- a local devnet node,
- the shop's gateway, on a public listener with no wallet page (serves `/embed/xcr-micropass.js`,
  issues and checks the `402` challenge),
- the visitor's wallet gateway, on a loopback wallet listener (serves `/micropass` and the wallet
  page),
- four third-party sites, each on its own port and so its own origin: `/` is a page with the
  button, `/hostile` a page to attack the wallet from, and `POST /verify` the site's own server
  asking the shop's gateway whether a proof is good.

After the script finishes, the Rust test checks that the visitor's balance fell by exactly the
payments the browser made plus their fees.

## Running it

It needs Node.js, the `playwright` package where `require('playwright')` finds it, and a
Chromium installed for it (`npx playwright install chromium`). Because of that it is skipped
unless asked for:

```sh
XCR_BROWSER_TESTS=1 cargo test -p xcr-gateway --test micropass_browser -- --nocapture
```

`XCR_NODE_BIN` names the `node` to use if it is not on the `PATH`.

## What it checks

1. A site with no budget: the wallet's own window asks, naming the site and the amount; the
   site hears nothing meanwhile; after Pay the site gets the proof and the shop's
   `/api/402/verify` accepts it. A budget ticked in the window makes the next request automatic.
2. Card 20 of the wallet page saves and lists site budgets.
3. A request under the site's ceiling and budget is paid without a prompt.
4. A request over the ceiling is asked about; on "Don't pay" the site receives no proof and no
   message from the wallet.
5. A used-up monthly budget is asked about.
6. A hostile page cannot `fetch()` or frame `/micropass`, the wallet page or the wallet's API,
   cannot post to it, cannot read or click the window it opens, and cannot borrow another
   site's budget by claiming its origin.

## What it does not check

- Any browser but Chromium. Safari and Firefox are not run. Safari in particular blocks or
  re-prompts for pop-ups and for `http://127.0.0.1` from other sites differently.
- A site served over `https://` opening the wallet at `http://127.0.0.1`. Every page here is
  plain `http://127.0.0.1:PORT`, so mixed-content and private-network-access rules never come
  into play.
- Pop-up blockers. The window is opened inside a real click, which Chromium allows.
