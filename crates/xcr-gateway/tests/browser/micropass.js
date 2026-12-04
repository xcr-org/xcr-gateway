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

// The web micropass, driven in a real Chromium through Playwright.
//
// Started by `tests/micropass_browser.rs`, which brings up a node, the shop's gateway, the
// visitor's wallet gateway and four third-party sites, and passes their addresses in:
//
//   XCR_SHOP     the shop's gateway (serves /embed/xcr-micropass.js, issues and checks the 402)
//   XCR_WALLET   the visitor's wallet gateway (serves /micropass and the wallet page)
//   XCR_WALLET_LAUNCHER  the local page `--open` opens to sign the browser in to that wallet
//   XCR_SITES    four site origins, comma-separated: each serves `/` (a page with the button),
//                `/hostile` (an empty page to attack from) and `POST /verify`
//   XCR_SUMMARY  where to write {"payments","paid_bits"} for the harness to check the balance
//
// See README.md in this folder.

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright');

function env(name) {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set (run this through tests/micropass_browser.rs)`);
  return v;
}

const SHOP = env('XCR_SHOP');
const WALLET = env('XCR_WALLET');
const WALLET_LAUNCHER = env('XCR_WALLET_LAUNCHER');
const [NEWS, BLOG, MAG, HOSTILE] = env('XCR_SITES').split(',');
const BITS_PER_XCR = 1_000_000;

let payments = 0;
let paidBits = 0;
let checks = 0;

function ok(what) {
  checks += 1;
  console.log(`  ok  ${what}`);
}

function section(title) {
  console.log(`\n${title}`);
}

/// Everything the wallet's window asked the wallet and was answered, in order.
function watchWallet(popup) {
  const seen = [];
  popup.on('response', async (r) => {
    const path = new URL(r.url()).pathname;
    if (!path.startsWith('/api/micropass/')) return;
    const entry = { path, status: r.status(), body: null };
    seen.push(entry);
    try {
      entry.body = await r.json();
    } catch (e) {
      /* the window closed first */
    }
  });
  return seen;
}

/// Presses the site's button for `amount` XCR and returns the wallet's window.
async function press(page, amount, resource) {
  await page.evaluate(
    ([a, r]) => {
      const mp = document.getElementById('mp');
      mp.setAttribute('amount', a);
      mp.setAttribute('resource', r);
    },
    [amount, resource]
  );
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.click('xcr-micropass button')]);
  const seen = watchWallet(popup);
  return { popup, seen };
}

async function eventCount(page) {
  return page.evaluate(() => window.events.length);
}

/// Waits for the site's page to hear of one more outcome and returns it.
async function nextEvent(page, before) {
  await page.waitForFunction((n) => window.events.length > n, before, { timeout: 30_000 });
  return page.evaluate((n) => window.events[n], before);
}

async function resultMessages(page) {
  return page.evaluate(() =>
    window.messages.filter((m) => m.data && m.data.type === 'xcr-micropass-result')
  );
}

function countPaid(amount) {
  payments += 1;
  paidBits += Math.round(Number(amount) * BITS_PER_XCR);
}

/// The site was told of a payment, and its own server had the shop's gateway accept the proof.
async function expectPaid(page, before, amount, resource) {
  const ev = await nextEvent(page, before);
  assert.equal(ev.type, 'paid', JSON.stringify(ev));
  assert.match(ev.detail.authorization, /^XCR-402 /);
  assert.equal(ev.detail.resource, resource);
  assert.equal(ev.verify.authorized, true, JSON.stringify(ev.verify));
  countPaid(amount);
  return ev;
}

/// The wallet asked (its window shows the question) rather than paid.
async function expectAsked(popup, seen, site, amount) {
  await popup.waitForSelector('#ask:not([hidden])', { timeout: 20_000 });
  assert.equal((await popup.textContent('#askSite')).trim(), site);
  assert.ok((await popup.textContent('#askAmount')).includes(amount), await popup.textContent('#askAmount'));
  const first = seen.find((s) => s.path === '/api/micropass/request');
  assert.ok(first, 'the window asked the wallet');
  assert.equal(first.body.decision, 'confirm', JSON.stringify(first.body));
  return (await popup.textContent('#askReason')).trim();
}

/// Presses "Don't pay". The button closes the window, which can happen before Playwright has
/// finished reporting the click, so that one error is expected.
async function decline(popup) {
  await popup.waitForSelector('#declineBtn', { state: 'visible' });
  const closed = popup.isClosed() ? Promise.resolve() : popup.waitForEvent('close', { timeout: 20_000 });
  await popup.click('#declineBtn').catch((e) => {
    if (!/has been closed/.test(String(e))) throw e;
  });
  await closed;
}

async function waitClosed(popup) {
  if (!popup.isClosed()) await popup.waitForEvent('close', { timeout: 20_000 });
}

async function siteBudgets(walletPage) {
  await walletPage.click('text=Show site budgets');
  await walletPage.waitForFunction(() => document.getElementById('mpSites').textContent.length > 0);
  return walletPage.evaluate(() =>
    Array.from(document.querySelectorAll('#mpSites .receipt')).map((d) => ({
      origin: d.children[0].textContent,
      line: d.children[1].textContent
    }))
  );
}

async function saveBudget(walletPage, origin, monthly, ceiling) {
  await walletPage.fill('#mpOrigin', origin);
  await walletPage.fill('#mpMonthly', monthly);
  await walletPage.fill('#mpCeiling', ceiling);
  await walletPage.click('text=Save budget');
  await walletPage.waitForFunction(
    (o) => Array.from(document.querySelectorAll('#mpSites .receipt .mono')).some((d) => d.textContent === o),
    origin,
    { timeout: 20_000 }
  );
}

async function main() {
  const browser = await chromium.launch();
  const version = browser.version();
  const context = await browser.newContext();
  const problems = [];
  context.on('weberror', (e) => problems.push(`page error: ${e.error()}`));

  try {
    // ------------------------------------------------------------------------------------
    section('0. The visitor signs in to their own wallet, as --open does it');
    {
      const login = await context.newPage();
      await login.goto('file://' + WALLET_LAUNCHER);
      await login.waitForURL(WALLET + '/', { timeout: 20_000 });
      assert.ok(!login.url().includes('#'), 'the token is out of the address bar');
      const cookies = await context.cookies(WALLET);
      assert.equal(cookies.length, 1);
      assert.ok(cookies[0].httpOnly && cookies[0].sameSite === 'Strict', JSON.stringify(cookies));
      await login.close();
      checks += 1;
    }

    // ------------------------------------------------------------------------------------
    section('1. A site with no budget: the wallet asks, the visitor pays, the shop gets the proof');
    const news = await context.newPage();
    await news.goto(NEWS + '/');
    {
      const before = await eventCount(news);
      const { popup, seen } = await press(news, '0.01', '/articles/1');
      assert.equal(new URL(popup.url()).origin, WALLET);
      const reason = await expectAsked(popup, seen, NEWS, '0.01');
      ok(`the wallet's own window asks, naming the site (${NEWS}) and the amount: "${reason}"`);
      assert.equal(await eventCount(news), before, 'nothing is paid while the window asks');
      assert.deepEqual(await resultMessages(news), []);
      ok('the site hears nothing while the visitor decides');
      await popup.click('#payBtn');
      const ev = await expectPaid(news, before, '0.01', '/articles/1');
      ok(`the visitor pressed Pay; the site got the proof and /api/402/verify accepted it (${JSON.stringify(ev.verify)})`);
      const confirm = seen.find((s) => s.path === '/api/micropass/confirm');
      assert.equal(confirm.body.decision, 'paid');
      assert.equal(confirm.body.auto, false);
      const results = await resultMessages(news);
      assert.equal(results.length, 1);
      assert.equal(results[0].origin, WALLET);
      assert.deepEqual(Object.keys(results[0].data).sort(), ['authorization', 'challenge_id', 'ok', 'type']);
      ok('the one message the site receives holds the proof and nothing else');
      await waitClosed(popup);
    }
    {
      // Paying once gives the site no budget: it is asked again. This time the visitor ticks
      // "from now on, pay this site without asking".
      const before = await eventCount(news);
      const { popup, seen } = await press(news, '0.01', '/articles/2');
      await expectAsked(popup, seen, NEWS, '0.01');
      ok('a second request from the same site is asked about again');
      await popup.check('#setBudget');
      await popup.fill('#setCeiling', '0.02');
      await popup.fill('#setMonthly', '0.03');
      await popup.click('#payBtn');
      await expectPaid(news, before, '0.01', '/articles/2');
      await waitClosed(popup);
      ok('paid, and a budget set from the window (0.02 at once, 0.03 a month)');
    }
    {
      const before = await eventCount(news);
      const { popup, seen } = await press(news, '0.01', '/articles/3');
      await expectPaid(news, before, '0.01', '/articles/3');
      await waitClosed(popup);
      const first = seen.find((s) => s.path === '/api/micropass/request');
      assert.equal(first.body.decision, 'paid', JSON.stringify(first.body));
      assert.equal(first.body.auto, true);
      assert.ok(!seen.some((s) => s.path === '/api/micropass/confirm'));
      ok('the next request within that budget is paid without a prompt');
    }

    // ------------------------------------------------------------------------------------
    section('2. The wallet page, card 20: setting and listing site budgets');
    const walletPage = await context.newPage();
    await walletPage.goto(WALLET + '/');
    await walletPage.waitForSelector('#mpOrigin');
    {
      let budgets = await siteBudgets(walletPage);
      const newsRow = budgets.find((b) => b.origin === NEWS);
      assert.ok(newsRow, JSON.stringify(budgets));
      ok(`the budget set in the window is listed: ${newsRow.origin} — ${newsRow.line}`);
      await saveBudget(walletPage, BLOG, '0.05', '0.02');
      await saveBudget(walletPage, MAG, '0.02', '0.02');
      budgets = await siteBudgets(walletPage);
      assert.deepEqual(budgets.map((b) => b.origin).sort(), [NEWS, BLOG, MAG].sort());
      for (const b of budgets) console.log(`        ${b.origin} — ${b.line}`);
      ok('two more budgets saved from the card and listed');
    }

    // ------------------------------------------------------------------------------------
    section('3. A site with a budget, under its ceiling: paid without a prompt');
    const blog = await context.newPage();
    await blog.goto(BLOG + '/');
    {
      const before = await eventCount(blog);
      const { popup, seen } = await press(blog, '0.01', '/posts/1');
      const ev = await expectPaid(blog, before, '0.01', '/posts/1');
      await waitClosed(popup);
      const first = seen.find((s) => s.path === '/api/micropass/request');
      assert.equal(first.body.decision, 'paid', JSON.stringify(first.body));
      assert.equal(first.body.auto, true);
      assert.ok(!seen.some((s) => s.path === '/api/micropass/confirm'));
      ok(`paid at once, no question; the shop accepted the proof (${JSON.stringify(ev.verify)})`);
    }

    // ------------------------------------------------------------------------------------
    section('4. Over the ceiling: the wallet asks; the visitor declines and the site receives nothing');
    {
      const before = await eventCount(blog);
      const messagesBefore = (await resultMessages(blog)).length;
      const { popup, seen } = await press(blog, '0.03', '/posts/2');
      const reason = await expectAsked(popup, seen, BLOG, '0.03');
      ok(`0.03 is over the 0.02 ceiling, so the wallet asks: "${reason}"`);
      await decline(popup);
      await waitClosed(popup);
      const ev = await nextEvent(blog, before);
      assert.equal(ev.type, 'closed', JSON.stringify(ev));
      assert.equal((await resultMessages(blog)).length, messagesBefore);
      assert.ok(!seen.some((s) => s.path === '/api/micropass/confirm'));
      ok('declined: the site only learns the window closed; no proof, no message from the wallet');
      const budgets = await siteBudgets(walletPage);
      const row = budgets.find((b) => b.origin === BLOG);
      console.log(`        ${row.origin} — ${row.line}`);
    }

    // ------------------------------------------------------------------------------------
    section("5. A month's budget used up: the wallet asks");
    const mag = await context.newPage();
    await mag.goto(MAG + '/');
    {
      let before = await eventCount(mag);
      let { popup, seen } = await press(mag, '0.02', '/issue/1');
      await expectPaid(mag, before, '0.02', '/issue/1');
      await waitClosed(popup);
      assert.equal(seen.find((s) => s.path === '/api/micropass/request').body.auto, true);
      ok('0.02 of a 0.02 monthly budget is paid without a prompt');

      before = await eventCount(mag);
      ({ popup, seen } = await press(mag, '0.01', '/issue/2'));
      const reason = await expectAsked(popup, seen, MAG, '0.01');
      ok(`the budget is used up, so 0.01 more is asked about: "${reason}"`);
      await popup.click('#payBtn');
      await expectPaid(mag, before, '0.01', '/issue/2');
      await waitClosed(popup);
      ok('the visitor may still pay by hand');
    }

    // ------------------------------------------------------------------------------------
    section('6. A hostile page: fetching, framing and scripting the wallet');
    const hostile = await context.newPage();
    const walletResponses = [];
    let walletRequests = 0;
    hostile.on('request', (r) => {
      if (r.url().startsWith(WALLET)) walletRequests += 1;
    });
    hostile.on('response', (r) => {
      if (r.url().startsWith(WALLET)) walletResponses.push({ url: r.url(), status: r.status(), method: r.request().method() });
    });
    await hostile.goto(HOSTILE + '/hostile');
    {
      // Reading: every fetch the page can make either fails or is opaque, and the wallet
      // refuses each one anyway.
      const reads = await hostile.evaluate(async (wallet) => {
        const out = {};
        for (const path of ['/micropass', '/api/micropass/sites', '/api/state', '/api/history', '/']) {
          try {
            const r = await fetch(wallet + path, { credentials: 'include' });
            out[path] = `read ${r.status}: ${(await r.text()).slice(0, 60)}`;
          } catch (e) {
            out[path] = 'blocked';
          }
          try {
            const r = await fetch(wallet + path, { mode: 'no-cors', credentials: 'include' });
            out[path] += r.type === 'opaque' ? ', opaque' : `, READABLE ${r.type}`;
          } catch (e) {
            out[path] += ', blocked';
          }
        }
        return out;
      }, WALLET);
      for (const [path, got] of Object.entries(reads)) {
        assert.ok(got.startsWith('blocked') && !got.includes('READABLE'), `${path}: ${got}`);
      }
      for (const r of walletResponses) {
        assert.equal(r.status, 403, `${r.method} ${r.url} answered ${r.status}`);
      }
      assert.ok(walletResponses.length >= 5, JSON.stringify(walletResponses));
      ok(`fetch() of /micropass, the budgets, the state, the history and the wallet page, with and without CORS: nothing readable; ${walletRequests} requests made, the ${walletResponses.length} answers Playwright reported were all 403`);
    }
    {
      // Writing: give itself a budget, ask for a payment and confirm one, with a guessed token.
      walletResponses.length = 0;
      walletRequests = 0;
      await hostile.evaluate(async ([wallet, me]) => {
        const posts = [
          [`/api/micropass/site?origin=${encodeURIComponent(me)}&monthly=5&ceiling=5`, ''],
          ['/api/micropass/request', JSON.stringify({ origin: me, challenge_id: 'x' })],
          ['/api/micropass/confirm', JSON.stringify({ confirm_id: 'x' })],
          ['/api/pay?to=x&amount=1', '']
        ];
        for (const [path, body] of posts) {
          for (const headers of [{}, { 'X-XCR-Token': '0'.repeat(64) }]) {
            try {
              await fetch(wallet + path, { method: 'POST', mode: Object.keys(headers).length ? 'cors' : 'no-cors', headers, body });
            } catch (e) {
              /* expected */
            }
          }
        }
      }, [WALLET, HOSTILE]);
      // A POST with a custom header never leaves the browser (its preflight is refused); a
      // plain one does, and the wallet refuses it.
      for (const r of walletResponses) {
        assert.ok(r.status === 403 || r.method === 'OPTIONS', `${r.method} ${r.url} answered ${r.status}`);
      }
      const posts = walletResponses.filter((r) => r.method === 'POST');
      assert.ok(posts.length >= 4, JSON.stringify(walletResponses));
      const budgets = await siteBudgets(walletPage);
      assert.ok(!budgets.some((b) => b.origin === HOSTILE), JSON.stringify(budgets));
      ok(`POSTs to set a budget, request, confirm and pay, with and without a guessed token: ${walletRequests} requests made, the ${posts.length} POSTs that reached the wallet were all 403, and the hostile site has no budget`);
    }
    {
      // Framing: the wallet's window does not load in a frame.
      walletResponses.length = 0;
      await hostile.evaluate((wallet) => {
        for (const path of ['/micropass', '/']) {
          const f = document.createElement('iframe');
          f.src = wallet + path;
          f.className = 'attack';
          document.body.appendChild(f);
        }
      }, WALLET);
      await hostile.waitForTimeout(1500);
      const frames = hostile.frames().filter((f) => f !== hostile.mainFrame());
      assert.equal(frames.length, 2);
      for (const f of frames) {
        const buttons = await f.locator('#payBtn, #mpOrigin').count().catch(() => 0);
        assert.equal(buttons, 0, `a frame at ${f.url()} shows the wallet`);
      }
      for (const r of walletResponses) assert.equal(r.status, 403, `${r.url} answered ${r.status} to a frame`);
      assert.ok(walletResponses.length >= 2, JSON.stringify(walletResponses));
      ok('<iframe> of /micropass and of the wallet page: refused with 403, nothing of the wallet in the frames');
    }
    {
      // Scripting the window it may open: it cannot read it, press its buttons, or lie about
      // who is asking.
      const [popup] = await Promise.all([
        hostile.waitForEvent('popup'),
        hostile.evaluate((wallet) => {
          window.pop = window.open(wallet + '/micropass', 'attack', 'popup,width=420,height=600');
        }, WALLET)
      ]);
      const seen = watchWallet(popup);
      await popup.waitForSelector('#idle');
      const reach = await hostile.evaluate(() => {
        const out = {};
        try {
          out.document = String(window.pop.document.body.innerHTML.length);
        } catch (e) {
          out.document = e.name;
        }
        try {
          window.pop.document.getElementById('payBtn').click();
          out.click = 'clicked';
        } catch (e) {
          out.click = e.name;
        }
        return out;
      });
      assert.deepEqual(reach, { document: 'SecurityError', click: 'SecurityError' });
      ok("the opener cannot read the wallet's window or press its buttons (SecurityError)");

      // A real challenge of the shop's, sent with a claim to be the blog (which has a budget).
      const challenge = await hostile.evaluate(async ([shop]) => {
        const r = await fetch(`${shop}/api/402/challenge?resource=${encodeURIComponent('/posts/9')}&amount=0.01`);
        return r.json();
      }, [SHOP]);
      await hostile.evaluate(([wallet, blog, c]) => {
        const msg = {
          type: 'xcr-micropass-request',
          origin: blog,
          site: blog,
          challenge: {
            challenge_id: String(c.challenge_id), resource: String(c.resource), recipient: String(c.recipient),
            amount_bits: String(c.amount_bits), network: String(c.network), expires_unix: String(c.expires_unix),
            mac: String(c.mac), origin: blog
          }
        };
        window.pop.postMessage(msg, wallet);
      }, [WALLET, BLOG, challenge]);
      await popup.waitForSelector('#ask:not([hidden])', { timeout: 20_000 });
      assert.equal((await popup.textContent('#askSite')).trim(), HOSTILE);
      const first = seen.find((s) => s.path === '/api/micropass/request');
      assert.equal(first.body.decision, 'confirm', JSON.stringify(first.body));
      ok(`claiming to be ${BLOG} does not borrow its budget: the wallet asks, and names the real sender (${HOSTILE})`);
      // Synthetic input from the opener cannot reach the window either; the visitor declines.
      await decline(popup);
      await waitClosed(popup);
      assert.deepEqual(await resultMessages(hostile), []);
      ok('nothing was paid and the hostile page received no message from the wallet');
    }

    assert.deepEqual(problems, []);
  } finally {
    await browser.close();
  }

  fs.writeFileSync(env('XCR_SUMMARY'), JSON.stringify({ payments: String(payments), paid_bits: String(paidBits) }));
  console.log(`\n${checks} checks passed in ${chromium.name()} ${version}; ${payments} payments, ${paidBits} bits`);
}

main().catch((e) => {
  console.error('\nFAILED:', e);
  process.exit(1);
});
