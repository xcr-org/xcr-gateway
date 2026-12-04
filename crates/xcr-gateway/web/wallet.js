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

    const CSRF = "__XCR_CSRF_TOKEN__";
    let posWatchTimer = null;

    function apiPost(url, jsonBody) {
      const headers = { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF };
      const init = { method: 'POST', headers };
      if (jsonBody !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(jsonBody);
      }
      return fetch(url, init).then(x => x.json());
    }

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.style.display = 'block';
      setTimeout(() => { t.style.display = 'none'; }, 5500);
    }

    async function refresh() {
      const r = await fetch('/api/state').then(x => x.json());
      document.getElementById('epochPill').textContent = `Epoch ${r.epoch} (${r.phase})`;
      document.getElementById('supplyPill').textContent = `Supply: ${r.circulating_supply}`;
      document.getElementById('burnPill').textContent = `Burned: ${r.total_burned}`;
      const lp = document.getElementById('lockPill');
      if (r.locked) {
        lp.textContent = '🔒 Locked (encrypted)';
        lp.style.color = 'var(--gold)';
      } else {
        lp.textContent = r.encrypted_on_disk ? '🔓 Encrypted & Unlocked' : '🔓 Unlocked';
        lp.style.color = 'var(--green)';
      }
      document.getElementById('pocketBal').textContent = r.pocket_balance;
      if (r.pocket_address) document.getElementById('pocketAddr').textContent = r.pocket_address;
      if (r.stealth_uri) document.getElementById('stealthUri').value = r.stealth_uri;
      document.getElementById('dailyCap').textContent = `${r.pocket_daily_spent} / ${r.pocket_daily_limit}`;
      document.getElementById('pocketNonce').textContent = r.pocket_nonce;
      document.getElementById('vaultBal').textContent = r.vault_balance;

      const box = document.getElementById('vaultPending');
      box.innerHTML = '';
      (r.vault_pending || []).forEach(w => {
        const div = document.createElement('div');
        div.className = 'receipt';
        div.innerHTML = `<div class="row"><span>#${esc(w.id)}: <b>${esc(w.amount)}</b></span>
          <button class="warn" style="padding:4px 8px;font-size:11px;" onclick="cancelVault(${Number(w.id)})">Cancel</button></div>`;
        box.appendChild(div);
      });

      const hist = await fetch('/api/history').then(x => x.json()).catch(() => ({ entries: [] }));
      const hbox = document.getElementById('historyFeed');
      if (hist.entries && hist.entries.length > 0) {
        hbox.innerHTML = hist.entries.slice().reverse().map(e => `
          <div class="receipt">
            <div class="row"><strong style="color:${String(e.kind).includes('in') || e.kind === 'received' ? 'var(--green)' : 'var(--gold)'}">${esc(String(e.kind).toUpperCase())}</strong><span class="mono">${esc(e.amount)}</span></div>
            ${e.memo ? `<div>Memo: <b>${esc(e.memo)}</b></div>` : ''}
            <div class="mono" style="color:var(--muted)">${esc(e.reference)}</div>
          </div>
        `).join('');
      }

      const cRes = await fetch('/api/contacts').then(x => x.json()).catch(() => ({ contacts: [] }));
      const cBox = document.getElementById('contactPills');
      cBox.innerHTML = '';
      (cRes.contacts || []).forEach(c => {
        const span = document.createElement('span');
        span.className = 'chip-btn';
        span.textContent = `@${c.alias}`;
        span.onclick = () => { document.getElementById('payTo').value = `@${c.alias}`; };
        cBox.appendChild(span);
      });

      const sRes = await fetch('/api/subs').then(x => x.json()).catch(() => ({ mandates: [] }));
      const sBox = document.getElementById('subsList');
      sBox.innerHTML = (sRes.mandates || []).map(m => `
        <div class="receipt">
          <div class="row"><span><b>#${esc(m.id)} ${esc(m.label)}</b> (${esc(m.amount)})</span>
            ${m.active ? `<button class="warn" style="padding:3px 8px;font-size:11px;" onclick="cancelSub(${Number(m.id)})">Cancel</button>` : '<span style="color:var(--muted)">Cancelled</span>'}
          </div>
          <div class="mono" style="color:var(--muted)">Cycles paid: ${esc(m.cycles)} · To: ${esc(m.recipient)}</div>
        </div>
      `).join('');
    }

    function parseXcrUriIntoFields(raw) {
      const s = raw.trim();
      if (s.startsWith('xcr://claim#')) {
        document.getElementById('claimVouchInput').value = s;
        return;
      }
      const body = s.startsWith('xcr:') ? s.slice(4) : s;
      const [dest, q] = body.split('?');
      if (dest) document.getElementById('payTo').value = decodeURIComponent(dest);
      if (q) {
        const params = new URLSearchParams(q);
        if (params.get('chips')) document.getElementById('payAmount').value = (Number(params.get('chips')) / 100).toFixed(2);
        if (params.get('bits')) document.getElementById('payAmount').value = (Number(params.get('bits')) / 1000000).toFixed(6);
        const inv = params.get('inv') || '';
        const memo = params.get('memo') || '';
        const combined = inv && memo ? `${inv}: ${memo}` : (inv || memo);
        if (combined) document.getElementById('payInvoice').value = combined;
      }
    }

    function applyScannedUri() { parseXcrUriIntoFields(document.getElementById('scanInput').value); }

    async function startCameraScan() {
      const video = document.getElementById('qrVideo');
      if (!('BarcodeDetector' in window) || !navigator.mediaDevices) {
        alert('Paste any `xcr:` URI into the input box on browsers without BarcodeDetector.');
        return;
      }
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      video.srcObject = stream;
      video.style.display = 'block';
      await video.play();
      const detector = new BarcodeDetector({ formats: ['qr_code'] });
      const timer = setInterval(async () => {
        const codes = await detector.detect(video).catch(() => []);
        if (codes.length > 0) {
          clearInterval(timer);
          stream.getTracks().forEach(t => t.stop());
          video.style.display = 'none';
          document.getElementById('scanInput').value = codes[0].rawValue;
          parseXcrUriIntoFields(codes[0].rawValue);
        }
      }, 250);
    }

    async function encryptOrUnlock() {
      const pw = document.getElementById('walletPass').value;
      const r = await fetch('/api/wallet/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-XCR-CSRF': CSRF_TOKEN },
        body: JSON.stringify({ password: pw })
      }).then(x => x.json());
      document.getElementById('walletPass').value = '';
      document.getElementById('lightOut').textContent = r.message || (r.ok ? '✓ Keystore ready' : r.error);
      await refresh();
    }

    async function lockWallet() {
      await apiPost('/api/wallet/lock');
      document.getElementById('lightOut').textContent = '🔒 Master seed scrubbed from RAM';
      await refresh();
    }

    async function saveContact() {
      const alias = encodeURIComponent(document.getElementById('newAlias').value);
      const uri = encodeURIComponent(document.getElementById('payTo').value);
      const r = await apiPost(`/api/contacts/add?alias=${alias}&uri=${uri}`);
      document.getElementById('lightOut').textContent = r.saved ? `✓ Saved contact @${r.alias}` : `Error: ${r.error}`;
      document.getElementById('newAlias').value = '';
      await refresh();
    }

    async function tapPay() {
      const amt = encodeURIComponent(document.getElementById('payAmount').value);
      const inv = encodeURIComponent(document.getElementById('payInvoice').value);
      const to = encodeURIComponent(document.getElementById('payTo').value);
      const reg = document.getElementById('payRegulated').checked ? '1' : '0';
      const res = await apiPost(`/api/pay?amount=${amt}&invoice=${inv}&to=${to}&regulated=${reg}`);
      const box = document.getElementById('posResult');
      if (res.accepted) {
        box.innerHTML = `
          <div style="color:var(--green);font-weight:700;">✓ 1-RTT FINALIZED (${esc(res.latency_ms)} ms | ${esc(res.bulletproof_bytes)}B Bulletproof)</div>
          <div class="mono">Tx: ${esc(String(res.tx_id).slice(0, 24))}...</div>
          <div>Fee: <b>${esc(res.fee_worker)}</b> worker + <b>${esc(res.fee_endurance)}</b> endurance + <b>${esc(res.fee_burned)}</b> burned</div>
          <div>Encrypted Memo: <b>${esc(res.decrypted_invoice)}</b></div>
        `;
      } else {
        box.innerHTML = `<div style="color:var(--danger);font-weight:700;">Rejected: ${esc(res.error)}</div>`;
      }
      await refresh();
    }

    async function createPosQr() {
      const rawAmt = document.getElementById('regAmount').value.trim();
      const amt = encodeURIComponent(rawAmt);
      const memo = encodeURIComponent(document.getElementById('regMemo').value);
      const randBytes = new Uint8Array(8);
      crypto.getRandomValues(randBytes);
      const inv = 'POS-' + Array.from(randBytes, b => b.toString(16).padStart(2, '0')).join('');
      const wantReceipt = document.getElementById('regReceipt').checked ? '&receipt=1' : '';
      const r = await fetch(`/api/invoice-uri?amount=${amt}&invoice=${inv}&memo=${memo}${wantReceipt}`).then(x => x.json());
      document.getElementById('regQrImg').src = `/api/qr.svg?data=${encodeURIComponent(r.uri)}`;
      document.getElementById('regUriText').textContent = r.uri.slice(0, 52) + '…';
      document.getElementById('regQrWrap').style.display = 'block';
      document.getElementById('regStatus').innerHTML = `<span style="color:var(--gold)">Watching 1-byte view tags for <b>${esc(inv)}</b> (${esc(rawAmt)} XCR)...</span>`;
      if (posWatchTimer) clearInterval(posWatchTimer);
      posWatchTimer = setInterval(async () => {
        await apiPost('/api/scan-stealth');
        const st = await fetch(`/api/checkout-status?inv=${encodeURIComponent(inv)}&min_xcr=${amt}`).then(x => x.json());
        if (st.paid) {
          clearInterval(posWatchTimer);
          posWatchTimer = null;
          document.getElementById('regStatus').innerHTML = `<div class="paid-banner">✓ PAID &amp; SETTLED: +${esc(st.amount)}<br/><span class="mono">${esc(inv)}</span></div>`;
          watchReceipt(inv);
          await refresh();
        }
      }, 1500);
    }

    function esc(s) {
      return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    async function watchReceipt(inv) {
      for (let i = 0; i < 10; i++) {
        const st = await fetch(`/api/checkout-status?inv=${encodeURIComponent(inv)}`).then(x => x.json());
        if (st.receipt) {
          // Travel-rule details are in the receipt book (/api/receipts), not in the public poll.
          const extra = st.refundable ? ' · refundable privately' : '';
          document.getElementById('regStatus').insertAdjacentHTML('beforeend', `<div class="mono" style="color:var(--green)">Receipt received${extra}</div>`);
          return;
        }
        await new Promise(r => setTimeout(r, 1500));
      }
    }

    async function loadReceipts() {
      const r = await fetch('/api/receipts', { headers: { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF } }).then(x => x.json());
      const box = document.getElementById('receiptList');
      if (!r.receipts || r.receipts.length === 0) {
        box.innerHTML = `<span style="color:var(--muted)">${r.locked ? 'Unlock the wallet to see receipts.' : 'No receipts yet.'}</span>`;
        return;
      }
      window.__receipts = r.receipts;
      box.innerHTML = r.receipts.map((x, i) => `
        <div class="receipt" style="display:grid;gap:4px;">
          <div><b>${esc(x.amount)}</b> ${esc(x.invoice || '')} <span style="color:var(--muted)">${esc(x.received)} · from ${esc(x.payer)}${x.confirmed ? ' · confirmed on chain' : ' · match it to your deposit'}</span></div>
          ${x.travel_rule ? `<div class="mono" style="font-size:12px;">Travel rule: ${esc(x.travel_rule)} <button class="sec" onclick="copyIvms(${i})">Copy IVMS101</button></div>` : ''}
          ${x.refundable ? `<button onclick="refundReceipt(${i})">Refund privately</button>` : ''}
          ${x.refundable ? '' : `<span style="color:var(--muted)">${x.refunded_any ? 'Refunded ' + esc(x.refunded) : 'No return address'}</span>`}
        </div>`).join('');
    }

    function copyIvms(i) {
      const json = JSON.stringify(window.__receipts[i].ivms101, null, 2);
      navigator.clipboard.writeText(json).then(() => showToast('IVMS101 JSON copied'));
    }

    async function refundReceipt(i) {
      const x = window.__receipts[i];
      const amt = prompt(`Refund how much XCR? (paid ${x.amount})`);
      if (!amt) return;
      const res = await apiPost(`/api/refund?id=${x.id}&amount=${encodeURIComponent(amt)}`);
      showToast(res.accepted ? res.message : `Refund failed: ${res.error}`);
      await loadReceipts();
      await refresh();
    }

    async function makeDepositLink() {
      const vasp = encodeURIComponent(document.getElementById('depositVasp').value);
      const r = await fetch(`/api/invoice-uri?pocket=1&receipt=1&tr=1&amount=0&vasp=${vasp}`).then(x => x.json());
      document.getElementById('depositLinkBox').value = r.uri;
    }

    async function publishReserves() {
      const label = encodeURIComponent(document.getElementById('resLabel').value);
      const pad = encodeURIComponent(document.getElementById('resPad').value || '0');
      const body = document.getElementById('resCsv').value;
      document.getElementById('resStatus').textContent = 'Building proofs…';
      const res = await fetch(`/api/reserves/publish?label=${label}&pad=${pad}`, { method: 'POST', headers: { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF }, body }).then(x => x.json());
      if (res.accepted) {
        document.getElementById('resStatus').textContent = `✓ Published: ${res.assets} held covers ${res.customers} customers (${res.leaves} entries). Anyone can check /api/reserves.`;
        document.getElementById('resEntries').value = 'customer,entry\n' + res.entries.map(e => `${e.customer},${e.entry}`).join('\n');
      } else {
        document.getElementById('resStatus').textContent = `Error: ${res.error}`;
      }
    }

    async function mintVoucher() {
      const amt = encodeURIComponent(document.getElementById('vouchAmount').value);
      const memo = encodeURIComponent(document.getElementById('vouchMemo').value);
      const res = await apiPost(`/api/voucher/create?amount=${amt}&memo=${memo}`);
      if (res.accepted) {
        document.getElementById('vouchQrImg').src = `/api/qr.svg?data=${encodeURIComponent(res.uri)}`;
        document.getElementById('vouchUriBox').value = res.uri;
        document.getElementById('vouchOut').style.display = 'block';
        document.getElementById('vouchStatus').textContent = `✓ Locked voucher (${res.latency_ms} ms — saved in History)`;
        await refresh();
      } else {
        document.getElementById('vouchStatus').textContent = `Error: ${res.error}`;
      }
    }

    async function redeemVoucher() {
      const uri = encodeURIComponent(document.getElementById('claimVouchInput').value);
      const res = await apiPost(`/api/voucher/claim?uri=${uri}`);
      if (res.accepted) {
        document.getElementById('vouchStatus').textContent = `✓ Redeemed +${res.amount} into Pocket!`;
        await refresh();
      } else {
        document.getElementById('vouchStatus').textContent = `Claim failed: ${res.error}`;
      }
    }

    async function revealBackup() {
      const pw = document.getElementById('walletPass').value;
      const res = await apiPost('/api/export-mnemonic', { password: pw });
      document.getElementById('walletPass').value = '';
      if (res.words) {
        document.getElementById('backupBox').value = res.words;
        document.getElementById('backupStatus').textContent = 'Write these 24 words on paper (never share online).';
      } else if (res.password_required) {
        document.getElementById('backupStatus').textContent = `${res.error} Type it in the passphrase box, then tap Reveal again.`;
      } else {
        document.getElementById('backupStatus').textContent = res.error || 'Unlock wallet first.';
      }
    }

    async function restoreBackup() {
      const words = document.getElementById('backupBox').value;
      const password = document.getElementById('walletPass').value;
      const res = await apiPost('/api/recover', { words, password });
      document.getElementById('backupStatus').textContent = res.recovered
        ? `✓ Restored Pocket ${res.pocket_address}`
        : `Error: ${res.error}`;
      await refresh();
    }

    async function verifyLight() {
      const res = await fetch('/api/light-verify').then(x => x.json());
      document.getElementById('lightOut').textContent =
        `✓ Merkle verified (${res.proof_bytes}B, root ${res.root.slice(0, 14)}...)`;
    }

    async function scanStealth() {
      const res = await apiPost('/api/scan-stealth');
      const m = (res.memos && res.memos.length) ? ` [${res.memos.join(', ')}]` : '';
      document.getElementById('lightOut').textContent =
        `✓ Scanned ${res.scanned} -> Claimed ${res.claimed} (${res.amount})${m}`;
      await refresh();
    }

    async function claimFaucet() { await apiPost('/api/faucet'); await refresh(); }
    async function queueVault() { await apiPost(`/api/vault/queue?credits=${document.getElementById('vaultAmt').value}`); await refresh(); }
    async function cancelVault(id) { await apiPost(`/api/vault/cancel?id=${id}`); await refresh(); }

    async function addSub() {
      const l = encodeURIComponent(document.getElementById('subLabel').value);
      const t = encodeURIComponent(document.getElementById('subTo').value);
      const a = encodeURIComponent(document.getElementById('subAmt').value);
      await apiPost(`/api/subs/add?label=${l}&to=${t}&amount=${a}&interval=2592000`);
      await refresh();
    }
    async function cancelSub(id) { await apiPost(`/api/subs/cancel?id=${id}`); await refresh(); }
    async function runSubs() {
      const r = await apiPost('/api/subs/run');
      showToast(`✓ Executed ${r.paid || 0} due subscription(s)`);
      await refresh();
    }
    async function sendBatch() {
      const b = encodeURIComponent(document.getElementById('batchBox').value);
      const r = await apiPost(`/api/pay-multi?batch=${b}`);
      document.getElementById('batchOut').textContent = r.ok ? `✓ Settled ${r.settled} batch payments!` : `Error: ${r.error}`;
      await refresh();
    }
    async function splitShamir() {
      const password = document.getElementById('walletPass').value;
      const r = await apiPost('/api/shamir/split', { k: 2, n: 3, password });
      if (r.ok) {
        document.getElementById('shamirBox').value = r.shares.join('\n');
      } else {
        showToast(r.error || 'Enter wallet passphrase first');
      }
    }
    async function combineShamir() {
      const shares = document.getElementById('shamirBox').value;
      const password = document.getElementById('walletPass').value;
      const r = await apiPost('/api/shamir/combine', { shares, password });
      showToast(r.ok ? `✓ Reconstructed Pocket ${r.pocket_address}` : `Error: ${r.error}`);
      await refresh();
    }
    async function coldSignUi() {
      const u = encodeURIComponent(document.getElementById('coldIn').value);
      const r = await apiPost(`/api/cold/sign?unsigned=${u}`);
      document.getElementById('coldIn').value = r.ok ? r.signed_uri : (r.error || 'Failed');
    }
    async function signMultisig() {
      const p = encodeURIComponent(document.getElementById('msigPolicy').value);
      const u = encodeURIComponent(document.getElementById('msigUnsigned').value);
      const r = await apiPost(`/api/multisig/sign?policy=${p}&unsigned=${u}`);
      document.getElementById('msigBox').value = r.ok ? r.share_uri : (r.error || 'Failed');
    }
    let activeChanId = '';
    async function lockHtlcSwap() {
      const a = encodeURIComponent(document.getElementById('htlcAmt').value);
      const s = encodeURIComponent(document.getElementById('htlcAsset').value);
      const r = await apiPost(`/api/htlc/lock?amount=${a}&asset=${s}&counter=0.001`);
      document.getElementById('chanBox').value = r.ok ? `HTLC=${r.escrow_id}\nPREIMAGE=${r.preimage}\nYour XCR is locked until ${new Date(r.expiry_unix * 1000).toLocaleString()}.\nThe other side's lock must run out by ${new Date(r.counter_lock_must_expire_by_unix * 1000).toLocaleString()} (${Math.round(r.counter_lock_secs / 60)} minutes from when they lock). Do not claim from a lock that runs out later than that.\nBefore you claim (which reveals the secret), wait until their lock is final: on Ethereum, in a finalized block; on a rollup, in a block the rollup reports as finalized. Then claim at once, well before their lock runs out.` : r.error;
      await refresh();
    }
    async function openChan() {
      const r = await apiPost('/api/paychan/open?amount=5.00');
      if (r.ok) { activeChanId = r.channel_id; document.getElementById('chanBox').value = r.channel_id; }
      await refresh();
    }
    async function tickChan() {
      const cid = activeChanId || document.getElementById('chanBox').value.trim();
      const r = await apiPost(`/api/paychan/tick?cid=${encodeURIComponent(cid)}&amount=1.25`);
      if (r.ok) document.getElementById('chanBox').value = r.voucher;
    }
    async function closeChan() {
      const v = encodeURIComponent(document.getElementById('chanBox').value.trim());
      const r = await apiPost(`/api/paychan/close?voucher=${v}`);
      showToast(r.message || 'Closed');
      await refresh();
    }
    async function issueCheck() {
      const m = encodeURIComponent(document.getElementById('chkMax').value);
      const r = await apiPost(`/api/check/issue?amount=${m}`);
      if (r.ok) document.getElementById('chkBox').value = r.uri;
    }
    async function cashCheck() {
      const u = encodeURIComponent(document.getElementById('chkBox').value.trim());
      const m = encodeURIComponent(document.getElementById('chkMax').value);
      const r = await apiPost(`/api/check/cash?uri=${u}&amount=${m}`);
      showToast(r.message || r.error);
      await refresh();
    }
    async function cancelCheck() {
      const u = encodeURIComponent(document.getElementById('chkBox').value.trim());
      const r = await apiPost(`/api/check/cancel?uri=${u}`);
      showToast(r.message || r.error);
      await refresh();
    }
    async function issueLimitedKey() {
      const r = await apiPost('/api/limited-key/issue?amount=5.00');
      document.getElementById('keysTokensBox').value = r.ok ? r.uri : (r.error || 'Failed');
    }
    async function issueToken() {
      const t = 'VIP' + Math.floor(100 + Math.random() * 900);
      const r = await apiPost(`/api/token/issue?ticker=${t}&supply=1000`);
      document.getElementById('keysTokensBox').value = r.ok ? `${t} AssetID=${r.asset_id}` : (r.error || 'Failed');
      await refresh();
    }
    async function runSupplyCheck() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'xcr_supplyCheck' })
      }).then(x => x.json());
      document.getElementById('rpcAuditBox').value = JSON.stringify(res.result || res.error);
    }
    async function testJsonRpc() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'xcr_chainInfo' })
      }).then(x => x.json());
      document.getElementById('rpcAuditBox').value = JSON.stringify(res.result || res.error);
    }
    async function lookupOnchainHandle() {
      const n = document.getElementById('xcrHandleLookup').value.trim();
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'xcr_resolveName', params: { name: n } })
      }).then(x => x.json());
      document.getElementById('orderHandleBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadOrderBook() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'xcr_getOrderbook' })
      }).then(x => x.json());
      document.getElementById('orderHandleBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadPolls() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'xcr_getPolls' })
      }).then(x => x.json());
      document.getElementById('govArtBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadDeeds() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'xcr_getDeeds' })
      }).then(x => x.json());
      document.getElementById('govArtBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadPoolsAndPrices() {
      const res = await fetch('/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'xcr_getLiquidityPools' })
      }).then(x => x.json());
      document.getElementById('poolsBox').value = JSON.stringify(res.result || res.error);
    }
    async function previewPayButton() {
      const r = await fetch('/api/pay-button?amount=5.00&label=Coffee').then(x => x.json());
      document.getElementById('poolsBox').value = JSON.stringify(r);
    }

    async function loadMicropassSites() {
      const r = await fetch('/api/micropass/sites').then(x => x.json()).catch(() => ({ sites: [] }));
      const box = document.getElementById('mpSites');
      box.textContent = '';
      if (r.locked) { box.textContent = 'Unlock the wallet to see site budgets.'; return; }
      if (!(r.sites || []).length) { box.textContent = 'No site has a budget.'; return; }
      r.sites.forEach(s => {
        const div = document.createElement('div');
        div.className = 'receipt';
        const name = document.createElement('div');
        name.className = 'mono';
        name.textContent = s.origin;
        const line = document.createElement('div');
        line.textContent = `${s.ceiling} at once · ${s.monthly} a month · ${s.spent_this_month} spent, ${s.left_this_month} left this month`;
        div.appendChild(name);
        div.appendChild(line);
        div.onclick = () => { document.getElementById('mpOrigin').value = s.origin; };
        box.appendChild(div);
      });
    }
    async function saveMicropassSite() {
      const q = new URLSearchParams({
        origin: document.getElementById('mpOrigin').value.trim(),
        monthly: document.getElementById('mpMonthly').value.trim(),
        ceiling: document.getElementById('mpCeiling').value.trim()
      });
      const r = await apiPost('/api/micropass/site?' + q.toString());
      showToast(r.ok ? '✓ Site budget saved' : (r.error || 'Could not save the budget'));
      if (r.ok) await loadMicropassSites();
    }

    let agentPaused = false;
    let agentFormFilled = false;
    async function loadAgent() {
      const r = await fetch('/api/agent').then(x => x.json()).catch(() => null);
      if (!r) return;
      agentPaused = !!r.paused;
      if (!agentFormFilled) {
        // The form starts from the current limits, so saving one change keeps the others.
        agentFormFilled = true;
        const fill = (id, v) => { const m = String(v).match(/[0-9]+(\.[0-9]+)?/); document.getElementById(id).value = m ? m[0] : ''; };
        fill('agentPerCall', r.max_per_call);
        fill('agentPerDay', r.max_per_day);
        fill('agentConfirm', r.confirm_above);
        fill('agentRate', r.max_paid_calls_per_minute);
        document.getElementById('agentAllowed').value = (r.allowed_recipients || []).join(', ');
      }
      document.getElementById('agentPauseBtn').textContent = agentPaused ? 'Resume agent' : 'Pause agent';
      document.getElementById('agentSummary').textContent =
        `${r.paused ? 'PAUSED · ' : ''}${r.max_per_call} per payment · ${r.max_per_day} a day · asks above ${r.confirm_above} · ${r.max_paid_calls_per_minute} a minute · ${r.spent_today} spent today, ${r.remaining_today} left` +
        (r.pocket ? ` · agent Pocket ${r.pocket}` : '') +
        ((r.allowed_recipients || []).length ? ` · only ${r.allowed_recipients.length} recipient(s)` : '');
      const box = document.getElementById('agentApprovals');
      box.textContent = '';
      (r.approvals || []).filter(a => a.state === 'waiting').forEach(a => {
        const div = document.createElement('div');
        div.className = 'receipt';
        const line = document.createElement('div');
        line.textContent = `The agent asks to pay ${a.amount} (${a.what}) to ${a.recipient} for ${a.resource}`;
        const yes = document.createElement('button');
        yes.textContent = 'Approve';
        yes.onclick = () => answerAgent(a.id, 'approve');
        const no = document.createElement('button');
        no.className = 'sec';
        no.textContent = 'Decline';
        no.onclick = () => answerAgent(a.id, 'decline');
        div.appendChild(line);
        div.appendChild(yes);
        div.appendChild(no);
        box.appendChild(div);
      });
    }
    async function saveAgentPolicy() {
      const q = new URLSearchParams();
      const put = (k, id) => { const v = document.getElementById(id).value.trim(); if (v !== '') q.set(k, v); };
      put('max_per_call', 'agentPerCall');
      put('max_per_day', 'agentPerDay');
      put('confirm_above', 'agentConfirm');
      put('max_paid_calls_per_minute', 'agentRate');
      q.set('allowed_recipients', document.getElementById('agentAllowed').value.trim());
      const r = await apiPost('/api/agent/policy?' + q.toString());
      showToast(r.saved ? '✓ Agent limits saved' : (r.error || 'Could not save the limits'));
      await loadAgent();
    }
    async function toggleAgentPause() {
      const r = await apiPost('/api/agent/policy?paused=' + (!agentPaused));
      showToast(r.saved ? (agentPaused ? '✓ Agent resumed' : '✓ Agent paused') : (r.error || 'Could not change it'));
      await loadAgent();
    }
    async function answerAgent(id, decision) {
      await apiPost(`/api/agent/approve?id=${encodeURIComponent(id)}&decision=${decision}`);
      await loadAgent();
    }
    loadAgent();
    setInterval(loadAgent, 5000);

    // Background Zero-Click Stealth Auto-Sweep every 4 seconds:
    setInterval(async () => {
      if (posWatchTimer) return;
      const sc = await apiPost('/api/scan-stealth').catch(() => ({ claimed: 0 }));
      if (sc.claimed > 0) {
        const note = (sc.memos && sc.memos.length) ? ` — "${sc.memos.join(', ')}"` : '';
        showToast(`✓ Auto-Received +${sc.amount}${note}`);
        await refresh();
      }
    }, 4000);

    refresh();
