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

(function () {
  // The site's own gateway: where this script came from. It issues the 402 challenge.
  const scriptEl = document.currentScript || document.querySelector('script[src*="xcr-micropass.js"]');
  const shop = scriptEl ? new URL(scriptEl.src, window.location.href).origin : window.location.origin;
  const DEFAULT_WALLET = 'http://127.0.0.1:8080';

  class XcrMicropass extends HTMLElement {
    connectedCallback() {
      if (this._mounted) return;
      this._mounted = true;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = this.getAttribute('label') || `∀ Unlock for ${this.getAttribute('amount') || '0.01'} XCR`;
      btn.style.cssText = 'background:#76b82a;color:#0b1105;border:none;border-radius:9px;padding:8px 14px;font:700 13px system-ui,sans-serif;cursor:pointer;';
      btn.addEventListener('click', () => this.pay());
      this.appendChild(btn);
    }

    emit(name, detail) {
      this.dispatchEvent(new CustomEvent(name, { detail: detail || {}, bubbles: true }));
    }

    async pay() {
      if (this._busy) return;
      this._busy = true;
      let wallet;
      try {
        wallet = new URL(this.getAttribute('wallet') || DEFAULT_WALLET).origin;
      } catch (e) {
        wallet = DEFAULT_WALLET;
      }
      const resource = this.getAttribute('resource') || window.location.pathname;
      const amount = this.getAttribute('amount') || '0.01';
      // Opened inside the click, or the browser blocks it. The visitor's wallet decides in that
      // window; this page only ever hears back if a payment was made.
      const pop = window.open(wallet + '/micropass', 'xcr-micropass', 'popup,width=420,height=600');
      if (!pop) {
        this._busy = false;
        this.emit('xcr:micropass-closed', { reason: 'popup-blocked' });
        return;
      }
      let c;
      try {
        const r = await fetch(`${shop}/api/402/challenge?resource=${encodeURIComponent(resource)}&amount=${encodeURIComponent(amount)}`,
          { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
        c = await r.json();
      } catch (e) {
        pop.close();
        this._busy = false;
        this.emit('xcr:micropass-closed', { reason: 'no-challenge' });
        return;
      }
      const msg = {
        type: 'xcr-micropass-request',
        challenge: {
          challenge_id: String(c.challenge_id || ''),
          resource: String(c.resource || ''),
          recipient: String(c.recipient || ''),
          amount_bits: String(c.amount_bits || ''),
          network: String(c.network || ''),
          expires_unix: String(c.expires_unix || ''),
          mac: String(c.mac || '')
        }
      };
      const finish = (data) => {
        clearInterval(timer);
        window.removeEventListener('message', onMessage);
        this._busy = false;
        if (data && data.ok === true && typeof data.authorization === 'string') {
          this.emit('xcr:micropass-paid', {
            authorization: data.authorization,
            challenge_id: msg.challenge.challenge_id,
            resource: msg.challenge.resource
          });
        } else {
          this.emit('xcr:micropass-closed', { reason: 'closed' });
        }
      };
      const onMessage = (ev) => {
        if (ev.origin !== wallet || ev.source !== pop || !ev.data) return;
        if (ev.data.type !== 'xcr-micropass-result' || ev.data.challenge_id !== msg.challenge.challenge_id) return;
        finish(ev.data);
      };
      window.addEventListener('message', onMessage);
      // The wallet's window answers nothing until it is asked, so keep asking until it has
      // loaded. Only a window at the wallet's own origin is ever handed the message.
      const timer = setInterval(() => {
        if (pop.closed) {
          finish(null);
          return;
        }
        try {
          pop.postMessage(msg, wallet);
        } catch (e) { /* not loaded yet */ }
      }, 300);
    }
  }

  if (window.customElements && !customElements.get('xcr-micropass')) {
    customElements.define('xcr-micropass', XcrMicropass);
  }
})();
