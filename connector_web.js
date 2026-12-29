'use strict';

// The page a Stratum Relay serves to its own site on TCP 447, as Stratum sees it: where it
// is, the relay's own sign-in (which changes every 12 hours) and the answer to a sign-in
// that somebody started at a relay with their Stratum account. The server's half is
// connector_web.py. Nothing here decides whether something is allowed.
const connectorWeb = (() => {
  const esc = escapeText;
  const path = id => 'connectors/'+encodeURIComponent(id)+'/page';
  const KEY = 'stratum.relay-sign-in', COUNTS = 300;
  const clock = at => new Date(at*1000).toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit'});
  const print = text => text.toUpperCase().match(/.{1,4}/g).join(' ');

  // ------------------------------------------------------- on the page of one relay

  function html(data) {
    const w = data.web;
    if (!w) return '';
    const link = w.address ? `<a href="${esc(w.address)}/" target="_blank" rel="noopener noreferrer" class="mono">${esc(w.address)}</a>` : '—';
    const state = !w.on ? ['stale','Turned off'] : !w.supported ? ['stale','Not in this version'] : w.listening ? ['online','On'] : data.state==='connected' ? ['partial','Not answering'] : ['stale','Unknown while it is not connected'];
    const note = !w.on ? 'Nobody can open the page at the site. Everything else on the relay goes on.'
      : !w.supported ? 'This relay runs software from before it had a page. The page comes with its next update.'
      : w.trouble ? w.trouble : w.listening ? 'Open it from a computer at the site. The first time, the browser warns about the certificate, because the relay made it itself: compare the fingerprint below.' : '';
    const buttons = preview() ? '' : `<span class="row-actions">${w.on ? '<button type="button" data-page-show>Show sign-in</button><button type="button" data-page-renew>Change now</button><button type="button" data-page-switch="off">Turn off</button>' : '<button type="button" data-page-switch="on">Turn on</button>'}</span>`;
    return `<section class="panel sensor-web"><div class="panel-title"><h2>Its own page at the site</h2>${buttons}</div>
      ${historyView.facts([['Page',`<span class="badge ${state[0]}">${state[1]}</span>`,esc(note)],
        ['Address',link,'Only from the networks of '+esc(data.site)+', on port 447'],
        w.print && ['Certificate fingerprint',`<span class="mono sensor-print">${esc(print(w.print))}</span>`,'SHA-256, as the browser shows it'],
        w.on && ['Sign-in',w.stratum ? 'Stratum account or relay sign-in' : 'Relay sign-in',`${w.stratum ? 'An administrator of this site signs in with Stratum. ' : ''}The relay’s own password changes every 12 hours, next at ${esc(clock(w.changes))}. ${w.revealed ? 'Last shown to '+esc(w.revealed.by)+', '+esc(ago(w.revealed.at))+'.' : ''}`],
        w.on && w.sessions ? ['Signed in right now',String(w.sessions)] : null])}</section>`;
  }

  function show(data, done) {
    let got = null;
    editor('Show the sign-in of '+data.name, 'This is for somebody at the site who has no Stratum account, or for when the relay cannot reach Stratum.',
      '<small>The password opens the relay’s page until it changes, at most 12 hours. Stratum notes that you looked at it.</small>',
      async () => { got = await api(path(data.id)+'/reveal', {}) }, 'Show sign-in', () => {
        if (!got) return;
        editor('Sign-in of '+data.name, got.address ? 'Open '+got.address+' from a computer at the site.' : 'Open the relay’s page from a computer at the site.',
          `<dl class="relay-sign-in"><dt>User</dt><dd class="mono">${esc(got.user)}</dd><dt>Password</dt><dd class="mono" id="relay-password">${esc(got.password)}</dd></dl>
          <p><button type="button" data-copy>Copy password</button></p>
          <small>Valid until ${esc(clock(got.until))}, and for ${Math.round(got.grace/60)} minutes after that. Then come back here for the next one. Capital and small letters and the dashes do not matter.</small>`,
          async () => {}, 'Done', done);
        $('manage').classList.add('one-button');
        $('editor-fields').onclick = async e => {
          const button = e.target.closest('[data-copy]');
          if (!button) return;
          try { await navigator.clipboard.writeText(got.password); button.textContent = 'Copied' } catch { button.textContent = 'Select it and copy' }
        };
      });
  }
  function renew(data, done) {
    editor('Change the sign-in of '+data.name+' now', 'The relay’s own password changes at once. Whoever has the current one cannot sign in with it any more.',
      `<small>${data.state==='connected' ? 'People who are signed in at the relay’s page stay signed in until they leave or 4 hours are over.' : 'It is not connected right now: it takes the old password until it is connected again.'}</small>`,
      () => api(path(data.id)+'/renew', {}), 'Change now', done);
  }
  function change(data, on, done) {
    editor((on ? 'Turn on' : 'Turn off')+' the page of '+data.name, on ? 'The relay answers on port 447 for the networks of its site again.' : 'The relay closes port 447. Whoever is signed in there is signed out.',
      `<small>${data.state==='connected' ? 'This takes a few seconds.' : 'It is not connected right now: this happens when it is connected again.'}</small>`,
      () => api(path(data.id), {on}), on ? 'Turn on' : 'Turn off', done);
  }
  function clicked(target, data, done) {
    if (!data?.web) return false;
    if (target.closest('[data-page-show]')) { show(data, done); return true }
    if (target.closest('[data-page-renew]')) { renew(data, done); return true }
    const turn = target.closest('[data-page-switch]');
    if (turn) { change(data, turn.dataset.pageSwitch==='on', done); return true }
    return false;
  }

  // ------------------------------ a sign-in that somebody started at a relay's page

  // The relay's page sends the browser here with #/relay-sign-in?relay=…&request=…. It is
  // kept past the sign-in, which can load this page again. Neither value is a secret.
  function held() {
    try {
      const kept = JSON.parse(sessionStorage.getItem(KEY) || 'null');
      return kept && Date.now()/1000-kept.at < COUNTS ? kept : null;
    } catch { return null }
  }
  function forget() { try { sessionStorage.removeItem(KEY) } catch {} }
  function arrive() {
    const [page,query=''] = location.hash.replace(/^#\/?/,'').split('?');
    if (page!=='relay-sign-in' || location.protocol==='file:') return;
    const params = new URLSearchParams(query), relay = params.get('relay') || '', request = params.get('request') || '', org = params.get('org') || '';
    if (!/^[\w-]{1,64}$/.test(relay) || !/^[0-9a-f]{64}$/.test(request) || !/^[\w.-]{0,80}$/.test(org)) return;
    try { sessionStorage.setItem(KEY, JSON.stringify({relay, request, org, at:Math.floor(Date.now()/1000)})) } catch {}
  }
  arrive();
  window.addEventListener('hashchange', () => { arrive(); if (held() && !$('shell').hidden) answer() });

  // Called when the console is shown (app.js).
  async function answer() {
    const kept = held();
    if (!kept) return forget();
    if (kept.org && kept.org!==tenant && currentUser.organizations?.some(o => o.id===kept.org)) return switchTenant(kept.org, true);
    forget();
    if (readRoute().page==='relay-sign-in') setHash('#/connectors');
    // One question at a time: the release notes can be read from the menu later.
    if ($('release-notes')?.open) $('release-notes').close();
    let relay;
    try { relay = await api(path(kept.relay)+'/sign-in') }
    catch (error) {
      editor('Sign in at a Stratum Relay', 'Stratum could not let you in at this relay’s page.',
        `<small>${esc(/administrative/.test(error.message) ? 'Only an administrator of the relay’s site can sign in at its page with a Stratum account. Somebody with that access can show you the relay’s own sign-in instead.' : error.message)}</small>`,
        async () => {}, 'Close');
      return $('manage').classList.add('one-button');
    }
    const cannot = !relay.on ? 'The page of this relay is turned off.' : !relay.online ? 'This relay is not connected to Stratum right now, so it cannot hear your answer. Use the relay’s own sign-in.'
      : !relay.address ? 'Stratum does not know the address of this relay’s page yet. Try again in a minute.' : '';
    if (cannot) {
      editor('Sign in at '+relay.name, cannot, '', async () => {}, 'Close');
      return $('manage').classList.add('one-button');
    }
    editor('Sign in at '+relay.name+'?', `A browser asked to open the page of the Stratum Relay ${relay.name} at ${relay.site} as ${currentUser.name}.`,
      `<p>After you say yes, Stratum sends this browser back to <b class="mono">${esc(relay.address)}</b>. Your Stratum password stays here: the relay never sees it.</p>
      <small>Only say yes if you just chose “Sign in with Stratum” on that relay’s page yourself, in this browser. If a link from somebody else brought you here, cancel.</small>`,
      async () => {
        const {url} = await api(path(kept.relay)+'/sign-in', {request:kept.request});
        // Only ever the relay's own address in a private network, as the server made it.
        if (!/^https:\/\/\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?\/signed-in\?/.test(url)) throw Error('Stratum gave an address that is not a relay’s. Nothing was opened.');
        location.assign(url);
        await new Promise(() => {}); // the browser leaves
      }, 'Yes, sign me in');
  }

  return {html, clicked, answer};
})();
