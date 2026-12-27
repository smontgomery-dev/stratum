'use strict';
// Passkeys, and "is that you?" (signin.py). Shared by the console and the phone app, so
// it uses nothing of either page. A session that was kept for days asks once after a
// break, before the first change: api() calls signin.confirm() and sends it again.
const signin = (() => {
  const supported = isSecureContext && 'PublicKeyCredential' in window && !!navigator.credentials;
  const bytes = text => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  const text = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
  // What the device calls it. A guess for the label of a button only.
  const name = /iPhone|iPad/.test(navigator.userAgent) ? 'Face ID or passkey' : /Mac OS X/.test(navigator.userAgent) ? 'Touch ID or passkey' : /Windows/.test(navigator.userAgent) ? 'Windows Hello or passkey' : 'fingerprint, face or passkey';

  async function call(path, data) {
    let r;
    try {
      r = await fetch('./' + path, {method:data ? 'POST' : 'GET', signal:AbortSignal.timeout(20000),
        headers:data ? {'Content-Type':'application/json', 'X-Stratum':'1'} : {}, body:data && JSON.stringify(data)});
    } catch { throw Error('Cannot reach Stratum. Check the connection and try again.') }
    const body = await r.json().catch(() => null);
    if (!r.ok) {
      const error = Error(typeof body?.detail === 'string' ? body.detail : 'Stratum could not answer. Try again.');
      throw Object.assign(error, {status:r.status, body});
    }
    return body;
  }
  function failed(err) {
    if (err.name === 'NotAllowedError' || err.name === 'AbortError') return Error('The passkey was not used. Try again, or use another way.');
    if (err.name === 'InvalidStateError') return Error('This device already has a passkey for Stratum.');
    if (err.name === 'SecurityError') return Error('Passkeys do not work at this address.');
    return err;
  }
  async function use(path) {
    const publicKey = await call(path, {});
    publicKey.challenge = bytes(publicKey.challenge);
    publicKey.allowCredentials = (publicKey.allowCredentials || []).map(c => ({...c, id:bytes(c.id)}));
    let c;
    try { c = await navigator.credentials.get({publicKey}) } catch (err) { throw failed(err) }
    return {id:c.id, rawId:text(c.rawId), type:c.type, clientExtensionResults:{}, response:{
      clientDataJSON:text(c.response.clientDataJSON), authenticatorData:text(c.response.authenticatorData),
      signature:text(c.response.signature), userHandle:c.response.userHandle ? text(c.response.userHandle) : null}};
  }

  const login = async keep => call('auth/passkey', {credential:await use('auth/passkey/options'), keep});

  async function add() {
    let publicKey;
    try { publicKey = await call('account/passkeys/options', {}) } catch (err) {
      if (!err.body?.confirm) throw err;
      await confirm('Confirm that it is you before you add a passkey.');
      publicKey = await call('account/passkeys/options', {});
    }
    publicKey.challenge = bytes(publicKey.challenge);
    publicKey.user.id = bytes(publicKey.user.id);
    publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map(c => ({...c, id:bytes(c.id)}));
    let c;
    try { c = await navigator.credentials.create({publicKey}) } catch (err) { throw failed(err) }
    const response = {clientDataJSON:text(c.response.clientDataJSON), attestationObject:text(c.response.attestationObject)};
    return (await call('account/passkeys', {credential:{id:c.id, rawId:text(c.rawId), type:c.type, clientExtensionResults:{}, response}})).passkeys;
  }

  // One question at a time, however many requests wait for the answer.
  let asking = null;
  const confirm = why => asking ||= question(why).finally(() => { asking = null });
  async function question(why = 'You have been away for a while. Confirm that it is you before you change something.') {
    const ways = await call('account/confirm');
    const box = document.createElement('dialog');
    box.className = 'confirm-person';
    box.setAttribute('aria-labelledby', 'confirm-title');
    const passkey = ways.passkey && supported;
    box.innerHTML = `<h2 id="confirm-title">Is that you?</h2><p>${esc(why)}</p>
      ${passkey ? `<button type="button" class="primary wide" data-way="passkey">Use ${esc(name)}</button>` : ''}
      ${ways.password ? `<form><label>Password<input type="password" name="password" autocomplete="current-password" required maxlength="512"></label>
        <button class="wide${passkey ? '' : ' primary'}">Confirm with password</button></form>` : ''}
      ${ways.sso ? `<a class="sso-button" href="./auth/sso/${encodeURIComponent(ways.sso.id)}/start?keep=1">Sign in again with ${esc(ways.sso.label)}</a>` : ''}
      <p class="error" role="alert"></p><button type="button" class="wide" data-way="cancel">Cancel</button>`;
    document.body.append(box);
    box.showModal();
    return new Promise((done, stop) => {
      const end = finish => { box.close(); box.remove(); finish() };
      const cancel = () => end(() => stop(Error('Nothing was changed, because it was not confirmed that it is you.')));
      const attempt = async work => {
        const buttons = box.querySelectorAll('button');
        for (const b of buttons) b.disabled = true;
        box.querySelector('.error').textContent = '';
        try { await call('account/confirm', await work()); end(done) } catch (err) {
          box.querySelector('.error').textContent = err.message;
          for (const b of buttons) b.disabled = false;
        }
      };
      box.oncancel = e => { e.preventDefault(); cancel() };
      box.querySelector('[data-way=cancel]').onclick = cancel;
      if (passkey) box.querySelector('[data-way=passkey]').onclick = () => attempt(async () => ({credential:await use('account/confirm/options')}));
      const form = box.querySelector('form');
      if (form) form.onsubmit = e => { e.preventDefault(); attempt(async () => ({password:form.elements.password.value})) };
      const link = box.querySelector('a');
      // The phone app gets the person back after the provider (app.js).
      if (link) link.onclick = () => { if (location.pathname.endsWith('/app')) try { sessionStorage.setItem('stratum.return', 'app' + location.hash) } catch { /* Opens the console instead. */ } };
    });
  }
  return {supported, name, login, add, confirm};
})();
