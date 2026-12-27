'use strict';

// Your account: the page behind your picture at the top of the sidebar, with your
// profile, picture, theme, access, two-step sign-in, password and sessions. The
// sign-in page uses the same two-step forms, in a dialog, when they are required.
const pictureSize = 256;
function pictureSection(info) {
  return `<section class="account-section" id="picture-section"><h3>${icon('user')}Profile picture</h3>
    <div class="picture-row">${avatarHtml(info.name,info.picture)}
      <div><p>Shown next to your name here and to administrators of your organizations.</p>
      <div class="actions"><button type="button" class="primary" id="picture-choose">${info.picture ? 'Change picture' : 'Upload picture'}</button>${
        info.picture ? '<button type="button" id="picture-remove">Remove</button>' : ''}</div></div></div>
    <input type="file" id="picture-file" accept="image/png,image/jpeg,image/webp,image/gif" aria-label="Profile picture file" hidden></section>`;
}
function bindPicture(info) {
  paintAvatars($('picture-section'));
  $('picture-choose').onclick = () => $('picture-file').click();
  $('picture-file').onchange = async e => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    message('account-error');
    try {
      if (file.size > 25e6) throw Error('Choose a picture smaller than 25 MB.');
      const bitmap = await createImageBitmap(file).catch(()=>{ throw Error('This file could not be opened as a picture. Use a PNG or JPEG.') });
      cropPicture(info,bitmap);
    } catch (err) { message('account-error',err.message) }
  };
  if ($('picture-remove')) $('picture-remove').onclick = async e => {
    e.target.disabled = true;
    message('account-error');
    try { await api('account/picture/remove',{}); showPicture(info,'') }
    catch (err) { message('account-error',err.message); e.target.disabled = false }
  };
}
// Swaps only the picture section, so a password being typed below stays.
function showPicture(info, picture) {
  info.picture = currentUser.picture = picture;
  $('picture-section').outerHTML = pictureSection(info);
  bindPicture(info);
  paintAvatar($('avatar'),info.name,picture);
  $('picture-choose').focus();
  for (const m of members) if (m.username===info.name) m.picture = picture;
  if (page==='members') drawPeople();
}
// Drag, use the arrow keys or zoom to place the picture in the circle.
function cropPicture(info, bitmap) {
  $('picture-section').innerHTML = `<h3>${icon('user')}Profile picture</h3>
    <div class="picture-row crop"><canvas id="picture-crop" width="${pictureSize}" height="${pictureSize}" tabindex="0" role="img" aria-label="Picture position. Drag or use the arrow keys to move it."></canvas>
      <div><p>Drag the picture to place it.</p>
      <label>Zoom <input type="range" id="picture-zoom" min="1" max="4" step="0.01" value="1"></label>
      <div class="actions"><button type="button" class="primary" id="picture-save">Save picture</button><button type="button" id="picture-cancel">Cancel</button></div></div></div>`;
  const canvas = $('picture-crop'), pen = canvas.getContext('2d',{willReadFrequently:true});
  const fit = pictureSize/Math.min(bitmap.width,bitmap.height);
  let scale = fit, x = (pictureSize-bitmap.width*scale)/2, y = (pictureSize-bitmap.height*scale)/2;
  const draw = () => {
    x = Math.min(0,Math.max(pictureSize-bitmap.width*scale,x));
    y = Math.min(0,Math.max(pictureSize-bitmap.height*scale,y));
    pen.clearRect(0,0,pictureSize,pictureSize);
    pen.imageSmoothingQuality = 'high';
    pen.drawImage(bitmap,x,y,bitmap.width*scale,bitmap.height*scale);
  };
  $('picture-zoom').oninput = e => {
    const next = fit*e.target.value, middle = pictureSize/2;
    x = middle-(middle-x)*next/scale; y = middle-(middle-y)*next/scale; scale = next;
    draw();
  };
  canvas.onpointerdown = e => { canvas.setPointerCapture(e.pointerId); e.preventDefault(); canvas.focus() };
  canvas.onpointermove = e => {
    if (!canvas.hasPointerCapture(e.pointerId)) return;
    const ratio = pictureSize/canvas.clientWidth;
    x += e.movementX*ratio; y += e.movementY*ratio; draw();
  };
  canvas.onkeydown = e => {
    const step = {ArrowLeft:[-8,0],ArrowRight:[8,0],ArrowUp:[0,-8],ArrowDown:[0,8]}[e.key];
    if (!step) return;
    e.preventDefault(); x += step[0]; y += step[1]; draw();
  };
  $('picture-cancel').onclick = () => { bitmap.close(); message('account-error'); showPicture(info,info.picture) };
  $('picture-save').onclick = async e => {
    e.target.disabled = true;
    message('account-error');
    try {
      // PNG keeps a transparent logo transparent; photos are far smaller as JPEG.
      const clear = pen.getImageData(0,0,pictureSize,pictureSize).data.some((v,i)=>i%4===3 && v<255);
      let image = canvas.toDataURL(clear ? 'image/png' : 'image/jpeg',.9);
      if (image.length > 260000) {
        pen.globalCompositeOperation = 'destination-over';
        pen.fillStyle = '#fff'; pen.fillRect(0,0,pictureSize,pictureSize);
        pen.globalCompositeOperation = 'source-over';
        image = canvas.toDataURL('image/jpeg',.9);
      }
      const saved = await api('account/picture',{image:image.split(',')[1]});
      pictures.set(info.name+' '+saved.picture,image);
      bitmap.close();
      showPicture(info,saved.picture);
    } catch (err) { message('account-error',err.message); e.target.disabled = false }
  };
  draw();
  canvas.focus();
}

// Two-step sign-in (TOTP), password and sessions. The forms live in account-body,
// which sits on the page, or in the dialog when signing in needs two-step sign-in
// first: the password was just checked then, and only enrolment is possible.
const accountBody = $('account-body'), accountError = $('account-error');
let accountSetup = false;
async function openAccount() {
  accountSetup = true;
  $('account').append(accountBody,accountError);
  accountBody.className = '';
  accountBody.replaceChildren();
  message('account-error');
  try { renderAccount(await api('account')) }
  catch (err) { message('account-error',err.message) }
  if (!$('account').open) $('account').showModal();
}
$('account-close').onclick = () => { $('account').close(); location.reload() };
$('account').oncancel = e => e.preventDefault();
$('account-open').onclick = $('account-settings').onclick = () => navigate('account');

async function accountPage(root, current) {
  if (preview()) {
    root.innerHTML = '<article><h2>No account in the demo</h2><p>Sign in to a Stratum server to set your picture, name and password.</p></article>';
    return;
  }
  // The console refreshes every few seconds. Keep what is being typed or cropped.
  if (root.contains(accountBody)) return;
  accountSetup = false;
  const info = await api('account');
  if (!current() || root.contains(accountBody)) return;
  root.replaceChildren(accountError,accountBody);
  accountBody.className = 'account-page';
  message('account-error');
  renderAccount(info);
}
operationsPages.account = accountPage;
// Leaving the page forgets what was typed there, passwords included.
function closeAccountPage() {
  if (!$('operations-view').contains(accountBody)) return;
  accountBody.replaceChildren();
  $('account').append(accountBody,accountError);
  $('operations-view').replaceChildren();
}

function profileSection(info) {
  const roles = {full:'Full',read:'Read-only',none:'Chosen sites'};
  const places = platformAdmin ? '<dt>Access</dt><dd>Every organization (platform administrator)</dd>'
    : `<dt>Access</dt><dd>${currentUser.organizations.map(o=>`${escapeText(o.name)} · ${roles[o.access] || 'Read-only'}`).join('<br>') || '—'}</dd>`;
  const name = accountForm('profile-name',field('Display name','display_name',info.display_name,'maxlength="120" autocomplete="name"'),'Save name',async data=>{
    const saved = await api('account/profile',data);
    info.display_name = currentUser.display_name = saved.display_name;
    showIdentity();
    accountNote('Name saved.');
  });
  return {html:`<section class="account-section"><h3>${icon('edit')}Profile</h3>
    <dl class="access-facts"><dt>Username</dt><dd>${escapeText(info.name)}</dd>
      <dt>Email</dt><dd>${info.email ? escapeText(info.email) : 'Not set. An administrator can add it.'}</dd>${places}</dl>${name.html}</section>`, form:name};
}
function accountNote(text) {
  accountBody.querySelector('.account-note')?.remove();
  accountBody.insertAdjacentHTML('afterbegin',`<p class="account-note" role="status">${icon('check')}${escapeText(text)}</p>`);
  accountBody.firstElementChild.scrollIntoView({block:'nearest'});
}
function accountForm(id, fields, button, handler) {
  return {html:`<form id="${id}" class="account-form">${fields}<div class="actions"><button class="primary">${button}</button></div></form>`, id, handler};
}
function bindAccount(forms) {
  forms.forEach(f => {
    $(f.id).onsubmit = async e => {
      e.preventDefault();
      message('account-error');
      const submit = $(f.id).querySelector('button.primary');
      submit.disabled = true;
      try { await f.handler(form(f.id)) }
      catch (err) { message('account-error', err.message) }
      finally { submit.disabled = false }
    };
  });
}
function renderAccount(info) {
  const forms = [];
  const password = () => field('Current password','password','','type="password" autocomplete="current-password" required maxlength="512"');
  let security = '';
  if (info.sso) {
    // Passwords, two-step sign-in and access come from the identity provider.
    security = `<section class="account-section"><h3>${icon('shield')}Single sign-on</h3>
      <p>You signed in with ${escapeText(info.sso_label || 'single sign-on')}. Your password, two-step sign-in and access are managed there. Access is refreshed at every sign-in from your groups.</p></section>`;
  } else {
    security = `<section class="account-section"><h3>${icon('shield')}Two-step sign-in</h3>`;
    if (info.mfa) {
      security += `<p><span class="badge online">On</span> A code from your authenticator app is needed at every sign-in.
        ${info.recovery_left} of 10 recovery codes left.</p>`;
      if (!info.mfa_required) {
        const off = accountForm('mfa-off', password() + field('Code from the app, or a recovery code','code','','required maxlength="32" autocomplete="one-time-code"'),
          'Turn off', async data => { await api('account/mfa/disable', data); renderAccount(await api('account')) });
        security += off.html; forms.push(off);
      } else {
        security += '<small>This server requires two-step sign-in for your account.</small>';
      }
    } else {
      security += `<p>${info.setup ? '<b>This server requires two-step sign-in.</b> ' : ''}Use an authenticator app such as
        Microsoft Authenticator, Google Authenticator, 1Password or Bitwarden.</p>`;
      const start = accountForm('mfa-start', info.setup ? '' : password(), 'Set up', async data => {
        showEnrolment(await api('account/mfa/start', data));
      });
      security += start.html; forms.push(start);
    }
    security += '</section>';
  }
  // Signing in for the first time where two-step sign-in is required: nothing else yet.
  if (info.setup) {
    accountBody.innerHTML = security;
    return bindAccount(forms);
  }
  if (!info.sso) {
    const change = accountForm('password-change',
      field('Current password','current','','type="password" autocomplete="current-password" required maxlength="512"') +
      field('New password','new','','type="password" autocomplete="new-password" required minlength="14" maxlength="512"') +
      field('Repeat the new password','again','','type="password" autocomplete="new-password" required minlength="14" maxlength="512"'),
      'Change password', async data => {
        if (data.new !== data.again) throw Error('The new passwords do not match.');
        await api('account/password', {current:data.current, new:data.new});
        $(change.id).reset();
        accountNote('Password changed. Other sessions were signed out, and phones get no more alerts until you turn them on again in the phone app.');
        phoneSection($('phone-section'));
      });
    security += `<section class="account-section"><h3>${icon('lock')}Password</h3>${change.html}</section>`;
    forms.push(change);
  }
  const others = Math.max(0,info.sessions-1);
  const canAdd = signin.supported && info.passkeys_offered;
  const passkeys = canAdd || info.passkeys.length ? `<section class="account-section" id="passkeys"><h3>${icon('lock')}Passkeys</h3>
    <p>Sign in with ${escapeText(signin.name)} instead of a password and code. A passkey works only at the address where you add it.</p>
    ${info.passkeys.map(k=>`<div class="device-row"><div><b>${escapeText(k.label)}</b><small>${escapeText(k.rp)} · added ${date(k.created)}${k.used ? ' · last used '+date(k.used) : ''}</small></div><button type="button" data-passkey="${escapeText(k.id)}">Remove</button></div>`).join('')}
    ${canAdd ? `<div class="actions"><button type="button" class="primary" id="passkey-add">Add a passkey</button></div>` : ''}</section>` : '';
  const sessions = accountForm('sessions-end', '', 'Log out other sessions', async () => {
    const done = await api('account/sessions/revoke', {});
    accountNote(`Logged out ${done.ended} other session${done.ended === 1 ? '' : 's'}.${done.phones ? ' Phones get no more alerts until you turn them on again in the phone app.' : ''}`);
    phoneSection($('phone-section'));
    $('session-count').textContent = 'Only this browser is signed in.';
    for (const b of accountBody.querySelectorAll('[data-session]')) b.closest('.device-row').remove();
  });
  forms.push(sessions);
  const profile = profileSection(info);
  forms.push(profile.form);
  accountBody.innerHTML = `<div>${pictureSection(info)}${profile.html}
      <section class="account-section"><h3>${icon('palette')}Appearance</h3><p>Choose a color theme for this browser.</p>
        <div class="actions"><button type="button" id="account-theme" aria-haspopup="dialog">Change theme</button></div></section>
      <section class="account-section" id="phone-section" hidden></section></div>
    <div>${passkeys}${security}<section class="account-section"><h3>${icon('logout')}Sessions</h3>
      <p><span id="session-count">${others ? `You are also signed in on ${others} other browser${others===1 ? '' : 's'} or device${others===1 ? '' : 's'}.` : 'Only this browser is signed in.'}</span>
        Sessions end after ${info.idle_minutes} minutes without activity, and after 8 hours.${info.keep_days ? ` A device you chose to stay signed in on lasts ${info.keep_days === 1 ? 'a day' : info.keep_days+' days'}, and asks for a passkey or password before a change after a break.` : ''}</p>
      ${info.devices.map(d=>`<div class="device-row"><div><b>${escapeText(d.label)}</b><small>${d.current ? 'This browser' : 'Last used '+date(d.seen)}${d.kept ? ' · stays signed in until '+date(d.ends) : ''}</small></div>${d.current ? '' : `<button type="button" data-session="${escapeText(d.id)}">Sign out</button>`}</div>`).join('')}${sessions.html}</section></div>`;
  phoneSection($('phone-section'));
  $('account-theme').onclick = () => document.querySelector('header .appearance-button').click();
  bindAccount(forms);
  bindPicture(info);
  const act = (b, work, note) => { b.onclick = async () => {
    b.disabled = true;
    message('account-error');
    try { const done = await work(); renderAccount(await api('account')); accountNote(typeof note==='function' ? note(done) : note) }
    catch (err) { message('account-error',err.message); b.disabled = false }
  } };
  if ($('passkey-add')) act($('passkey-add'),()=>signin.add(),'Passkey added. Use it the next time you sign in.');
  for (const b of accountBody.querySelectorAll('[data-passkey]')) act(b,()=>api('account/passkeys/remove',{id:b.dataset.passkey}),'Passkey removed. You can also delete it on the device that holds it.');
  for (const b of accountBody.querySelectorAll('[data-session]')) act(b,()=>api('account/sessions/end',{id:b.dataset.session}),
    done=>'That device is signed out.'+(done.phones ? ' It gets no more alerts.' : ''));
}
// The phone app (mobile.js): where to open it, and the phones that get this person's alerts.
async function phoneSection(root) {
  try {
    const [link,{phones}] = await Promise.all([api('mobile/link'),api('mobile/phones')]);
    root.innerHTML = `<h3>${icon('bell')}Phone app</h3>
      <p>Alerts on your phone, and quick actions such as acknowledging an alert or bouncing a port.</p>
      ${link.url ? `${link.qr ? `<div class="totp-qr">${link.qr}</div>` : ''}<p>Scan this with your phone, or open <a href="./app" style="display:inline">${escapeText(link.url)}</a> on it. Then choose Settings and turn on alerts.</p>`
        : `<p>Open <a href="./app" style="display:inline">Stratum at /app</a> on your phone. Alerts need an https:// address, which an operator sets with STRATUM_PUBLIC_URL.</p>`}
      ${phones.map(p=>`<div class="op-row"><div><b>${escapeText(p.label)}</b> <small>${escapeText(p.organization || 'Every organization')} · ${p.problem ? escapeText(p.problem) : p.delivered ? 'last alert '+date(p.delivered) : 'since '+date(p.created)}</small></div>
        <button type="button" data-phone="${escapeText(p.id)}">Remove</button></div>`).join('')}`;
    root.hidden = false;
    for (const b of root.querySelectorAll('[data-phone]')) b.onclick = async () => {
      b.disabled = true;
      try { await api('mobile/phones/remove',{id:b.dataset.phone}); phoneSection(root) }
      catch (err) { message('account-error',err.message); b.disabled = false }
    };
  } catch { root.hidden = true }
}
function showEnrolment(setup) {
  const groups = setup.secret.match(/.{1,4}/g).join(' ');
  const confirm = accountForm('mfa-confirm', field('Code shown in the app','code','','required inputmode="numeric" autocomplete="one-time-code" maxlength="8"'),
    'Turn on', async data => {
      const done = await api('account/mfa/confirm', data);
      showRecovery(done.recovery);
    });
  // The QR code is SVG generated by the server from the secret above.
  accountBody.innerHTML = `<section class="account-section"><h3>${icon('shield')}Scan with your authenticator app</h3>
    ${setup.qr ? `<div class="totp-qr">${setup.qr}</div>` : ''}
    <p>Or enter this key: <code class="mono totp-key">${escapeText(groups)}</code></p>
    <p><a href="${escapeText(setup.uri)}">Open in an authenticator app on this device</a></p>${confirm.html}${accountSetup ? '' : '<button type="button" class="link" id="mfa-cancel">Cancel</button>'}</section>`;
  if ($('mfa-cancel')) $('mfa-cancel').onclick = async () => renderAccount(await api('account'));
  bindAccount([confirm]);
  $(confirm.id).querySelector('input').focus();
}
function showRecovery(codes) {
  accountBody.innerHTML = `<section class="account-section"><h3>${icon('check')}Two-step sign-in is on</h3>
    <p>Save these recovery codes somewhere safe. Each one signs you in once if you lose your phone. They are not shown again.</p>
    <pre class="mono recovery-codes">${codes.map(escapeText).join('\n')}</pre>
    <div class="actions"><button id="recovery-copy">${icon('copy')}Copy</button><button class="primary" id="recovery-done">I saved them</button></div></section>`;
  $('recovery-copy').onclick = () => navigator.clipboard?.writeText(codes.join('\n'));
  $('recovery-done').onclick = async () => {
    if (accountSetup) { location.reload(); return; }
    renderAccount(await api('account'));
  };
}
