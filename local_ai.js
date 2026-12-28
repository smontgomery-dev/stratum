// The admin form is ephemeral. Only the server holds saved credentials.
async function localAISettings(root) {
  if (preview() || !platformAdmin) {
    root.innerHTML = empty('lock', 'Stratum Intelligence', 'Sign in to Stratum Core as a platform administrator.');
    return;
  }
  const endpoint = 'settings/local-ai';
  root.innerHTML = `<p role="status">Loading AI settings…</p>`;
  try {
    const info = await api(endpoint);
    if (root.isConnected && info) render(info);
  } catch (err) {
    if (!root.isConnected) return;
    root.innerHTML = `<p role="alert">${escapeText(err.message)}</p><button type="button">Retry</button>`;
    root.querySelector('button').onclick = () => localAISettings(root);
  }

  function render({connection:c, active_sites:active, legacy_sites:legacy}, note = '') {
    const examples = {ollama:'http://192.168.1.20:11434', openai:'https://ai.lan/v1', openwebui:'https://ai.lan'};
    const providers = {ollama:'Ollama', openai:'OpenAI-compatible', openwebui:'Open WebUI'};
    const status = !c ? 'Not configured' : c.enabled ? 'Enabled' : 'Paused';
    const esc = escapeText;
    root.innerHTML = `
      <form id="local-ai-form" class="panel" method="post" autocomplete="off" novalidate>
        <div class="panel-title">${icon('spark')}<h2>AI server for Stratum Intelligence</h2>
          <span class="badge ${!c ? 'offline' : c.enabled ? 'online' : 'stale'}">${status}</span></div>
        <fieldset>
          <div class="lai-fields">
            <label>Provider<select name="api">${Object.entries(providers).map(([id,name])=>
              `<option value="${id}" ${id===c?.api?'selected':''}>${name}</option>`).join('')}</select></label>
            <label>Server URL<input name="url" type="url" maxlength="300" value="${esc(c?.url || '')}" required spellcheck="false"></label>
          </div>
          <p class="lai-hint">Use a private address reachable from Stratum. Select a local model and disable upstream cloud providers on your server.</p>
          <p id="local-ai-http" class="lai-warning" hidden>HTTP sends prompts and any API key in clear text on the LAN. Use HTTPS where possible.</p>
          <p id="local-ai-change" class="lai-warning" hidden>A different server or provider clears saved credentials and turns off AI, schedules and configuration sharing at every site.</p>
          <div class="lai-model">
            <label>Model<input name="model" list="local-ai-models" required maxlength="200" spellcheck="false"
              placeholder="Enter a model or discover one" value="${esc(c?.model || '')}"></label>
            <datalist id="local-ai-models"></datalist>
            <button type="button" id="local-ai-discover">${icon('search')}Discover models</button>
          </div>
          <div id="local-ai-suggestions" hidden></div>
          <details id="local-ai-advanced">
            <summary>API key, certificate and timeout</summary>
            <div class="lai-advanced">
              <label>API key<input type="password" name="api_key" autocomplete="new-password" maxlength="500"></label>
              <label class="lai-check" hidden><input type="checkbox" name="clear_key">Remove saved API key</label>
              <label>Private CA certificate (PEM)<textarea name="ca" rows="3" spellcheck="false" maxlength="20000"></textarea></label>
              <label class="lai-check" hidden><input type="checkbox" name="clear_ca">Remove saved certificate</label>
              <label>Timeout in seconds<input type="number" name="timeout" required value="${c?.timeout || 120}" min="10" max="600"></label>
            </div>
          </details>
          <div class="actions">
            <button type="submit" class="primary" id="local-ai-save">${c && !c.enabled ? 'Save & resume' : 'Save connection'}</button>
            <button type="button" id="local-ai-test">${icon('flask')}Test model</button>
          </div>
        </fieldset>
        <div id="local-ai-status" role="status" aria-live="polite"></div>
      </form>
      <section class="panel lai-sites">
        <div class="panel-title">${icon('building')}<h2>Site access</h2></div>
        <div class="lai-access">
          ${c ? `<p><b>${esc(providers[c.api])} · ${esc(c.model)}</b><br>${esc(c.url)}</p>
            <p>${formatCount(active)} ${active===1?'site':'sites'} enabled across all organizations${c.enabled?'':'. Requests are paused'}.</p>`
            : '<p>One server handles AI requests across all organizations. Each site starts with AI off.</p>'}
          ${!c && legacy ? `<p class="lai-warning">Saving a shared server suspends existing AI reviews at ${formatCount(legacy)} ${legacy===1?'site':'sites'}. Each site must opt in again.</p>` : ''}
          <p>Choose a site in <b>Site settings</b> or <b>Recommendations → AI review</b> to enable reviews and select what to share.</p>
          ${c ? `<button type="button" id="local-ai-sites">Manage site reviews ${icon('arrow')}</button>
            <small>Saved by ${esc(c.actor)} · ${date(c.updated)}</small>` : ''}
        </div>
        ${c ? `<div class="actions">
          <button type="button" id="local-ai-pause">${c.enabled ? 'Pause' : 'Resume'} for all sites</button>
          <button type="button" id="local-ai-remove">Disconnect</button></div>` : ''}
      </section>`;

    const form = $('local-ai-form'), f = form.elements, fieldset = form.querySelector('fieldset');
    const feedback = $('local-ai-status'), models = $('local-ai-models'), suggestions = $('local-ai-suggestions');
    const access = root.querySelector('.lai-sites');
    const current = () => form.isConnected && !root.parentElement.hidden;
    const changed = () => c && (f.api.value !== c.api || f.url.value.trim().replace(/\/+$/,'') !== c.url);
    const message = (text, tone = '') => {
      feedback.textContent = text;
      feedback.dataset.tone = tone;
    };
    const credentials = [['api_key','clear_key','has_key'], ['ca','clear_ca','has_ca']];
    function hints() {
      f.url.placeholder = examples[f.api.value];
      $('local-ai-http').hidden = !/^http:\/\//i.test(f.url.value.trim());
      $('local-ai-change').hidden = !changed();
      for (const [key, clear, has] of credentials) {
        const retained = c?.[has] && !changed();
        f[clear].parentElement.hidden = !retained;
        f[key].placeholder = retained ? 'Saved. Leave empty to keep it.' : 'Optional';
        f[key].disabled = f[clear].checked;
      }
    }
    hints();
    const hint = 'Testing sends a sample prompt without site data.';
    message(note || hint, note ? 'good' : '');
    form.oninput = e => {
      const target = e.target;
      if (target===f.url || target===f.api) {
        // A credential entered for one destination must never follow a server change.
        for (const [key, clear] of credentials) {
          f[key].value = '';
          f[clear].checked = false;
        }
      }
      if (target !== f.model && target !== f.timeout) {
        models.replaceChildren();
        suggestions.hidden = true;
        suggestions.replaceChildren();
      }
      hints();
      message(hint);
    };

    function showModels(ids, elapsed) {
      models.replaceChildren(...ids.map(id => new Option(id,id)));
      suggestions.hidden = !ids.length;
      suggestions.replaceChildren();
      for (const id of ids.slice(0,4)) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.textContent = id;
        chip.onclick = () => { f.model.value = id; message(hint); f.model.focus(); };
        suggestions.append(chip);
      }
      if (ids.length === 1 && !f.model.value.trim()) f.model.value = ids[0];
      message(ids.length ? `Found ${ids.length} ${ids.length===1?'model':'models'} in ${elapsed} ms.${ids.length>4?' Type to filter all models.':''}`
        : 'The server returned no models. Enter a model name to test it.');
    }

    async function request(action) {
      if (fieldset.disabled || !current()) return;
      const data = {revision:c?.revision ?? null};
      if (action==='pause') {
        data.paused = c.enabled;
        if (!confirm(`${c.enabled?'Pause':'Resume'} AI across all sites using the saved connection? Unsaved edits will be discarded.`)) return;
      } else if (action==='remove') {
        if (!confirm('Disconnect the AI server for all organizations? This removes the saved connection and turns off site AI.')) return;
      } else {
        if (!f.url.reportValidity() || (action!=='discover' && !f.model.reportValidity())) return;
        if (!f.timeout.checkValidity()) {
          $('local-ai-advanced').open = true;
          f.timeout.reportValidity();
          return;
        }
        Object.assign(data, {url:f.url.value.trim(), api:f.api.value,
          model:action==='discover' ? '' : f.model.value.trim(), timeout:Number(f.timeout.value)});
        for (const [key,clear] of credentials) {
          if (f[clear].checked) data[key] = '';
          else if (f[key].value.trim()) data[key] = f[key].value.trim();
        }
        if (action==='save' && (changed() || (!c && legacy)) &&
            !confirm('Switch to this server across all organizations? Site AI, schedules and configuration sharing will turn off until each site opts in again.')) return;
      }
      const busy = state => {
        fieldset.disabled = state;
        form.setAttribute('aria-busy', String(state));
        access.querySelectorAll('button').forEach(b=>b.disabled=state);
      };
      busy(true);
      message(action==='test' ? 'Waiting for the model…' : action==='discover' ? 'Looking up models…' : 'Saving…');
      try {
        const result = await api(`${endpoint}/${action}`, data, AbortSignal.timeout(action==='test'?75000:30000));
        if (!current() || !result) return;
        if (action==='discover') showModels(result.models.filter(id => !/[-:]cloud$/i.test(id)), result.elapsed_ms);
        else if (action==='test') message(`Model replied in ${result.elapsed_ms} ms. No site data was sent.`, 'good');
        else render(result, action==='remove' ? 'Connection removed.' : action==='pause' ?
          (data.paused ? 'AI requests paused.' : 'AI requests resumed.') : 'Connection saved.');
      } catch (err) {
        if (!current()) return;
        message(err.message, 'error');
        if (err.status===409) {
          const reload = document.createElement('button');
          reload.type = 'button';
          reload.textContent = 'Reload saved settings';
          reload.onclick = () => localAISettings(root);
          feedback.append(reload);
        }
      } finally {
        busy(false);
      }
    }
    form.onsubmit = e => { e.preventDefault(); request('save'); };
    for (const action of ['discover','test','pause','remove']) {
      const button = $('local-ai-'+action);
      if (button) button.onclick = () => request(action);
    }
    if (c) $('local-ai-sites').onclick = () => recommendationsView.openAI();
  }
}
