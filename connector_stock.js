'use strict';

// Relays › Stock: boxes in stock (connector_stock.py). A box is set up in the office
// and its claim code entered once. After that its serial number is enough to give it to a
// site, and it joins by itself when it is plugged in there. Swap, in a site's connector
// dialog, takes the replacement from the same stock.
const connectorStock = (() => {
  const esc = escapeText;
  let held = null, drawn = '';
  const label = box => box.serial + (box.note ? ' · ' + box.note : '') + (box.organization ? ' · ' + box.organization : '');
  const load = async () => held = await api('connectors/stock');

  function draw() {
    const {stock, assigned, blocked} = held;
    const act = (name, box, text, hint) => `<button data-stock="${name}" data-serial="${esc(box.serial)}" aria-label="${text} ${esc(box.serial)}"${hint ? ` title="${hint}"` : ''}>${text}</button>`;
    const number = box => `<b class="mono">${esc(box.serial)}</b>${box.note ? `<br><small class="muted">${esc(box.note)}</small>` : ''}`;
    const rows = [
      ...stock.map(b => [number(b), `<span class="badge pending">In stock</span>${b.organization ? `<br><small class="muted">${esc(b.organization)}</small>` : ''}`,
        'Since ' + esc(date(b.added)), `<span class="row-actions">${act('assign', b, 'Assign to a site')}${act('remove', b, 'Remove', 'Take it off this list')}</span>`]),
      ...assigned.map(b => [number(b), `<span class="badge ${b.expired ? 'stale' : 'partial'}">${b.expired ? 'Expired' : 'On its way'}</span><br><small class="muted">${esc(b.site)} · ${esc(b.name)}</small>`,
        (b.expired ? 'Did not connect by ' : 'Joins when plugged in, until ') + esc(date(b.expires)),
        `<span class="row-actions">${act('site', b, 'Open site')}</span>`])];
    const list = rows.length ? table(['Serial number', 'State', 'When', ''], rows)
      : empty('desktop', 'No relays in stock', 'Set up a mini PC in your office and enter its claim code here once. Later you only pick its serial number and a site.');
    const past = blocked.length ? `<details class="stock-blocked"><summary>Blocked serial numbers · ${blocked.length}</summary>${table(['Serial number', 'Was', 'Replaced by', 'Last tried to connect'],
      blocked.map(b => [`<b class="mono">${esc(b.serial)}</b>`, esc([b.site, b.name].filter(Boolean).join(' · ') || '—'),
        `<span class="mono">${esc(b.replaced_by || '—')}</span><br><small class="muted">${esc(date(b.blocked))}</small>`,
        b.tried ? `<span class="badge error">Refused</span> ${esc(date(b.tried))}` : 'Never']))}</details>` : '';
    return `<section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Relays in stock</h2><span>${formatCount(stock.length)}</span></div>
      <button data-stock="add">${icon('plus')}Take in a relay</button></div>${list}${past}</section>`;
  }

  // Called each time the page is drawn or refreshed. The page may have been left meanwhile.
  async function show() {
    if (preview()) return;
    const place = () => $('connector-stock');
    if (!place()) return;
    if (held && !place().children.length) place().innerHTML = drawn = draw();
    try { await load(); } catch { return; }
    const html = draw();
    if (!place() || html === drawn && place().children.length) return;
    // An open list of blocked numbers stays open.
    const open = place().querySelector('details')?.open;
    place().innerHTML = drawn = html;
    if (open && place().querySelector('details')) place().querySelector('details').open = true;
  }

  function add() {
    editor('Take in a relay', 'Do this once, in your office, while the relay shows its claim code.',
      field('Claim code on its screen', 'claim', '', 'required maxlength="40" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH-2345-MNOP" autofocus') +
      field('Note', 'note', '', 'maxlength="200" autocomplete="off" placeholder="For example: shelf 2"') +
      moreOptions(field('Serial number on its label', 'serial', '', 'maxlength="20" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ST-7K3F-9Q2M"') +
        '<small>Only for a relay that was installed again and should keep its number. Otherwise leave this empty: Stratum gives it one.</small>'),
      async data => {
        const {serial} = await api('connectors/stock', data);
        await show();
        taken = serial;
      }, 'Take in', () => {
        editor('Relay taken in', 'Write this serial number on the relay, or print it on its label.',
          `<p class="stock-number mono">${esc(taken)}</p><small>You can switch the relay off now. Assign it to a site when you ship it: it joins by itself when it is plugged in there. The number is not a secret. Stratum knows the relay by its own key, not by this number.</small>`,
          async () => {}, 'Done');
        $('manage').classList.add('one-button');
      });
  }
  let taken = '';

  const nameFor = site => {
    const used = new Set((held?.assigned || []).filter(b => b.site === site).map(b => b.name));
    for (let i = 1; ; i++) { const name = 'relay-' + String(i).padStart(2, '0'); if (!used.has(name)) return name; }
  };
  function assign(serial) {
    const sites = locations.filter(s => s.networks);
    if (!sites.length) return editor('Assign ' + serial, 'No site has management networks yet. Add them to the site first.', '', async () => {}, 'Close');
    const now = sites.some(s => s.name === $('site').value) ? $('site').value : sites[0].name;
    editor('Assign ' + serial, 'The relay joins this site by itself when it has power and network. Nobody types a code there.',
      dropdown('Site', 'site', sites.map(s => [s.name, s.name]), now) +
      field('Name of the relay', 'name', nameFor(now), 'required maxlength="64" pattern="[a-zA-Z0-9_.\\-]+" title="Use letters, numbers, dots, underscores or hyphens" autocomplete="off"') +
      '<small>A site without a Stratum Relay is read through this relay from now on, so polling there pauses until it connects. It has 90 days to do that.</small>',
      async data => { await api('connectors', {...data, serial}); await show(); }, 'Assign');
  }

  function clicked(e) {
    const button = e.target.closest('[data-stock]');
    if (!button) return false;
    const {stock: what, serial} = button.dataset;
    if (what === 'add') add();
    if (what === 'assign') assign(serial);
    if (what === 'site') {
      const site = locations.find(s => s.name === held.assigned.find(b => b.serial === serial)?.site);
      if (site) manageConnectors(site);
    }
    if (what === 'remove') editor('Remove ' + serial, 'Stratum forgets this relay. To use it later, enter its claim code again.', '',
      async () => { await api('connectors/stock/remove', {serial}); await show(); }, 'Remove');
    return true;
  }
  document.addEventListener('click', e => { if (e.target.closest('#connector-stock')) clicked(e); });

  // The boxes to choose from in a site's connector dialog.
  async function options() {
    if (preview()) return [];
    try { return (await load()).stock.map(b => [b.serial, label(b)]); } catch { return []; }
  }

  // Swap one connector. made: what to do with the server's answer.
  async function swap(entry, made) {
    const boxes = await options(), up = entry.state === 'connected';
    let answer;
    editor('Swap ' + entry.name, `The replacement takes over the site, the name, the ports and the other settings of ${entry.name}${entry.serial ? ' (' + entry.serial + ')' : ''}. The old one is blocked: it cannot connect again.`,
      dropdown('Replacement', 'with', [...boxes, ['claim', 'A relay that shows a claim code'], ['code', 'Another computer, with a setup code']], boxes[0]?.[0] || 'claim') +
      `<div data-claim>${field('Claim code on its screen', 'claim', '', 'maxlength="40" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH-2345-MNOP"')}</div>` +
      dropdown('Block the old one', 'old', [['later', 'When the replacement connects'], ['now', 'Now, for example because it was stolen']], up ? 'later' : 'now') +
      (entry.address ? `<small>Devices at the site send their logs to ${esc(entry.address)}. Give the replacement the same address in the site’s DHCP server, or change it on the devices.</small>` : ''),
      async ({with: chosen, claim, old}) => {
        if (chosen === 'claim' && !claim.trim()) throw Error('Enter the claim code on the screen of the replacement.');
        answer = await api('connectors/' + encodeURIComponent(entry.id) + '/swap',
          {old, ...(chosen === 'claim' ? {claim} : chosen === 'code' ? {} : {serial: chosen})});
      }, 'Swap', () => made(answer));
    const pick = $('editor-fields').querySelector('[name=with]'), box = $('editor-fields').querySelector('[data-claim]');
    const fit = () => { box.hidden = pick.value !== 'claim'; };
    pick.onchange = fit;
    fit();
  }
  async function page(root, current) {
    $('create').hidden = true;
    if (!root.querySelector('#connector-stock')) {
      root.key = null;
      root.onclick = root.onchange = root.oninput = null;
      root.innerHTML = '<div class="connectors-page"><div id="connector-stock"></div></div>';
    }
    if (!held) { await load(); if (!current()) return; }
    await show();
  }
  return {show, page, options, swap};
})();
operationsPages['connector-stock'] = connectorStock.page;
