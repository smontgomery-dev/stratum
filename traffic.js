'use strict';

// Connector traffic: which site, and which of its connectors, sends the hub the most.
// The hub counts every exchange per connector in 10-minute buckets (hub_traffic.py):
// roughly how many bytes, and how many syslog lines, SNMP traps, firewall log lines
// and device results it carried. Nothing here contacts a site.
const trafficView = (() => {
  const esc = escapeText;
  const state = {hours:'24', sort:'bytes'};
  const number = n => Number(n || 0).toLocaleString();
  const bytes = n => {
    n = Number(n || 0);
    if (!n) return '—';
    const units = ['B','KB','MB','GB','TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + units[i];
  };
  const options = (list, value) => list.map(([k,v]) => `<option value="${esc(k)}" ${String(value)===String(k)?'selected':''}>${esc(v)}</option>`).join('');
  const table = (head, rows, empty) => rows.length
    ? `<div class="table-scroll"><table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
    : `<p>${esc(empty)}</p>`;
  // Eight distinct colours for the busiest sites; the rest share grey.
  const palette = ['#2f6fde','#e5484d','#22a06b','#f59e0b','#8b5cf6','#0ea5e9','#ec4899','#84cc16'];
  const sorts = {bytes:'Data sent', lines:'Log lines and traps', exchanges:'Check-ins', results:'Device results'};

  // What makes a site loud, in words, from its share of each kind of line.
  function cause(row) {
    const parts = [['syslog','switch syslog'],['traps','SNMP traps'],['firewall','firewall logs']]
      .map(([k, label]) => [row[k], label]).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0]);
    if (!parts.length) return row.results ? 'Device polling' : 'Check-ins only';
    const [top, label] = parts[0];
    return top / row.lines >= .6 ? `Mostly ${label}` : parts.slice(0, 2).map(p => p[1]).join(' and ');
  }

  function chart(data, top) {
    const buckets = [...new Set(data.timeline.map(t => t.bucket))].sort((a, b) => a - b);
    if (buckets.length < 2) return '';
    const colour = Object.fromEntries(top.map((s, i) => [s.site, palette[i]]));
    const totals = buckets.map(b => data.timeline.filter(t => t.bucket === b).reduce((n, t) => n + t.bytes, 0));
    const peak = Math.max(1, ...totals);
    const bar = (b, i) => {
      const parts = data.timeline.filter(t => t.bucket === b).sort((x, y) => (colour[y.site] ? 1 : 0) - (colour[x.site] ? 1 : 0));
      const tip = `${date(b)}: ${bytes(totals[i])}` + parts.filter(p => p.bytes).map(p => `\n${p.site}: ${bytes(p.bytes)}`).join('');
      return `<span title="${esc(tip)}" style="display:flex;flex-direction:column-reverse;flex:1;min-width:2px;height:90px">${parts.map(p =>
        `<i style="display:block;height:${(p.bytes / peak) * 100}%;background:${colour[p.site] || '#94a3b8'}"></i>`).join('')}</span>`;
    };
    const legend = top.map((s, i) => `<span style="display:inline-flex;align-items:center;gap:6px;margin-right:14px"><i style="width:10px;height:10px;border-radius:2px;background:${palette[i]}"></i>${esc(s.site)}</span>`).join('')
      + (data.sites.length > top.length ? '<span style="display:inline-flex;align-items:center;gap:6px"><i style="width:10px;height:10px;border-radius:2px;background:#94a3b8"></i>Other sites</span>' : '');
    return `<div aria-label="Data sent to the hub over time, by site" style="display:flex;gap:1px;align-items:flex-end;margin:12px 0 6px">${buckets.map(bar).join('')}</div>
      <p><small>${legend}</small></p>`;
  }

  function render(data) {
    const key = state.sort;
    const sites = [...data.sites].sort((a, b) => b[key] - a[key]);
    const connectors = [...data.connectors].sort((a, b) => b[key] - a[key]);
    const total = sites.reduce((n, s) => n + s[key], 0);
    const loudest = sites[0];
    const top = [...data.sites].slice(0, palette.length);
    const value = row => key === 'bytes' ? bytes(row.bytes) : number(row[key]);
    const meter = row => {
      const share = total ? row[key] / total : 0;
      return `<span style="display:flex;align-items:center;gap:8px"><span style="flex:1;min-width:60px;height:6px;border-radius:3px;background:color-mix(in srgb,currentColor 12%,transparent)">
        <i style="display:block;height:100%;width:${(share * 100).toFixed(1)}%;border-radius:3px;background:var(--accent,#2f6fde)"></i></span><small>${(share * 100).toFixed(share < .1 ? 1 : 0)}%</small></span>`;
    };
    // With one site in view, the loudest of its connectors is the useful answer.
    const one = sites.length === 1 && connectors.length > 1;
    const lead = one ? connectors[0] : loudest;
    const headline = lead && total
      ? `<article class="op-box"><small>${one ? 'Loudest connector' : 'Loudest site'}</small><b style="font-size:22px;display:block">${esc(one ? lead.name || lead.id : lead.site)}</b>
          <small>${value(lead)} · ${(lead[key] / total * 100).toFixed(0)}% of all ${esc(sorts[key].toLowerCase())} · ${esc(cause(lead))}</small></article>` : '';
    const tile = (label, v) => `<article class="op-box"><small>${label}</small><b style="font-size:22px;display:block">${v}</b></article>`;
    const sum = k => data.sites.reduce((n, s) => n + s[k], 0);
    return `<div class="op-grid">${headline}${tile('Data from all sites', bytes(sum('bytes')))}${tile('Log lines and traps', number(sum('lines')))}${tile('Device results', number(sum('results')))}</div>
      ${chart(data, top)}
      <h2>Sites</h2>${table(['Site', sorts[key], 'Share', 'Syslog', 'Traps', 'Firewall', 'Results', 'Connectors', 'Mostly'],
        sites.map(s => `<tr><td><b>${esc(s.site)}</b></td><td>${value(s)}</td><td style="min-width:120px">${meter(s)}</td><td>${number(s.syslog)}</td><td>${number(s.traps)}</td>
          <td>${number(s.firewall)}</td><td>${number(s.results)}</td><td>${number(s.connectors)}</td><td>${esc(cause(s))}</td></tr>`),
        'No connector has checked in during this window. Sites polled by the server itself do not appear here.')}
      <h2>Connectors</h2>${table(['Connector', 'Site', sorts[key], 'Check-ins', 'Syslog', 'Traps', 'Firewall', 'Results', 'Last seen'],
        connectors.map(c => `<tr><td>${esc(c.name || c.id)}</td><td>${esc(c.site)}</td><td>${value(c)}</td><td>${number(c.exchanges)}</td><td>${number(c.syslog)}</td>
          <td>${number(c.traps)}</td><td>${number(c.firewall)}</td><td>${number(c.results)}</td><td>${c.last_seen ? esc(date(c.last_seen)) : '—'}</td></tr>`), 'Nothing yet.')}
      <p><small>Data is the size of each check-in as the hub reads it, before TLS. A connector that is idle still checks in every few seconds.</small></p>`;
  }

  async function page(root, current) {
    if (preview()) { root.innerHTML = '<h2>Connector traffic</h2><p>Connector traffic needs the Stratum server and a site connector.</p>'; return }
    const p = new URLSearchParams({hours:state.hours});
    if ($('site').value) p.set('site', $('site').value);
    const data = await api('traffic/connectors?' + p);
    if (!current()) return;
    const key = JSON.stringify([data, state]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const windows = [['1','Last hour'],['6','6 hours'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']].filter(([h]) => Number(h) <= Math.max(168,24*data.days));
    root.innerHTML = `<p>Which sites and connectors send the hub the most: syslog lines, SNMP traps, firewall logs and device results, counted per 10 minutes for ${formatCount(data.days)} days.
        Use it to find the site making the most noise.</p>
      <div class="op-row" style="justify-content:flex-end;gap:12px;flex-wrap:wrap">
        <label>Rank by <select id="traffic-sort">${options(Object.entries(sorts), state.sort)}</select></label>
        <label>Window <select id="traffic-hours">${options(windows, state.hours)}</select></label></div>
      ${render(data)}`;
    root.querySelector('#traffic-hours').onchange = e => { state.hours = e.target.value; root.key = null; showOperation() };
    root.querySelector('#traffic-sort').onchange = e => { state.sort = e.target.value; root.key = null; showOperation() };
  }
  return {page, cause};
})();
operationsPages['connector-traffic'] = trafficView.page;
