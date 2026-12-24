'use strict';

// Overview › Outages: power, internet and severe weather reported around the chosen
// site's place on the map (outages.py). Public reports are matched on the server, so
// no position is sent to the services they come from.
const outagesView = (() => {
  const esc = escapeText;
  let data = null, key = '', asked = 0, failed = '';
  const view = () => $('outages-view');
  const plural = (n,one,many=one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  const when = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
  const ago = at => {
    const m = Math.max(0,Math.round((data.stamp-at)/60));
    return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m/60)} h ago` : `${Math.round(m/1440)} days ago`;
  };
  const badge = (tone,text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const row = (tone,label,title,detail,link='') => `<li><div class="area-state">${badge(tone,label)}</div><div><b>${title}</b><p>${detail}</p></div>${link ? `<a href="${esc(link)}" target="_blank" rel="noopener noreferrer">Details</a>` : ''}</li>`;

  function group(name,art,rows,none,source,more='') {
    return `<section class="panel area-group"><div class="panel-title"><h2>${icon(art)}${name}</h2>${source || ''}</div>${rows.length ? `<ul>${rows.join('')}</ul>` : `<p class="net-none">${none}</p>`}${more}</section>`;
  }
  // When each source was read, and whether that is recent enough to rely on.
  function fresh(name) {
    const s = data.sources[name];
    if (!data.enabled) return '';
    return !s.fetched ? `<small class="${s.failed ? 'area-old' : ''}">${s.failed ? 'Source not reachable' : 'Not read yet'}</small>`
      : s.old ? `<small class="area-old">No new data since ${when(s.asof)}</small>`
      : `<small class="${s.stale ? 'area-old' : ''}">${s.stale ? 'Out of date, read' : 'Read'} ${ago(s.fetched)}</small>`;
  }
  const unread = name => !data.enabled ? 'Outside reports are turned off on this server.' : !data.sources[name].fetched ? 'There is no report to show yet, so this says nothing about the area.' : data.sources[name].old ? 'The source has stopped publishing, so an outage in this area cannot be shown right now.' : data.sources[name].stale ? 'Nothing in the last report, but it is out of date.' : '';

  function seen(s) {
    return s.seen.map(e => {
      if (e.kind==='battery') return row('error','Now',`${esc(e.device)} is running on battery`,'The power at this site is out or unstable.');
      const time = e.ongoing ? `Since ${when(e.start)}` : `${when(e.start)}, for ${e.end-e.start < 120 ? `${e.end-e.start} seconds` : plural(Math.round((e.end-e.start)/60),'minute')}`;
      if (e.kind==='internet') return row(e.ongoing ? 'error' : 'stale',e.ongoing ? 'Now' : 'Earlier','This site\'s internet connection was down'.replace('was',e.ongoing ? 'is' : 'was'),time+(e.gateway==='answered' ? '. The provider\'s gateway still answered.' : ''));
      return row(e.ongoing ? 'partial' : 'stale',e.ongoing ? 'Now' : 'Earlier',`${esc(e.site)} ${e.ongoing ? 'is' : 'was'} offline`,
        [time,e.same_provider && 'same provider',e.km!=null && `${formatCount(e.km)} km away`].filter(Boolean).join(' · '));
    });
  }
  // Who delivers power in this county, where they show outages, and whether their
  // reports reach Stratum. The links open in the reader's own browser.
  function utilities(s) {
    const list = s.utilities || [];
    if (!list.length) return '';
    const says = u => u.state==='reports' ? (u.outages ? 'Reports outages to ODIN' : 'Reports to ODIN, no outage anywhere right now')
      : u.state==='unplaced' ? `Reports ${plural(u.outages,'outage')} to ODIN without the county`
      : u.state==='silent' ? `Silent since ${when(u.received)}` : u.state==='none' ? 'Does not report to ODIN' : '';
    return `<div class="area-utilities"><h3>${list.length > 1 ? 'Utilities' : 'Utility'} in ${esc(s.place.county)}</h3><ul>${list.map(u =>
      `<li><div><b>${esc(u.name)}</b>${says(u) ? `<p class="${['none','silent','unplaced'].includes(u.state) ? 'area-old' : ''}">${says(u)}</p>` : ''}</div>${u.phone ? `<a href="tel:${esc(u.phone)}">${esc(u.phone)}</a>` : ''}${u.page ? `<a href="${esc(u.page)}" target="_blank" rel="noopener noreferrer">Outage map</a>` : ''}</li>`).join('')}</ul></div>`;
  }
  function noPower(s) {
    const src = data.sources.power, list = s.utilities || [];
    if (!data.enabled) return unread('power');
    const look = list.some(u => u.page) ? ' Check the utility\'s own outage map below.' : '';
    if (!src.fetched || src.old) return `ODIN, the national outage feed that US utilities report to, ${src.old ? 'has published nothing new' : 'has not answered yet'}, so an outage here would not show. Stratum keeps asking and fills this in once it is back.${look}`;
    if (src.stale) return unread('power');
    if (list.length && list.every(u => ['none','silent','unplaced'].includes(u.state))) return `No outage is reported within 40 km, but no utility of ${esc(s.place.county)} has a usable report right now, so one could be missing.${look}`;
    return `No outage reported in ${esc(s.place.county)} or within 40 km. Not every utility takes part, so an outage can be missing here.`;
  }
  function details(s) {
    const us = s.place?.country==='US';
    const power = s.power.map(p => row(p.home ? 'error' : 'partial',p.home ? 'This county' : `${p.km} km away`,
      `${plural(p.customers,'customer')} without power in ${esc(p.county)}, ${esc(p.state)}`,
      p.incidents ? `${plural(p.incidents,'outage')} reported${p.since ? ` · oldest since ${when(p.since)}` : ''}` : `Reported by ${esc((p.utilities || []).join(', ') || 'a utility')}`));
    const internet = s.internet.map(o => row(o.ongoing ? (o.scope==='provider' ? 'error' : 'partial') : 'stale',o.ongoing ? 'Now' : 'Earlier',
      `${esc(o.scope==='provider' ? s.provider?.name || o.name : o.name)}: ${esc(o.signal)}`,
      `${o.scope==='provider' ? 'This site\'s provider' : 'Across the state or region'} · ${o.ongoing ? `since ${when(o.start)}` : `${when(o.start)} to ${when(o.end)}`}`,o.link));
    const weather = s.weather.map(a => row(['Extreme','Severe'].includes(a.severity) && a.ongoing ? 'error' : 'partial',a.ongoing ? 'Now' : 'Expected',esc(a.event),
      `${a.part && s.place.county ? `Parts of ${esc(s.place.county)} · ` : ''}${a.ongoing ? '' : `From ${when(a.start)} · `}${a.end ? `Until ${when(a.end)}` : 'No end given'}${a.advice ? `<details><summary>Advice</summary>${esc(a.advice)}</details>` : ''}`));
    const abroad = 'Reports cover the United States only.';
    const own = seen(s);
    return group('Seen by Stratum','activity',own,'No outage at this site or at nearby sites in the last 24 hours.')
      +group('Power','power',power,us ? noPower(s) : abroad,us ? fresh('power') : '',us ? utilities(s) : '')
      +group('Internet','sync',internet,unread('internet') || (s.provider ? 'No large outage of this site\'s provider or region in the last 24 hours. Small local faults do not show up here.' : 'No large outage in this region in the last 24 hours. The provider of this site is not known yet.'),fresh('internet'))
      +group('Severe weather','warning',weather,us ? unread('weather') || 'No active alert that could affect power or lines.' : abroad,us ? fresh('weather') : '');
  }
  function others(list) {
    if (!list.length) return '';
    const hit = s => ['seen','internet','power','weather'].reduce((n,k) => n+s.counts[k],0);
    const cell = n => n ? `<b>${formatCount(n)}</b>` : '<span class="net-quiet">0</span>';
    // A dash where a source says nothing: outside its country, or when it has no new data.
    const told = (s,name) => data.enabled && data.sources[name].fetched && !data.sources[name].old && (name==='internet' || s.place?.country==='US');
    const report = (s,name) => told(s,name) ? cell(s.counts[name]) : '<span class="net-quiet" title="No data">–</span>';
    const rows = [...list].sort((a,b) => hit(b)-hit(a) || a.site.localeCompare(b.site));
    return `<section class="panel"><div class="panel-title"><h2>Your other sites</h2></div><div class="table-scroll"><table><thead><tr><th>Site</th><th>Area</th><th>Provider</th><th>Seen by Stratum</th><th>Power</th><th>Internet</th><th>Weather</th></tr></thead><tbody>${rows.map(s =>
      `<tr><td><button type="button" class="link" data-site="${esc(s.site)}">${esc(s.site)}</button></td><td>${s.place ? esc([s.place.county,s.place.state].filter(Boolean).join(', ')) : '<span class="net-quiet">Not on the map</span>'}</td><td>${s.provider ? esc(s.provider.name) : '<span class="net-quiet">Not known</span>'}</td>
      <td>${cell(s.counts.seen)}</td>${s.position ? `<td>${report(s,'power')}</td><td>${report(s,'internet')}</td><td>${report(s,'weather')}</td>` : '<td colspan="3"><span class="net-quiet">Place the site to see its area</span></td>'}</tr>`).join('')}</tbody></table></div></section>`;
  }
  function draw() {
    const root = view();
    if (!data) {
      root.innerHTML = `<div class="panel empty">${icon(failed ? 'warning' : 'activity')}<p>${esc(failed || 'Reading outage reports…')}</p></div>`;
      return;
    }
    const s = data.sites.find(x => x.site===$('site').value), at = s?.position;
    const now_ = s ? ['seen','internet','power','weather'].reduce((n,k) => n+s.counts[k],0) : 0;
    const quiet = data.enabled && !Object.entries(data.sources).some(([n,x]) => (n==='internet' || s?.place?.country==='US') && (!x.fetched || x.old || x.stale));
    const place = s?.place ? [s.place.county && s.place.county+(s.place.state==='Louisiana' ? ' Parish' : ' County'),s.place.state].filter(Boolean).join(', ') : '';
    const open = [...root.querySelectorAll('.area-group details')].map(d => d.open);
    root.innerHTML = (s ? `<section class="panel area-head"><div><h2>${esc(s.site)}</h2><p>${at ? `${esc(place || 'Area not known')} · ${at.latitude.toFixed(4)}, ${at.longitude.toFixed(4)}${s.provider ? ` · ${esc(s.provider.name)}` : ''}` : 'This site has no place on the map yet.'}</p></div>
        ${badge(now_ ? 'partial' : at && quiet ? 'online' : 'pending',now_ ? `${plural(now_,'report')} right now` : at ? quiet ? 'Nothing reported right now' : 'Nothing reported, some sources missing' : 'Not on the map')}
        ${at ? '' : '<button type="button" class="primary" data-page="dashboard">Place it on the map</button>'}</section>
        ${at ? `<div class="area-grid">${details(s)}</div>` : ''}` : '')+others(data.sites.filter(x => x!==s))
      +`<p class="view-note">${icon('shield')}<span>Reports from <a href="https://odin.ornl.gov/" target="_blank" rel="noopener noreferrer">ODIN</a> (US power, utilities by county from the <a href="https://www.eia.gov/electricity/data/eia861/" target="_blank" rel="noopener noreferrer">EIA</a>), <a href="https://ioda.inetintel.cc.gatech.edu/" target="_blank" rel="noopener noreferrer">IODA, Georgia Tech</a> (internet) and the <a href="https://www.weather.gov/" target="_blank" rel="noopener noreferrer">National Weather Service</a>. They are matched to your sites on this server; site positions are not sent to them.</span></p>`;
    root.querySelectorAll('.area-group details').forEach((d,i) => { d.open = !!open[i] });
    root.querySelectorAll('[data-page]').forEach(b => { b.onclick = () => navigate(b.dataset.page) });
    root.querySelectorAll('[data-site]').forEach(b => { b.onclick = () => { $('site').value = b.dataset.site; $('site').onchange() } });
  }
  async function show() {
    const wanted = [tenant,$('site').value].join('|');
    if (data && wanted===key && Date.now()-asked < 10000) return draw();
    if (wanted.split('|')[0]!==key.split('|')[0] || wanted!==key) data = null;
    if (!data) draw();
    key = wanted; asked = Date.now();
    try {
      const answer = await api(`outages?site=${encodeURIComponent($('site').value)}`);
      if (key!==wanted) return;
      data = answer; failed = '';
    } catch(err) {
      if (key!==wanted) return;
      failed = err.message;
    }
    if (page==='outages') draw();
  }
  return {page:show};
})();
