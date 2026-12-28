'use strict';

// The Features tab of a connector's page (sensor.js): everything that can be switched on
// for its site, in one place. What a feature found stays on its own page. A feature adds
// itself with connectorFeatures.add({key, page, name, line, state}). state(site) answers
// null when the server does not offer it, or {badge:[tone, word], text, actions:[[label,
// what to do, primary]]}.
const connectorFeatures = (() => {
  const list = [];
  const add = feature => list.push(feature);

  const load = site => preview() ? [] : Promise.all(list.map(async feature => {
    try { return {feature, now:await feature.state(site)}; } catch (error) { return {feature, error:error.message}; }
  }));

  function html(rows, site) {
    const esc = escapeText, shown = rows.filter(r => r.now || r.error);
    return `<section class="panel sensor-features"><div class="panel-title"><h2>Features</h2></div>
      <p class="sensor-note">What you switch on here runs on every Stratum Sensor at ${esc(site)}.</p>
      ${shown.map(({feature, now, error}) => {
        const [tone, word] = now ? now.badge : ['stale', 'Not known']; // off is no warning here
        return `<div class="sensor-feature" data-feature="${feature.key}">${objectIcon(feature.page)}<div><h3>${esc(feature.name)}<span class="badge ${word === 'Off' ? 'pending' : tone}">${esc(word)}</span></h3>
          <p>${esc(feature.line)}</p>${error || now.text ? `<p class="muted">${esc(error || now.text)}</p>` : ''}</div>
          <span class="row-actions">${(now?.actions || []).map(([label, , primary], i) => `<button type="button" data-act="${i}"${primary ? ' class="primary"' : ''} aria-label="${esc(label+': '+feature.name)}">${esc(label)}</button>`).join('')}
            ${accessible(feature.page) ? `<button type="button" data-results="${feature.page}" aria-label="${esc('See results: '+feature.name)}">See results</button>` : ''}</span></div>`;
      }).join('') || '<p class="sensor-note">Features cannot be switched on in the demo.</p>'}</section>`;
  }

  // Answers whether the click was on a feature. go: opens a page for the sensor's site.
  function clicked(target, rows, go) {
    const results = target.closest('[data-results]');
    if (results) { go(results.dataset.results); return true; }
    const act = target.closest('[data-act]');
    if (!act) return false;
    const {now} = rows.find(r => r.feature.key === act.closest('[data-feature]').dataset.feature);
    now.actions[Number(act.dataset.act)][1]();
    return true;
  }
  return {add, load, html, clicked};
})();
