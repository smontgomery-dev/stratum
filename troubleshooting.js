'use strict';

// Troubleshooting › Speed test: how fast the chosen site's internet connection is
// (speedtests.py). The site's connector runs the test, so it measures the site's own
// line; a site without one is measured from the Stratum server, and the page says so.
const speedTest = (() => {
  const esc = escapeText;
  const phases = [['latency','Latency'],['down','Download'],['up','Upload']];
  const failures = {
    waiting:'Nothing picked up the test. An older Stratum Sensor takes it after it has updated itself to this version. See Site settings, Stratum Sensors.',
    lost:'The Stratum Sensor stopped reporting before the test finished. Its link to Stratum may have dropped.',
    unreachable:'The speed test server could not be reached or did not answer. Try again. If it repeats, check that this host may open HTTPS to it.',
    tls:'No secure connection to the speed test server could be set up. A firewall or an old TLS setting on this host can cause this.',
    untrusted:'The certificate shown for the speed test server is not trusted on this host. A firewall that inspects TLS can cause this.',
    clock:'The speed test server\'s certificate looks expired or not valid yet. Check the date and time on this host.',
    proxy:'The test could not run through this host\'s web proxy.',
    server:'The speed test server answered with an error. Try again later.',
    limited:'The speed test server refused the test because too much was tested from this address. Try again in about an hour.',
    interrupted:'The connection broke during the test. Run it again, and check the internet connection if it repeats.',
    failed:'The test could not be completed.'
  };
  const reason = t => t.error==='untrusted' && t.issuer
    ? `The certificate shown for the speed test server was issued by "${t.issuer}", which this host does not trust. If that is your firewall, it still inspects this traffic.`
    : failures[t.error] || failures.failed;
  let light = false, timer = 0, problem = '', starting = false;

  const speed = n => n==null ? ['—',''] : n >= 1000 ? [(n/1000).toFixed(2),'Gbps'] : [n >= 100 ? String(Math.round(n)) : n.toFixed(1),'Mbps'];
  const written = n => speed(n).join(' ').trim();
  const ms = n => n==null ? '—' : `${n} ms`;
  const megabytes = n => n >= 1e9 ? (n/1e9).toFixed(1)+' GB' : Math.max(1,Math.round(n/1e6))+' MB';
  const open = t => t.state==='queued' || t.state==='running';
  // How much slower the line answers while it is full. Calls and remote desktops feel this.
  function load(r) {
    const worst = Math.max(r.down_latency_ms ?? 0,r.up_latency_ms ?? 0);
    if (!worst || r.latency_ms==null) return null;
    const added = Math.max(0,Math.round(worst-r.latency_ms));
    return {added,tone:added < 60 ? 'online' : added < 200 ? 'partial' : 'error',
      word:added < 60 ? 'Stays responsive' : added < 200 ? 'Slows down when busy' : 'Calls will suffer when busy'};
  }
  const where = r => r.server==='speed.cloudflare.com' ? 'Cloudflare'+(r.colo ? ' '+r.colo : '') : r.server;

  // What earlier tests from the same place usually showed, to tell a bad day from a normal one.
  function usual(tests,t,key) {
    const earlier = tests.filter(o => o!==t && o.result && !o.result.limited && !o.light && o.runner===t.runner
      && o.finished < t.finished && o.result.link?.name===t.result.link?.name && o.result[key]!=null)
      .slice(0,10).map(o => o.result[key]).sort((a,b) => a-b);
    const now = t.result[key];
    if (earlier.length < 3 || now==null) return '';
    const half = earlier.length >> 1, normal = (earlier[half]+earlier[earlier.length-half-1])/2;
    return `${now < normal*.7 ? '<span class="badge partial">Below usual</span> ' : ''}Usually ${written(normal)}`;
  }

  function tile(label,value,unit,note='') {
    return `<div class="speed-tile"><span>${label}</span><b>${esc(value)}${unit ? ` <small>${unit}</small>` : ''}</b>${note ? `<em>${note}</em>` : ''}</div>`;
  }
  function latest(t,runner,tests) {
    const r = t.result, l = load(r);
    const facts = [
      ['Measured by',t.runner==='connector' ? `Stratum Sensor ${esc(t.connector)}` : 'Stratum server'],
      ...(r.link ? [['Internet link',`${esc(r.link.name)} · ${r.link.main ? 'primary' : 'backup'}${r.link.isp ? ' · '+esc(r.link.isp) : ''}`]] : []),
      ...(r.ip ? [['Public address',esc(r.ip)]] : []),
      ['Test server',esc(where(r))],
      ['Data used',megabytes(r.bytes)+(t.light ? ' (light test)' : '')],
      ['Run',`${esc(date(t.finished))} by ${esc(t.actor)}`]
    ];
    return `<div class="speed-tiles">
        ${tile('Download',...speed(r.down_mbps),usual(tests,t,'down_mbps'))}${tile('Upload',...speed(r.up_mbps),usual(tests,t,'up_mbps'))}
        ${tile('Latency',r.latency_ms ?? '—','ms',r.jitter_ms==null ? '' : `Jitter ${r.jitter_ms} ms`)}
        ${tile('Latency while busy',Math.max(r.down_latency_ms ?? 0,r.up_latency_ms ?? 0) || '—','ms',l ? `<span class="badge ${l.tone}">${l.word}</span>` : '')}
      </div>
      <dl class="speed-facts">${facts.map(([k,v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
      ${r.limited ? '<p class="speed-note">The test server cut this test short, so the figures cover a shorter time than usual. Wait about an hour before testing again.</p>' : ''}
      ${r.waits >= 3 ? `<p class="speed-note">The test server was slow to answer ${r.waits} times. That is not this line, and those waits are left out of the figures.</p>` : ''}
      ${t.light && Math.max(r.down_mbps ?? 0,r.up_mbps ?? 0) > 200 ? '<p class="speed-note">A light test is over too soon to fill a line this fast. Run a full test for its real speed.</p>' : ''}
      ${t.runner==='server' && runner==='connector' ? '<p class="speed-note">This result is from before the site had a Stratum Sensor.</p>' : ''}`;
  }
  function progress(t) {
    const at = t.state==='queued' ? -1 : Math.max(0,phases.findIndex(([k]) => k===t.progress?.phase));
    const [value,unit] = speed(at > 0 ? t.progress.mbps : null);
    const text = at < 0 ? 'Waiting for the '+(t.runner==='connector' ? 'Stratum Sensor' : 'Stratum server') : at ? `${phases[at][1]} running` : 'Measuring latency';
    return `<div class="speed-live" role="status"><div class="speed-now"><b>${value}</b><small>${unit}</small></div><p>${text}</p>
      <ol class="speed-steps">${phases.map(([,name],i) => `<li class="${i < at ? 'done' : i===at ? 'now' : ''}"${i===at ? ' aria-current="step"' : ''}>${name}</li>`).join('')}</ol></div>`;
  }
  function history(tests) {
    if (!tests.length) return '';
    const rows = tests.map(t => {
      const r = t.result;
      const how = t.runner==='connector' ? esc(t.connector || 'Stratum Sensor') : 'Stratum server';
      return r ? [esc(date(t.finished)),written(r.down_mbps),written(r.up_mbps),ms(r.latency_ms),ms(Math.max(r.down_latency_ms ?? 0,r.up_latency_ms ?? 0) || null),r.link ? esc(r.link.name) : '—',how,esc(t.actor)]
        : [esc(date(t.finished)),`<span class="badge error" title="${esc(reason(t))}">Failed</span>`,'—','—','—','—',how,esc(t.actor)];
    });
    return `<section class="op-box speed-history"><h2>Earlier tests</h2>${table(['Time','Download','Upload','Latency','While busy','Link','Measured by','Started by'],rows)}</section>`;
  }

  async function start(site) {
    if (starting) return;
    starting = true; problem = '';
    try {
      if (preview()) window.previewData('speedtests/start?site='+encodeURIComponent(site),tenant);
      else await api('speedtests',{site,light});
    } catch (error) { problem = error.message }
    starting = false;
    if (page==='speedtest') showOperation();
  }
  async function view(root,current) {
    clearTimeout(timer);
    const site = $('site').value;
    if (!site) { root.innerHTML = '<section class="op-box"><p>Create a site first. A speed test measures one site\'s internet connection.</p></section>'; return }
    const data = await api('speedtests?site='+encodeURIComponent(site));
    if (!current()) return;
    const running = data.tests.find(open);
    if (running) timer = setTimeout(() => { if (page==='speedtest' && !document.hidden) showOperation() },1500);
    if (root.speedSite!==site) { problem = ''; root.speedSite = site }
    const closed = data.tests.filter(t => !open(t)), last = closed[0];
    const shown = closed.find(t => t.result);
    const mayRun = (admin || preview()) && data.runner;
    const key = JSON.stringify([data.tests,data.runner,data.connected,problem,mayRun]);
    if (root.key===key && root.children.length) return;
    root.key = key;
    const held = root.contains(document.activeElement) ? document.activeElement.id : '';
    const from = data.runner==='connector'
      ? `Runs on this site's Stratum Sensor, so it measures the internet connection of <b>${esc(site)}</b>.`
      : `<b>${esc(site)}</b> has no Stratum Sensor, so the test runs on the Stratum server and measures the server's internet connection. Pair a Stratum Sensor at the site to measure its own.`;
    root.innerHTML = `<section class="op-box speed-box">
      <div class="speed-head"><div><h2>Internet speed</h2><p>${from}</p></div>
        ${mayRun ? `<div class="speed-run"><button id="speed-start" class="primary" ${running || !data.connected ? 'disabled' : ''}>${running ? 'Testing…' : 'Run speed test'}</button>
          <label class="inline"><input type="checkbox" id="speed-light" ${light ? 'checked' : ''} ${running ? 'disabled' : ''}> Light test</label></div>` : ''}</div>
      ${problem ? `<p class="speed-error" role="alert">${esc(problem)}</p>` : ''}
      ${!data.connected ? '<p class="speed-error">The Stratum Sensor is not connected, so a test cannot run now.</p>' : ''}
      ${!running && last?.error ? `<p class="speed-error">Last test failed. ${esc(reason(last))}</p>` : ''}
      ${running ? progress(running) : shown ? latest(shown,data.runner,closed) : '<p class="speed-empty">No result yet for this site.</p>'}
      ${mayRun ? '<p class="speed-note">A test takes about 20 seconds and fills the line, so people at the site may notice. It uses up to about 750 MB, a light test up to about 100 MB. Other traffic at the same time lowers the result.</p>' : ''}
    </section>${history(closed.filter(t => t!==shown || running))}`;
    const button = root.querySelector('#speed-start'), box = root.querySelector('#speed-light');
    if (button) button.onclick = () => { button.disabled = true; start(site) };
    if (box) box.onchange = () => { light = box.checked };
    if (held) $(held)?.focus();
  }
  document.addEventListener('visibilitychange',() => { if (!document.hidden && page==='speedtest' && !$('shell').hidden) showOperation() });
  return {page:view};
})();
operationsPages.speedtest = speedTest.page;
