'use strict';
// Service worker of the phone app: shows alerts that arrive while the app is closed.
// Nothing from the server is cached, so no network data stays on the phone.

const OFFLINE = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Stratum</title><body style="background:#0c0f14;color:#f3f6fb;font:16px/1.5 system-ui;padding:40px 24px">
<h1 style="font-size:22px">Cannot reach Stratum</h1><p>Check this phone's connection or VPN.</p>
<p><a style="color:#ff953f" href="">Try again</a></p>`;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', e => {
  if (e.request.mode !== 'navigate' || !new URL(e.request.url).pathname.endsWith('/app')) return;
  e.respondWith(fetch(e.request).catch(() => new Response(OFFLINE, {headers:{'Content-Type':'text/html'}})));
});

const base = () => new URL('./', self.location.href);
function address(d) {
  if (!d.org) return new URL('app#/settings', base()).href;
  const q = new URLSearchParams({org:d.org, site:d.site || ''});
  if (d.ref) q.set('ref', d.ref);
  return new URL('app#/alerts?' + q, base()).href;
}

self.addEventListener('push', e => {
  let d = {};
  try { d = e.data.json() } catch { /* Shown without details: iOS requires something. */ }
  const show = self.registration.showNotification(d.title || 'Stratum alert', {
    body:d.body || 'Open Stratum to see it.', tag:d.tag || 'stratum', renotify:true,
    timestamp:(d.stamp || Date.now() / 1000) * 1000,
    icon:'./app-192.png', badge:'./app-badge.png', requireInteraction:!!d.down, data:d,
    actions:d.token ? [{action:'acknowledge', title:'Acknowledge'}, {action:'open', title:'Open'}] : []
  });
  const badge = d.down && self.navigator.setAppBadge ? self.navigator.setAppBadge().catch(() => {}) : null;
  e.waitUntil(Promise.all([show, badge]));
});

async function open(d) {
  const url = address(d);
  for (const w of await self.clients.matchAll({type:'window', includeUncontrolled:true}))
    if (new URL(w.url).pathname === new URL(url).pathname) {
      w.postMessage({open:new URL(url).hash});
      return w.focus();
    }
  return self.clients.openWindow(url);
}

async function acknowledge(d) {
  const r = await fetch(new URL('mobile/acknowledge/notification', base()), {
    method:'POST', headers:{'Content-Type':'application/json','X-Stratum':'1'}, body:JSON.stringify({token:d.token})
  });
  const answer = await r.json();
  // Already over, or somebody else's sign-in is needed: the app explains it.
  if (!r.ok) throw Error(answer.detail);
  await self.registration.showNotification('Acknowledged by ' + answer.by, {
    body:d.body, tag:d.tag, silent:true, icon:'./app-192.png', badge:'./app-badge.png', data:{...d, token:''}
  });
}

self.addEventListener('notificationclick', e => {
  const d = e.notification.data || {};
  e.notification.close();
  e.waitUntil(e.action === 'acknowledge' && d.token ? acknowledge(d).catch(() => open(d)) : open(d));
});
