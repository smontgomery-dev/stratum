'use strict';

const $ = id => document.getElementById(id);
const icons = {
  cube:'M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9',
  play:'M7 4.5v15l12-7.5z', pause:'M8 5v14M16 5v14',
  palette:'M12 3a9 9 0 1 0 0 18h1a2 2 0 0 0 1.5-3.4A2.2 2.2 0 0 1 16 14h2a3 3 0 0 0 3-3c0-4-4-8-9-8z M7 12h.15M10 8h.15M15 8h.15',
  desktop:'M3 4h18v13H3zM12 17v3m-4 0h8',
  spark:'M10 3l2.6 6.4L19 12l-6.4 2.6L10 21l-2.6-6.4L1 12l6.4-2.6ZM19 3v5m-2.5-2.5h5',
  routing: 'M3 3h6v6H3zM15 15h6v6h-6zM15 3h6v6h-6zM3 15h6v6H3zM6 9v6m12-6v6M9 6h6M9 18h6',
  console: 'M3 4h18v16H3zM6 9l3 3-3 3m6 0h5',
  configure:'M4 6h5m4 0h7M4 18h11m4 0h1M4 12h1m4 0h11M9 4h4v4H9zM5 10h4v4H5zm10 6h4v4h-4z',
  vpc:'M2 4h7v5H2zM15 4h7v5h-7zM9 6.5h6M5 9v5l7 4 7-4V9M9 17v4h6v-4',
  wifi: 'M2 8a16 16 0 0 1 20 0M5 12a11 11 0 0 1 14 0M8.5 16a5.5 5.5 0 0 1 7 0M12 20h.01',
  down: 'M6 9l6 6 6-6',
  download: 'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  upload: 'M12 16V4m-5 5 5-5 5 5M4 15v5h16v-5',
  flask: 'M9 3h6M10 3v7l-6 9q-1 2 2 2h12q3 0 2-2l-6-9V3m-6 11h8',
  bars: 'M4 20V10h3v10zm7 0V4h3v16zm7 0V8h3v12z',
  sort: 'm8 9 4-4 4 4m-8 6 4 4 4-4',
  up: 'm6 15 6-6 6 6',
  building: 'M4 21V3h11v18M15 9h5v12M2 21h20M8 7h3M8 11h3M8 15h3',
  user: 'M20 21v-2a5 5 0 0 0-5-5H9a5 5 0 0 0-5 5v2M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
  lock: 'M6 10h12a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2Zm1 0V7a5 5 0 0 1 10 0v3m-5 5v2',
  eye: 'M2 12Q12-5 22 12 12 29 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
  hidden: 'M3 3l18 18M10 5q7-1 12 7l-3 4M6 6l-4 6q6 9 15 6M9 10a3 3 0 0 0 4 4',
  shield: 'M12 2Q7 5 3 5v5q0 8 9 12 9-4 9-12V5q-4 0-9-3ZM8 12l3 3 5-6',
  arrow: 'M4 12h16m-7-7 7 7-7 7',
  left: 'M15 6l-6 6 6 6',
  right: 'M9 6l6 6-6 6',
  dashboard: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  switch: 'M2 4h20v6H2zM2 14h20v6H2zM5 7h2m-2 10h2m9-10h.1m2.8 0h.1m-3 10h.1m2.8 0h.1',
  ports: 'M2 8h5V5h2V3h6v2h2v3h5v13H2ZM7 16v2m3-2v2m4-2v2m3-2v2',
  history: 'M3 5v5h5M3 10a9 9 0 1 1 1 7m8-10v5l4 2',
  menu: 'M3 4h18v16H3zM9 4v16',
  logout: 'M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm-2 5 6 6',
  pin: 'M20 10q0 5-8 12-8-7-8-12a8 8 0 1 1 16 0ZM15 10a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
  expand: 'M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6',
  sync: 'M3 10a9 9 0 0 1 16-4l2 3m0-6v6h-6M21 14A9 9 0 0 1 5 18l-2-3m0 6v-6h6',
  edit: 'M4 20l1-5L16 4l4 4L9 19zM14 6l4 4',
  gear: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  plus: 'M5 12h14m-7-7v14',
  close: 'M5 5l14 14M5 19 19 5',
  check: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM7 12l4 4 6-8',
  warning: 'M12 3 1.5 21h21ZM12 10v4m0 3v.1',
  activity: 'M2 12h5l3-8 4 16 3-8h5',
  pulse: 'M3 12h4l2-4 3 8 2-4h7M12 21q-9-5-9-12a5 5 0 0 1 9-3 5 5 0 0 1 9 3',
  topology: 'M9 2h6v5H9zM2 17h6v5H2zM16 17h6v5h-6zM12 7v5M5 17v-5h14v5',
  plug: 'M9 2v5m6-5v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5',
  power: 'M12 3v8M7.1 6.3a8 8 0 1 0 9.8 0',
  dots: 'M5 12h.01M12 12h.01M19 12h.01',
  wand: 'M4 20 15 9m2-6v3m0 6v3m-6-6h3m6 0h3M13.5 4.5l1.5 1.5m4 4 1.5 1.5m0-7L19 6',
  chip: 'M7 7h10v10H7zM10 10h4v4h-4zM9 3v4m6-4v4M9 17v4m6-4v4M3 9h4m-4 6h4m10-6h4m-4 6h4',
  archive: 'M3 4h18v5H3zM5 9v11h14V9M10 13h4',
  bell: 'M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4',
  list: 'M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  guide: 'M4 5a2 2 0 0 1 2-2h13v15H6a2 2 0 0 0-2 2zm0 15a2 2 0 0 0 2 2h13v-4M8 7l2 2-2 2m4 0h3'
};
// Small filled object symbols for navigation and inventory. Keep action icons outlined.
const navigationIcons = {
  calls:'<path class="steel" d="M3.500 1 6 1.500 6.800 5 5.200 6.200c.8 1.900 2.300 3.500 4.300 4.500l1.400-1.500L14.500 10.500 15 13c-1 1.500-2.500 2.200-4 1.900C5.500 13.700 2 9.800 1.100 5 .9 3.400 2 1.700 3.500 1Z"/><path class="wire" d="M9.500 1.500v3M12 .8v4.700M14.500 2v2.200"/>',
  setup:'<path class="steel" d="M2 1h12v14H2z"/><path class="cut" d="M3 2h10v12H3z"/><path class="wire" d="M8.500 5h3.500M8.500 9h3.500M8.500 12.500h3.500"/><path class="wire" style="--ink:#41965f" d="M4 5l1 1 2-2.200M4 9l1 1 2-2.200"/><circle class="gold" cx="5.300" cy="12.500" r="1"/>',
  automations:'<path class="steel" d="M1 2h6v5H1zm8 7h6v5H9z"/><path class="wire" d="M4 7v4.5h5"/><path class="gold" d="M12 1 9.5 5h2l-1 3.5L14 4h-2z"/>',
  'connector-traffic':'<path class="steel" d="M1 10h3v5H1zm5-4h3v9H6zm5-5h3v14h-3z"/><path class="gold" d="M11 1h3v4h-3z"/>',
  'connector-stock':'<path class="steel" d="M1 5 8 1.500 15 5v7L8 15.500 1 12z"/><path class="cut" d="M2.500 6 8 8.800V14L2.500 11.200z"/><path class="gold" d="M5 3.200 12 6.700v2.500l-1.500.8V7.500L3.500 4z"/>',
  'connector-updates':'<path class="steel" d="M2 2h12v9H2zm3 11h6v2H5z"/><path class="wire cut" d="M8 9.500v-5M5.800 6.500 8 4.300l2.200 2.200"/>',
  connectors:'<path class="lobe" d="M7.500 2.600C7 1 5 .9 4.200 2 2.700 1.900 1.800 3.200 2.200 4.500.8 5.200.4 6.900 1.200 8.100.4 9.500.9 11.300 2.400 11.800c.1 1.600 1.600 2.500 2.900 2C6 15.200 7.300 14.800 7.500 13.500Z"/><path class="lobe" transform="matrix(-1 0 0 1 16 0)" d="M7.500 2.600C7 1 5 .9 4.200 2 2.700 1.900 1.800 3.200 2.200 4.500.8 5.200.4 6.900 1.200 8.100.4 9.500.9 11.300 2.400 11.800c.1 1.600 1.600 2.500 2.900 2C6 15.200 7.300 14.800 7.500 13.500Z"/><path class="fold" d="M7.500 5.300C6 5 5 5.800 5.100 7M1.400 8.100c1.300.4 2.300 0 2.700-.9M7.500 10.300c-1.300 0-2.200.6-2.100 1.700M8.500 5.500h1.300l1.400-1.200M8.500 8.700h3.800M8.500 11.300h1.200"/><g class="node"><circle cx="11.300" cy="4.300" r=".9"/><circle cx="12.600" cy="8.700" r=".9"/><circle cx="10.300" cy="11.300" r=".9"/></g>',
  synthetics:'<circle class="steel" cx="8" cy="8" r="7"/><circle class="cut" cx="8" cy="8" r="5"/><path class="wire" d="M3.500 8.500h2l1.500-3.500 2 6 1.500-2.500h2"/><circle class="gold" cx="12.500" cy="3.500" r="2"/>',
  // Authentication: a shield, a list, a person, a key, an identity card and a server with a seal.
  'auth-overview':'<path class="steel" d="M8 1l6 2v5c0 3.500-2.500 6-6 7-3.500-1-6-3.500-6-7V3z"/><path class="wire cut" d="M5 8l2.200 2.200L11 6"/>',
  'auth-log':'<path class="steel" d="M2 1h12v14H2z"/><path class="wire cut" d="M7 5h5M7 8h5M7 11h5"/><circle class="gold" cx="4.500" cy="5" r="1.200"/><circle class="gold" cx="4.500" cy="8" r="1.200"/><circle class="gold" cx="4.500" cy="11" r="1.200"/>',
  'auth-sessions':'<circle class="steel" cx="6" cy="4.500" r="3"/><path class="steel" d="M1 15c0-3.500 2-5.500 5-5.500s5 2 5 5.500z"/><circle class="gold" cx="12.500" cy="11.500" r="2.500"/>',
  'auth-signins':'<circle class="steel" cx="5" cy="8" r="4"/><circle class="cut" cx="5" cy="8" r="1.500"/><path class="gold" d="M9 7h6v2h-1v2h-2V9H9z"/>',
  'auth-identities':'<path class="steel" d="M1 3h14v10H1z"/><circle class="cut" cx="5" cy="7" r="1.800"/><path class="cut" d="M2.500 11.500c0-1.500 1-2.300 2.500-2.300s2.500.800 2.500 2.300z"/><path class="wire cut" d="M9.500 6.500h4M9.500 9.500h3"/>',
  'auth-servers':'<path class="steel" d="M1 2h10v4H1zm0 6h10v4H1z"/><path class="wire cut" d="M3 4h2M3 10h2"/><circle class="gold" cx="12.500" cy="10.500" r="2.500"/><path class="gold" d="M11.300 12.500v3l1.200-.900 1.200.900v-3z"/>',
  flows:'<path class="wire" d="M1 4h7l3 4h4M1 8h14M1 12h7l3-4"/><circle class="steel" cx="3" cy="4" r="2"/><circle class="steel" cx="3" cy="12" r="2"/><circle class="gold" cx="12" cy="8" r="2.6"/>',
  // The Security pages share this one drawn style, in the sidebar and in each page header.
  security:'<path class="steel" d="M1 3 8 0l7 3c0 7-2 10-7 13C3 13 1 10 1 3"/><path class="gold" d="M5 7.5h6v4.5H5z"/><path class="wire cut" d="M6.3 7.5V6a1.7 1.7 0 0 1 3.4 0v1.5"/>',
  cves:'<path class="wire" d="M4.5 7 2 5.5M11.5 7 14 5.5M4 10H1.2M12 10h2.8M4.5 12.5 2 14.5M11.5 12.5l2.5 2M6 2.2 5 .8M10 2.2l1-1.4"/><circle class="steel" cx="8" cy="3.6" r="2.3"/><ellipse fill="#ce5952" cx="8" cy="10" rx="4.2" ry="5"/><path class="wire cut" d="M8 5.6v9"/>',
  'vpn-clients':'<circle class="steel" cx="5" cy="4.500" r="3"/><path class="steel" d="M0 14c0-3.500 2-5 5-5s5 1.500 5 5z"/><path class="gold" d="M9.500 8.500H15V13H9.500z"/><path class="wire" d="M10.800 8.500V7a1.450 1.450 0 0 1 2.900 0v1.500"/>',
  vpn:'<path class="steel" d="M1 5h4v6H1zm10 0h4v6h-4z"/><path class="wire" d="M5 8h6"/><path class="gold" d="M6.5 6.5h3v3h-3z"/><path class="wire cut" d="M7.2 6.5V5.6a.8.8 0 0 1 1.6 0v.9"/>',
  firewall:'<path class="steel" d="M1 2h14v12H1z"/><path class="cut" d="M2 3h12v10H2z"/><path fill="#ce5952" d="M2 3h5v3H2zm7 0h5v3H9zM5 7h6v3H5zM2 10h5v3H2zm7 0h5v3H9z"/>',
  acls:'<path class="steel" d="M1 1h14v14H1z"/><path class="cut" d="M2 2h12v12H2z"/><path class="wire" d="M7 5h5M7 8h5M7 11h5"/><path class="leaf" d="M3 4h2v2H3zm0 3h2v2H3z"/><path fill="#ce5952" d="M3 10h2v2H3z"/>',
  backups: '<path class="gold" d="M1 2h5l2 2h7v10H1z"/><path class="wire cut" d="M8 12V6L5.5 8.5M8 6l2.5 2.5"/>',
  alerts: '<path class="gold" d="M1 12c4-4 0-9 6-10V0h2v2c6 1 2 6 6 10z"/><path class="steel" d="M6 13h4a2 2 0 0 1-4 0"/>',
  approvals: '<path class="steel" d="M1 1h11v14H1z"/><path class="cut" d="M2 2h9v12H2z"/><path class="wire" d="M4 5h5M4 8h3"/><circle class="leaf" cx="11.5" cy="11" r="4"/><path class="wire cut" d="m9.5 11 1.500 1.500 2.500-3"/>',
  'device-tests':'<path class="steel" d="M5 1h6v2h-1v4l4 6.500c.5 1-.2 2-1.300 2H3.300c-1.100 0-1.800-1-1.300-2L6 7V3H5z"/><path class="gold" d="M5.300 10h5.400l2 3.500H3.300z"/>',
  compliance: '<path class="leaf" d="M1 3 8 0l7 3c0 7-2 10-7 13C3 13 1 10 1 3"/><path class="wire cut" d="m5 8 2 2 4-5"/>',
  'switch-passwords': '<path class="steel" d="M0 9h16v6H0z"/><path class="cut" d="M1.500 10.500h6v3h-6z"/><circle class="leaf" cx="12.500" cy="12" r="1.300"/><path class="gold" d="M4.500 1a3 3 0 0 1 2.800 2H14v2h-1.500v1.500h-2V5H7.300a3 3 0 1 1-2.800-4"/><circle class="cut" cx="4.300" cy="4" r="1.100"/>',
  offboarded: '<path class="steel" d="M1 2h14v3H1zm1 4h12v8H2z"/><path class="cut" d="M5 8h6v2H5z"/>',
  members: '<path class="leaf" d="M8 13a4 4 0 1 1 8 0v1H8z"/><circle class="leaf" cx="12" cy="5" r="2.5"/><circle cx="5.5" cy="4" r="3.5"/><path d="M0 15v-1a5.5 5.5 0 0 1 11 0v1z"/>',
  audit: '<circle class="steel" cx="8" cy="8" r="7"/><path class="wire cut" d="M8 4v4l3 2"/>',
  vlans: '<path class="steel" d="M1 2h14v3H1zm0 4.5h14v3H1zM1 11h14v3H1z"/><circle class="gold" cx="3.5" cy="3.5" r=".9"/><circle class="leaf" cx="3.5" cy="8" r=".9"/><circle class="gold" cx="3.5" cy="12.5" r=".9"/>',
  lifecycle: '<path class="steel" d="M2 3h12v11H2z"/><path class="gold" d="M2 3h12v3H2zM4 1h2v3H4zm6 0h2v3h-2z"/><path class="leaf" d="m4.2 10 1.2-1.2 1.7 1.7 3.6-3.6 1.2 1.2-4.8 4.8z"/>',
  search: '<path class="steel" d="M9.300 10.700l1.400-1.400L15.500 14 14 15.500z"/><circle class="steel" cx="6.500" cy="6.500" r="6"/><circle class="cut" cx="6.500" cy="6.500" r="4.500"/><circle class="gold" cx="6.500" cy="6.500" r="1.800"/>',
  ipam: '<path class="steel" d="M1 2h4v4H1zm5 0h4v4H6zm5 0h4v4h-4zM1 7h4v4H1zm10 0h4v4h-4zM1 12h4v3H1zm5 0h4v3H6z"/><path class="leaf" d="M6 7h4v4H6z"/><path class="gold" d="M11 12h4v3h-4z"/>',
  notes: '<path class="gold" d="M1 1h14v9l-5 5H1z"/><path class="steel" d="M10 15v-5h5z"/><path class="wire" d="M4 4.500h8M4 7.500h8M4 10.500h4"/>',
  clients: '<path class="steel" d="M1 3h10v7H1z"/><path class="wire cut" d="M0 12h12"/><path class="leaf" d="M11 6h5v10h-5z"/><circle class="gold" cx="13.5" cy="14" r=".8"/>',
  events: '<path class="steel" d="M1 2h14v12H1z"/><path class="wire cut" d="M4 5h8M4 8h5M4 11h4"/><circle class="gold" cx="12" cy="11" r="3"/>',
  suspicious: '<circle class="steel" cx="6.5" cy="4" r="3"/><path class="steel" d="M0 14a6.5 6.5 0 0 1 11-4.7V14z"/><circle class="gold" cx="11.5" cy="11" r="3.2"/><circle class="cut" cx="11.5" cy="11" r="1.7"/><path class="wire" d="m13.8 13.3 2 2"/>',
  quarantine:'<path class="steel" d="M1 2h14v12H1z"/><path class="cut" d="M3 4h10v8H3z"/><path class="wire" d="M5.500 4v8M8 4v8M10.500 4v8"/><circle fill="#ce5952" cx="12.500" cy="12.500" r="2.500"/>',
  cables: '<path class="steel" d="M1 1h5v5H1zm9 9h5v5h-5z"/><path class="wire" d="M3.500 6v3.500a3 3 0 0 0 3 3H10"/><circle class="gold" cx="12.500" cy="4" r="3"/><path class="wire cut" d="M12.500 2.300v2M12.500 5.500v.2"/>',
  fabric: '<path class="wire" d="M4 4.500l-1 7M4 4.500l9 7M12 4.500l1 7M12 4.500l-9 7"/><path class="gold" d="M1.500 1h5v3.500h-5zM9.500 1h5v3.500h-5z"/><path class="steel" d="M.5 11.500h5V15h-5zM10.500 11.500h5V15h-5z"/>',
  threatintel:'<circle class="steel" cx="8" cy="8" r="6.500"/><path class="wire cut" d="M1.500 8h13M8 1.500c2.400 2 2.400 11 0 13M8 1.500c-2.400 2-2.400 11 0 13"/><circle fill="#ce5952" cx="12" cy="4.500" r="2.600"/>',
  'firewall-rules':'<path class="steel" d="M1 1h14v3.500H1zM1 6.200h14v3.500H1zM1 11.500h7V15H1z"/><path class="cut" d="M3 2.300h6v1H3zM3 7.500h6v1H3zM3 12.700h3v1H3z"/><path class="wire gold" d="M9.500 13l1.800 1.800L15 11"/>',
  // A shield with the three states of the overview: look, clear, no data.
  'sec-overview': '<path class="steel" d="M1 3 8 0l7 3c0 7-2 10-7 13C3 13 1 10 1 3"/><circle fill="#ce5952" cx="8" cy="4.800" r="1.400"/><circle class="gold" cx="8" cy="8.300" r="1.400"/><circle fill="#6c7a89" cx="8" cy="11.800" r="1.400"/>',
  'lan-threats': '<path class="steel" d="M1 1h6v5H1zm8 0h6v5H9zM5 10h6v5H5z"/><path class="wire" d="M4 6v2h8V6M8 8v2"/><circle fill="#ce5952" cx="12.500" cy="11.500" r="3"/><path class="wire cut" d="M12.500 9.800v2M12.500 13v.2"/>',
  'wl-overview': '<path class="steel" d="M1 1h14v14H1z"/><path class="cut" d="M2 2h12v12H2z"/><path class="leaf" d="M3.5 9h2v3.5h-2z"/><path class="gold" d="M7 6h2v6.5H7z"/><path class="leaf" d="M10.5 3.5h2v9h-2z"/>',
  aps: '<path class="steel" d="M2 9h12v5H2z"/><circle class="leaf" cx="5" cy="11.5" r="1"/><path class="wire" d="M4.5 6.5a5 5 0 0 1 7 0M2.5 4.2a8 8 0 0 1 11 0"/><circle class="gold" cx="8" cy="8" r="1"/>',
  ssids: '<path class="wire" d="M1.5 6a9.5 9.5 0 0 1 13 0M4 8.8a6 6 0 0 1 8 0"/><circle class="gold" cx="8" cy="12" r="1.8"/><path class="leaf" d="M11 11h5v4h-5z"/>',
  'wl-health': '<path class="wire" d="M1 5.500a10 10 0 0 1 14 0M3.500 8.300a6.500 6.500 0 0 1 9 0"/><circle class="gold" cx="8" cy="11.500" r="1.500"/><path class="steel" d="M9 9h7v7H9z"/><path class="wire cut" d="M10 12.500h1.200l.9-2 1.200 3.500.8-1.500h1"/>',
  'wl-rf': '<path class="steel" d="M1 14h14v1H1z"/><path class="leaf" d="M1 14c2.5 0 2.5-9 4-9s1.500 9 4 9z"/><path class="gold" d="M6.500 14c2.500 0 2.500-12 4.500-12s2 12 4.500 12z"/>',
  'wl-air': '<circle class="steel" cx="8" cy="8" r="7"/><circle class="cut" cx="8" cy="8" r="5.800"/><path class="wire" d="M8 8 12.500 4"/><circle class="gold" cx="8" cy="8" r="1.300"/><circle fill="#ce5952" cx="5" cy="5.500" r="1.200"/><circle class="leaf" cx="10.500" cy="11" r="1"/>',
  'wl-events': '<path class="steel" d="M2 1h12v14H2z"/><path class="wire cut" d="M4.500 4.500h7M4.500 7.500h4"/><path class="gold" d="M7 9h7v6H7z"/><path class="wire cut" d="M8.800 9V8a1.700 1.700 0 0 1 3.400 0v1"/>',
  'wl-gauge': '<path class="steel" d="M0 12a8 8 0 0 1 16 0v1H0z"/><path class="cut" d="M2 12a6 6 0 0 1 12 0z"/><path class="leaf" d="M2 12a6 6 0 0 1 2-4.500L8 12z"/><path fill="#ce5952" d="M14 12a6 6 0 0 0-2-4.500L8 12z"/><path class="wire" d="M8 12l2.500-5"/><circle class="gold" cx="8" cy="12" r="1.400"/>',
  'wl-fail': '<path fill="#ce5952" d="M1 3 8 0l7 3c0 7-2 10-7 13C3 13 1 10 1 3"/><path class="cut" d="M5 7.500h6V12H5z"/><path class="wire cut" d="M6.300 7.500V6a1.700 1.700 0 0 1 3.400 0v1.500"/><circle fill="#ce5952" cx="8" cy="9.800" r=".9"/>',
  'wl-trend': '<path class="wire" d="M1.500 1v13.500H15"/><path class="wire" style="--ink:#41965f" d="M4 11l3-3.500 2.500 2L14 4"/><circle class="gold" cx="7" cy="7.500" r="1.200"/><circle class="gold" cx="14" cy="4" r="1.200"/>',
  esxi: '<path class="steel" d="M1 1h14v5H1zm0 9h14v5H1z"/><path class="cut" d="M2.500 2.500h5v2h-5zm0 9h5v2h-5z"/><path class="wire" d="M8 6v4"/><circle class="leaf" cx="12" cy="3.500" r="1.300"/><circle class="gold" cx="12" cy="12.500" r="1.300"/>',
  ups: '<path class="steel" d="M1 4h12v9H1z"/><path class="steel" d="M13 6.5h2.5v4H13z"/><path class="cut" d="M2 5h10v7H2z"/><path class="gold" d="M8 5.6 4.6 9.2h2.3l-1 2.3L9.6 7.8H7.4z"/>',
  internet: '<circle class="steel" cx="8" cy="8" r="7"/><path class="wire cut" d="M1.500 8h13M8 1.500c-4.500 4-4.500 9 0 13M8 1.500c4.500 4 4.500 9 0 13"/><circle class="leaf" cx="12.500" cy="12.500" r="2.800"/>',
  history: '<circle class="steel" cx="8" cy="8" r="7"/><circle class="cut" cx="8" cy="8" r="5.500"/><path class="wire" d="M8 4.500V8l2.800 1.800"/><path class="gold" d="M0 3.500h5v1.800H0z"/><path class="leaf" d="M0 1h1.800v4.300H0z"/>',
  capacity: '<path class="steel" d="M1 1h14v14H1z"/><path class="cut" d="M2 2h12v12H2z"/><path class="gold" d="M2 4h12v1.200H2z"/><path class="leaf" d="M3.500 10.500h2V14h-2zM7 8.500h2V14H7zM10.500 6.500h2V14h-2z"/>',
  reports: '<path class="steel" d="M2 0h8l4 4v12H2z"/><path class="cut" d="M3 1h6.500v3.500H13V15H3z"/><path class="leaf" d="M4.500 10h1.800v3.500H4.500z"/><path class="gold" d="M7.200 7.500H9v6H7.200z"/><path class="leaf" d="M9.900 9h1.800v4.500H9.900z"/>',
  incidents: '<path class="wire" d="M4 3.500h5.500a2.500 2.500 0 0 1 2.500 2.500v1M4 8h3M4 12.500h5.500a2.500 2.500 0 0 0 2.500-2.500V9"/><circle class="steel" cx="3" cy="3.500" r="2"/><circle class="gold" cx="3" cy="8" r="2"/><circle class="steel" cx="3" cy="12.500" r="2"/><circle fill="#ce5952" cx="11.500" cy="8" r="3"/>',
  timeline: '<path class="wire" d="M4 1v14M6.500 3.500H14M6.500 8h5M6.500 12.500H13"/><circle class="steel" cx="4" cy="3.500" r="2"/><circle class="gold" cx="4" cy="8" r="2.300"/><circle class="leaf" cx="4" cy="12.500" r="2"/>',
  outages: '<path class="steel" d="M8 0a6 6 0 0 1 6 6c0 4-3 7-6 10C5 13 2 10 2 6a6 6 0 0 1 6-6"/><circle class="cut" cx="8" cy="6" r="4.300"/><path class="gold" d="M9 2.200 5.600 6.700h2.100L7 9.800l3.400-4.500H8.300z"/>',
  speedtest: '<path class="steel" d="M0 12.500a8 8 0 0 1 16 0v.5H0z"/><path class="cut" d="M2.500 12.500a5.500 5.500 0 0 1 11 0z"/><path class="leaf" d="M11.900 8.600a5.500 5.500 0 0 1 1.600 3.900H8z"/><path class="wire" d="M8 12.500l3.200-4.300"/><circle class="gold" cx="8" cy="12.500" r="1.500"/>',
  ping:'<path class="steel" d="M1 5h5v6H1zM11 6.500h4v3h-4z"/><path class="cut" d="M2 6h3v4H2z"/><path class="wire" d="M6.500 6.500h3.500M8.700 5.200L10 6.500 8.700 7.800M10.500 10.500H7M8.300 9.200L7 10.500l1.300 1.300"/><circle class="gold" cx="3.500" cy="8" r="1"/>',
  segmentation:'<path class="steel" d="M1 1h5.500v5.500H1zM1 9.500h5.500V15H1z"/><path class="gold" d="M11 4.500h4v7h-4z"/><path class="wire cut" d="M8.700 1v14"/>',
  exposure:'<circle class="steel" cx="6.800" cy="6.800" r="6.300"/><circle class="cut" cx="6.800" cy="6.800" r="4.300"/><circle class="gold" cx="6.800" cy="6.800" r="1.700"/><path class="gold" d="m11.200 12.600 1.400-1.400 3 3-1.400 1.400z"/>',
  plugins:'<path class="steel" d="M2 6h9v8H2z"/><path class="cut" d="M3.500 7.500h6v5h-6z"/><path class="steel" d="M4.500 6a2 2 0 0 1 4 0zM11 8a2 2 0 0 1 0 4z"/><path class="gold" d="M12 1h1.500v2H15.500v1.500H13.500v2H12v-2h-2V3h2z"/>',
  flare:'<path class="wire" d="M8 0v3M2.300 2.300l2.200 2.200M13.700 2.300l-2.200 2.200M0 8h3M13 8h3M2.300 13.700l2.200-2.200M13.700 13.700l-2.200-2.200M8 13v3"/><circle class="steel" cx="8" cy="8" r="4.500"/><circle class="gold" cx="8" cy="8" r="2.500"/>',
  decoys:'<path class="steel" d="M1 2h14v9H1z"/><path class="cut" d="M2 3h12v7H2z"/><path class="steel" d="M5 12.500h6V14H5z"/><circle class="gold" cx="8" cy="6.500" r="2.600"/><circle class="cut" cx="8" cy="6.500" r="1.100"/>',
  intrusion:'<path class="steel" d="M8 0.500 14.500 3v5c0 3.800-2.700 6.300-6.500 7.500C4.200 14.300 1.500 11.800 1.500 8V3z"/><path class="gold" d="M8 4.200 11.800 11H4.200z"/><path class="cut" d="M7.500 6.500h1v2.300h-1zm0 2.900h1v1h-1z"/>',
  dnslookups:'<path class="steel" d="M1.500 2h13v4.500h-13zm0 6h7v4.500h-7z"/><path class="cut" d="M3.500 4.250h1M3.500 10.250h1"/><circle class="gold" cx="11.500" cy="11" r="2.800"/><path class="wire" d="m13.500 13 1.700 1.700"/>',
  decrypted:'<path class="wire" d="M4 7V4.500a3 3 0 0 1 5.800-1"/><path class="steel" d="M2 7h9v8H2z"/><circle class="gold" cx="11" cy="10" r="3"/><circle class="cut" cx="11" cy="10" r="1.500"/><path class="wire" d="m13.200 12.200 2 2"/>',
  'packet-captures':'<path class="steel" d="M1 2h14v9H1z"/><path class="cut" d="M2 3h12v7H2z"/><path class="leaf" d="M3 5h3v1.500H3zM3 7.500h5V9H3z"/><path class="gold" d="M7.200 11h1.600v2H12v2H4v-2h3.200z"/><circle class="wire" cx="11" cy="6.500" r="2"/>',
  tasks: '<path class="steel" d="M1 3h14v12H1z"/><path class="gold" d="M1 3h14v3H1z"/><path class="wire cut" d="M4 1v3m8-3v3"/><circle class="leaf" cx="10.5" cy="11" r="3"/><path class="wire cut" d="M10.5 9.5V11l1 1"/>',
};
// Navigation artwork is served locally in a 6×6 sheet. Keep vector icons for admin-only tools.
const illustratedIcons = new Set(["dashboard","organizations","locations","monitoring","noc","devices","interfaces","wireless","wired","routing","diagram","wizards","recommendations","commands","syslog","health","inventory","firmware","site","settings","release","polling","account"]);
// The same objects as plain outlines, for themes with a calm menu (appearance.css, "The Stratum theme").
// Both drawings are in the page, so that switching the theme needs no new one.
const outlineIcons = {
  dashboard: icons.dashboard,
  organizations: icons.building,
  locations: icons.pin,
  monitoring: icons.activity,
  account: icons.user,
  noc: 'M3 4h18v12H3zM8 20h8M12 16v4M7 11l3-3 2 2 4-3',
  devices: 'M3 5h18v6H3zM3 13h18v6H3zM7 8h.01M7 16h.01M11 8h6M11 16h6',
  interfaces: icons.ports,
  wireless: icons.wifi,
  wired: icons.plug,
  routing: icons.routing,
  diagram: icons.topology,
  wizards: icons.wand,
  recommendations: 'M9 18h6M10 21h4M8.500 15a6 6 0 1 1 7 0v1h-7z',
  commands: icons.console,
  syslog: icons.list,
  health: icons.pulse,
  inventory: icons.archive,
  firmware: icons.chip,
  site: 'M4 6h9m4 0h3M4 12h3m4 0h9M4 18h11m4 0h1M15 4v4M9 10v4M17 16v4',
  settings: icons.gear,
  release: 'M12 3l1.800 5.200L19 10l-5.200 1.800L12 17l-1.800-5.200L5 10l5.200-1.800zM19 16v4M17 18h4',
  polling: icons.sync,
  calls: 'M6 3h3l2 5-2.500 1.500a11 11 0 0 0 6 6L16 13l5 2v3a3 3 0 0 1-3 3A15 15 0 0 1 3 6a3 3 0 0 1 3-3',
  setup: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M15.500 8.500l-2 5-5 2 2-5z',
  automations: 'M13 2 5 13h6l-1 9 9-12h-6z',
  'connector-traffic': 'M7 20V4M3 8l4-4 4 4M17 4v16M13 16l4 4 4-4',
  'connector-stock': 'M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5M12 12v10',
  'connector-updates': icons.sync,
  connectors: 'M3 14h18v6H3zM7 17h.01M11 17h6M12 14v-3M8.500 8.500a5 5 0 0 1 7 0M5.500 5.500a9 9 0 0 1 13 0',
  synthetics: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M6 12h3l2-4 2 8 2-4h3',
  'auth-overview': icons.shield,
  'auth-log': icons.list,
  'auth-sessions': 'M16 20v-1a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v1M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M17 11l2 2 3-4',
  'auth-signins': 'M14 4h6v16h-6M3 12h11m-4-4 4 4-4 4',
  'auth-identities': 'M3 5h18v14H3zM10.500 10a2 2 0 1 1-4 0 2 2 0 0 1 4 0M5.500 16q3-4 6 0M15 10h3M15 14h3',
  'auth-servers': 'M3 4h18v6H3zM3 14h9M3 14v6h8M7 7h.01M7 17h.01M19 16a2.500 2.500 0 1 1-5 0 2.500 2.500 0 0 1 5 0M15 18.500V22l1.500-1 1.500 1v-3.500',
  flows: 'M3 7h13m-4-4 4 4-4 4M21 17H8m4-4-4 4 4 4',
  security: icons.lock,
  cves: 'M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3M21 12h-5M8 8 5 5M16 8l3-3M8 16l-3 3M16 16l3 3M12 11v8M9.500 6 8 3M14.500 6 16 3',
  'vpn-clients': 'M14 20v-1a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v1M11.500 8a3.500 3.500 0 1 1-7 0 3.500 3.500 0 0 1 7 0M15 11h7v6h-7zM16.500 11V9.500a2 2 0 0 1 4 0V11',
  vpn: 'M3 9h4v6H3zM17 9h4v6h-4zM7 12h2M15 12h2M9 10h6v5H9zM10.500 10V8.500a1.500 1.500 0 0 1 3 0V10',
  firewall: 'M3 4h18v16H3zM3 9.300h18M3 14.700h18M9 4v5.300M15 9.300v5.400M9 14.700V20',
  acls: 'M10 6h11M10 12h11M10 18h11M3 6l1.500 1.500L7 5M3 12l1.500 1.500L7 11M3.500 16.500l3 3M6.500 16.500l-3 3',
  backups: 'M4 6q0-3 8-3t8 3-8 3-8-3M4 6v12q0 3 8 3t8-3V6M4 12q0 3 8 3t8-3',
  alerts: icons.bell,
  approvals: 'M9 3h6v3H9zM15 4.500h4V21H5V4.500h4M9 13.500l2 2 4-4.500',
  'device-tests': 'M9 3h6M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3M7.500 15h9',
  compliance: icons.shield,
  'switch-passwords': 'M12 8a4.500 4.500 0 1 1-9 0 4.500 4.500 0 0 1 9 0M11 11l9 9M17 17l2.500-2.500M14 14l2-2',
  offboarded: icons.archive,
  members: 'M15 20v-1a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v1M12 8a3.500 3.500 0 1 1-7 0 3.500 3.500 0 0 1 7 0M16 4.700a3.500 3.500 0 0 1 0 6.600M22 20v-1a4 4 0 0 0-3-3.900',
  audit: 'M14 3H5v18h14V8zM14 3v5h5M9 13h6M9 17h4',
  vlans: 'M12 3l9 5-9 5-9-5zM3 12.500l9 5 9-5M3 17l9 5 9-5',
  lifecycle: 'M4 5h16v16H4zM4 10h16M8 3v4M16 3v4M9 15l2 2 4-4',
  search: icons.search,
  ipam: 'M4 9h16M4 15h16M10 3 8 21M16 3l-2 18',
  notes: 'M5 3h14v12l-6 6H5zM19 15h-6v6M9 8h6M9 12h4',
  clients: 'M3 5h13v10H3zM1 19h12M16 10h6v10h-6zM19 17h.01',
  events: 'M4 4h16v16H4zM8 9h8M8 13h5M8 17h3',
  suspicious: 'M13 20H3v-1a5 5 0 0 1 5-5h3M12 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M20 16a3 3 0 1 1-6 0 3 3 0 0 1 6 0M19.200 18.200 22 21',
  quarantine: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M5 5l14 14',
  cables: 'M6 3v5M10 3v5M4 8h8v3a4 4 0 0 1-8 0zM8 15v1a4 4 0 0 0 8 0V9a3 3 0 0 1 5 0v11',
  fabric: 'M4 3h5v5H4zM15 3h5v5h-5zM4 16h5v5H4zM15 16h5v5h-5zM6.500 8v8M17.500 8v8M8 8l8 8M16 8l-8 8',
  threatintel: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10M12 2v5M12 17v5M2 12h5M17 12h5',
  'firewall-rules': 'M3 5h18M3 10h18M3 15h8M3 20h6M14 17.500l2.500 2.500 4.500-5',
  'sec-overview': icons.shield,
  'lan-threats': 'M9 3h6v5H9zM3 16h6v5H3zM12 8v4M6 16v-4h10M18 14l4 7h-8zM18 17v1.500',
  'wl-overview': icons.bars,
  aps: 'M4 15h16v5H4zM8 17.500h.01M8.500 11.500a5 5 0 0 1 7 0M5.500 8a9.500 9.500 0 0 1 13 0',
  ssids: icons.wifi,
  'wl-health': icons.pulse,
  'wl-rf': 'M2 19c4 0 3-13 6-13s2 13 6 13M10 19c4 0 3-9 6-9s2 9 6 9',
  'wl-air': 'M12 13v8M12 11h.01M8.500 14.500a5 5 0 0 1 0-7M15.500 7.500a5 5 0 0 1 0 7M5.500 17.500a9 9 0 0 1 0-13M18.500 4.500a9 9 0 0 1 0 13',
  'wl-events': icons.list,
  'wl-gauge': 'M3 18a9 9 0 1 1 18 0M12 18l4-6',
  'wl-fail': icons.warning,
  'wl-trend': 'M3 3v18h18M7 15l4-5 3 3 6-7',
  esxi: 'M3 3h18v7H3zM3 14h18v7H3zM7 6.500h.01M7 17.500h.01M12 10v4',
  ups: 'M2 7h17v10H2zM22 10v4M11.500 8.500l-3 4h4l-2 3',
  internet: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M2 12h20M12 2c-5 5-5 15 0 20M12 2c5 5 5 15 0 20',
  history: icons.history,
  capacity: 'M4 20V12M10 20V8M16 20v-6M22 20H2M3 5h18',
  reports: 'M14 3H5v18h14V8zM14 3v5h5M9 17v-3M12 17v-6M15 17v-4',
  incidents: icons.warning,
  timeline: 'M6 4v16M10 6h10M10 12h7M10 18h9M6 6h.01M6 12h.01M6 18h.01',
  outages: 'M13 2 5 13h6l-1 9 9-12h-6z',
  speedtest: 'M3 18a9 9 0 1 1 18 0M12 18l4-6',
  ping: 'M3 12h4M17 12h4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8M12 3v1M12 20v1',
  segmentation: 'M4 4h6v6H4zM4 14h6v6H4zM17 8h4v8h-4zM13.500 3v18',
  exposure: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM15 15l6 6M10 7v6M7 10h6',
  plugins: icons.plug,
  flare: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2',
  decoys: icons.eye,
  intrusion: 'M12 2Q7 5 3 5v5q0 8 9 12 9-4 9-12V5q-4 0-9-3ZM12 8v5M12 16v.1',
  dnslookups: 'M3 4h18v6H3zM3 14h7M3 14v6h8M7 7h.01M7 17h.01M19 16a2.500 2.500 0 1 1-5 0 2.500 2.500 0 0 1 5 0M18.500 18 21 20.500',
  decrypted: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 7.500-2M12 15v2',
  'packet-captures': 'M3 4h18v12H3zM7 8h5M7 12h8M12 16v4M8 20h8',
  tasks: 'M4 5h16v16H4zM4 10h16M8 3v4M16 3v4M12 13v3l2 1'
};
const outline = name => outlineIcons[name] ? `<svg class="line" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${outlineIcons[name]}"/></svg>` : '';
const securityPages = ['sec-overview','security','acls','cves','exposure','segmentation','suspicious','lan-threats','quarantine','firewall-rules','firewall','decrypted','intrusion','decoys','flare','dnslookups','threatintel'];
function objectIcon(name) {
  if(illustratedIcons.has(name))return `<i class="object-icon illustrated art-${name}" aria-hidden="true">${outline(name)}</i>`;
  return `<svg class="object-icon" viewBox="0 0 16 16" aria-hidden="true">${navigationIcons[name]}${outline(name)}</svg>`;
}
// The connector's logo: a brain whose right half is wired like a circuit board. It takes
// the theme's own accent, so it is readable on every background. navigationIcons.connectors
// is the same drawing for 16 pixels, docs/connector-logo.svg the one for the guides.
const sensorLogo = () => `<svg class="sensor-logo" viewBox="0 0 64 64" aria-hidden="true"><path class="lobe a" d="M30.6 11C30 6.600 24.800 5 21.500 7.800 16.800 6.600 12.800 9.600 13 14 8.300 15 6.300 19.500 8 23.400 4.400 26 3.900 31.300 6.700 34.800 4.600 39.300 6.700 44.300 11.300 45.700 12 50.300 16.300 53 20.600 51.600 23.200 55.800 29.800 55 30.600 50Z"/><path class="lobe b" transform="matrix(-1 0 0 1 64 0)" d="M30.6 11C30 6.600 24.800 5 21.500 7.800 16.800 6.600 12.800 9.600 13 14 8.300 15 6.300 19.500 8 23.400 4.400 26 3.900 31.300 6.700 34.800 4.600 39.300 6.700 44.300 11.300 45.700 12 50.300 16.300 53 20.600 51.600 23.200 55.800 29.800 55 30.600 50Z"/><path class="fold" d="M30.500 19.500C25.500 18.500 21.500 21.500 22.500 26M13 14c4.200-.6 6.800 1.800 6.300 5.300M8 23.400c4.300-1.200 7.600 1.200 7.500 5.300M6.700 34.800c4.300 1.400 8.300-.6 9.300-4M30.500 31.500c-3.800-.4-6.500 1.300-7.200 4.200M30.500 41c-5-.4-8.300 2.200-7.700 6.300M11.300 45.700c3.700.2 6.600-2.600 6-6.400"/><path class="fold" d="M33.500 20H39l4.200-4.200M33.500 30H50M39.500 30l5 5.500M33.500 40.500H41l4.500 4.500"/><g class="node"><circle cx="45" cy="14.500" r="2.700"/><circle cx="52" cy="30" r="2.700"/><circle cx="46.300" cy="37.200" r="2.700"/><circle cx="47" cy="46.500" r="2.700"/></g></svg>`;
document.querySelectorAll('[data-sensor-logo]').forEach(el => el.outerHTML = sensorLogo());
// Stored actions and installed connectors use the word of the code. This shows the name instead.
const shownName = text => String(text ?? '').replace(/(?<![\w.\/-])(?:(?:site )?connector|Stratum Sensor)(s?)(?![\w.\/-])/gi,(all,many) => many ? 'Stratum Relays' : 'Stratum Relay');
document.querySelectorAll('[data-nav-icon]').forEach(el => el.outerHTML = objectIcon(el.dataset.navIcon));
function icon(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[name]}"/></svg>`;
}
document.querySelectorAll('[data-icon]').forEach(el => el.outerHTML = icon(el.dataset.icon));
// Safe in text and in quoted attributes: device-reported names (LLDP, DHCP) are untrusted.
const escapeText = value => String(value ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
  .replaceAll('"','&quot;').replaceAll("'",'&#39;')
  .replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const date = stamp => stamp ? new Date(stamp*1000).toLocaleString() : '—';
// Uptime as the device reported it at the last poll, with the restart moment.
function uptimeText(v){
  const s=v?.uptime_seconds;
  if (!Number.isInteger(s) || s<0 || !v.stamp) return '—';
  const d=Math.floor(s/86400), h=Math.floor(s%86400/3600), m=Math.floor(s%3600/60);
  const span=d ? `${d} day${d===1?'':'s'} ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  return span+' · restarted '+date(v.stamp-s);
}
const day = stamp => stamp ? new Date(stamp*1000).toLocaleDateString() : '—';
const form = id => Object.fromEntries(new FormData($(id)));
const now = () => Date.now()/1000;
const titles = {'auth-overview':'Authentication','auth-log':'RADIUS log','auth-sessions':'Sessions','auth-signins':'Sign-ins and failures','auth-identities':'Users and devices','auth-servers':'RADIUS servers and certificates',account:'Your account',reports:'Weekly reports','switch-passwords':'Device logins',setup:'Getting started','sec-overview':'Security overview',security:'Port security',acls:'Access control lists',cves:'CVEs and patching',exposure:'Exposure scan',segmentation:'Segmentation', flare:'Stratum Flare',suspicious:'Suspicious clients','lan-threats':'Rogue DHCP and ARP spoofing',quarantine:'Quarantine',monitoring:'Stratum Pulse',recommendations:'Recommendations',automations:'Stratum Flow',syslog:'Syslog and traps','connector-traffic':'Stratum Relay traffic',connectors:'Stratum Relays','connector-stock':'Relays in stock','connector-updates':'Stratum Relay updates',firewall:'Firewall logs','firewall-rules':'Firewall rules',decrypted:'Decrypted traffic',intrusion:'Intrusion detection',dnslookups:'DNS lookups',decoys:'Stratum Deception',plugins:'Plugins',threatintel:'Threat intelligence',flows:'Flow analysis',synthetics:'Synthetic monitoring',calls:'Call quality',vpn:'VPN tunnels','vpn-clients':'Client VPN',esxi:'Virtual hosts',ups:'UPS power',cables:'Cables and optics',fabric:'VXLAN fabric',speedtest:'Speed test',ping:'Ping and traceroute','packet-captures':'Packet capture',events:'System log',commands:'Command helper',notes:'Notes',compliance:'Compliance','device-tests':'Device testing',firmware:'Firmware',alerts:'Alerts',backups:'Config backups',approvals:'Approvals',offboarded:'Offboarded switches',wizards:'Wizards',dashboard:'Network-wide',noc:'NOC dashboard','site-clients':'Clients',vlans:'VLANs',ipam:'IP addresses',search:'Search',lifecycle:'Lifecycle',internet:'Internet connection',timeline:'Timeline',incidents:'Incidents',outages:'Outages in the area',history:'History',capacity:'Capacity',tasks:'Scheduled tasks',discovered:'Stratum Discover',routing:'Routing',health:'Health',diagram:'Network diagram',settings:'Settings',locations:'Sites',inventory:'Inventory',site:'Site settings',devices:'Devices', wireless:'Wireless', 'wl-overview':'Wireless overview', 'wl-health':'Wi-Fi health', 'wl-rf':'RF and channels', 'wl-air':'Nearby networks', 'wl-events':'Wireless events and sign-ins', aps:'Access points', ssids:'Configured SSIDs', interfaces:'Interfaces', audit:'Audit log',organizations:'Organizations',members:'Administrators'};
// Platform names, roles and capabilities come from the registry in platforms.py (platforms.js).
const platforms = Object.fromEntries(Object.entries(platformRegistry).map(([id,p])=>[id,p.label]));
const apiNames = Object.fromEntries(Object.entries(platformRegistry).map(([id,p])=>[id,p.api]));
const can = (platform,capability) => !!platformRegistry[platform]?.capabilities.includes(capability);
const directoryPages = ['organizations','locations','members','site'];
// Organization pages cover every site, like an organization menu. Every other page
// works on the one site chosen in the site selector.
const orgPages = ['account','search','notes','setup','reports','capacity','organizations','locations','health','connectors','connector-stock','connector-updates','plugins','connector-traffic','flare','inventory','switch-passwords','lifecycle','firmware','members','audit','settings','events'];
const orgPage = name => orgPages.includes(name);
let currentUser = {}, locations = [], members = [], platformAdmin = false;
// Manages the whole organization: a platform administrator, or Full organization access.
let organizationAdmin = false;
// Console state lives in the URL hash so a refresh, a shared link or Back and Forward
// return to the same view. The hash leaves relative asset and API paths intact behind a proxy prefix.
const routeKeys = ['org','site','q','state','sort','dir','device','port','wall','platform','box','tab'];
function readRoute() {
  const [path,query=''] = location.hash.replace(/^#\/?/,'').split('?');
  const params = new URLSearchParams(query);
  // Updates moved into Settings. Old links still open it.
  return {page:path==='updates' ? 'settings' : path,...Object.fromEntries(routeKeys.map(key=>[key,params.get(key) || '']))};
}
function setHash(hash,push=false) {
  try { history[push ? 'pushState' : 'replaceState'](null,'',hash || location.pathname + location.search) } catch {}
}
const refreshEvery = 15000;
let lastSync = 0, failures = 0, nextRefresh = 0;
let tenant = location.protocol === 'file:' ? '' : readRoute().org || sessionStorage.getItem('stratum.org') || '';
// The site chosen for site pages. It is kept per organization and sent to the server,
// which uses it for accounts that only have access to some sites.
const siteKey = () => 'stratum.site.' + (tenant || 'demo');
let siteChoice = readRoute().site || sessionStorage.getItem(siteKey()) || '';
function pickSite(name) {
  const names = locations.map(s=>s.name);
  if (currentUser.sites) return currentUser.scope;
  return [name,siteChoice,sessionStorage.getItem(siteKey())].find(n=>n && names.includes(n)) || names[0] || '';
}
function chooseSite(name) {
  siteChoice = name;
  try { sessionStorage.setItem(siteKey(),name) } catch {}
}
const labels = {online:'Online',partial:'Partial',stale:'Stale',error:'Poll error',pending:'Pending',ignored:'Marked offline'};
let guideHidden = false; // Someone hid the getting started guide (setup_guide.js).
let devices = [], admin = false, enrollmentEnabled = false, page = 'dashboard', selected = '';
let offset = 0, sort = -1, ascending = true, epoch = 0, graphId = 0, detailId = 0;
const pageSize = 20;

function message(id, text = '') {
  $(id).textContent = text;
  $(id).hidden = !text;
}
function connection(state, text) {
  $('connection').className = state;
  $('connection').textContent = text;
}
// ---------------------------------------------------------------- buttons that show their work
// A pressed button belongs to the requests its click starts, also one after another. While
// they run it shows a spinner. It shows a check only when the server confirmed that a change
// was saved: never after a failure, for work that was only queued, or for a button that
// removes or stops something. Those stay as they are.
const press = (() => {
  const REMOVES = /^(delete|remove|revoke|cancel|stop|disable|turn off|shut|restart|reboot|reset|reload|offboard|quarantine|block|erase|wipe|clear|archive|disconnect|end |replace|hold|forget|mark offline|log out|sign out|save to startup)/i;
  const SAVED = /^(save( (key|schedule|address|pin|picture|allowlist|dashboard|trust|time zone|site settings|platform settings))?|acknowledge|mark as (known|handled|fixed|expected|ended))$/i;
  const plain = b => b.matches('.danger') || REMOVES.test(b.textContent.trim());
  // Work that was accepted but is not done.
  const waits = r => !r || ['job','jobs','task','run','approval','queued'].some(k => r[k]) || /^(queued|pending|waiting|running|scheduled|staging|started)$/i.test(r.state || r.status || '');
  let now = null, clear = 0;
  // Everything a click starts happens before the next timer.
  const hold = work => { now = work; clearTimeout(clear); clear = setTimeout(() => { now = null }) };
  function show(b,state) {
    b.classList.toggle('working',state==='working'); b.classList.toggle('saved',state==='saved');
    if (state==='working') { b.setAttribute('aria-busy','true'); b.classList.toggle('lead',b.firstChild?.nodeName==='svg') } else b.removeAttribute('aria-busy');
  }
  function end(work) {
    const {button:b,label,above} = work, saved = work.wrote && !work.waits && !work.failed && SAVED.test(label);
    clearTimeout(work.soon); work.soon = 0;
    show(b);
    if (b.type==='checkbox' && work.wrote && work.failed) b.checked = work.was;
    if (!saved) return;
    // Saving often draws the page again. The check then goes to the same button there.
    let to = b;
    if (!b.isConnected) {
      const same = [...above.find(e => e.isConnected && e!==document.body)?.querySelectorAll('button') || []].filter(e => e.textContent.trim()===label && e.offsetWidth);
      if (same.length!==1) return;
      to = same[0];
    }
    to.classList.toggle('lead',to.firstChild?.nodeName==='svg');
    show(to,'saved');
    setTimeout(() => { if (to.classList.contains('saved')) show(to) },1800);
  }
  for (const kind of ['pointerover','pointerdown']) document.addEventListener(kind,e => { const b = e.target.closest?.('button'); if (b) { b.toggleAttribute('data-plain',plain(b)); b.toggleAttribute('data-wide',b.offsetWidth>480) } },true);
  document.addEventListener('click',e => {
    const b = e.target.closest?.('button');
    if (!b || plain(b) || b.matches('.icon,.link,[role],[aria-pressed],[aria-expanded],[data-page],nav *,#scope-bar *')) { now = null; return }
    const above = [];
    for (let up=b.parentElement;up;up=up.parentElement) above.push(up);
    hold({button:b,label:b.textContent.trim(),above,open:0});
  },true);
  // A checkbox or switch that saves at once waits in the same way, and goes back if that fails.
  document.addEventListener('change',e => {
    const box = e.target;
    if (box.type==='checkbox') hold({button:box,label:'',above:[],open:0,was:!box.checked});
  },true);
  return {
    // Hands the request back unchanged, and follows it for the button that started it.
    follow(request,writes) {
      const work = now;
      if (!work) return request;
      work.open++;
      // A quick answer needs no spinner.
      work.soon ||= setTimeout(() => show(work.button,'working'),150);
      const settle = (ok,r) => {
        work.open--;
        if (!ok) work.failed = true;
        if (writes) { work.wrote = true; work.waits ||= waits(r) }
        hold(work);
        // The next request of the same click starts before this timer.
        setTimeout(() => { if (!work.open) end(work) });
      };
      request.then(r => settle(r!==null,r),() => settle(false));
      return request;
    }
  };
})();
// A soft light on the border of the card under the mouse, and on the cards beside it.
(() => {
  const CARDS = '.panel,.fw-card,.ups-card,.access-card,.task-card,.trend-card,.pin-card,.op-grid>button', REACH = 240;
  const may = matchMedia('(hover:hover) and (pointer:fine) and (prefers-reduced-motion:no-preference)');
  let at = null, frame = 0, lit = new Set();
  // Only a card with the same plain border all around. A colored edge means something and stays.
  function ready(card) {
    if (card.classList.contains('lit')) return true;
    const s = getComputedStyle(card), sides = ['Top','Right','Bottom','Left'];
    if (s.backgroundImage!=='none' || sides.some(x => s[`border${x}Width`]!=='1px' || s[`border${x}Color`]!==s.borderTopColor)) return false;
    card.style.setProperty('--lit-line',s.borderTopColor);
    card.style.setProperty('--lit-fill',s.backgroundColor);
    return true;
  }
  function draw() {
    frame = 0;
    const card = may.matches && at?.target.isConnected && at.target.closest?.(CARDS), near = new Set();
    if (card) {
      const row = [card,...[...card.parentElement.children].filter(x => x!==card && x.matches(CARDS)).slice(0,24)];
      // All sizes are read first, then written, so the page is laid out once.
      const boxes = row.map(x => x.getBoundingClientRect());
      row.forEach((x,i) => {
        const b = boxes[i], dx = Math.max(b.left-at.x,0,at.x-b.right), dy = Math.max(b.top-at.y,0,at.y-b.bottom);
        if (!b.width || Math.hypot(dx,dy)>REACH || !ready(x)) return;
        near.add(x);
        x.style.setProperty('--lit-x',`${Math.round(at.x-b.left)}px`); x.style.setProperty('--lit-y',`${Math.round(at.y-b.top)}px`);
        x.classList.add('lit');
      });
    }
    for (const x of lit) if (!near.has(x)) { x.classList.remove('lit'); for (const v of ['line','fill','x','y']) x.style.removeProperty('--lit-'+v) }
    lit = near;
  }
  const ask = () => { frame ||= requestAnimationFrame(draw) };
  document.addEventListener('pointermove',e => { if (e.pointerType==='mouse' && may.matches) { at = {x:e.clientX,y:e.clientY,target:e.target}; ask() } },{passive:true});
  document.documentElement.addEventListener('pointerleave',() => { at = null; ask() });
  // After scrolling the light waits for the next move. A new theme brings new colors.
  addEventListener('scroll',() => { if (lit.size) { at = null; ask() } },{passive:true,capture:true});
  new MutationObserver(() => { at = null; ask() }).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
})();
function api(path, data, signal) { return press.follow(callApi(path,data,signal),!!data) }
async function callApi(path, data, signal) {
  if (location.protocol === 'file:') {
    if (data || !window.previewData) throw Error('This action needs Stratum Core.');
    return window.previewData(path,tenant);
  }
  const options = data ? {
    method:'POST', headers:{'Content-Type':'application/json','X-Stratum':'1'}, body:JSON.stringify(data)
  } : {};
  if (tenant) options.headers = {...options.headers,'X-Stratum-Organization':tenant};
  if (siteChoice) options.headers = {...options.headers,'X-Stratum-Site':encodeURIComponent(siteChoice)};
  let r;
  try {
    r = await fetch('./' + path, {...options, signal:signal || AbortSignal.timeout(15000)});
  } catch {
    throw Error('Cannot reach Stratum Core. Check the connection and retry.');
  }
  if (r.status === 403 && path === 'inventory' && tenant) {
    sessionStorage.removeItem('stratum.org');
    // Drop an unavailable organization from a shared link so the reload cannot repeat this request.
    if (readRoute().org) setHash('#/' + readRoute().page);
    location.reload();
    return null;
  }
  if (r.status === 401 && path !== 'login') {
    tenant = '';
    sessionStorage.removeItem('stratum.org');
    if (!$('shell').hidden) location.reload();
    return null;
  }
  const body = await r.json().catch(() => null);
  if (r.status === 403 && body?.confirm) {
    // Signed in for days, and away for a while: this change needs a passkey or password.
    await signin.confirm();
    return api(path,data,signal);
  }
  if (!r.ok || !body) {
    const error = Error(typeof body?.detail === 'string' ? body.detail : 'Stratum API unavailable. Check the server and URL.');
    error.status = r.status;
    error.body = body;
    throw error;
  }
  // Something was changed, so the marks of the page on the screen may be out of date.
  if (data && typeof securityOverview !== 'undefined') securityOverview.stale();
  return body;
}
async function connect() {
  if (location.protocol === 'file:') {
    $('login').hidden = true;
    $('local').hidden = false;
    connection('offline', 'Preview only');
    $('demo').onclick = () => {
      $('demo').disabled = true;
      const script = document.createElement('script');
      script.src = './demo.js';
      script.onload = () => {
        $('simulation').hidden = false;
        $('logout').hidden = true;
        $('exit-demo').onclick = () => location.reload();
        showConsole(window.previewData('inventory'));
      };
      script.onerror = () => {
        $('demo').textContent = 'Demo unavailable · check demo.js';
      };
      document.head.append(script);
    };
    return;
  }
  try {
    const result = await api('inventory');
    if (result) showConsole(result);
    connection('ready','Server connected');
    $('credentials').disabled = false;
    signInOptions();
  } catch (e) {
    if (e.status === 403 && !e.body?.access) {
      // Signed in, but nothing to open. The server works: say why, and let another account sign in.
      connection('ready','Server connected');
      $('credentials').disabled = false;
      message('login-error',e.message);
      signInOptions();
      return;
    }
    connection('offline','Server unavailable');
    message('login-error',e.message);
    setTimeout(() => {message('login-error');connect()}, 10000);
  }
}
// Single sign-on buttons (Settings → Authentication). The password form stays as
// the break-glass path for local accounts.
const microsoftMark = '<svg class="ms-mark" viewBox="0 0 21 21" aria-hidden="true"><path fill="#f25022" d="M0 0h10v10H0z"/><path fill="#7fba00" d="M11 0h10v10H11z"/><path fill="#00a4ef" d="M0 11h10v10H0z"/><path fill="#ffb900" d="M11 11h10v10H11z"/></svg>';
async function signInOptions() {
  let options;
  try { options = await api('auth/providers') } catch (err) { if (err.body?.access) message('login-error',err.message); return }
  if (!options) { message('login-error','Your sign-in expired. Reload the page to sign in again.'); return }
  plainHttp(options.secure_url);
  if (accessSignIn(options.access || {})) { $('keep-row').hidden = $('passkey-login').hidden = true; return }
  $('passkey-login').hidden = !(signin.supported && options.passkeys);
  $('passkey-login').innerHTML = `${icon('lock')}Sign in with ${escapeText(signin.name)}`;
  $('keep-row').hidden = !options.keep_days;
  $('keep-text').textContent = `Keep me signed in on this device for ${options.keep_days === 1 ? 'a day' : options.keep_days+' days'}`;
  $('keep').checked = !!options.keep_days && keepChoice();
  const list = options?.providers || [];
  const box = $('sso-options');
  box.hidden = !list.length;
  box.innerHTML = list.map(p=>`<a class="sso-button" href="./auth/sso/${encodeURIComponent(p.id)}/start" data-sso>${p.vendor==='entra' ? microsoftMark : icon('shield')}Sign in with ${escapeText(p.label)}</a>`).join('')
    + (list.length ? `<p class="sso-divider"><span>${options.local==='admins' ? 'Administrator break-glass sign-in' : 'Or use a Stratum account'}</span></p>` : '');
}
// Without https a password can be read on its way, unless it never leaves this computer.
function plainHttp(secure) {
  const open = location.protocol === 'http:' && !['localhost','127.0.0.1','[::1]'].includes(location.hostname);
  $('plain-http').hidden = !open;
  if (open) $('plain-http').innerHTML = 'This connection is not encrypted. Others on the network can read your password. '
    + (/^https:\/\//.test(secure || '') ? `<a href="${escapeText(secure)}">Open the secure address</a>` : 'Ask your administrator for the https address.');
}
// The last choice on this device. The phone app starts with yes.
function keepChoice() {
  try {
    const last = localStorage.getItem('stratum.keep');
    return last ? last === '1' : matchMedia('(display-mode: standalone)').matches || (sessionStorage.getItem('stratum.return') || '').startsWith('app');
  } catch { return false }
}
const keepSignedIn = () => {
  const keep = $('keep').checked && !$('keep-row').hidden;
  if (!$('keep-row').hidden) try { localStorage.setItem('stratum.keep',keep ? '1' : '0') } catch {}
  return keep;
};
$('sso-options').addEventListener('click', e => {
  const link = e.target.closest('[data-sso]');
  if (link) link.href = link.href.split('?')[0] + (keepSignedIn() ? '?keep=1' : '');
});
$('passkey-login').onclick = async e => {
  message('login-error');
  const button = e.currentTarget;
  button.disabled = true;
  try {
    await signin.login(keepSignedIn());
    const result = await api('inventory');
    if (!result) throw Error('Session unavailable. Use HTTPS and allow cookies.');
    showConsole(result);
  } catch (err) { message('login-error',err.message) }
  finally { button.disabled = false }
};
// Cloudflare Access (cf_access.py): on an Access address Cloudflare already
// signed the person in with Microsoft 365, so Stratum opens without a second
// sign-in. Returns true when the password form is not offered here.
function accessSignIn(access) {
  $('login').hidden = access.password === false;
  const box = $('access-sign-in');
  box.hidden = !access.state || ['none','missing'].includes(access.state) && access.password !== false;
  const say = (text, action='') => { box.innerHTML = `<p>${escapeText(text)}</p>${action}` };
  if (access.state === 'ready') {
    say(`Signing you in as ${access.email}…`);
    accessSession();
  } else if (access.state === 'signed_out') {
    say(`You signed out of Stratum. Cloudflare Access still knows you as ${access.email}.`,
      '<button type="button" class="primary" id="access-again">Sign in again</button>');
    $('access-again').onclick = accessSession;
  } else if (['pending','unlinked','bound','error'].includes(access.state)) {
    const text = access.state === 'bound' ? `Signed in to Cloudflare Access as ${access.email}. Sign-in here is not switched on yet.`
      : (access.email ? `Signed in to Cloudflare Access as ${access.email}. ` : '') + (access.message || '');
    say(text, access.logout ? `<a class="sso-button" href="${escapeText(access.logout)}">Use another account</a>` : '');
  } else if (access.password === false) {
    say('Open Stratum at your organization\'s address to sign in with Microsoft 365.');
  }
  return access.password === false || access.state === 'ready';
}
async function accessSession() {
  try {
    await api('auth/access/session',{});
    const result = await api('inventory');
    if (result) showConsole(result);
  } catch (err) {
    $('access-sign-in').innerHTML = `<p>${escapeText(err.message)}</p>`;
  }
}
$('reveal').onclick = () => {
  const show = $('password').type === 'password';
  $('password').type = show ? 'text' : 'password';
  $('reveal').setAttribute('aria-label',show ? 'Hide password' : 'Show password');
  $('reveal').innerHTML = icon(show ? 'hidden' : 'eye');
};
$('login').onsubmit = async e => {
  e.preventDefault();
  message('login-error');
  const data = form('login');
  $('credentials').disabled = true;
  if (!data.code) delete data.code;
  data.keep = keepSignedIn();
  try {
    const signed = await api('login',data);
    if (signed?.mfa_setup) {
      // The password was right. Two-step sign-in must be set up before the console opens.
      $('login').reset();
      showSecondFactor(false);
      openAccount();
      return;
    }
    $('login').reset();
    showSecondFactor(false);
    const result = await api('inventory');
    if (!result) throw Error('Session unavailable. Use HTTPS and allow cookies.');
    showConsole(result);
  } catch (err) {
    if (err.body?.mfa) {
      const first = $('mfa-step').hidden;
      showSecondFactor(true);
      message('login-error',first ? '' : err.message);
      if (!first) $('code').value = '';
    } else {
      message('login-error',err.message);
    }
  } finally {
    $('credentials').disabled = false;
    if (!$('mfa-step').hidden) $('code').focus();
  }
};
function showSecondFactor(on) {
  $('mfa-step').hidden = !on;
  $('code').disabled = !on;
  $('code').required = on;
}
$('logout').onclick = async () => {
  try {
    // Alerts this browser gets as the phone app (mobile.js) belong to the account leaving.
    const phone = localStorage.getItem('stratum.app.phone');
    if (phone) { await api('mobile/phones/remove',{id:phone}).catch(()=>{}); localStorage.removeItem('stratum.app.phone') }
    const out = await api('logout',{});
    openGroups.set([]);
    setHash('');
    // Signed in through Cloudflare Access: end that session too.
    if (out?.access_logout) location.assign(out.access_logout); else location.reload();
  }
  catch (e) {message('warning',e.message)}
};
// Your picture and name at the top of the sidebar.
function showIdentity() {
  const name = currentUser.display_name || currentUser.name;
  $('identity').textContent = name;
  $('account-open').title = name+' · '+roleName()+' · Your account';
}
function showConsole(result) {
  // The phone app (mobile.js) sends people here to sign in, and gets them back.
  let back = '';
  try { back = sessionStorage.getItem('stratum.return') || ''; sessionStorage.removeItem('stratum.return') } catch {}
  if (/^app(#[\w/?=&%.+~-]*)?$/.test(back)) { location.replace('./'+back); return }
  currentUser = result.user;
  platformAdmin = !!currentUser.platform_admin;
  tenant = currentUser.tenant || '';
  locations = result.sites || [];
  admin = result.user.role === 'admin';
  organizationAdmin = admin && !currentUser.scope;
  document.querySelectorAll('.platform').forEach(el=>el.hidden=!platformAdmin);
  $('vpc-open').hidden = !admin && location.protocol!=='file:';
  enrollmentEnabled = result.enrollment_enabled;
  guideHidden = !!result.guide_hidden;
  $('access').hidden = true;
  $('shell').hidden = false;
  currentUser.display_name = result.display_name || '';
  showIdentity();
  currentUser.picture = result.picture || '';
  paintAvatar($('avatar'), currentUser.name, currentUser.picture);
  $('role').textContent = roleName();
  document.querySelectorAll('.admin').forEach(el => el.hidden = !admin);
  setPlugins(result);
  layoutNavigation();
  setDevices(result.devices);
  window.reloadVpc?.(); window.refreshChanges?.(); window.refreshApprovals?.();
  if (tenant && location.protocol !== 'file:') sessionStorage.setItem('stratum.org',tenant);
  applyRoute();
  showRelease(result.release_seen);
  // Somebody came from a relay's own page to sign in there (connector_web.js).
  connectorWeb.answer().catch(() => {});
}

// The installed bundle supplies public notes without contacting an update service.
let announcedRelease = false;
function showRelease(seen) {
  const button=$('release-open');
  if(typeof stratumReleases==='undefined'||!stratumReleases.length){button.hidden=true;return}
  const current=stratumReleases[0], dialog=$('release-notes'), select=$('release-version');
  button.querySelector('small').textContent=current.version;
  button.title='What’s new · Stratum '+current.version;
  function open(automatic){
    const previous=stratumReleases.findIndex(r=>r.id===seen);
    const missed=automatic && previous>1 ? stratumReleases.slice(0,previous) : [];
    select.replaceChildren(...stratumReleases.map((r,i)=>new Option('Version '+r.version,String(i))));
    if(missed.length)select.prepend(new Option('Since your last sign-in','all',true,true));
    $('release-installed').textContent='Installed · '+current.version;
    select.onchange=()=>{
      const versions=select.value==='all'?missed:[stratumReleases[Number(select.value)]];
      $('release-date').textContent=new Date(versions[0].date+'T12:00:00Z').toLocaleDateString(undefined,
        {year:'numeric',month:'short',day:'numeric',timeZone:'UTC'});
      const section=(name,title,key)=>{
        const items=versions.flatMap(r=>r[key]);
        if(!items.length)return '';
        return `<section><h3>${icon(name)}${title}</h3><ul>${items.map(line=>'<li>'+escapeText(line)+'</li>').join('')}</ul></section>`;
      };
      $('release-content').innerHTML=section('spark','Features and improvements','features')+section('check','Bug fixes','fixes');
      $('release-content').scrollTop=0;
    };
    select.onchange();
    dialog.showModal();
    if(!preview() && seen!==current.id){
      const previousId=seen||'';
      dialog.addEventListener('close',async()=>{
        try{
          await api('account/release-seen',{release:current.id,previous:previousId});
          seen=current.id;
        }catch{message('warning','Could not save this. You may see these notes again.')}
      },{once:true});
    }
  }
  button.onclick=()=>open(false);
  if(!announcedRelease && !preview() && seen!==current.id && !$('shell').classList.contains('wall')){
    announcedRelease=true;
    open(true);
  }
}
function roleName() {
  if (platformAdmin) return 'Platform admin';
  if (currentUser.access === 'full') return 'Org admin';
  if (currentUser.access === 'read') return 'Org read-only';
  return {full:'Site admin',read:'Site read-only',monitor:'Site monitor-only'}[currentUser.privilege] || 'Viewer';
}
function setDevices(data) {
  devices = data;
  // A hosted UniFi controller's address names the controller and the UniFi site
  // (unifi_hosted.js). Lists show where it is instead.
  if (typeof unifiHosted!=='undefined') for (const d of devices) {
    const hosted = unifiHosted.describe(d);
    if (hosted) { d.hosted = hosted; d.address = hosted.where }
    // Its switch whose private address another customer uses too carries its UniFi id behind it (unifi_members.py).
    else if (d.parent && d.platform==='unifi-device') d.address = String(d.address).split('/')[0].replace(/^none$/,'No address');
  }
  // So does a matched Meraki network's (meraki_networks.js). A switch whose private
  // address another customer uses too carries its serial behind it (meraki.py).
  if (typeof merakiNetworks!=='undefined') for (const d of devices) {
    const network = merakiNetworks.describe(d);
    if (network) { d.merakiNetwork = network; d.address = 'Meraki dashboard' }
    else if (d.parent && /^meraki-/.test(d.platform)) d.address = String(d.address).split('/')[0].replace(/^none$/,'No address');
  }
  // A UniFi switch is never due itself: its console's poll brings its state. While the
  // console cannot be read, that state is old, however good it was.
  const consoles = new Map(devices.filter(d=>d.platform==='unifi').map(d=>[d.id,d]));
  for (const d of devices) {
    const from = d.platform==='unifi-device' && consoles.get(d.parent);
    d.unread = !!from && ['stale','error'].includes(status(from)) && now()-(d.latest.stamp||0)>300;
  }
  $('tenant').replaceChildren(...currentUser.organizations.map(o=>new Option(o.name,o.id)));
  $('tenant').value = currentUser.tenant;
  const sites = locations.map(s=>s.name);
  // There is no all-sites view on site pages. Organization pages use the hidden
  // organization-wide entry, so every page reads one value for its scope.
  const whole = new Option('Organization-wide','');
  whole.hidden = true;
  $('site').replaceChildren(whole,...sites.map(s=>new Option(s,s)));
  $('site').value = orgPage(page) ? '' : pickSite($('site').value);
  $('sites').replaceChildren(...sites.map(s => new Option(s,s)));
  $('count').textContent = scoped().length;
  lastSync = Date.now();
  nextRefresh = lastSync + refreshEvery;
  failures = 0;
  freshness();
}
function scoped() {
  return devices.filter(d => !$('site').value || d.site === $('site').value);
}
// Rows name their site only where a list can hold several: with one site chosen it is the same on every row.
const severalSites = () => !$('site').value && locations.length > 1;
// An administrator marked it as offline (offline.py): listed, but never counted or judged.
const inUse = d => !d.offline_at;
// Its last readings are old: the poll is overdue, or nobody polls it.
const noReport = d => ['stale','ignored'].includes(status(d));
function status(d) {
  if (!inUse(d)) return 'ignored';
  if (!d.latest.stamp) return 'pending';
  if (d.unread) return 'stale';
  if (d.due && now() > d.due + 60) return 'stale';
  return Object.hasOwn(labels,d.latest.status) ? d.latest.status : 'pending';
}
function connected(p) {
  return ['connected','up'].includes(String(p.state).toLowerCase());
}
function ports(rows) {
  return rows.flatMap(d => noReport(d) ? [] : (d.latest.ports || []).map(p => ({d,p})));
}
const isController = d => platformRegistry[d.platform]?.role === 'controller';
const isFirewall = d => platformRegistry[d.platform]?.role === 'firewall';
// The way out of a site. A Meraki MX is read through its dashboard, not over SNMP.
const isGateway = d => isFirewall(d) || d.platform==='meraki-mx';
// The entry that reads the same MX over SNMP from the site (meraki_reporting.py). It has its
// interfaces and their traffic, and is shown as a part of the MX, not as a second firewall.
const mxSnmpName = d => (d.name.replace(/[^\w.-]+/g,'-').slice(0,58)||'mx')+'-snmp';
const mxSnmp = d => d.platform!=='meraki-mx' ? null : devices.find(x=>x.platform==='firewall' && x.site===d.site && x.name===mxSnmpName(d));
const isMxSnmp = d => d.platform==='firewall' && d.name.endsWith('-snmp') && devices.some(x=>x.platform==='meraki-mx' && x.site===d.site && mxSnmpName(x)===d.name);
const isUps = d => platformRegistry[d.platform]?.role === 'ups';
// A virtualization host (VMware ESXi and others): its ports are physical adapters, not a switch face.
const isHost = d => platformRegistry[d.platform]?.role === 'host';
// Read over SNMP: every firewall, and switches added as SNMP.
const snmpPolled = d => isFirewall(d) || platformRegistry[d.platform]?.api === 'SNMP (read-only)';
const wirelessView = () => page === 'wireless' || page === 'aps' || page === 'ssids';
const formatCount = n => Number.isInteger(n) ? n.toLocaleString() : '—';
// `note` and the bar are shown by the default theme only (appearance.css).
function metric(filter, title, value, style='', total=null, note='') {
  const denominator = total === null ? '' : `<small> / ${formatCount(total)}</small>`;
  return `<button class="metric ${style}" data-filter="${filter}">
    <span>${title}</span><strong>${formatCount(value)}${denominator}</strong>${note ? `<em>${note}</em>` : ''}${total && value !== null ? `<i class="metric-bar" style="--part:${100*value/total}%"></i>` : ''}</button>`;
}
function overview() {
  const all = scoped(), rows = all.filter(inUse);
  const states = Object.keys(labels).map(key => [key,rows.filter(d => status(d) === key).length]);
  const links = ports(rows);
  const locked = links.filter(({d,p})=>p.security_locked && ['online','partial'].includes(status(d)));
  const alerts = $('port-lockouts');
  alerts.hidden = !locked.length;
  const warning = locked.length ? `${alertArt('lock')}<strong>Port security · ${locked.length} ${locked.length===1?'port':'ports'} locked</strong>
    ${locked.slice(0,3).map(({d,p})=>`<button data-device="${escapeText(d.id)}" data-interface="${escapeText(p.port)}">
      ${escapeText(d.name)} · ${escapeText(p.port)}${icon('right')}</button>`).join('')}
    <button data-page="security">Port security</button>` : '';
  if(alerts.contentKey!==warning){alerts.innerHTML=warning;alerts.contentKey=warning}
  const count = Object.fromEntries(states);
  const reporting = rows.some(d=>!noReport(d) && Array.isArray(d.latest.ports));
  const troubled = count.partial+count.stale+count.error, used = links.filter(({p})=>connected(p)).length;
  // One device down never reads as 100%.
  const share = (n,of) => (n===of ? 100 : Math.min(99,Math.round(100*n/of)))+'%';
  $('metrics').innerHTML =
    metric('','Devices',rows.length) +
    metric('online','Online',count.online,'online',null,rows.length ? share(count.online,rows.length) : '') +
    metric('attention','Needs attention',troubled,troubled ? 'attention' : 'attention none',null,rows.length && !troubled ? 'Healthy' : '') +
    metric('connected','Connected ports',reporting ? used : null,
      'wide',reporting ? links.length : null,reporting && links.length ? share(used,links.length)+' in use' : '');
  const segmented = states.filter(([,n])=>n).length>1;
  let sum = 0;
  const arcs = states.map(([key,n]) => {
    const length = rows.length ? n * 100 / rows.length : 0;
    const gap = segmented ? Math.min(.85,length/4) : 0;
    const arc = `<circle class="${key}" cx="60" cy="60" r="50" pathLength="100"
      stroke="var(--tone)" stroke-dasharray="${length-gap} ${100-length+gap}" stroke-dashoffset="-${sum+gap/2}"/>`;
    sum += length;
    return n ? arc : '';
  });
  $('distribution').innerHTML = `<div class="ring">
    <svg viewBox="0 0 120 120" fill="none" stroke-width="10" aria-hidden="true">
    <circle cx="60" cy="60" r="50" stroke="var(--line)"/>${arcs.join('')}</svg>
    <div><strong>${rows.length ? Math.round(100*count.online/rows.length)+'%' : '—'}</strong><small>Online</small></div></div>
    <div id="breakdown">${states.filter(([key])=>key!=='ignored').concat(all.length>rows.length ? [['ignored',all.length-rows.length]] : [])
    .map(([key,n]) => `<button data-filter="${key}">${badge(key)}<b>${n}</b></button>`).join('')}</div>`;
}
// Shown while something is read: the layers of the logo, drawing themselves (motion.css).
const strata = () => '<svg class="strata" viewBox="0 0 48 48" aria-hidden="true"><path pathLength="1" d="M24 5 43 15 24 25 5 15Z"/><path pathLength="1" d="M5 24 24 34 43 24"/><path pathLength="1" d="M5 33 24 43 43 33"/></svg>';
function empty(glyph,heading,text,action='') {
  return `<div class="empty">${/^(?:Loading|Reading) /.test(heading) ? strata() : icon(glyph)}<b>${heading}</b><p>${escapeText(text)}</p>${action}</div>`;
}
// One look for every page the offline demo cannot show.
function demoOnly(heading,text) {
  return `<section class="panel">${empty('dashboard',heading+' is not in the demo',text)}</section>`;
}
let stacked = false;
function drawActivity(buckets,hours,peak) {
  const area = $('activity');
  const toggle = $('chart-type');
  toggle.disabled = false;
  toggle.title = stacked ? 'Show trend' : 'Show stacked bars';
  toggle.setAttribute('aria-label',toggle.title);
  toggle.innerHTML = icon(stacked ? 'activity' : 'bars');
  toggle.onclick = () => {
    stacked = !stacked;
    drawActivity(buckets,hours,peak);
  };
  area.innerHTML = pollPlot(buckets,hours,stacked,peak);
  const read = el => {
    area.querySelector('.legend').hidden = !!el;
    $('readout').hidden = !el;
    $('readout').textContent = el?.getAttribute('aria-label') || '';
  };
  area.querySelectorAll('button').forEach(el => {
    el.onfocus = el.onmouseenter = el.onclick = () => read(el);
    el.onblur = el.onmouseleave = () => read(null);
  });
}
async function activity() {
  const id = ++graphId;
  const area = $('activity');
  const noData = empty('activity','No polls in this period','The chart fills in as switches report.');
  $('chart-type').disabled = true;
  $('chart-type').onclick = null;
  if (!scoped().length) {area.innerHTML = noData;return}
  const hours = $('range').value;
  const params = new URLSearchParams({hours,site:$('site').value});
  try {
    const data = await api('activity?' + params);
    if (id !== graphId || !data) return;
    const peak = Math.max(...data.buckets.map(b => b.online+b.error+b.partial));
    if (!peak) {area.innerHTML = noData;return}
    drawActivity(data.buckets,hours,peak);
  } catch(e) {
    if (id === graphId) area.innerHTML = empty('warning','Chart unavailable',e.message);
  }
}

function badge(state) {
  return `<span class="badge ${state}">${labels[state]}</span>`;
}
function linkName(value) {
  switch (String(value).toLowerCase()) {
    case 'connected': return 'Connected';
    case 'notconnect': return 'Not connected';
    case 'up': return 'Up';
    case 'down': return 'Down';
    case 'disabled': return 'Disabled';
    case 'err-disabled': return 'Error disabled';
    default: return value;
  }
}
function linkBadge(p,model) {
  const tone = switchFace.state(p);
  if(p.security_locked)return `<span class="port-status security-lock">${switchFace.glyph('fault',switchFace.optical(model,p.port))}Locked</span>`;
  const reduced = tone==='slow' ? ' · 10/100' : '';
  return `<span class="port-status">${switchFace.glyph(tone,switchFace.optical(model,p.port))}${escapeText(linkName(p.state))}${reduced}</span>`;
}
// A list of ports repeats the device on every row, so it leaves the note sign out.
function deviceLink(d,noted=true) {
  return `<button data-device="${escapeText(d.id)}">${objectIcon(isHost(d)?'esxi':isUps(d)?'ups':isGateway(d)?'firewall':isController(d)?'wireless':'devices')}<span>${escapeText(d.name)}</span>${noted ? notesView.mark('device',d.id) : ''}</button>`;
}
function apState(p) {
  return p.joined===true ? 'joined' : p.joined===false ? 'unjoined' : 'unknown';
}
const joinLabels = {joined:'Joined',unjoined:'Not joined',unknown:'Unknown'};
function apLink(d,p) {
  const name = escapeText(p.name || p.address || 'Unnamed AP');
  if (!p.id) return name;
  return `<button class="ap-link" data-ap="${escapeText(p.id)}" data-controller="${escapeText(d.id)}">
    <span>${name}</span>${notesView.mark('ap',d.id,p.id)}${icon('right')}</button>`;
}
function apBadge(p) {
  const state = apState(p);
  return `<span class="badge ${state}">${joinLabels[state]}</span>`;
}
function lastPoll(d) {
  if (!d.latest.stamp) return !inUse(d) ? '—' : d.until_at > now() ? 'Polling' : 'Queued';
  const age = Math.max(0,Math.floor(now()-d.latest.stamp));
  const value = age < 60 ? age+'s' : age < 3600 ? Math.floor(age/60)+'m' :
    age < 86400 ? Math.floor(age/3600)+'h' : Math.floor(age/86400)+'d';
  return `<time title="${date(d.latest.stamp)}">${value} ago</time>`;
}
function table(headers,rows,sortable=false) {
  const heading = headers.map((title,i) => {
    if (!sortable) return '<th>'+title+'</th>';
    const active = i === sort;
    const direction = ascending ? 'ascending' : 'descending';
    return `<th aria-sort="${active ? direction : 'none'}"><button data-sort="${i}">${title}${icon(active ? ascending ? 'up' : 'down' : 'sort')}</button></th>`;
  });
  const body = rows.map(row=>'<tr>'+row.map((cell,i)=>`<td data-column="${headers[i]}">${cell}</td>`).join('')+'</tr>');
  return '<div class="scroll"><table><thead><tr>'+heading.join('')+'</tr></thead><tbody>'+body.join('')+'</tbody></table></div>';
}
const collator = new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
let wlanRequest=0, wlanRows=[], wlanLoading=false;
const wlanStates={enabled:'Enabled',disabled:'Disabled',unknown:'Unknown'};
const wlanState=r=>r.enabled==null?'unknown':r.enabled?'enabled':'disabled';
function wlanBadge(r) {
  const state=wlanState(r);
  return '<span class="badge '+(r.enabled?'online':'pending')+'">'+wlanStates[state]+'</span>';
}
async function loadNetworks() {
  const request=++wlanRequest, controllers=scoped().filter(isController);
  wlanRows=[];
  wlanLoading=true;
  $('ssid-note').textContent='';
  drawTable();
  const data=await api('wireless/ssids?site='+encodeURIComponent($('site').value)).catch(()=>null);
  if(request!==wlanRequest || page!=='ssids') return;
  const missing=[];
  for(const d of controllers) {
    const report=data?.[d.id];
    if(!report) missing.push(d.name);
    else wlanRows.push(...report.networks.map(r=>({...r,d,stamp:report.stamp})));
  }
  $('ssid-note').textContent=missing.length?'Configuration unavailable for '+missing.join(', ')+'. Check the last poll, controller permissions and Stratum Relay version.':'Includes idle and disabled networks.';
  wlanLoading=false;
  drawTable();
}
// Bits per second as people read them: 950 kb/s, 12.4 Mb/s, 1.2 Gb/s.
function bitRate(n) {
  if (n==null || !Number.isFinite(Number(n))) return '—';
  n=Number(n);
  const units=['b/s','kb/s','Mb/s','Gb/s','Tb/s'];
  let i=0;
  while (n>=1000 && i<units.length-1) { n/=1000; i++ }
  return (i&&n<100?n.toFixed(1):Math.round(n))+' '+units[i];
}
function portMode(p) {
  if (p.mode==='trunk'||String(p.vlan).toLowerCase()==='trunk') return 'Trunk';
  if (p.mode==='routed'||String(p.vlan).toLowerCase()==='routed') return 'Routed';
  if (p.mode==='access') return 'Access';
  if (!p.vlan && p.address) return 'Routed';
  return p.vlan ? 'VLAN '+p.vlan : 'Unknown';
}
function portInventory(state) {
  const list=scoped().filter(d=>!isController(d)&&d.latest.ports?.length);
  const picker=$('port-switch'), prior=picker.value;
  const signature=JSON.stringify(list.map(d=>[d.id,d.name]));
  if (picker.dataset.signature!==signature) {
    picker.dataset.signature=signature;
    picker.replaceChildren(new Option('All switches',''),...list.map(d=>new Option(d.name,d.id)));
    picker.value=list.some(d=>d.id===prior)?prior:'';
  }
  const all=ports(list.filter(d=>!picker.value||d.id===picker.value));
  const match=(p,key)=>!key || (key==='trunk'?portMode(p)==='Trunk':key==='down'?!connected(p):monitor.includesPort(p,null,key));
  for (const b of $('port-scopes').querySelectorAll('button')) {
    const key=b.dataset.state;
    b.setAttribute('aria-pressed',String(key===state));
    b.querySelector('b').textContent=formatCount(all.filter(({p})=>match(p,key)).length);
  }
  return all.filter(({p})=>match(p,state));
}
function portCells({p,d}) {
  const detail=v=>v!=null&&v!==''?'<small class="port-sub">'+escapeText(v)+'</small>':'';
  const mode=portMode(p), native=p.native_vlan??p.native;
  const network=detail([p.address||'',mode==='Access'&&p.vlan?'VLAN '+p.vlan:'',mode==='Trunk'&&native?'Native '+native:'',p.vni?'VNI '+p.vni:'',p.tagged?.length?'Tagged '+p.tagged.join(', '):''].filter(Boolean).join(' · '));
  const editable=(admin||preview())&&(!d.parent||portConfig.capable(d)) && (portConfig.capable(d) || ['nxos','iosxe'].includes(d.platform));
  const action=editable?'<button class="port-action" data-configure="'+escapeText(d.id)+'" data-port="'+escapeText(p.port)+'" aria-label="Configure '+escapeText(d.name+' '+p.port)+'">'+icon('configure')+'Configure</button>':
    '<button class="port-action" data-device="'+escapeText(d.id)+'" data-interface="'+escapeText(p.port)+'">Details</button>';
  const traffic=p.rx_bps==null&&p.tx_bps==null?'<span class="port-rate">—</span>':
    `<span class="port-rate">↓ ${escapeText(bitRate(p.rx_bps))}</span><small class="port-sub">↑ ${escapeText(bitRate(p.tx_bps))}</small>`;
  return [portConfig.pickBox(d,p)+portLink(p,d)+detail(p.description),deviceLink(d,false)+detail(severalSites()?d.site:null),linkBadge(p,d.latest.model)+detail(p.speed),traffic,
    escapeText(mode)+network,formatCount(p.mac_count)+detail(p.security_locked?'Locked':p.secure_count?'Secured':null),lastPoll(d),action];
}
$('port-switch').onchange=()=>{offset=0;drawTable()};
$('port-scopes').onclick=e=>{
  const b=e.target.closest('button[data-state]');
  if(!b)return;
  $('state').value=b.dataset.state;
  $('state').onchange();
};
function drawTable() {
  const q = $('search').value.trim().toLowerCase();
  const state = $('state').value;
  let headers, rows, values, cells;
  if (page === 'ssids') {
    headers=['SSID','State','Profile','Controller','Platform','Site','Last poll'];
    rows=wlanRows.filter(r=>!state || wlanState(r)===state);
    values=r=>[r.ssid,wlanStates[wlanState(r)],r.profile,r.d.name,platforms[r.d.platform],r.d.site,r.stamp,r.site];
    cells=r=>['<strong class="ssid-name">'+escapeText(r.ssid)+'</strong>',wlanBadge(r),escapeText(r.profile),deviceLink(r.d),
      escapeText(platforms[r.d.platform]),escapeText(r.d.site+(r.site&&r.site!==r.d.site?' / '+r.site:'')),date(r.stamp)];
  } else if (page === 'aps') {
    headers = ['Access point','Join status','Address','Controller','Site','Last poll'];
    rows = scoped().filter(d=>isController(d) && !noReport(d))
      .flatMap(d=>(d.latest.access_points || []).map(p=>({d,p})))
      .filter(({p})=>!state || apState(p)===state);
    values = ({p,d})=>[p.name,joinLabels[apState(p)],p.address,d.name,d.site,d.latest.stamp];
    cells = ({p,d})=>[apLink(d,p),apBadge(p),escapeText(p.address),deviceLink(d),escapeText(d.site),lastPoll(d)];
  } else if (page === 'interfaces') {
    headers = ['Interface','Switch','Link','Traffic','Network','MACs','Last poll','Action'];
    rows = portInventory(state);
    values = ({p,d}) => [p.port,d.name,p.state,(p.rx_bps ?? -1)+(p.tx_bps ?? 0),portMode(p),p.mac_count,d.latest.stamp,p.address,p.port,p.speed,p.description,d.address,d.site,linkName(p.state),p.security_locked?"locked":"",p.vlan,p.vni,p.native_vlan];
    cells = portCells;
  } else {
    rows = scoped().filter(d=>!state || status(d)===state ||
      (state==='attention' && ['error','partial','stale'].includes(status(d))));
    if (page === 'wireless') {
      headers = ['Controller','Status','Address','Site','Joined APs','Clients','Last poll'];
      rows = rows.filter(isController);
      const counts = d => noReport(d) ? [null,null] : [d.latest.joined_aps,d.latest.clients];
      values = d=>[d.name,status(d),d.address,d.site,...counts(d),d.latest.stamp,d.latest.model,d.latest.serial];
      cells = d=>[deviceLink(d),badge(status(d)),escapeText(d.address),escapeText(d.site),...counts(d).map(formatCount),lastPoll(d)];
    } else {
      headers = ['Device','Status','Address','Site','Platform','Model','Release','Last poll'];
      values = d=>[d.name,status(d),d.address,d.site,platforms[d.platform],d.latest.model,d.latest.release,d.latest.stamp,d.latest.serial,d.platform];
      cells = d=>[deviceLink(d),badge(status(d)),escapeText(d.address),escapeText(d.site),
        escapeText(platforms[d.platform]),escapeText(d.latest.model),escapeText(d.latest.release),lastPoll(d)];
    }
  }
  // A UniFi SSID also names its site on the controller, which can differ from row to row.
  const column = headers.indexOf('Site');
  if (column >= 0 && !severalSites() && !(page==='ssids' && rows.some(r=>r.site && r.site!==r.d.site))) {
    const without = make => row => make(row).toSpliced(column,1), all = values;
    headers = headers.toSpliced(column,1);
    values = without(all);
    cells = without(cells);
  }
  if (sort >= headers.length) sort = -1;
  if (q) rows = rows.filter(row=>values(row).join(' ').toLowerCase().includes(q));
  if (sort >= 0) rows = [...rows].sort((a,b) => (ascending ? 1 : -1) *
    collator.compare(values(a)[sort] ?? '',values(b)[sort] ?? ''));
  if (offset >= rows.length) offset = 0;
  $('list').dataset.view = page;
  $('mobile-sort').hidden = !rows.length;
  if ($('order').dataset.page !== page) {
    $('order').dataset.page = page;
    $('order').replaceChildren(new Option('Sort by','-1'),...headers.map((h,i)=>new Option(h,String(i))));
  }
  $('order').value = String(sort);
  $('direction').disabled = sort < 0;
  $('direction').innerHTML = icon(ascending ? 'up' : 'down');
  $('direction').setAttribute('aria-label',ascending ? 'Sort descending' : 'Sort ascending');
  $('result-count').textContent = rows.length.toLocaleString();
  $('pagination').hidden = !rows.length;
  $('total').textContent = `${offset+1}–${Math.min(offset+pageSize,rows.length)} of ${rows.length}`;
  $('prev').disabled = !offset;
  $('next').disabled = offset + pageSize >= rows.length;
  if (!rows.length) portConfig.drawBar([]);
  if (rows.length) {
    const scroll = $('list').querySelector('.scroll')?.scrollLeft || 0;
    $('list').innerHTML = table(headers,rows.slice(offset,offset+pageSize).map(cells),true);
    $('list').firstChild.scrollLeft = scroll;
    portConfig.drawBar(page==='interfaces' ? rows : []);
  } else if (page==='ssids' && wlanLoading) {
    $('list').textContent='Loading SSIDs…';
  } else if (state || q) {
    $('list').innerHTML = empty('search','No results','Try a different search or status.','<button id="clear">Clear filters</button>');
    $('clear').onclick = () => { $('state').value = $('search').value = '';drawTable();writeRoute() };
  } else if (page === 'wireless') {
    $('list').innerHTML = empty('wifi','No controllers in this view',admin && enrollmentEnabled
      ? 'Add a Catalyst 9800, UniFi console or Aruba Mobility controller under Devices.' : 'Controllers will appear here after enrollment.',admin && enrollmentEnabled ? '<button id="to-devices">Go to Devices</button>' : '');
    if ($('to-devices')) $('to-devices').onclick = () => navigate('devices');
  } else if (page==='ssids') {
    $('list').innerHTML=empty('wifi','No configured SSIDs to show','Select a site with a reporting wireless controller.');
  } else if (page === 'aps') {
    $('list').innerHTML = empty('wifi','No current AP records','Check the controller status and the selected site.');
  } else if (page === 'interfaces') {
    $('list').innerHTML = empty('ports','No interface data','Interfaces appear after a switch reports port status.');
  } else {
    $('list').innerHTML = empty('switch','No devices enrolled','Add a device to begin monitoring.');
  }
}
function welcome() {
  $('start-guide').hidden = !accessible('setup');
  $('first').hidden = !admin || !enrollmentEnabled;
  $('checklist').hidden = !admin;
  if (!admin) {
    $('start-title').textContent = 'No devices enrolled';
    $('start-text').textContent = 'An administrator can add the first device.';
    return;
  }
  $('start-title').textContent = enrollmentEnabled ? 'Connect your first device' : 'Set up device access';
  $('start-text').textContent = enrollmentEnabled
    ? 'Choose what it is, its platform and its site.'
    : 'Add the management networks Stratum can reach first.';
  $('network-info').classList.toggle('blocked',!enrollmentEnabled);
  $('network-info').innerHTML = enrollmentEnabled
    ? 'Use an IPv4 address within the configured management networks.'
    : platformAdmin ? 'Add the networks your devices are managed on first.'
      : 'Ask your administrator to assign management networks.';
}
function render() {
  setupGuide.refresh();
  notesView.refresh();
  $('port-tools').hidden=page!=='interfaces';
  ++wlanRequest;
  $('ssid-note').hidden=page!=='ssids';
  document.querySelector('#wireless-tabs [data-page=ssids]').hidden=!!currentUser.monitor_only;
  scopePicker.refresh();
  connectorsView.badge();
  $('count').textContent=scoped().length;
  const directory = directoryPages.includes(page);
  $('directory').hidden = !directory;
  $('routing-view').hidden=page!=='routing';
  $('noc-view').hidden=page!=='noc';
  $('health-view').hidden=page!=='health';
  $('monitoring-view').hidden=page!=='monitoring';
  // Drop the hidden page so its summary never doubles up with Health's in the DOM.
  if (page!=='monitoring') $('monitoring-view').replaceChildren();
  if (page!=='account') window.closeAccountPage?.();
  // Every page but Devices, also the ones that return below.
  if (page!=='devices') { $('firewall-strip').hidden=true; $('firewall-strip').dataset.page=page }
  $('diagram-view').hidden=page!=='diagram';
  $('settings-view').hidden=page!=='settings';
  if (page!=='settings' && $('local-ai-root')) { $('settings-view').replaceChildren(); delete $('settings-view').dataset.html; }
  $('discovered-view').hidden=page!=='discovered';
  $('site-clients-view').hidden=page!=='site-clients';
  $('vlans-view').hidden=page!=='vlans';
  $('internet-view').hidden=page!=='internet';
  $('outages-view').hidden=page!=='outages';
  $('tasks-view').hidden=page!=='tasks';
  healthIndicator();
  // The alerts of the Security pages: in the menu, and above the page that has them.
  if(typeof securityOverview!=='undefined')securityOverview.refresh();
  if(typeof incidentsView!=='undefined')incidentsView.count();
  // UPS units running on battery right now, in the sidebar next to UPS power.
  const onBattery=scoped().filter(d=>isUps(d)&&!noReport(d)&&d.latest?.ups?.source==='battery').length;
  $('ups-count').hidden=!onBattery;
  $('ups-count').textContent=String(onBattery);
  const operation = Object.hasOwn(operationsPages,page);
  $('wizards-view').hidden=page!=='wizards';
  $('operations-view').hidden=!operation || page==='wizards';
  if (operation || ['monitoring','noc','health','diagram','settings','discovered','site-clients','vlans','internet','outages','tasks'].includes(page)) {
    $('wireless-tabs').hidden=true;
    for (const id of ['records','overview','welcome','add','create']) $(id).hidden=true;
    if (operation) return showOperation();
    if (page==='monitoring') return issuesView.page();
    if (page==='noc') return monitor.noc();
    if (page==='discovered') return discovery.page();
    if (page==='site-clients') return siteClients.page();
    if (page==='vlans') return siteVlans.page();
    if (page==='internet') return internetView.page();
    if (page==='outages') return outagesView.page();
    if (page==='tasks') return scheduled.page();
    return page==='health' ? healthPage() : page==='diagram' ? diagramPage() : settingsPage();
  }
  if (page==='routing') {
    $('wireless-tabs').hidden=true;
    for (const id of ['records','overview','welcome','add','create']) $(id).hidden=true;
    routingPage();
    return;
  }
  $('wireless-tabs').hidden = !wirelessView();
  $('device-tabs').hidden = page!=='devices';
  $('firewall-strip').hidden = true;
  $('firewall-strip').dataset.page = page;
  if (page==='devices') firewallView.strip($('firewall-strip'));
  if (page==='devices') draw('device-tabs',discovery.tabs('devices'));
  if (wirelessView()) {
    const controllers = scoped().filter(isController);
    $('controllers-count').textContent = formatCount(controllers.length);
    const current = controllers.filter(d=>!noReport(d) && Array.isArray(d.latest.access_points));
    const count = current.reduce((sum,d)=>sum+d.latest.access_points.length,0);
    $('aps-count').textContent = formatCount(current.length===controllers.length ? count : null);
    $('aps-count').title = current.length===controllers.length ? 'Current AP join records' : 'Some controller reports are unavailable';
    document.querySelectorAll('#wireless-tabs button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.page===page)));
  }
  $('add').innerHTML = icon('plus')+'Add device';
  $('create').hidden = true;
  if (directory) {
    for (const id of ['records','overview','welcome','add']) $(id).hidden=true;
    drawDirectory();
    return;
  }
  const start = !devices.length && !wirelessView();
  $('welcome').hidden = !start;
  $('records').hidden = start;
  $('overview').hidden = start || page !== 'dashboard';
  const demoEnrollment = location.protocol==='file:' && page==='devices';
  $('add').hidden = start || (!demoEnrollment && (!admin || !enrollmentEnabled)) || wirelessView();
  if (start) return welcome();
  if (page === 'dashboard') {
    overview();
    activity();
    siteMap.draw($('site-map'));
    wanView.draw($('wan-links'));
    firewallView.top($('traffic-top'));
  }
  if(page==='ssids') return loadNetworks();
  drawTable();
}
function navigate(next,filter='',view={}) {
  // Wired clients and Wireless › Clients moved into Clients. Old links open it filtered.
  if (next==='wired' || next==='clients') {
    siteClients.preset(next==='wired' ? 'wired' : 'wireless');
    next = 'site-clients';
  }
  if (!accessible(next)) return;
  if (next!=='noc') monitor.wall(false);
  if (next!=='members') openPerson('');
  if(next!==page)$('port-switch').value='';
  page = next;
  sensorView.choose(page==='connectors' && view.box || '',view.tab);
  rememberPage(page);
  offset = 0;
  sort = Number.isInteger(view.sort) ? view.sort : -1;
  ascending = view.ascending ?? true;
  $('search').value = view.query || '';
  if (orgPage(page)) {
    $('site').value = '';
    $('site').disabled = true;
  } else {
    $('site').disabled = false;
    $('site').value = pickSite($('site').value);
  }
  $('site').parentElement.hidden = $('site').disabled;
  const section = page==='discovered' ? 'devices' : page;
  $('title').textContent = page === 'dashboard' ? 'Network overview' : titles[wirelessView() ? 'wireless' : section];
  document.title = titles[page] + ' · Stratum';
  document.querySelectorAll('nav button').forEach(b=>{
    b.classList.toggle('active',b.dataset.page === section);
    if (b.dataset.page === section) b.setAttribute('aria-current','page');
    else b.removeAttribute('aria-current');
  });
  // All organizations and the organization overview open from the switcher, so it marks them.
  $('choose-org').classList.toggle('active',section==='organizations');
  $('choose-site').classList.toggle('active',section==='locations');
  $('account-open').classList.toggle('active',page==='account');
  if (page==='account') $('account-open').setAttribute('aria-current','page'); else $('account-open').removeAttribute('aria-current');
  revealPage();
  // Each Security page is its own page: its own title, with the icon its sidebar entry has.
  if (securityPages.includes(page)) $('title').insertAdjacentHTML('afterbegin',objectIcon(page));
  const tableNames = {interfaces:'Switch ports',dashboard:'Devices',wireless:'Controllers',aps:'Access points',ssids:'Configured SSIDs'};
  $('table-title').textContent = tableNames[page] || 'Inventory';
  const nouns = {interfaces:'interfaces',wireless:'controllers',aps:'access points',ssids:'SSIDs'};
  $('search').placeholder = page==='interfaces'?'Find a port or VLAN':'Filter '+(nouns[page] || 'devices');
  $('search').setAttribute('aria-label',$('search').placeholder);
  const opts = page==='ssids' ? wlanStates : page==='aps' ? joinLabels : page === 'interfaces' ? {connected:'Connected',down:'Inactive',trunk:'Trunks',locked:'Security locked',secured:'Has secure MACs',other:'Other states'} : {...labels,attention:'Needs attention'};
  $('state').replaceChildren(new Option('All states',''),...Object.entries(opts).map(([k,v])=>new Option(v,k)));
  $('state').value = filter;
  if ($('state').selectedIndex < 0) $('state').value = '';
  closeMenu();
  render();
  if (page === 'members') sync();
  window.scrollTo(0,0);
  writeRoute(true);
}
let restoring = false;
function routeHash() {
  const open = $('detail').open && selected;
  const values = {wall:page==='noc' && $('shell').classList.contains('wall')?'1':'',org:tenant,site:$('site').disabled ? '' : $('site').value,q:$('search').value.trim(),
    state:$('state').value,sort:sort >= 0 ? String(sort) : '',dir:sort >= 0 && !ascending ? 'desc' : '',
    device:open ? selected : '',port:open ? $('ports')?.dataset.selected || '' : '',
    platform:page==='commands' && typeof commandHelper==='object' ? commandHelper.current() : '',
    box:page==='connectors' ? sensorView.current() : '',tab:page==='connectors' ? sensorView.tab() : ''};
  if (Object.hasOwn(operationsPages,page) || ['monitoring','routing','noc','health','diagram','settings','discovered','site-clients','vlans','internet','outages','tasks',...directoryPages].includes(page)) values.q = values.state = values.sort = values.dir = '';
  if (page==='ssids') values.q='';
  const params = new URLSearchParams();
  for (const key of routeKeys) if (values[key]) params.set(key,values[key]);
  const query = params.toString();
  return '#/' + page + (query ? '?' + query : '');
}
// Page changes add a history entry. Filters, sorting and the open device replace the current one.
function writeRoute(push=false) {
  if (restoring || $('shell').hidden) return;
  const hash = routeHash();
  if (hash !== location.hash) setHash(hash,push);
}
let switching = '';
function applyRoute(route=readRoute()) {
  // Follow a link or history entry for another permitted organization once, then use what the server returned.
  if (route.org && route.org !== tenant && route.org !== switching &&
      currentUser.organizations.some(o=>o.id===route.org)) {
    switching = route.org;
    return switchTenant(route.org,true);
  }
  switching = '';
  restoring = true;
  try {
    // Sign-in lands on Monitoring (what the switches raised, who uses the most traffic)
    // once a device exists. Before that, administrators get the getting started guide.
    // Accounts with more than one organization start at the list of organizations.
    if (['wired','clients'].includes(route.page)) {
      siteClients.preset(route.page==='wired' ? 'wired' : 'wireless');
      route.page = 'site-clients';
    }
    const target = Object.hasOwn(titles,route.page) && accessible(route.page) ? route.page :
      !route.page && currentUser.organizations.filter(o=>o.access!=='none').length > 1 ? 'organizations' :
      devices.length ? 'monitoring' : accessible('setup') && !guideHidden ? 'setup' : 'dashboard';
    if (route.site && locations.some(s=>s.name===route.site)) chooseSite(route.site);
    $('site').value = orgPage(target) ? '' : pickSite(route.site);
    $('count').textContent = scoped().length;
    const column = /^\d{1,2}$/.test(route.sort) ? Number(route.sort) : -1;
    monitor.wall(target==='noc' && route.wall==='1');
    navigate(target,route.state,{query:route.q,sort:column,ascending:route.dir!=='desc',box:route.box,tab:route.tab});
    if (route.device && devices.some(d=>d.id===route.device)) inspect(route.device,route.port || undefined);
    else if ($('detail').open) $('detail').close();
  } finally {
    restoring = false;
  }
  writeRoute();
}
addEventListener('popstate',() => {
  if (!$('shell').hidden) applyRoute();
});
const preview = () => location.protocol === 'file:';
const isOffline = () => navigator.onLine === false && !preview();
function elapsed(ms) {
  const minutes = Math.floor(ms/60000);
  return minutes < 1 ? 'less than a minute ago' : minutes < 60 ? minutes + ' min ago' :
    Math.floor(minutes/60) + ' h ago';
}
// The heading timestamp says how current the page is. It turns amber once refreshes stop succeeding.
function freshness() {
  if (!lastSync) return;
  const time = new Date(lastSync).toLocaleTimeString();
  const behind = failures > 0 || isOffline();
  const text = behind ? `Last updated ${time} · ${elapsed(Date.now()-lastSync)}` : 'Updated ' + time;
  $('updated').className = behind ? 'behind' : 'live';
  if ($('updated').textContent !== text) $('updated').textContent = text;
}
function connectionWarning(text) {
  const box = $('warning');
  const note = document.createElement('span');
  note.textContent = text;
  const retry = document.createElement('button');
  retry.type = 'button';
  retry.textContent = 'Retry now';
  retry.disabled = isOffline();
  retry.onclick = () => sync();
  const art = document.createElement('span');
  art.className = 'alert-mark';
  art.innerHTML = alertArt('warning');
  box.replaceChildren(art,note,retry);
  box.classList.add('connection');
  box.hidden = false;
}
function clearConnectionWarning() {
  $('warning').classList.remove('connection');
  message('warning');
}
function showOffline() {
  if (!isOffline() || $('shell').hidden) return;
  const since = lastSync ? ' Showing data from ' + new Date(lastSync).toLocaleTimeString() + '.' : '';
  connectionWarning('You are offline.' + since + ' Stratum refreshes when the connection returns.');
  freshness();
  if (page === 'health') render();
  else healthIndicator();
}
addEventListener('offline',showOffline);
addEventListener('online',() => { if (!$('shell').hidden) sync() });
async function sync() {
  const id = ++epoch;
  nextRefresh = Date.now() + refreshEvery;
  if (isOffline()) return showOffline();
  try {
    const [result, grants] = await Promise.all([api('inventory'),
      page === 'members' ? api(peoplePath()) : null]);
    if (!result || id !== epoch) return;
    if (result.user.role!==currentUser.role || result.user.scope!==currentUser.scope ||
        result.user.tenant!==currentUser.tenant || result.user.name!==currentUser.name) return location.reload();
    currentUser = result.user;
    locations = result.sites;
    if (grants) members = grants;
    enrollmentEnabled = result.enrollment_enabled;
    // Another administrator may have added or removed a plugin.
    if (JSON.stringify(result.plugins || {})!==JSON.stringify(pluginSites)) setPlugins(result);
    clearConnectionWarning();
    // The worker serves from the onboard copy while the external database is down (dbfailover.py).
    if (result.database_mode==='fallback') message('warning','The main database is unreachable. Monitoring continues; changes are paused until it is back.');
    else if (result.database_mode==='staging') message('warning','Switching to the external database. Changes are paused for a moment.');
    setDevices(result.devices);
    window.reloadVpc?.(); window.refreshChanges?.(); window.refreshApprovals?.();
    render();
    if ($('detail').open) inspect(selected);
    if ($('ap-panel').open) refreshAccessPoint();
    if ($('client-panel').open) refreshClient();
  } catch(e) {
    if (id !== epoch) return;
    if ($('ap-panel').open) $('ap-panel').close();
    if (isOffline()) return showOffline();
    // Back off to 30, 60 and then 120 seconds so an unavailable server is not polled every 15 seconds.
    failures++;
    const wait = Math.min(refreshEvery * 2 ** failures,120000);
    nextRefresh = Date.now() + wait;
    freshness();
    const since = lastSync ? ' Showing data from ' + new Date(lastSync).toLocaleTimeString() + '.' : '';
    connectionWarning(`Refresh failed.${since} Retrying in ${wait/1000} seconds. ${e.message}`);
    if (page === 'health') render();
    else healthIndicator();
  }
}
function portLink(p,d) {
  const device = d ? ` data-device="${escapeText(d.id)}"` : '';
  return `<button class="ap-link" data-interface="${escapeText(p.port)}"${device}>
    <span>${escapeText(p.port)}</span>${notesView.mark('port',d ? d.id : selected,p.port)}${icon('right')}</button>`;
}

function portSecurity(p,report,d) {
  const fresh = ['online','partial'].includes(status(d));
  const entries = report.secure.get(p.port) || [];
  const count = fresh ? p.secure_count : null;
  // Administrators add and remove static addresses on IOS XE and NX-OS access ports.
  const trunk = String(p.vlan).toLowerCase()==='trunk' || p.mode==='trunk' || p.uplink;
  const manage = (admin || preview()) && fresh && !d.parent && ['iosxe','nxos'].includes(d.platform) && !trunk;
  const message = !fresh ? 'Waiting for a current poll.' :
    count==null ? 'Secure MAC table unavailable.' :
    count===0 ? 'No secure addresses on this port.' :
    !(admin || preview()) ? 'Administrator access required to view addresses.' :
    !entries.length ? 'Address report unavailable. Waiting for the next poll.' : '';
  const label = p.security_locked ? (fresh?'Security lockout':'Last reported locked') : 'Port security';
  const removable = e => manage && (e.type==='static' || (e.type==='sticky' && d.platform==='iosxe'));
  const rows = entries.map(e=>`<div><code>${escapeText(e.mac)}</code><span>VLAN ${escapeText(e.vlan)}</span><span>${escapeText(e.type)}</span>${
    removable(e)?`<button type="button" class="secure-remove" data-secure-remove="${escapeText(e.mac)}" aria-label="Remove ${escapeText(e.mac)}">Remove</button>`:manage?'<i></i>':''}</div>`).join('');
  return `<section class="secure-panel${p.security_locked?' locked':''}${manage?' managed':''}">
    <div class="secure-head">${icon('shield')}<b>${label}</b><span>Allowed MACs${count==null?'':' · '+formatCount(count)}</span>${
      manage?`<button type="button" id="secure-add">${icon('plus')}Add MAC</button>`:''}</div>
    ${p.security_locked?'<p>The switch disabled this port after a port-security violation.</p>':''}
    ${message?`<p>${message}</p>`:`<div class="secure-entries">${rows}</div>`}
    ${manage?`<div class="secure-actions"><button type="button" data-secure-lock="lock">${icon('shield')}Lock port</button><button type="button" data-secure-lock="sticky">${icon('shield')}Sticky lock</button><button type="button" data-secure-lock="unlock">Turn off</button></div>
    <p class="secure-hint">A lock limits how many devices this port accepts. Sticky also remembers them.</p>`:''}
  </section>`;
}

function portHistory(port,history,model,report,d) {
  // Responses are newest first. Missing samples break the comparison.
  const rows = history.map(h=>({stamp:h.stamp,p:h.ports?.find(p=>p.port===port.port)}));
  const changes = [];
  let comparisons = 0;
  for (let i=0; i<rows.length-1; i++) {
    const {p,stamp} = rows[i], before = rows[i+1].p;
    if (!p || !before) continue;
    const fields = [['state','Link'],['speed','Speed'],['vlan','VLAN']].filter(([key])=>
      [p[key],before[key]].every(value=>value!=null && value!==''));
    if (fields.length) comparisons++;
    const display = (p,key) => escapeText(key==='state'?linkName(p[key]):p[key]);
    const delta = fields.filter(([key])=>String(p[key])!==String(before[key]))
      .map(([key,label])=>`<span>${label} <b>${display(before,key)} → ${display(p,key)}</b></span>`);
    if (delta.length) changes.push(`<li><time>${date(stamp)}</time><div>${delta.join('')}</div></li>`);
  }
  const values = [port.description,port.speed,port.vlan!=null ? 'VLAN '+port.vlan : null].filter(Boolean);
  const ticks = rows.reverse().map(({stamp,p})=>{
    const state = !p?.state ? 'missing' : 'tone-'+switchFace.state(p);
    return `<i class="${state}" title="${date(stamp)} · ${escapeText(linkName(p?.state) ?? 'Unavailable')}"></i>`;
  }).join('');
  const empty = comparisons ? 'No changes between comparable polls.' : 'Waiting for consecutive readings.';
  const edit = preview() || (admin && d && !d.parent && status(d)==='online' && (
    (d.platform==='iosxe' && /^17\.12(?:\.|$)/.test(d.latest.release) && /^C9300/.test(model)) ||
    (d.platform==='nxos' && /^10\.3\(/.test(d.latest.release) && /^N9K-/.test(model))
  ));
  return `<div class="port-current"><strong>${escapeText(port.port)}</strong>${linkBadge(port,model)}<span>${escapeText(values.join(' · '))}</span>
    ${d && (admin||preview()) && portConfig.capable(d) && (preview() || status(d)==='online' || status(d)==='partial')?'<button id="port-configure" class="primary">'+icon('configure')+'Configure port</button>':
      d && edit&&!d.parent&&['nxos','iosxe'].includes(d.platform)?'<button id="edit-vlan">VLAN settings</button>':''}
    ${d && edit?'<button id="edit-description">'+icon('configure')+'Edit description</button>':''}</div>
    ${d && report && !isFirewall(d) ? portSecurity(port,report,d) : ''}
    <section id="port-notes" aria-label="Notes on this port" hidden></section>
    <div id="port-traffic"></div>
    <div class="port-caption"><b>Link history</b><small>${rows.length} polls · Latest on right</small></div>
    <div class="link-ticks" aria-hidden="true">${ticks}</div>
    <ul>${changes.length?changes.join(''):'<li>'+empty+'</li>'}</ul>`;
}

function showPorts(list,history,saved,requested,model,wired) {
  if (!list?.length) return;
  const group = $('ports'), search = $('port-search'), state = $('port-state');
  const info = $('port-info'), inventory = $('port-list');
  const jacks = new Map(Array.from(group.querySelectorAll('button[data-port]'),b=>[Number(b.dataset.port),b]));
  const viewport = $('face-window');
  const backward = $('face-back'), forward = $('face-next');
  if (viewport) viewport.scrollLeft = saved.left || 0;
  // Previous and next step through the ports that match the search and filter,
  // in front-panel order across every stack member, line card or FEX.
  const order = Array.from(group.querySelectorAll('button[data-port]'));
  function steps() {
    const open = order.filter(b=>!b.disabled);
    const at = open.findIndex(b=>b.getAttribute('aria-pressed')==='true');
    backward.disabled = at<=0;
    forward.disabled = !open.length || at===open.length-1;
    return {open,at};
  }
  function step(offset) {
    const {open,at} = steps();
    const next = open[at<0 ? (offset>0 ? 0 : open.length-1) : at+offset];
    if (next) select(list[next.dataset.port].port,true);
  }
  backward.onclick = () => step(-1);
  forward.onclick = () => step(1);
  function reveal(btn) {
    if (!viewport || !btn) return;
    const frame = viewport.getBoundingClientRect(), rect = btn.getBoundingClientRect();
    if (rect.left<frame.left || rect.right>frame.right)
      viewport.scrollLeft += rect.left-frame.left-(frame.width-rect.width)/2;
  }
  function select(name,scroll) {
    const selectedIndex = list.findIndex(p=>p.port===name);
    const btn = jacks.get(selectedIndex);
    group.querySelector('[aria-pressed=true]')?.setAttribute('aria-pressed','false');
    if (selectedIndex<0 || btn?.disabled) {
      delete group.dataset.selected;
      info.textContent = 'Select a port to see its devices and history.';
      steps();
      writeRoute();
      return;
    }
    btn?.setAttribute('aria-pressed','true');
    if (scroll) reveal(btn);
    group.dataset.selected = name;
    const p = list[selectedIndex], d = devices.find(row=>row.id===selected);
    info.innerHTML = portHistory(p,history,model,wired,d)+monitor.port(p,wired,d);
    if (d) notesView.mount($('port-notes'),{kind:'port',device:d.id,ref:p.port});
    if (d) historyView.port($('port-traffic'),d,p.port,p.rx_bps!=null || p.tx_bps!=null);
    if($('port-configure'))$('port-configure').onclick=()=>admin&&switchSetup.capable(d)?switchSetup.open(d,'ports',p.port):portConfig.open(d,p.port);
    if($('edit-vlan'))$('edit-vlan').onclick=()=>configureSwitch(d,p.port,portMode(p)==='Trunk'?'Trunk':'Access VLAN');
    const edit=$('edit-description');
    if(edit)edit.onclick=()=>startWorkflow('description',{device:d,port:p,site:d.site});
    if($('secure-add'))$('secure-add').onclick=()=>startWorkflow('port_security',{device:d,port:p,site:d.site,fields:{action:'add'}});
    for(const b of info.querySelectorAll('[data-secure-lock]'))
      b.onclick=()=>startWorkflow('port_security',{device:d,port:p,site:d.site,fields:{action:b.dataset.secureLock}});
    for(const b of info.querySelectorAll('[data-secure-remove]')){
      const entry=(wired?.secure.get(p.port)||[]).find(e=>e.mac===b.dataset.secureRemove);
      b.onclick=()=>startWorkflow('port_security',{device:d,port:p,site:d.site,entry});
    }
    if (scroll) info.querySelector('.port-current').scrollIntoView({block:'nearest'});
    steps();
    writeRoute();
  }
  function filter() {
    const q = search.value.trim().toLowerCase();
    const filtered = list.filter((p,i)=>{
      const match = monitor.includesPort(p,wired,state.value) &&
        ([p.port,p.description,p.speed,p.vlan,p.state,linkName(p.state)].join(' ').toLowerCase().includes(q) || monitor.matches(wired?.search.get(p.port),q));
      const jack = jacks.get(i);
      if (jack) jack.disabled = !match;
      return match;
    });
    if (group.dataset.selected) {
      if (!filtered.some(p=>p.port===group.dataset.selected)) select(null);
      else select(group.dataset.selected,false);
    }
    if (q && filtered.length===1) reveal(jacks.get(list.indexOf(filtered[0])));
    steps();
    $('port-total').textContent = q || state.value ? filtered.length+' of '+list.length+' matching' :
      list.filter(connected).length+' of '+list.length+' connected';
    inventory.innerHTML = filtered.length ? table(['Interface','Description','Link','Discovered device','VLAN','Speed','MACs','RX / TX'],filtered.map(p=>[
      portLink(p),escapeText(p.description || ''),linkBadge(p,model),monitor.identity(p,wired),escapeText(p.vlan),escapeText(p.speed),escapeText(p.mac_count),monitor.pair(p)
    ])) : '<p>No matching interfaces.</p>';
  }
  group.onkeydown = e => {
    const button = e.target.closest('button[data-port]');
    const offset = {ArrowLeft:-2,ArrowRight:2,ArrowUp:-1,ArrowDown:1}[e.key];
    if (!button || !offset) return;
    const all = Array.from(button.closest('.chassis').querySelectorAll('button[data-port]'));
    let i = all.indexOf(button)+offset;
    while (all[i]?.disabled) i+=offset;
    if (all[i]) {
      e.preventDefault();
      all[i].focus();
      reveal(all[i]);
    }
  };
  group.onclick = e => {
    const button = e.target.closest('button');
    if (button) select(list[button.dataset.port].port,true);
  };
  inventory.onclick = e => {
    const button = e.target.closest('button[data-interface]');
    if (button) select(button.dataset.interface,true);
  };
  search.value = saved.query || '';
  state.value = saved.state || '';
  search.oninput = state.onchange = filter;
  filter();
  if (requested || saved.name) select(requested || saved.name,Boolean(requested));
  if (saved.focus) search.focus({preventScroll:true});
}

// An SSH host key as OpenSSH prints it, from the hexadecimal digest the poller stores.
const sshFingerprint = hex => 'SHA256:'+btoa(String.fromCharCode(...hex.match(/../g).map(b=>parseInt(b,16)))).replace(/=+$/,'');
const sshCompare = address => `<p>To compare, run this on a computer on the same network:</p>
  <code class="fingerprint">ssh-keyscan ${escapeText(address)} | ssh-keygen -lf -</code>`;
// A switch with a self-signed HTTPS certificate: compare its fingerprint, then pin it.
// Cisco Business switches are read over SSH, so theirs is the host key.
function trustBox(d) {
  const v = d.latest, port = {junos:3443,aos8:4343}[d.platform];
  const ssh = d.platform==='cbs';
  const pin = ssh ? sshFingerprint(v.fingerprint) : v.fingerprint.match(/../g).join(':').toUpperCase();
  return `<div class="trust-certificate"><p>${escapeText(v.reason)}</p><p>SHA-256 fingerprint</p><code class="fingerprint">${escapeText(pin)}</code>
    ${ssh ? sshCompare(d.address) : `<p>To compare, open https://${escapeText(d.address)}${port?':'+port:''} in a browser and view the certificate's SHA-256 fingerprint.</p>`}
    ${admin ? `<button type="button" class="primary" data-trust="${escapeText(v.fingerprint)}">Trust this ${ssh?'key':'certificate'} and poll again</button>` : '<p>An administrator can trust it.</p>'}</div>`;
}
$('device-report').addEventListener('click', async event => {
  // A Meraki organization lists its switches and appliances: open one.
  const member = event.target.closest('button[data-device]');
  if (member && !$('shell').contains(member)) {
    if (devices.some(d=>d.id===member.dataset.device)) inspect(member.dataset.device);
    return;
  }
  const button = event.target.closest('button[data-trust]');
  if (!button) return;
  button.disabled = true;
  try { await api('devices/'+($('poll').dataset.target||selected)+'/certificate',{fingerprint:button.dataset.trust}); await sync() }
  catch (e) {message('detail-error',e.message);button.disabled=false}
});

// The steps of a connection test (drivers.SnmpSteps), and the computer it ran from.
const testStepNames = {reach:'Address', snmp:'SNMP', signin:'SNMP sign-in', api:'HTTPS API', token:'API sign-in', members:'FortiAPs and FortiSwitches'};
const testStepStates = {ok:['check','Passed'], warn:['warning','Check this'], fail:['close','Failed'], skip:['dots','Not tested']};
function testSteps(result) {
  const from = result.polled_from;
  const origin = !from ? '' : '<li data-state="ok">'+icon('check')+'<div><b>Tested from</b><span class="guide-sr">Passed</span><p>'+
    (from.connector ? 'The Stratum Relay '+escapeText(from.connector)+(from.address ? ' ('+escapeText(from.address)+')' : '') : 'Stratum Core')+'.</p></div></li>';
  return '<ul class="test-steps">'+origin+result.steps.map(s=>{
    const [image, said] = testStepStates[s.state] || testStepStates.skip;
    return `<li data-state="${escapeText(s.state)}">${icon(image)}<div><b>${escapeText(testStepNames[s.step] || s.step)}</b><span class="guide-sr">${said}</span><p>${escapeText(s.detail)}</p></div></li>`;
  }).join('')+'</ul>';
}
// Test an enrolled device with the sign-in Stratum stores for it. Nothing is changed.
const connectionTestable = d => can(d.platform,'check') && !d.parent && d.platform !== 'meraki' && !d.hosted;
async function testConnection(d) {
  const show = html => { $('guide-form').innerHTML = html };
  $('guide-title').textContent = 'Connection to '+d.name;
  show('<p role="status">Testing the stored sign-in, up to 20 seconds.</p>');
  $('guide').showModal();
  const run = testConnection.run = {};
  let html;
  try {
    const r = await api('devices/'+encodeURIComponent(d.id)+'/check',{},AbortSignal.timeout(28000));
    html = r.steps ? testSteps(r) : r.status === 'error' ? '<p class="alert" role="status">'+escapeText(r.reason)+'</p>'+polledFrom(r) :
      '<p role="status">The device answers and accepts the sign-in.</p>';
  } catch(error) { html = '<p class="alert" role="alert">'+escapeText(error.message)+'</p>' }
  if (testConnection.run !== run || !$('guide').open) return;
  show(html+'<footer><button type="button" id="connection-again">Test again</button></footer>');
  $('connection-again').onclick = () => { $('guide').close(); testConnection(d) };
}
document.addEventListener('click', e => {
  const d = devices.find(x => x.id === e.target.closest?.('[data-connection-test]')?.dataset.connectionTest);
  if (d) testConnection(d);
});

let faceSize;
// Who ran a failed poll: the device must allow, and be reachable from, that computer.
function polledFrom(v) {
  const from = v.polled_from;
  if (!['error','partial'].includes(v.status) || !from) return '';
  return '<p class="report-note">'+(from.connector ? 'This poll ran from the Stratum Relay <b>'+escapeText(from.connector)+'</b>'+
    (from.address ? ' ('+escapeText(from.address)+')' : '') : 'Polled by Stratum Core, not by a Stratum Relay')+'.</p>';
}
function switchReport(d,history) {
  const v = d.latest;
  const list = v.ports;
  const board = list?.length ? `<div class="port-panel">
    <div class="port-tools">
      <div class="face-summary"><strong>${isFirewall(d)?'Interfaces':'Switch face'}</strong><span id="port-total"></span></div>
      <div class="field filter">${icon('search')}<input type="search" id="port-search" placeholder="Port, device, MAC or IP" title="Search ports and discovered devices" aria-label="Search ports and discovered devices"></div>
      <select id="port-state" aria-label="Filter ports by link or discovery"><option value="">All ports</option><option value="connected">Connected</option><option value="other">Other states</option>${isFirewall(d)?'':'<optgroup label="Port security"><option value="locked">Locked</option><option value="secured">Has secure MACs</option></optgroup>'}<optgroup label="Discovery"><option value="peers">Neighbor ports</option><option value="learned">Learned MACs</option><option value="multi">Multiple MACs</option><option value="quiet">No MACs learned</option></optgroup></select>
      <div id="face-nav"><button id="face-back" aria-label="Previous port" title="Previous port">${icon('left')}</button>
        <button id="face-next" aria-label="Next port" title="Next port">${icon('right')}</button></div>
    </div>
    ${switchFace.render(d)}
    <div id="port-info" aria-live="polite">Select a port to see its devices and history.</div></div>
    ` : v.status==='error' && v.fingerprint ? trustBox(d) : '<p>'+escapeText(v.reason || 'No interface data reported.')+'</p>'+polledFrom(v);
  const log = history.length ? table(['Time','Result','Connected / reported','Diagnostic'],history.map(h=>[
    date(h.stamp),badge(h.status),h.ports ? h.ports.filter(connected).length+' / '+h.ports.length : '—',escapeText(h.reason)
  ])) : '<p>Waiting for the first poll.</p>';
  return [(list?.length?'':'<h3>Interfaces</h3>')+board,
    (list?.length?'<div id="port-list"></div>':'')+'<h3>Recent polls</h3>'+log];
}
function controllerLog(history) {
  return history.length ? table(['Time','Result','Joined APs','Clients','Diagnostic'],history.map(h=>[
    date(h.stamp),badge(h.status),formatCount(h.joined_aps),formatCount(h.clients),escapeText(h.reason)
  ])) : '<p>Waiting for the first poll.</p>';
}
function controllerReport(d,history,networks) {
  const log = controllerLog(history);
  const config=currentUser.monitor_only?'':'<h3>Configured SSIDs</h3>'+(networks?.length?
    table(['SSID','State','Profile','Controller site'],networks.map(r=>['<strong class="ssid-name">'+escapeText(r.ssid)+'</strong>',wlanBadge(r),escapeText(r.profile),escapeText(r.site||d.site)])):
    '<p>'+(networks?'No SSIDs configured.':'SSID configuration unavailable.')+'</p>');
  const v = d.latest;
  const aps = v.access_points?.slice().sort((a,b)=>Number(a.joined===true)-Number(b.joined===true));
  const note = status(d)==='stale' ? 'Last reported values. The next poll is overdue.' : v.reason;
  if (v.status==='error' && v.fingerprint && !v.unifi) return trustBox(d)+'<h3>Recent polls</h3>'+log;
  const summary = `<div class="radio-summary">
    <div>Joined APs<strong>${formatCount(v.joined_aps)}</strong></div>
    <div>Clients<strong>${formatCount(v.clients)}</strong></div>
    </div>`;
  const list = aps?.length ? table(['Access point','Address','Join status'],
    aps.map(p=>[apLink(d,p),escapeText(p.address),apBadge(p)]))
    : '<p>'+(!v.stamp ? 'APs will appear after the controller reports.' : aps ? 'No AP join records reported.' : 'AP join records unavailable.')+'</p>';

  const hostedNote = d.hosted ? `<p class="report-note hosted-note">${icon('wifi')}<span>Hosted controller <b>${escapeText(d.hosted.where)}</b>, UniFi site <b>${escapeText(v.hostname||d.hosted.site)}</b>, read over HTTPS with ${v.unifi?.sign_in==='user'?'a user name':'an API key'}.</span>${admin ? `<button type="button" data-uh-resign="${escapeText(d.id)}">Update sign-in</button>` : ''}</p>` : '';
  if (v.unifi) return hostedNote + (note ? `<p class="report-note">${escapeText(note)}</p>` : '') + config + unifiReport(v) +
    '<h3>Recent polls</h3>'+log;
  if (d.merakiNetwork) return `<p class="report-note hosted-note">${icon('topology')}<span>Meraki network <b>${escapeText(v.meraki?.network||v.hostname||d.name)}</b>${v.meraki?.organization && v.meraki.organization!==v.meraki.network ? ' of <b>'+escapeText(v.meraki.organization)+'</b>' : ''}, read from the Meraki dashboard.</span>${admin ? `<button type="button" data-mk-access="${escapeText(d.id)}">Access</button>` : ''}</p>` +
    (note ? `<p class="report-note">${escapeText(note)}</p>` : '') + (v.meraki ? merakiReport(v) + merakiWireless(v,config) : '') + '<h3>Recent polls</h3>'+log;
  if (d.platform==='meraki') return (note ? `<p class="report-note">${escapeText(note)}</p>` : '') +
    (v.meraki ? merakiReport(v) : '') + '<h3>Recent polls</h3>'+log;
  return (note ? `<p class="report-note">${escapeText(note)}</p>` : '') + (d.platform==='aos8'?config:summary + config +
    '<h3>Access points</h3>'+list)+'<h3>Recent polls</h3>'+log;
}
// A UniFi site: gateway, switches and APs from one console. Values come from the
// UniFi Network API. Anything the console did not report stays a dash.
function unifiReport(v) {
  const u = v.unifi, all = Array.isArray(u.devices) ? u.devices : [];
  const rate = n => {
    if (!Number.isFinite(n)) return '—';
    const i = n>=1e9 ? 3 : n>=1e6 ? 2 : n>=1e3 ? 1 : 0;
    return Number((n/1000**i).toPrecision(3))+' '+['bps','Kbps','Mbps','Gbps'][i];
  };
  const pct = n => Number.isFinite(n) ? Math.round(n)+'%' : '—';
  const roles = {gateway:'Gateway',switch:'Switch',ap:'Access point',other:'Device'};
  const glyph = {gateway:'shield',switch:'switch',ap:'wifi',other:'ports'};
  const state = d => d.state==='online' ? '<span class="badge online">Online</span>' : d.state==='updating' ?
    '<span class="badge partial">Updating</span>' : d.state==='offline' ? '<span class="badge error">Offline</span>' : '<span class="badge pending">Unknown</span>';
  const names = new Map(all.map(d=>[d.id,d.name]));
  const gateway = all.find(d=>d.role==='gateway');
  const online = all.filter(d=>d.state==='online').length;
  const cards = `<div class="radio-summary unifi-summary">
    <div>Internet ↓ / ↑<strong>${gateway ? rate(gateway.rx_bps)+' / '+rate(gateway.tx_bps) : '—'}</strong></div>
    <div>Devices online<strong>${formatCount(online)} of ${formatCount(all.length)}</strong></div>
    <div>Wired clients<strong>${formatCount(u.wired_clients)}</strong></div>
    <div>Wireless clients<strong>${formatCount(u.wireless_clients)}</strong></div></div>`;
  const order = {gateway:0,switch:1,ap:2,other:3};
  const rows = [...all].sort((a,b)=>(order[a.role]??3)-(order[b.role]??3) || String(a.name).localeCompare(String(b.name))).map(d=>[
    `<span class="unifi-name">${icon(glyph[d.role]||'ports')}<b>${escapeText(d.name)}</b></span>`,
    escapeText(roles[d.role]||'Device'),escapeText(d.model),state(d),
    escapeText(d.firmware)+(d.updatable ? ' <span class="badge partial">Update available</span>' : ''),
    formatCount(d.clients),pct(d.cpu_pct)+' / '+pct(d.memory_pct),escapeText(d.uplink ? names.get(d.uplink) || 'Unknown' : '—')]);
  const strips = all.filter(d=>Array.isArray(d.ports) && d.ports.length).map(d=>{
    const up = d.ports.filter(p=>p.state==='up').length;
    const chips = d.ports.map(p=>{
      const speed = Number.isFinite(p.speed_mbps) ? (p.speed_mbps>=1000 ? p.speed_mbps/1000+'G' : p.speed_mbps+'M') : '';
      const label = [p.port,p.state==='up' ? 'Up' : p.state==='down' ? 'Down' : 'Unknown',speed,
        p.poe?.enabled ? 'PoE '+p.poe.state : '',p.connector].filter(Boolean).join(' · ');
      const tone = p.state==='up' ? 'live' : p.state==='down' ? 'down' : 'unknown';
      return `<span class="uport ${escapeText(p.state)}${p.poe?.enabled ? ' poe' : ''}" title="${escapeText(label)}">${switchFace.glyph(tone,/sfp/i.test(p.connector||''))}<small>${escapeText(String(p.port).replace('Port ',''))}</small></span>`;
    }).join('');
    return `<div class="uports"><div class="uports-head"><b>${escapeText(d.name)}</b><small>${formatCount(up)} of ${formatCount(d.ports.length)} ports up</small></div><div class="uports-row">${chips}</div></div>`;
  }).join('');
  const radios = all.filter(d=>Array.isArray(d.radios) && d.radios.length).flatMap(d=>d.radios.map(r=>[
    escapeText(d.name),Number.isFinite(r.band_ghz) ? r.band_ghz+' GHz' : '—',formatCount(r.channel),
    Number.isFinite(r.width_mhz) ? r.width_mhz+' MHz' : '—',escapeText(r.standard),pct(r.retries_pct)]));
  const wanState = w => w.status==='up' ? '<span class="badge online">Up</span>' : w.status==='down' ? '<span class="badge error">Down</span>' :
    w.status==='degraded' ? '<span class="badge partial">Degraded</span>' : '<span class="badge pending">Unknown</span>';
  const wans = (Array.isArray(u.wan) ? u.wan : []).map(w=>[
    escapeText(w.site ? w.site+' · '+w.name : w.name),wanState(w),escapeText(w.isp||'—'),escapeText(w.ip||'—'),
    Number.isFinite(w.latency_ms) ? Math.round(w.latency_ms)+' ms' : '—',
    Number.isFinite(w.availability_pct) ? w.availability_pct+'%' : '—',
    Number.isFinite(w.down_mbps) ? Math.round(w.down_mbps)+' / '+Math.round(w.up_mbps)+' Mbps' : '—']);
  const source = u.legacy===false ? 'WAN health, client ports, SSIDs and signal are unavailable: the API key cannot read them.' : '';
  return cards + (source ? `<p class="report-note">${source}</p>` : '') +
    (wans.length ? '<h3>WAN</h3>'+table(['Link','Status','ISP','Public IP','Latency','Availability','Speed test ↓ / ↑'],wans) : '') +
    '<h3>UniFi devices</h3>' + (rows.length ? table(['Device','Role','Model','Status','Firmware','Clients','CPU / memory','Uplink'],rows) : '<p>No UniFi devices reported.</p>') +
    (strips ? '<h3>Switch ports</h3><div class="uports-list">'+strips+`</div><p class="uports-legend"><span class="uport up">${switchFace.glyph('live')}</span>Up<span class="uport down">${switchFace.glyph('down')}</span>Down<span class="uport up poe">${switchFace.glyph('live')}</span>Up with PoE</p>` : '') +
    (radios.length ? '<h3>Radios</h3>'+table(['Access point','Band','Channel','Width','Standard','TX retries'],radios) : '') +
    (Array.isArray(u.networks) && u.networks.length ? '<h3>Networks</h3>'+table(['VLAN','Name','Subnet','Use'],u.networks.map(n=>[
      formatCount(n.vlan),escapeText(n.name),escapeText(n.subnet||'—'),escapeText({corporate:'LAN',guest:'Guest','vlan-only':'VLAN only'}[n.purpose]||'—')])) : '');
}
// A Meraki organization: its MS switches and MX appliances from the Dashboard API.
function merakiReport(v) {
  const m = v.meraki, all = Array.isArray(m.devices) ? m.devices : [];
  // A site with only a firewall is not shown as one without switches.
  const only = m.scope==='network' && !m.switches && m.appliances;
  const state = d => d.state==='online' ? '<span class="badge online">Online</span>' : d.state==='alerting' ?
    '<span class="badge partial">Alerting</span>' : ['offline','dormant'].includes(d.state) ? `<span class="badge error">${d.state==='offline'?'Offline':'Dormant'}</span>` :
    '<span class="badge pending">Unknown</span>';
  const byId = new Map(devices.filter(x=>x.parent && /^meraki-/.test(x.platform)).map(x=>[x.latest?.serial,x]));
  const named = d => {
    const child = byId.get(d.serial);
    const label = `${icon(d.role==='switch'?'switch':'shield')}<b>${escapeText(d.name)}</b>`;
    return child ? `<button class="link unifi-name" data-device="${escapeText(child.id)}">${label}</button>` : `<span class="unifi-name">${label}</span>`;
  };
  const network = m.scope==='network', known = [m.online,m.alerting,m.offline].reduce((n,x)=>n+(x||0),0);
  const cards = `<div class="radio-summary unifi-summary">
    <div>Devices online<strong>${formatCount(m.online)} of ${formatCount(network ? Math.max(known,all.length+(m.aps||[]).length) : all.length)}</strong></div>
    <div>Alerting / offline<strong>${formatCount(m.alerting)} / ${formatCount(m.offline)}</strong></div>
    ${only ? `<div>MX firewall${m.appliances===1?'':'s'}<strong>${formatCount(m.appliances)}</strong></div>` : `<div>MS switches / MX<strong>${formatCount(m.switches)} / ${formatCount(m.appliances)}</strong></div>`}
    ${network ? `<div>Clients wired / Wi-Fi<strong>${formatCount(m.wired_clients)} / ${formatCount(m.wireless_clients)}</strong></div>` :
      `<div>Wired clients (1 h)<strong>${formatCount(m.wired_clients)}</strong></div>`}</div>`;
  const rows = [...all].sort((a,b)=>(a.role===b.role?0:a.role==='appliance'?-1:1) || String(a.network||'').localeCompare(String(b.network||'')) ||
    String(a.name).localeCompare(String(b.name))).map(d=>{
    const ports = Array.isArray(d.ports) ? d.ports.filter(p=>p.state==='connected').length+' / '+d.ports.length : '—';
    return [named(d),escapeText(d.role==='switch'?'Switch':'Security appliance'),escapeText(d.model),state(d),escapeText(d.network||'—'),
      escapeText(d.lan_ip||'—'),escapeText(d.release||d.firmware||'—'),d.role==='switch'?ports:'—',d.role==='switch'?formatCount(d.clients):'—'];
  });
  const uplinkState = u => u.status==='up' ? '<span class="badge online">Active</span>' : u.status==='standby' ? '<span class="badge pending">Ready</span>' :
    u.status==='down' ? '<span class="badge error">Failed</span>' : `<span class="badge pending">${escapeText(u.status||'Unknown')}</span>`;
  const uplinks = all.filter(d=>Array.isArray(d.uplinks)).flatMap(d=>d.uplinks.map(u=>[escapeText(d.name+(d.warm_spare?' ('+d.warm_spare+')':'')),
    escapeText(u.name),uplinkState(u),escapeText(u.ip||'—'),escapeText(u.public_ip||'—'),escapeText(u.gateway||'—')]));
  const alerts = all.flatMap(d=>(d.alerts||[]).map(a=>({...a,device:d.name}))).concat((m.alerts||[]).map(a=>({...a,device:network?'Network':'Organization'})));
  const alertRows = alerts.map(a=>[a.severity==='critical'?'<span class="badge error">Critical</span>':'<span class="badge partial">Warning</span>',
    escapeText(a.title),escapeText(a.device),escapeText(a.network||'—'),a.started?date(Date.parse(a.started)/1000):'—']);
  return cards + (alertRows.length ? '<h3>Open dashboard alerts</h3>'+table(['Severity','Alert','Device','Network','Since'],alertRows) : '') +
    (uplinks.length ? '<h3>MX uplinks</h3>'+table(['Appliance','Uplink','Status','IP','Public IP','Gateway'],uplinks) : '') +
    (network && !rows.length ? '' : '<h3>'+(only?'Firewall':network?'Switches and appliances':'Meraki devices')+'</h3>') + (network && !rows.length ? '' : rows.length ? table(['Device','Type','Model','Status','Network','LAN IP','Firmware','Ports up','Clients'],rows) :
    '<p>No MS switches or MX appliances in this organization.</p>');
}
// The Wi-Fi, VLANs and other devices of one matched Meraki network.
function merakiWireless(v,config) {
  const m = v.meraki, aps = Array.isArray(m.aps) ? m.aps : [], others = Array.isArray(m.others) ? m.others : [];
  const state = d => d.state==='online' ? '<span class="badge online">Online</span>' : d.state==='alerting' ? '<span class="badge partial">Alerting</span>' :
    ['offline','dormant'].includes(d.state) ? '<span class="badge error">Offline</span>' : '<span class="badge pending">Unknown</span>';
  const radio = r => `${escapeText(r.band)} · channel ${formatCount(r.channel)}${Number.isFinite(r.utilization) ? ' · '+r.utilization+'% used' : ''}`;
  return (aps.length ? config+'<h3>Access points</h3>'+table(['Access point','Model','Status','LAN IP','Firmware','Clients','Radios'],aps.map(a=>[
      `<span class="unifi-name">${icon('wifi')}<b>${escapeText(a.name)}</b></span>`,escapeText(a.model||'—'),state(a),escapeText(a.address||'—'),
      escapeText(a.release||'—'),formatCount(a.clients),(a.radios||[]).map(radio).join('<br>')||'—'])) : '') +
    (Array.isArray(m.vlans) && m.vlans.length ? '<h3>VLANs</h3>'+table(['VLAN','Name','Subnet','Gateway','DHCP'],m.vlans.map(n=>[
      formatCount(n.vlan),escapeText(n.name||'—'),escapeText(n.subnet||'—'),escapeText(n.gateway||'—'),escapeText(n.source==='ports'?'Seen on switch ports':n.dhcp||'—')])) : '') +
    (others.length ? '<h3>Other devices</h3>'+table(['Device','Type','Model','Status','Firmware'],others.map(o=>[
      '<b>'+escapeText(o.name)+'</b>',escapeText(o.kind||'—'),escapeText(o.model||'—'),state(o),escapeText(o.release||'—')])) : '');
}
// The Meraki facts of one MS switch or MX appliance, read through its organization.
function fortiMember(d) {
  const m = d.latest?.fortiswitch, gate = devices.find(x=>x.id===d.parent);
  if (!m) return '';
  const facts = [['Managed by',gate && deviceLink(gate)],['FortiLink',m.fortilink && escapeText(m.fortilink)],
    ['CPU',m.cpu!=null && m.cpu+'%'],['Memory',m.memory!=null && m.memory+'%']].filter(([,val])=>val);
  return facts.length ? '<h3>FortiLink</h3><dl>'+facts.map(([k,val])=>`<div><dt>${k}</dt><dd>${val}</dd></div>`).join('')+'</dl>' : '';
}
// Why a UniFi console gives no detail per port, and what helps. Empty when the sign-in is not the reason.
function unifiDetail(from) {
  const u = from?.latest?.unifi;
  if (u?.classic==='timeout') return 'The controller was too slow. Stratum asks again at the next poll.';
  if (u?.classic==='full' || u?.sign_in==='user') return '';
  return 'Signing in as a local UniFi administrator can give them.';
}
// A UniFi switch or gateway: what its controller says about the whole device, and what
// it leaves out per port. How much it gives depends on how Stratum signs in to it.
function unifiSwitch(d) {
  const v = d.latest || {}, m = v.unifi_member, from = devices.find(x=>x.id===d.parent);
  if (!m || v.status==='error') return '';
  const uplink = (v.neighbors||[]).find(n=>n.port==='Uplink');
  const facts = [['Uplink',uplink?.remote_name && escapeText(uplink.remote_name)],
    ['Uplink RX / TX',(m.rx_bps!=null || m.tx_bps!=null) && monitor.pair(m)],
    ['Clients',m.clients!=null && formatCount(m.clients)],
    ['CPU',m.cpu_pct!=null && m.cpu_pct+'%'],['Memory',m.memory_pct!=null && m.memory_pct+'%']].filter(([,val])=>val);
  const live = (v.ports||[]).filter(connected), none = k => !live.some(p=>p[k]!=null && p[k]!=='');
  const absent = !live.length ? [] : [none('description') && 'descriptions',none('vlan') && 'VLANs',none('mac_count') && 'MAC addresses',
    none('rx_bps') && 'traffic',!(v.neighbors||[]).some(n=>n.port!=='Uplink') && 'discovered devices'].filter(Boolean);
  // One missing item can simply be how the network is set up. All of them is the sign-in.
  const why = unifiDetail(from);
  const note = absent.length<4 ? '' : `<p class="report-note">UniFi reports only link, speed and PoE per port. Missing: ${absent.join(', ')}.${why && ' '+why}${
    from ? ` <button type="button" class="link" data-device="${escapeText(from.id)}">Open ${escapeText(from.name)}</button>` : ''}</p>`;
  return (facts.length ? '<h3>UniFi</h3><dl>'+facts.map(([k,val])=>`<div><dt>${k}</dt><dd>${val}</dd></div>`).join('')+'</dl>' : '')+note;
}
// Clients UniFi places on this switch without naming the port. The port table cannot show them.
function unifiClients(d,wired) {
  if (d.platform!=='unifi-device' || !wired?.current) return '';
  const rows = [...wired.rows].filter(([port])=>!port).flatMap(([,list])=>list);
  if (!rows.length) return '';
  return `<h3>Clients on this switch</h3><p>UniFi reports that ${rows.length===1?'this client connects':`these ${formatCount(rows.length)} clients connect`} here, but not on which port.</p>`+
    table(['Client','IP address','MAC address'],rows.slice(0,200).map(e=>[escapeText(e.name||'—'),escapeText(e.ip||'—'),escapeText(e.mac)]))+
    (rows.length>200 ? '<p>Showing the first 200. See all under Network › Clients.</p>' : '');
}
function merakiMember(v) {
  const m = v.meraki_member;
  if (!m) return '';
  const facts = [['Meraki network',m.network],['LAN IP',m.lan_ip],['Public IP',m.public_ip],['Firmware',m.firmware],
    ['Warm spare',m.warm_spare],['Tags',(m.tags||[]).join(', ')]].filter(([,val])=>val);
  const uplinkState = u => u.status==='up' ? '<span class="badge online">Active</span>' : u.status==='standby' ? '<span class="badge pending">Ready</span>' :
    u.status==='down' ? '<span class="badge error">Failed</span>' : `<span class="badge pending">${escapeText(u.status||'Unknown')}</span>`;
  const uplinks = Array.isArray(m.uplinks) ? m.uplinks.map(u=>[escapeText(u.name),uplinkState(u),escapeText(u.ip||'—'),escapeText(u.public_ip||'—'),
    escapeText(u.gateway||'—'),escapeText(u.assigned_by||'—')]) : [];
  const alerts = (m.alerts||[]).map(a=>[a.severity==='critical'?'<span class="badge error">Critical</span>':'<span class="badge partial">Warning</span>',
    escapeText(a.title),escapeText(a.category||'—'),a.started?date(Date.parse(a.started)/1000):'—']);
  return '<h3>Meraki</h3><dl>'+facts.map(([k,val])=>`<div><dt>${k}</dt><dd>${escapeText(val)}</dd></div>`).join('')+'</dl>'+
    (alerts.length ? '<h3>Open dashboard alerts</h3>'+table(['Severity','Alert','Category','Since'],alerts) : '')+
    (uplinks.length ? '<h3>Uplinks</h3>'+table(['Uplink','Status','IP','Public IP','Gateway','Assigned by'],uplinks) : '');
}
// Save running config to startup. The server sends one fixed save call on the
// switch's next poll, centrally or by the site connector (config_save.py); OS10,
// SONiC and ArubaOS 8 get the command instead.
const saveStartup = (() => {
  const manual = {os10:'write memory', sonic:'sudo config save -y', aos8:'write memory', snmp:'write memory'};
  let watching = '', watchTimer = 0;
  const sends = d => (platformRegistry[d.platform]?.capabilities || []).includes('save_config');
  function say(text, tone = '', command = '') {
    const el = $('save-state');
    el.className = tone;
    el.replaceChildren(text);
    if (command) {
      const code = document.createElement('code');
      code.textContent = command;
      el.append(' ', code, ' in the Remote console.');
    }
    el.hidden = !text;
  }
  function render(d, view) {
    if (selected !== d.id) return;
    const last = view?.last, pending = ['queued','sending'].includes(last?.state);
    $('switch-save').disabled = pending;
    if (pending) say(last.state === 'sending' ? 'Saving to startup now…' : 'Saving to startup on this poll…');
    else if (last?.state === 'saved') say('Saved to startup '+date(last.finished)+' by '+last.actor+'.', 'saved');
    else if (last?.state === 'failed') say('Save to startup failed. '+last.reason, 'failed');
    else say('');
  }
  async function refresh(d) {
    try { const view = await api('devices/'+d.id+'/save-config'); render(d, view); return view }
    catch { return null }
  }
  function watch(d) {
    clearTimeout(watchTimer);
    watching = d.id;
    const started = Date.now();
    const step = async () => {
      if (watching !== d.id || selected !== d.id || !$('detail').open) return;
      const view = await refresh(d);
      if (['queued','sending'].includes(view?.last?.state) && Date.now() - started < 180000) watchTimer = setTimeout(step, 3000);
    };
    watchTimer = setTimeout(step, 3000);
  }
  function show(d) {
    const button = $('switch-save');
    if (watching !== d.id) { clearTimeout(watchTimer); watching = ''; say('') }
    button.hidden = !admin || !!d.parent || location.protocol==='file:' || !(sends(d) || manual[d.platform]);
    if (button.hidden) return;
    button.disabled = false;
    if (sends(d)) refresh(d).then(view => { if (['queued','sending'].includes(view?.last?.state)) watch(d) });
    button.onclick = async () => {
      if (manual[d.platform]) return say((platforms[d.platform]||d.platform)+' has no API save that Stratum has verified. Run', '', manual[d.platform]);
      button.disabled = true;
      say('Saving to startup on this poll…');
      try { render(d, await api('devices/'+d.id+'/save-config', {})); watch(d) }
      catch (err) { button.disabled = false; say(err.message, 'failed') }
    };
  }
  return {show};
})();
async function inspect(id,requested) {
  if (selected && selected!==id) {
    closeTerminal();
    lastInspection='';
    $('device-report').textContent='Loading…';
    $('switch-tables').replaceChildren();
  }
  selected = id;
  const request = ++detailId;
  const d = devices.find(row => row.id === id);
  if (!d) return $('detail').close();
  const v = d.latest;
  if (!$('detail').open) {
    $('device-report').textContent = 'Loading…';
    $('switch-tables').replaceChildren();
    message('detail-error');
    $('detail').showModal();
    $('detail').scrollTop = 0;
  }
  writeRoute();
  $('device-title').textContent = ($('simulation').hidden ? '' : 'Demo · ') + d.name;
  // Meraki switches and appliances are managed in the Meraki dashboard, not by CLI.
  const merakiManaged=/^meraki/.test(d.platform);
  // A FortiSwitch is configured through its FortiGate: ports and VLANs here, no CLI.
  const fortiManaged=d.platform==='fortiswitch';
  $('switch-actions').hidden=isController(d)||isFirewall(d)||isUps(d)||isHost(d)||merakiManaged||(fortiManaged&&!admin);
  $('firewall-actions').hidden=!admin||!firewallSetup.capable(d);
  $('firewall-config').onclick=()=>firewallSetup.open(d);
  $('firewall-web').onclick=()=>firewallSetup.open(d,'web');
  $('firewall-vpn').hidden=!siteVpn.capable(d);
  $('firewall-vpn').onclick=()=>siteVpn.open(d.id);
  $('wireless-actions').hidden=!admin||!wirelessSetup.capable(d);
  $('wireless-config').onclick=()=>wirelessSetup.open(d);
  // UniFi switches have no command line. They are configured through their controller.
  const unifiMember=d.platform==='unifi-device';
  $('unifi-actions').hidden=!admin||d.platform!=='unifi'||!unifiSetup.capable(d);
  $('unifi-config').onclick=()=>unifiSetup.open(d);
  $('switch-routes').hidden=fortiManaged;
  $('switch-vlans').hidden=!fortiManaged&&!(admin&&unifiMember&&unifiSetup.capable(d));
  $('switch-vlans').onclick=()=>unifiMember?unifiSetup.open(d):portConfig.vlans(d);
  // Configure opens everything of one switch where Stratum can write it, VRFs included.
  const setup=admin&&switchSetup.capable(d);
  $('switch-vrfs').hidden=setup||!portConfig.vrfCapable(d);
  $('switch-vrfs').onclick=()=>portConfig.vrfs(d);
  // Where Configure opens on the ports, changing several is offered there.
  $('switch-ports').hidden=setup||!(admin||preview())||!portConfig.capable(d)||!d.latest.ports?.length;
  $('switch-ports').onclick=()=>portConfig.several(d);
  $('switch-config').hidden=$('switch-console').hidden=fortiManaged||unifiMember||!(admin || location.protocol==='file:');
  $('switch-backups').hidden=!admin||!can(d.platform,'backup')||preview();
  $('switch-backups').onclick=()=>{ $('detail').close(); backupsView.open(d.id) };
  $('switch-routes').onclick=()=>{ $('detail').close(); openRouting(d.id) };
  // Everyone who can see a switch can read its command guide. It changes nothing.
  $('switch-commands').hidden=unifiMember||!commandHelper.supports(d.platform);
  $('switch-commands').onclick=()=>commandHelper.open(d.platform);
  $('switch-config').onclick=()=>setup?switchSetup.open(d):configureSwitch(d,$('ports')?.dataset.selected);
  $('terminal-dock').hidden=isController(d) || isFirewall(d) || isUps(d) || isHost(d) || merakiManaged || $('switch-console').hidden;
  $('terminal-host').textContent=d.address+' · SSH';
  $('terminal-open').onclick=$('switch-console').onclick=()=>openConsole(d);
  $('move').hidden = !admin || !!currentUser.scope || locations.length < 2;
  $('move').onclick = () => moveDevice(d);
  $('edit-device').hidden = !admin || !!d.parent || location.protocol==='file:';
  $('edit-device').onclick = () => editDevice(d);
  // A UniFi switch or gateway is read through its console, so polls and moves go there.
  const unifiConsole = d.parent ? devices.find(x=>x.id===d.parent) : null;
  const timing = unifiConsole || d;
  // Offboard and Replace remove or rewrite the record. UniFi members go with their console.
  $('offboard').hidden = $('replace-hardware').hidden = !admin || !!d.parent || merakiManaged || location.protocol==='file:';
  $('offboard').onclick = () => offboardView.offboard(d);
  $('delete-device').hidden = !admin || !!d.parent || location.protocol==='file:';
  $('delete-device').onclick = () => offboardView.remove(d);
  $('replace-hardware').onclick = () => replacementView.begin(d);
  replacementView.status(d);
  saveStartup.show(d);
  scheduled.detailStatus(d);
  assetView.detail(d);
  notesView.mount($('device-notes'),{kind:'device',device:d.id});
  if (d.parent) $('move').hidden = $('switch-config').hidden = true;
  $('poll').dataset.target = timing.id;
  // Back in use goes through the console when the console itself is marked.
  const away = !inUse(d);
  $('mark-offline').hidden = !admin || location.protocol==='file:' || (away && unifiConsole && !inUse(unifiConsole));
  $('mark-offline').textContent = away ? 'Back in use' : 'Mark offline';
  $('mark-offline').onclick = () => offboardView.offline(d);
  $('schedule').textContent = d.address + ' · ' + d.site + ' · ' + (unifiConsole ? 'Read through '+unifiConsole.name+' · ' : '') +
    (away ? 'Not polled' : timing.until_at > now() ? 'Polling now' : !timing.due ? 'Poll queued' : 'Next poll ' + date(timing.due));
  $('poll').hidden = away;
  $('poll').disabled = timing.until_at > now() || !timing.due;
  try {
    const [history,wired,networks] = await Promise.all([api('devices/'+id+'/history'),monitor.forDevice(d),
      isController(d)&&!currentUser.monitor_only ? api('wireless/ssids?device='+encodeURIComponent(id)).catch(()=>null) : null]);
    if (request !== detailId || !history) return;
    const list = v.ports;
    const facts = {'Status':labels[status(d)],'Platform':platforms[d.platform],'Release':v.release,
      'Model':v.model,'API':apiNames[d.platform],'Site':d.site,
      'Serial':v.serial,'Hostname':v.hostname,'Uptime':uptimeText(v),'Last poll':date(v.stamp)};
    const summary = Object.entries(facts).map(([k,val])=>`<div><dt>${k}</dt><dd>${k==='Status' ? badge(status(d)) : escapeText(val)}</dd></div>`);
    const [report,tables]=isController(d)?[controllerReport(d,history,networks?.[id]?.networks),'']:isUps(d)?upsView.report(d,history):isHost(d)?virtualView.report(d,history):switchReport(d,history);
    const stale=!isController(d)&&status(d)==='stale'?'<p class="report-note">Last reported values. The next poll is overdue.</p>':'';
    const marked=away?offboardView.marked(d,unifiConsole):'';
    const past=preview()?'':`<p class="device-past"><button type="button" class="link" data-device-history="${escapeText(d.id)}">Long-term history</button>${admin && connectionTestable(d) ? `<button type="button" class="link" data-connection-test="${escapeText(d.id)}">Test connection</button>` : ''}${admin && deviceTests.supported(d) ? `<button type="button" class="link" data-device-test="${escapeText(d.id)}">Test what Stratum reads</button>` : ''}</p>`;
    const summaryBlock='<dl>'+summary.join('')+'</dl>'+past+marked+stale+(isGateway(d)?firewallView.health(d):'')+merakiMember(v)+fortiMember(d)+unifiSwitch(d)+report;
    const below=(list?.length?tables.replace('<h3>Recent polls</h3>',()=>unifiClients(d,wired)+'<h3>Recent polls</h3>'):tables);
    const markup=summaryBlock+below+String(wired?.state);
    if (lastInspection !== markup || requested) {
      faceSize?.disconnect();
      const saved = requested ? {} : {left:$('face-window')?.scrollLeft,name:$('ports')?.dataset.selected, query:$('port-search')?.value,
        state:$('port-state')?.value, focus:document.activeElement===$('port-search')};
      const scroll = Array.from($('inspection').querySelectorAll('.scroll'),el=>[el.scrollLeft,el.scrollTop]);
      $('device-report').innerHTML=summaryBlock;
      $('switch-tables').innerHTML=below;
      lastInspection = markup;
      showPorts(isHost(d)?null:list,history,saved,requested,v.model,wired);
      $('inspection').querySelectorAll('.scroll').forEach((el,i)=>{
        if (scroll[i]) el.scrollTo(...scroll[i]);
      });
    }
    message('detail-error');
  } catch(e) {
    if (request === detailId) message('detail-error',e.message);
  }
}
let lastInspection = '';
$('detail').onclose = () => {closeTerminal();faceSize?.disconnect();selected='';detailId++;lastInspection='';writeRoute()};
$('poll').onclick = async () => {
  $('poll').disabled = true;
  try { await api('devices/'+($('poll').dataset.target||selected)+'/refresh',{}); await sync() }
  catch (e) {message('detail-error',e.message);$('poll').disabled=false}
};
document.querySelectorAll('[data-close]').forEach(button => button.onclick = () => button.closest('dialog').close());

function closeMenu() {
  $('shell').classList.remove('open');
  $('backdrop').hidden = true;
  if (mobileNavigation.matches) $('menu').setAttribute('aria-expanded','false');
}
$('backdrop').onclick = closeMenu;
const preference = {
  get: key => { try { return localStorage.getItem('stratum.' + key) } catch { return null } },
  set: (key,value) => { try { localStorage.setItem('stratum.' + key,value) } catch { /* storage disabled */ } }
};
const mobileNavigation=matchMedia('(max-width:900px)');
// Every section of the menu starts closed, and shows all its pages when it is opened. What a person opens stays open for this
// browser tab, through a reload, and is closed again at the next sign-in.
const groups=[...document.querySelectorAll('#sidebar nav details')];
const openGroups={
  get:()=>{ try { return JSON.parse(sessionStorage.getItem('stratum.menu')) || [] } catch { return [] } },
  set:list=>{ try { sessionStorage.setItem('stratum.menu',JSON.stringify(list)) } catch { /* storage disabled */ } }
};
// Scrolls to the current page when its section is open. A closed section stays closed and is marked instead.
function revealPage(){
  const item=document.querySelector('#sidebar nav [aria-current="page"]');
  if(!item?.offsetParent)return;
  const scroller=item.closest('nav');
  const bounds=scroller.getBoundingClientRect(),box=item.getBoundingClientRect();
  if(box.top<bounds.top||box.bottom>bounds.bottom){
    scroller.scrollTop+=box.top-bounds.top-scroller.clientHeight/3;
  }
}
// A closed section or submenu shows what the pages inside it count, so a problem is not hidden with them.
// The number of devices, the setup steps, clients in quarantine and the overview's own total are not open problems of their own.
const uncounted=['count','setup-count','security-all-count'];
function sumCounts(){
  for(const group of groups){
    const marks=[...group.querySelectorAll('button[data-page]:not([hidden]) small:not([hidden])')];
    const total=marks.filter(m=>!uncounted.includes(m.id)&&!m.matches('.calm')).reduce((n,m)=>n+(Number(m.textContent)||0),0);
    // Red only when something inside is serious.
    const mild=total&&!marks.some(m=>!uncounted.includes(m.id)&&!m.matches('.calm,.medium')&&Number(m.textContent));
    const dot=marks.find(m=>m.matches('.nav-health'));
    const sum=group.querySelector(':scope>summary .nav-sum');
    const text=total?String(total):'', style='nav-sum'+(!total&&dot?' '+dot.className:'')+(mild?' medium':'');
    const title=total?total+' open in '+group.querySelector(':scope>summary span').textContent:dot?.title||'';
    if(sum.textContent!==text)sum.textContent=text;
    if(sum.className!==style)sum.className=style;
    if(sum.title!==title)sum.title=title;
    if(sum.hidden!==(!total&&!dot))sum.hidden=!total&&!dot;
  }
}
new MutationObserver(sumCounts).observe(document.querySelector('#sidebar nav'),
  {subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['hidden','class']});
function layoutNavigation(){
  const slim=!mobileNavigation.matches && $('shell').classList.contains('compact');
  const expanded=!mobileNavigation.matches&&!slim;
  // The organization and site switcher sits at the top of the sidebar, under the logo and your account, in every layout.
  // The default theme shows the account at the right of the top bar instead, where there is room for it.
  const account=document.querySelector('#shell .account'), brand=document.querySelector('#sidebar .brand');
  const top=document.documentElement.dataset.theme==='stratum' && !mobileNavigation.matches;
  if(top){ if(account.parentElement!==$('noc').parentElement)$('noc').after(account) }
  else if(brand.nextElementSibling!==account)brand.after(account);
  const anchor=top?brand:account;
  if(anchor.nextElementSibling!==$('scope-bar'))anchor.after($('scope-bar'));
  $('menu').setAttribute('aria-expanded',String(expanded || $('shell').classList.contains('open')));
  const opened=openGroups.get();
  for(const group of groups)group.open=slim || opened.includes(group.dataset.more);
  revealPage();
}
for(const group of groups){
  group.querySelector('summary').addEventListener('click',()=>{
    const others=openGroups.get().filter(id=>id!==group.dataset.more);
    openGroups.set(group.open?others:[...others,group.dataset.more]);
  });
}
mobileNavigation.addEventListener('change',()=>{ closeMenu();layoutNavigation() });
new MutationObserver(layoutNavigation).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
$('shell').classList.toggle('compact',preference.get('rail') === 'compact');
$('menu').onclick = () => {
  if (matchMedia('(max-width:900px)').matches) {
    $('backdrop').hidden = !$('shell').classList.toggle('open');
    $('menu').setAttribute('aria-expanded',String(!$('backdrop').hidden));
    if(!$('backdrop').hidden)revealPage();
  } else {
    preference.set('rail',$('shell').classList.toggle('compact') ? 'compact' : 'full');
    layoutNavigation();
  }
};
$('noc').onclick = async () => {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await document.documentElement.requestFullscreen();
  } catch { message('warning','Full screen is unavailable in this browser.') }
};
$('add').onclick = $('first').onclick = () => enroll();
$('reload').onclick = sync;
$('start-guide').onclick = () => navigate('setup');
$('range').onchange = activity;
$('site').onchange = () => {
  if ($('site').value) chooseSite($('site').value);
  sensorView.choose('');
  // Accounts with access to some sites only get each site's data from the server.
  if (currentUser.sites && $('site').value !== currentUser.scope) { writeRoute(); return sync() }
  offset = 0;
  $('count').textContent = scoped().length;
  render();
  writeRoute();
};
$('search').oninput = $('state').onchange = () => {offset=0;drawTable();writeRoute()};
$('order').onchange = () => {sort=Number($('order').value);ascending=true;offset=0;drawTable();writeRoute()};
$('direction').onclick = () => {ascending=!ascending;offset=0;drawTable();writeRoute()};
$('prev').onclick = () => {offset -= pageSize;drawTable()};
$('next').onclick = () => {offset += pageSize;drawTable()};
$('shell').addEventListener('click',e => {
  const button = e.target.closest('button');
  if (!button) return;
  const data = button.dataset;
  if (data.page) navigate(data.page);
  if (data.filter !== undefined) navigate(['connected','locked'].includes(data.filter) ? 'interfaces' : 'devices',data.filter);
  if(data.configure) {
    const d=scoped().find(d=>d.id===data.configure);
    const p=d?.latest.ports?.find(p=>p.port===data.port);
    if(p && portConfig.capable(d))portConfig.open(d,p.port);
    else if(p)configureSwitch(d,p.port,portMode(p)==='Trunk'?'Trunk':'Interface');
    return;
  }
  if (data.device) inspect(data.device,data.interface);
  if (data.sort !== undefined) {
    const next = Number(data.sort);
    ascending = sort !== next || !ascending;
    sort = next;
    offset = 0;
    drawTable();
    writeRoute();
  }
});
// The whole row opens the record named in its first cell. Buttons, fields and text selection keep their own behavior.
document.addEventListener('click',e => {
  if (e.button !== 0 || e.target.closest('button,a,input,select,textarea,label,summary')) return;
  const row = e.target.closest('tbody tr');
  if (!row || getSelection().toString()) return;
  row.querySelector(':scope > td:first-child button')?.click();
});

// The last pages opened in this browser, newest first, for the search box.
function recentPages() {
  try { return JSON.parse(localStorage.getItem('stratum.recent')) || [] } catch { return [] }
}
function rememberPage(id) {
  try { localStorage.setItem('stratum.recent',JSON.stringify([id,...recentPages().filter(p=>p!==id)].slice(0,5))) } catch { /* Private browsing. */ }
}
function matches() {
  const query = $('query').value.trim().toLowerCase();
  // Pages come in menu order with the menu's own icon and group. Both the page title and the menu label match.
  const commands = [], listed = new Set();
  for (const button of document.querySelectorAll('#sidebar nav [data-page]')) {
    const id = button.dataset.page;
    if (listed.has(id) || !titles[id] || !accessible(id)) continue;
    listed.add(id);
    commands.push({id,title:titles[id],words:button.textContent+' '+button.title,glyph:button.querySelector('.object-icon')?.outerHTML,
      hint:button.closest('.nav-group')?.querySelector('summary span').textContent || 'Page',run:()=>navigate(id)});
  }
  for (const [id,title] of Object.entries(titles)) {
    if (!listed.has(id) && accessible(id)) commands.push({id,title,words:id,hint:'Page',run:()=>navigate(id)});
  }
  // With nothing typed, the pages opened last come first.
  if (!query) {
    const recent = recentPages().filter(id=>id!==page);
    const first = recent.map(id=>commands.find(c=>c.id===id)).filter(Boolean).map(c=>({...c,hint:'Recent'}));
    commands.splice(0,commands.length,...first,...commands.filter(c=>!recent.includes(c.id)));
  }
  if (admin && enrollmentEnabled) commands.push(
    {title:'Add device',run:()=>enroll(false)},
    {title:'Add wireless controller',run:()=>enroll(true)}
  );
  commands.push({title:'Refresh console',run:sync});
  for (const d of devices) {
    commands.push({title:d.name,hint:d.address+' · '+d.site,glyph:isController(d)?'wifi':'switch',run:()=>inspect(d.id)});
  }
  const items = commands.filter(c=>[c.title,c.hint,c.words].join(' ').toLowerCase().includes(query)).slice(0,12);
  $('matches').replaceChildren(...items.map(c=>{
    const btn = document.createElement('button');
    btn.innerHTML = (c.glyph?.startsWith('<') ? c.glyph : icon(c.glyph || 'arrow'))+escapeText(c.title)+'<small>'+escapeText(c.hint || 'Action')+'</small>';
    btn.onclick = () => { $('palette').close(); c.run() };
    return btn;
  }));
  if (!netSearch.suggest($('matches'),$('query').value.trim()) && !items.length) $('matches').textContent = 'No matches';
  $('matches').firstElementChild?.classList.add('current');
}
$('find').onclick = () => {
  $('query').value = '';
  matches();
  $('palette').showModal();
};
$('query').oninput = matches;
$('query').onkeydown = e => {
  const current = $('matches').querySelector('.current');
  if (!current) return;
  if (e.key === 'Enter') { e.preventDefault(); current.click() }
  if (['ArrowDown','ArrowUp'].includes(e.key)) {
    e.preventDefault();
    const next = (e.key === 'ArrowDown' ? current.nextElementSibling : current.previousElementSibling) || current;
    current.classList.remove('current');
    next.classList.add('current');
    next.scrollIntoView({block:'nearest'});
  }
};
document.addEventListener('keydown',e => {
  if ($('shell').hidden || document.querySelector('dialog[open]')) return;
  if (e.key === 'Escape') closeMenu();
  if ((e.key.toLowerCase()==='k' && (e.metaKey || e.ctrlKey)) ||
      (e.key==='/' && !e.target.matches('input,select'))) {
    e.preventDefault();
    $('find').click();
  }
});
addEventListener('DOMContentLoaded',connect,{once:true});
// Refresh every 15 seconds while visible. A tab returning from the background refreshes within a second.
setInterval(() => {
  if ($('shell').hidden) return;
  freshness();
  if (!document.hidden && !isOffline() && Date.now() >= nextRefresh) sync();
},1000);

function activeOrganization() {
  return currentUser.organizations.find(o=>o.id===currentUser.tenant);
}
// Plugins (plugins.py): {plugin: the sites that have it}, and the pages that need one.
let pluginSites={}, pluginPages={};
function setPlugins(result) {
  pluginSites=result.plugins || {};
  pluginPages=result.plugin_pages || {};
  // Each menu item shows only when the account may open it. A group with nothing left is hidden.
  document.querySelectorAll('nav button[data-page]').forEach(b=>b.hidden=!accessible(b.dataset.page));
  document.querySelectorAll('nav .nav-group').forEach(g=>g.hidden=![...g.querySelectorAll('button[data-page]')].some(b=>!b.hidden));
}
const hasPlugin=(key,site='')=>!!pluginSites[key] && (!site || pluginSites[key].includes(site));
function accessible(next) {
  if (pluginPages[next] && !hasPlugin(pluginPages[next])) return false;
  if (next==='plugins') return admin && !preview();
  const wholeOrg = platformAdmin || currentUser.access !== 'none';
  // The list of organizations shows when there is more than one to choose from.
  if (next==='organizations') return platformAdmin || currentUser.organizations.filter(o=>o.access!=='none').length > 1;
  if (['locations','inventory','firmware'].includes(next)) return wholeOrg;
  if (['search','notes','site-clients','vlans','ipam','lan-threats','ssids','wl-overview','wl-health','wl-rf','wl-air','wl-events'].includes(next) && currentUser.monitor_only) return false;
  // The guide sets up a whole organization. The demo has nothing to set up.
  if (next==='setup') return admin && !currentUser.scope && !preview();
  // A report covers every site.
  if (next==='reports') return admin && !currentUser.scope;
  if (next==='connectors') return organizationAdmin;
  if (['connector-stock','connector-updates'].includes(next)) return organizationAdmin && !preview();
  if (next==='acls') return admin||preview();
  if (next==='backups') return admin;
  if (next==='approvals') return admin;
  if (next==='quarantine') return admin;
  if (next==='threatintel' && currentUser.monitor_only) return false;
  if (next==='firewall-rules' || next==='segmentation') return admin;
  if (next==='decrypted' || next==='intrusion' || next==='dnslookups' || next==='incidents' || next==='decoys' || next==='flare' || next==='calls') return admin;
  if (next==='switch-passwords') return admin;
  if (next==='offboarded') return admin;
  if (next==='alerts') return admin;
  if (next==='compliance') return admin;
  if (next==='device-tests') return admin;
  if (next==='packet-captures') return admin;
  if (['ping','exposure'].includes(next)) return admin||preview();
  // Who signed in where is client detail.
  if (['auth-log','auth-sessions','auth-signins','auth-identities'].includes(next) && currentUser.monitor_only) return false;
  if (next==='audit') return admin;
  // What connectors send the server concerns whoever runs it, not one organization.
  if (['events','connector-traffic'].includes(next)) return platformAdmin;
  // Settings replace code for every organization. The demo shows a simulated status.
  if (next==='settings') return (platformAdmin && currentUser.tenant==='default') || location.protocol==='file:';
  // Administrators manage the people inside their own scope. Organizations stay with platform administrators.
  if (next==='members') return admin;
  return true;
}
// The sidebar and the compact header share the same authorized inventory and route.
const scopePicker=(()=>{
  const dialog=$('scope-picker'), query=$('scope-query'), results=$('scope-results');
  const orgButton=$('choose-org'), siteButton=$('choose-site'), directory=$('scope-directory'), adding=$('scope-add');
  const tabs=[$('org-tab'),$('site-tab')];
  let sites=true, snapshot='';
  // Favorites and recents, per browser: organizations, and each organization's sites.
  const listKey=kind=>'scope.'+kind+'.'+(sites?'site.'+tenant:'org');
  const listGet=kind=>{ try { return JSON.parse(preference.get(listKey(kind))||'[]') } catch { return [] } };
  const listSet=(kind,list)=>preference.set(listKey(kind),JSON.stringify(list));
  function remember(id) { listSet('recent',[id,...listGet('recent').filter(x=>x!==id)].slice(0,5)) }
  function position() {
    if (!dialog.open) return;
    const inHeader=$('scope-bar').closest('header');
    const edge=(inHeader?(sites?siteButton:orgButton):$('sidebar')).getBoundingClientRect();
    dialog.style.left=Math.max(8,Math.min(inHeader?edge.left:edge.right+8,innerWidth-dialog.offsetWidth-8))+'px';
    dialog.style.top=Math.max(8,Math.min(inHeader?edge.bottom+8:orgButton.getBoundingClientRect().top,innerHeight-dialog.offsetHeight-8))+'px';
  }
  function draw() {
    const term=query.value.trim().toLowerCase();
    const active=sites?($('site').disabled?'':$('site').value):tenant;
    const options=sites?locations:currentUser.organizations;
    const bySite=new Map();
    if (sites) for (const d of devices) {
      if (!bySite.has(d.site)) bySite.set(d.site,[]);
      bySite.get(d.site).push(d);
    }
    const favorites=listGet('favorite'), recents=listGet('recent');
    const line=row=>{
      const name=row.display_name || row.name || 'All sites', id=sites?row.name:row.id;
      if (![name,row.name,row.location].join(' ').toLowerCase().includes(term)) return '';
      let sub='',mark=objectIcon('organizations');
      if (sites && currentUser.sites && id!==currentUser.scope) {
        // Other granted sites load when chosen.
        sub=[row.location,'Site access'].filter(Boolean).join(' · ');
        mark=objectIcon('locations');
      } else if (sites) {
        const local=id?bySite.get(id)||[]:devices;
        const used=local.filter(inUse);
        const issues=local.filter(d=>['error','partial','stale'].includes(status(d))).length;
        const down=row.remote && !row.connected;
        const state=down?'error':issues?'partial':used.length && used.every(d=>status(d)==='online')?'online':'pending';
        const statusText=down?'Stratum Relay offline':issues?issues+(issues===1?' needs attention':' need attention'):state==='online'?'All online':local.length&&!used.length?'All marked offline':local.length?'Awaiting data':'No devices';
        mark=`<i class="scope-dot ${state}" title="${statusText}" aria-label="${statusText}"></i>`;
        sub=[id?row.location:activeOrganization()?.name,local.length+' device'+(local.length===1?'':'s'),
          down || issues ? statusText : ''].filter(Boolean).join(' · ');
      }
      const starred=favorites.includes(id);
      return `<div class="scope-row"><button data-scope-id="${escapeText(id)}" aria-current="${active===id}">
        ${mark}<span>${escapeText(name)}${sub?`<small>${escapeText(sub)}</small>`:''}</span>${active===id?icon('check'):''}</button>${
        id?`<button class="scope-star" data-star="${escapeText(id)}" aria-pressed="${starred}" title="${starred?'Remove from favorites':'Add to favorites'}" aria-label="${starred?'Remove':'Add'} ${escapeText(name)} ${starred?'from':'to'} favorites">${starred?'★':'☆'}</button>`:''}</div>`;
    };
    const idOf=row=>sites?row.name:row.id;
    let rows;
    if (term || (!favorites.length && !recents.length)) rows=options.map(line).join('');
    else {
      const fav=options.filter(r=>favorites.includes(idOf(r)));
      const recent=recents.map(id=>options.find(r=>idOf(r)===id)).filter(r=>r && !favorites.includes(idOf(r)));
      const shown=new Set([...fav,...recent]);
      const section=(title,list)=>list.length?`<h3 class="scope-section">${title}</h3>`+list.map(line).join(''):'';
      rows=section('Favorites',fav)+section('Recent',recent)+section(sites?'All sites':'All organizations',options.filter(r=>!shown.has(r)));
    }
    const html=rows || '<p role="status">No matching '+(sites?'sites':'organizations')+'.</p>';
    if (snapshot!==html) {
      snapshot=html;
      const focus=results.contains(document.activeElement)?document.activeElement.dataset.scopeId:null;
      results.innerHTML=html;
      if (focus!=null) ([...results.children].find(b=>b.dataset.scopeId===focus)||query).focus();
    }
    position();
  }
  function refresh() {
    const org=activeOrganization()?.name || 'Organization';
    const site=$('site').disabled?'Choose a site':$('site').value || 'No sites yet';
    for (const [button,label,value,title] of [[orgButton,$('org-name'),org,'Organization'],[siteButton,$('site-name'),site,'Site']]) {
      label.textContent=value;
      button.title=title+' · '+value;
      button.setAttribute('aria-label',button.title);
    }
    if (dialog.open) draw();
  }
  function tab(showSites) {
    sites=showSites;
    orgButton.setAttribute('aria-expanded',String(!sites));
    siteButton.setAttribute('aria-expanded',String(sites));
    tabs.forEach((t,i)=>{
      const active=Boolean(i)===sites;
      t.setAttribute('aria-selected',String(active));
      t.tabIndex=active?0:-1;
      if (active) $('scope-panel').setAttribute('aria-labelledby',t.id);
    });
    directory.hidden=!accessible(sites?'locations':'organizations');
    directory.innerHTML=icon('configure')+(sites?'All sites':'All organizations')+icon('arrow');
    adding.hidden=!(sites?organizationAdmin:platformAdmin);
    adding.innerHTML=icon('plus')+(sites?'Add site':'Add organization');
    query.value='';
    query.placeholder=sites?'Find a site or location':'Find an organization';
    query.setAttribute('aria-label',query.placeholder);
    draw();
    results.scrollTop=0;
  }
  function open(showSites) {
    tab(showSites);
    dialog.showModal();
    position();
    query.focus();
  }
  orgButton.onclick=()=>open(false);
  siteButton.onclick=()=>open(true);
  tabs.forEach((t,i)=>{
    t.onclick=()=>{tab(!!i);query.focus()};
    t.onkeydown=e=>{
      if (['ArrowRight','ArrowLeft'].includes(e.key)) {e.preventDefault();tab(!i);tabs[1-i].focus()}
    };
  });
  dialog.onclose=()=>{for (const b of [orgButton,siteButton]) b.setAttribute('aria-expanded','false')};
  dialog.onclick=e=>{
    const rect=dialog.getBoundingClientRect();
    if (e.target===dialog && (e.clientX<rect.left || e.clientX>rect.right || e.clientY<rect.top || e.clientY>rect.bottom)) dialog.close();
  };
  directory.onclick=()=>{dialog.close();navigate(sites?'locations':'organizations')};
  adding.onclick=()=>{
    // A name that was searched for and does not exist is most likely the new one.
    const name=results.querySelector('[data-scope-id]')?'':query.value.trim();
    dialog.close();
    closeMenu();
    if (sites) editSite(null,name); else addOrganization(name);
  };
  query.oninput=draw;
  query.onkeydown=e=>{
    if (e.key==='Enter') {e.preventDefault();results.querySelector('[data-scope-id]')?.click()}
    if (e.key==='ArrowDown') {e.preventDefault();results.querySelector('[data-scope-id]')?.focus()}
  };
  results.onkeydown=e=>{
    if (e.key==='ArrowDown' || e.key==='ArrowUp') {
      e.preventDefault();
      const rows=[...results.querySelectorAll('[data-scope-id]')], at=rows.indexOf(e.target.closest('.scope-row')?.firstElementChild);
      (e.key==='ArrowDown'?rows[at+1]:rows[at-1]||query)?.focus();
    }
  };
  results.onclick=e=>{
    const star=e.target.closest('[data-star]')?.dataset.star;
    if (star!=null) {
      const list=listGet('favorite');
      listSet('favorite',list.includes(star)?list.filter(x=>x!==star):[...list,star]);
      snapshot='';
      draw();
      results.querySelector(`[data-star="${CSS.escape(star)}"]`)?.focus();
      return;
    }
    const id=e.target.closest('[data-scope-id]')?.dataset.scopeId;
    if (id==null) return;
    if (id) remember(id);
    if (!sites && id===tenant) {tab(true);query.focus();return}
    dialog.close();
    closeMenu();
    if (!sites) return switchTenant(id);
    chooseSite(id);
    // Choosing a site from an organization page opens that site, as a network does.
    if ($('site').disabled) {
      if (currentUser.sites && id!==currentUser.scope) { setHash('#/dashboard'); return sync() }
      return navigate('dashboard');
    }
    $('site').value=id;
    $('site').onchange();
  };
  addEventListener('resize',position);
  return {refresh};
})();

function switchTenant(id,keepRoute=false) {
  // Choosing another organization opens its overview. A followed link keeps its page and filters.
  if (!keepRoute) setHash('#/locations?org=' + encodeURIComponent(id));
  siteChoice = '';
  if (location.protocol==='file:') {
    epoch++;
    connectorDetail.clear();
    $('site').value='';
    showConsole(window.previewData('inventory',id));
    return;
  }
  sessionStorage.setItem('stratum.org',id);
  location.reload();
}
$('tenant').onchange = () => switchTenant($('tenant').value);
// Organization pages, after the organization menu of a cloud dashboard: the list of
// organizations, the organization overview with every site, and the site's own settings.
let orgSummary = null, orgSummaryAt = 0, siteQuery = '';
const statusWords = {online:'Online',attention:'Needs attention',offline:'Offline',pending:'Awaiting data',empty:'No devices in use'};
const statusTone = {online:'online',attention:'partial',offline:'error',pending:'pending',empty:'stale'};
function statusBadge(key) {
  return `<span class="badge ${statusTone[key]}">${statusWords[key]}</span>`;
}
function tagChips(tags) {
  const list = (Array.isArray(tags) ? tags : String(tags || '').split(/\s+/)).filter(Boolean);
  if (!list.length) return '<span class="muted">—</span>';
  const shown = list.slice(0,3).map(t=>`<span class="tag">${escapeText(t)}</span>`).join('');
  const more = list.length > 3 ? `<span class="tag" title="${escapeText(list.slice(3).join(', '))}">+${list.length-3}</span>` : '';
  return '<span class="tags">'+shown+more+'</span>';
}
function siteState(row) {
  const local = devices.filter(d=>d.site===row.name), used = local.filter(inUse);
  const online = local.filter(d=>status(d)==='online').length;
  const issues = local.filter(d=>['partial','stale','error'].includes(status(d))).length;
  // Offline when nothing at the site answers, or its connector has gone quiet.
  const down = (row.remote && !row.connected) || (used.length>0 && used.every(d=>['stale','error'].includes(status(d))));
  const state = down ? 'offline' : issues ? 'attention' : !used.length ? 'empty' : online===used.length ? 'online' : 'pending';
  return {local,used,online,issues,state};
}
function summaryTiles(tiles) {
  return '<div class="org-metrics panel">'+tiles.map(([label,value,tone=''])=>
    `<div class="metric ${tone}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`).join('')+'</div>';
}
// Administrators column: names of Full organization members where the caller manages
// people there, otherwise how many people have access.
function orgAdmins(r) {
  if (!Array.isArray(r.administrators)) return formatCount(r.people);
  if (!r.administrators.length) return '<span class="muted">None yet</span>';
  const shown = r.administrators.slice(0,2).map(escapeText).join(', ');
  const more = r.administrators.length > 2 ? ` <span class="tag" title="${escapeText(r.administrators.slice(2).join(', '))}">+${r.administrators.length-2}</span>` : '';
  const others = r.people - r.administrators.length;
  return shown+more+(others>0 ? `<br><small class="muted">${formatCount(r.people)} people in all</small>` : '');
}
// Devices of a row, with what is wrong beneath the number.
function deviceCell(count,attention,offline=0) {
  const wrong = [attention && formatCount(attention)+(attention===1?' needs':' need')+' attention', offline && formatCount(offline)+' offline'].filter(Boolean).join(', ');
  return formatCount(count)+(wrong ? `<br><small class="muted">${wrong}</small>` : '');
}
// The less common actions of a table row, behind one button.
function moreButton(key,value,name) {
  return `<button class="icon more" data-${key}="${escapeText(value)}" aria-haspopup="menu" aria-label="More actions for ${escapeText(name)}" title="More actions">${icon('dots')}</button>`;
}
// items: [id, label, action, danger], or false for one that does not apply here.
function rowMenu(button,items) {
  document.querySelector('.row-menu')?.remove();
  const list = items.filter(Boolean), menu = document.createElement('div');
  menu.className = 'row-menu';
  menu.setAttribute('role','menu');
  menu.setAttribute('popover','auto');
  menu.innerHTML = list.map(([id,label,,danger])=>`<button type="button" role="menuitem" data-menu="${id}" class="${danger?'danger':''}">${escapeText(label)}</button>`).join('');
  document.body.append(menu);
  menu.showPopover();
  const at = button.getBoundingClientRect(), below = at.bottom+4;
  menu.style.left = Math.max(8,at.right-menu.offsetWidth)+'px';
  menu.style.top = Math.max(8,below+menu.offsetHeight>innerHeight-8 ? at.top-menu.offsetHeight-4 : below)+'px';
  const close = () => { if (menu.isConnected) menu.hidePopover() };
  menu.addEventListener('toggle',e=>{ if (e.newState==='closed') { removeEventListener('scroll',close,true); menu.remove() } });
  addEventListener('scroll',close,true);
  menu.onclick = e => {
    const item = list.find(i=>i[0]===e.target.closest('[data-menu]')?.dataset.menu);
    if (item) { close(); item[2]() }
  };
  menu.onkeydown = e => {
    const step = {ArrowDown:1,ArrowUp:-1}[e.key];
    if (!step) return;
    e.preventDefault();
    const all = [...menu.children];
    all[(all.indexOf(document.activeElement)+step+all.length)%all.length].focus();
  };
  menu.firstElementChild.focus();
}
async function drawOrganizations() {
  $('create').hidden = !platformAdmin;
  $('create').innerHTML = icon('plus')+'Add organization';
  $('create').onclick = () => addOrganization();
  if (!orgSummary || Date.now()-orgSummaryAt > refreshEvery) {
    try { orgSummary = await api('organizations/overview') || [] }
    catch (err) { orgSummary = null; $('directory').innerHTML = '<div class="panel">'+empty('building','Organizations unavailable',err.message)+'</div>'; return }
    orgSummaryAt = Date.now();
    if (page !== 'organizations') return;
  }
  const rows = orgSummary;
  const sum = key => rows.reduce((n,r)=>n+(r[key]||0),0);
  const body = rows.length ? table(['Status','Organization','Sites','Devices','Stratum Relays','Firmware','Administrators',''],
    rows.map(r=>[
      statusBadge(r.status),
      `<button class="org-link" data-org="${escapeText(r.id)}">${objectIcon('organizations')}<span>${escapeText(r.name)}</span></button>`+
        (r.id===tenant ? ' <span class="tag current">Current</span>' : '')+
        (r.lifecycle && r.lifecycle!=='active' ? ` <span class="tag">${escapeText({draft:'Draft',suspended:'Suspended',archived:'Archived'}[r.lifecycle] || r.lifecycle)}</span>` : '')+
        (r.tags?.length ? '<div class="org-tags">'+tagChips(r.tags)+'</div>' : ''),
      formatCount(r.sites), deviceCell(r.devices,r.attention,r.offline),
      r.connectors ? `${formatCount(r.connected)} of ${formatCount(r.connectors)}` : '—',
      r.firmware_mismatch ? `<span class="badge partial">${formatCount(r.firmware_mismatch)} off target</span>` : '<span class="muted">On target</span>',
      orgAdmins(r),
      `<span class="row-actions"><button data-org="${escapeText(r.id)}">Open${icon('arrow')}</button>`+
        (platformAdmin ? moreButton('org-more',r.id,r.name) : '')+'</span>'
    ])) : empty('building','No organizations','Ask a platform administrator for access.');
  $('directory').innerHTML = ``+
    summaryTiles([['Organizations',rows.length],['Sites',sum('sites')],['Devices',sum('devices')],['Online',sum('online'),'online'],
      ['Needs attention',sum('attention')+sum('offline'),'attention']])+
    `<div id="onboarding-drafts"></div><section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Organizations</h2><span>${formatCount(rows.length)}</span></div></div>${body}</section>`;
  if (platformAdmin && typeof onboardingDrafts==='function' && location.protocol!=='file:') onboardingDrafts();
  $('directory').onclick = e => {
    const more = e.target.closest('[data-org-more]');
    if (more) {
      const row = orgSummary.find(r=>r.id===more.dataset.orgMore);
      return rowMenu(more,[
        // Its settings are read with the organization, so they are edited from inside it.
        row.id===tenant && ['edit','Edit organization',()=>editOrg(activeOrganization())],
        ['admin','Add administrator',()=>addOrgAdmin(row)],
        row.id!=='default' && ['delete','Delete organization',()=>deleteOrg(row),true]]);
    }
    const id = e.target.closest('[data-org]')?.dataset.org;
    if (id) id===tenant ? navigate(accessible('locations') ? 'locations' : 'dashboard') : switchTenant(id);
  };
}
function siteMenu(button,row) {
  const org = activeOrganization(), go = page => () => { chooseSite(row.name); navigate(page) };
  const busy = siteDocument.label(row.name);
  rowMenu(button,[
    accessible('site-clients') && ['clients','Clients',go('site-clients')],
    accessible('vlans') && ['vlans','VLANs',go('vlans')],
    organizationAdmin && ['connectors','Stratum Relays',()=>manageConnectors(row)],
    organizationAdmin && ['dhcp-agents','DHCP/DNS agents',()=>clientDetail.manage(row.name)],
    admin && !preview() && !busy && ['document','Site documentation (PDF)',()=>siteDocument.make(row.name)],
    organizationAdmin && ['edit','Edit site',()=>editSite(row)],
    organizationAdmin && !devices.some(d=>d.site===row.name) && !row.remote && ['remove','Remove site',()=>editor('Remove site',
      'Remove '+row.name+' from '+org.name+'? Only sites without devices can be removed. People with access only to this site lose it.',
      '',()=>api('sites/remove',{name:row.name}),'Remove site'),true]]);
}
function drawOrgOverview() {
  const org = activeOrganization();
  const canEdit = organizationAdmin;
  $('create').hidden = !canEdit;
  $('create').innerHTML = icon('plus')+'Add site';
  $('create').onclick = () => editSite();
  const q = siteQuery.trim().toLowerCase();
  const health = new Map(locations.map(s=>[s.name,siteState(s)]));
  const rows = locations.filter(s=>!q || [s.name,s.location,s.tags].join(' ').toLowerCase().includes(q));
  const all = [...health.values()];
  const total = key => all.reduce((n,h)=>n+h[key],0);
  const body = rows.length ? table(['Status','Site','Location','Tags','Devices','Stratum Relay',''],rows.map(s=>{
    const h = health.get(s.name);
    const link = text => `<button class="cell-link" data-site="${escapeText(s.name)}" data-do="connectors">${text}</button>`;
    const connector = s.remote ? (s.connected ? `<span class="badge online">${s.connected} connected</span>` : '<span class="badge stale">Not connected</span>')
      : organizationAdmin && !h.local.length ? icon('plus')+'Add Stratum Relay' : 'Not used';
    return [statusBadge(h.state),
      `<button class="org-link" data-site="${escapeText(s.name)}" data-do="open">${objectIcon('locations')}<span>${escapeText(s.name)}</span>${notesView.mark('site',s.name)}</button>`,
      escapeText(s.location || '—'), tagChips(s.tags), deviceCell(h.local.length,h.issues), organizationAdmin ? link(connector) : connector,
      `<span class="row-actions"><button data-site="${escapeText(s.name)}" data-do="open">Open${icon('arrow')}</button>${moreButton('site-more',s.name,s.name)}</span>`];
  })) : empty('pin', locations.length ? 'No sites match' : 'No sites yet',
    locations.length ? 'Try another name, location or tag.' : canEdit ? 'One for each building or location.' : 'Ask your administrator to add a site.');
  const focused = document.activeElement?.id === 'site-search';
  $('directory').innerHTML = ``+
    summaryTiles([['Sites',locations.length],['Devices',devices.length],['Online',total('online'),'online'],
      ...(devices.every(inUse) ? [] : [['Marked offline',devices.filter(d=>!inUse(d)).length]]),
      ['Needs attention',total('issues'),'attention'],['Stratum Relays offline',locations.filter(s=>s.remote && !s.connected).length,'attention']])+
    `<section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Sites</h2><span>${formatCount(rows.length)} of ${formatCount(locations.length)}</span></div>
      <div class="field filter">${icon('search')}<input id="site-search" type="search" aria-label="Search sites" placeholder="Search sites or tags" autocomplete="off"></div></div>${siteDocument.line()}${body}</section>`;
  $('site-search').value = siteQuery;
  if (focused) { $('site-search').focus(); $('site-search').setSelectionRange(siteQuery.length,siteQuery.length) }
  $('site-search').oninput = e => { siteQuery = e.target.value; drawOrgOverview() };
  $('directory').onclick = e => {
    const more = e.target.closest('[data-site-more]');
    if (more) return siteMenu(more,locations.find(s=>s.name===more.dataset.siteMore));
    const button = e.target.closest('button[data-site]');
    if (!button) return;
    const row = locations.find(s=>s.name===button.dataset.site);
    if (button.dataset.do==='connectors') return manageConnectors(row);
    chooseSite(row.name);
    navigate('dashboard');
  };
}
function drawSiteSettings() {
  const name = $('site').value;
  const row = locations.find(s=>s.name===name);
  const canEdit = admin && !currentUser.scope;
  $('create').hidden = !admin || !row;
  $('create').innerHTML = icon('configure')+(canEdit ? 'Edit site' : 'Edit subnets');
  $('create').onclick = () => canEdit ? editSite(row) : editSubnets(row);
  if (!row) {
    $('directory').innerHTML = '<div class="panel">'+empty('pin','No site chosen','Add a site first, from the site list at the top of the menu.')+'</div>';
    return;
  }
  const h = siteState(row);
  const facts = [['Name',escapeText(row.name)],['Location',escapeText(row.location || '—')],['Tags',tagChips(row.tags)],
    ['Organization',escapeText(activeOrganization().name)],
    ['Management networks',escapeText(row.networks ?? '') || (admin ? '<span class="muted">Organization networks</span>' : '<span class="muted">Shown to administrators</span>')],
    ['Collection',row.remote ? (row.connected ? row.connected+' Stratum Relay'+(row.connected===1?'':'s')+' connected' : 'Waiting for a Stratum Relay') : 'Local polling worker'],
    ['Devices',`${formatCount(h.used.length)} · ${formatCount(h.online)} online · ${formatCount(h.issues)} need attention`],
    ['Your access',escapeText(roleName())]];
  const links = [['dashboard','Network-wide'],['devices','Devices'],['site-clients','Clients'],['vlans','VLANs'],['diagram','Network diagram']];
  if (accessible('members')) links.push(['members','Administrators']);
  $('directory').innerHTML = `<section class="panel site-settings"><div class="panel-title"><h2>${objectIcon('locations')} ${escapeText(row.name)}</h2>${statusBadge(h.state)}</div>
      <dl class="facts">${facts.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
      <div class="actions site-links">${links.map(([p,t])=>`<button data-go="${p}">${t}${icon('arrow')}</button>`).join('')}
        ${admin && location.protocol!=='file:' ? `<button data-document ${siteDocument.label(row.name) ? 'disabled' : ''} title="Diagram, devices, cables, VLANs, IP ranges and ports in one PDF">${icon('download')}${siteDocument.label(row.name) || 'Site documentation (PDF)'}</button>` : ''}
        ${admin && location.protocol!=='file:' ? '<button data-go="site-ai">Stratum Intelligence'+icon('arrow')+'</button>' : ''}
        ${organizationAdmin ? '<button data-go="connectors">Stratum Relays'+icon('arrow')+'</button><button data-go="dhcp-agents">DHCP/DNS agents'+icon('arrow')+'</button>' : ''}</div>
      ${siteDocument.line(row.name)}
      <section id="site-notes" aria-label="Notes on this site" hidden></section></section>`;
  notesView.mount($('site-notes'),{kind:'site',site:row.name});
  $('directory').onclick = e => {
    if (e.target.closest('[data-document]')) return siteDocument.make(row.name);
    const go = e.target.closest('[data-go]')?.dataset.go;
    if (!go) return;
    if (go==='connectors') return manageConnectors(row);
    if (go==='dhcp-agents') return clientDetail.manage(row.name);
    if (go==='site-ai') return recommendationsView.siteAI(row.name);
    if (go==='members') peopleSite = row.name;
    navigate(go);
  };
}
function drawDirectory() {
  if (page==='members') return drawPeople();
  if (page==='organizations') return drawOrganizations();
  if (page==='site') return drawSiteSettings();
  return drawOrgOverview();
}

// Suggest branch-02 after branch-01, or name-2 after name, skipping names in use.
function nextName(names) {
  const base = names[0] || 'connector';
  const m = base.match(/^(.*?)(\d+)$/);
  for (let i = 2; i < 100; i++) {
    const candidate = m ? m[1] + String(Number(m[2]) + i - 1).padStart(m[2].length,'0') : base + '-' + i;
    if (!names.includes(candidate)) return candidate.slice(0,64);
  }
  return '';
}

// Downloads one of the two installers (ISO): 'physical' for a mini PC, 'virtual' for a
// virtual machine. The server is asked first, so a problem shows as words and not as a page.
async function downloadIso(kind, button, note) {
  button.disabled = true;
  try {
    const image = await api('connectors/box-image/check?kind='+kind);
    const link = document.createElement('a');
    link.href = './connectors/box-image?kind='+kind;
    link.download = image.name;
    link.click();
    note.textContent = 'The download of '+image.name+' ('+(image.size/1e9).toFixed(1)+' GB) has started.';
    note.hidden = false;
  } finally { button.disabled = false }
}

// The three ways to install a connector, in the same order as in a site's window.
async function downloadConnectors() {
  const modal = $('downloads'), status = $('downloads-status');
  $('connector-downloads').hidden = $('download-iso-help').hidden = true;
  $('connector-downloads').querySelector('details').open = false;
  status.hidden = false;
  status.textContent = 'Checking available packages…';
  modal.showModal();
  try {
    const packages = await api('connectors/downloads');
    if (!modal.open || !packages) return;
    $('download-windows').hidden = $('windows-hash').hidden = !packages.windows;
    $('agent-file').hidden = $('agent-hash').hidden = !packages.agent;
    $('agent-hash').querySelector('code').textContent = packages.agent || '';
    $('windows-hash').querySelector('code').textContent = packages.windows || '';
    $('msi-version').textContent = packages.windows_version ? 'Version '+packages.windows_version+'.' : '';
    $('docker-hash').textContent = packages.docker;
    $('download-linux-line').value = packages.linux || '';
    $('download-linux').querySelector('.install-row').hidden = !packages.linux;
    $('download-linux-help').textContent = packages.linux
      ? 'Paste this line into a terminal. It asks for a setup code.'
      : 'Choose Add Stratum Relay and Linux for a line to paste.';
    $('copy-download-linux').textContent = 'Copy';
    $('copy-download-linux').onclick = async () => {
      $('download-linux-line').select();
      try { await navigator.clipboard.writeText(packages.linux); $('copy-download-linux').textContent = 'Copied' }
      catch { $('copy-download-linux').textContent = 'Press Ctrl+C' }
    };
    for (const button of modal.querySelectorAll('[data-box-image]')) button.onclick = () =>
      downloadIso(button.dataset.boxImage, button, $('download-iso-help')).catch(err => {
        $('download-iso-help').textContent = err.message;
        $('download-iso-help').hidden = false;
      });
    status.hidden = !!packages.windows;
    status.textContent = packages.windows ? '' : 'The Windows installer is unavailable on this server.';
    $('connector-downloads').hidden = false;
  } catch (err) { status.textContent = err.message; }
}

function manageConnectors(site) {
  const modal = $('connectors'), form = $('pair-connector'), list = $('connector-list');
  // DHCP/DNS agents pair through this site's connector: their dialog lives in clientdetail.js.
  $('add-dhcp-agent').onclick = () => { modal.close(); clientDetail.manage(site.name) };
  const code = $('pairing-code'), restore = $('restore-worker'), submit = $('issue-code');
  let timer, pairing, generation = 0, connectorState = [], heard = {}, boxes = {}, plainSnmp = [];
  let way = '', byHand = false; // how the new one is installed: iso, linux or windows
  function clearCode() {
    pairing = null;
    code.value = '';
    $('connector-code').hidden = true;
    $('copy-code').textContent = 'Copy';
    $('connector-install').hidden = true;
    $('install-command').value = '';
    $('setup-code').value = $('install-linux').value = $('install-docker').value = '';
  }
  // One-line site installs carry the pairing code, so they are shown once like the code.
  function showInstall(install,expires) {
    // The same code works at each hub name: off site and next to the server.
    const hosts = install.apps || (install.app ? [{host:install.host, code:install.app}] : []);
    const choice = $('install-host');
    choice.innerHTML = hosts.map((h,i)=>`<option value="${i}">${escapeText(i===0
      ? 'Anywhere, through '+h.host : 'On the server’s network, through '+h.host)}</option>`).join('');
    const pick = os => {
      const host = hosts[Number(choice.value)||0];
      $('install-host-label').hidden = hosts.length<2 || !(os==='app' || host[os]);
      $('install-command').value = os==='app' && host ? host.code : host?.[os] || install[os];
      $('copy-install').textContent = os==='app' ? 'Copy setup code' : 'Copy command';
      $('install-help').textContent = ({
        app:'Install the Stratum Site Connector MSI on the site computer and paste this into it.',
        windows:'Paste into PowerShell as an administrator. Installs Docker Desktop if needed.',
        service:'Paste into a terminal as root or with sudo. For 64-bit Linux with systemd; no Docker needed.',
        linux:'Paste into a terminal as root or with sudo. Installs Docker if it is missing.'
      })[os] + ' Works once, until ' + date(expires) + '.'
        + (hosts.length===1 && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(hosts[0].host)
          ? ' '+hosts[0].host+' is a private address, so it works only from networks that reach this server directly.' : '');
      $('install-os').querySelectorAll('[data-os]').forEach(b=>b.setAttribute('aria-selected',b.dataset.os===os));
    };
    $('install-os').onclick = e => { const b = e.target.closest('[data-os]'); if (b) pick(b.dataset.os) };
    choice.onchange = () => pick($('install-os').querySelector('[aria-selected=true]').dataset.os);
    // The bare one-time code is only for manual installs: the Windows app needs
    // the whole setup code above, so keep the bare code out of the way.
    $('show-manual').hidden = false;
    $('show-manual').onclick = () => { $('connector-code').hidden = false; $('show-manual').hidden = true };
    $('copy-install').onclick = async () => {
      $('install-command').select();
      try { await navigator.clipboard.writeText($('install-command').value); $('copy-install').textContent = 'Copied' }
      catch { message('connector-error','Copy the selected command with your keyboard.') }
    };
    $('install-os').querySelector('[data-os="app"]').hidden = !install.app;
    pick((way ? way === 'windows' : /Windows/.test(navigator.userAgent)) && install.app ? 'app' : install.service ? 'service' : 'linux');
    // Only the way that was chosen. A swap has not asked, so it shows them all.
    // With a public certificate the Linux line is the same for every site and asks for the
    // code. Otherwise the line carries the code, and pasting it is the only step.
    const hub = install.host, simple = install.simple, windows = way !== 'linux', linux = way !== 'windows';
    const carries = way === 'linux' && !simple;
    $('step-code').hidden = $('step-paste').hidden = carries;
    $('step-install').textContent = way === 'windows' ? 'Run the installer on the site computer'
      : way === 'linux' ? 'Paste one of these into a terminal on the site computer' : 'Install on the site computer';
    $('setup-code').value = install.app;
    $('setup-code-help').textContent = 'Works once, until ' + date(expires) + '. It is shown only now.';
    $('install-windows-row').hidden = !windows;
    $('install-msi').href = install.msi || './connectors/download/Stratum-Site-Connector-x64.msi';
    $('copy-msi-link').hidden = !install.msi;
    $('install-linux').value = simple || (carries ? install.service : '');
    $('install-docker').value = install.docker || (carries ? install.linux : '');
    $('install-linux-row').hidden = !linux || !$('install-linux').value;
    $('install-docker-row').hidden = !linux || !$('install-docker').value;
    $('install-run-help').textContent = [
      linux && (simple || carries) ? '“Linux” runs a system service, “Docker” a container.' : '',
      linux && !simple && !carries ? 'Linux: use a command under Other ways to install.' : '',
      carries ? 'Works once, until ' + date(expires) + '. The Stratum Relay then connects out to ' + hub + ' on TCP 443 and shows as Connected here.' : ''].filter(Boolean).join(' ');
    $('install-done-help').textContent = 'The Stratum Relay then connects out to ' + hub + ' on TCP 443 and shows here as Connected.';
    $('install-more').open = false;
    const copies = (button, text) => {
      $(button).textContent = button === 'copy-msi-link' ? 'Copy link' : 'Copy';
      $(button).onclick = async () => {
        try { await navigator.clipboard.writeText(text()); $(button).textContent = 'Copied' }
        catch { message('connector-error','Select the text and copy it with your keyboard.') }
      };
    };
    copies('copy-setup-code', () => $('setup-code').value);
    copies('copy-linux', () => $('install-linux').value);
    copies('copy-docker', () => $('install-docker').value);
    copies('copy-msi-link', () => install.msi);
    $('connector-install').hidden = false;
  }
  // What guards the computer a connector runs on (box_security.py), and what to look at.
  function boxPanel(id, name) {
    const box = boxes[id];
    if (!box) return '';
    const held = box.held.map(words=>`<p class="uninstall-note"><span class="badge error">Credential at the site</span> ${escapeText(words)}</p>`).join('');
    if (!box.managed) return held;
    const f = box.facts, chip = (good, yes, no, tone='error') => `<span class="badge ${good ? 'online' : tone}">${escapeText(good ? yes : no)}</span>`;
    const kind = f.machine ? `<span class="badge">${f.machine==='virtual' ? 'Stratum VRelay · virtual machine' : 'Stratum Relay · mini PC'}</span>` : '';
    const noChip = f.encrypted===false ? `<p class="uninstall-note">${f.machine==='virtual'
      ? 'No virtual TPM: the disk is not encrypted, so whoever copies it can read it. Protect it at the host, or add a virtual TPM and install again.'
      : 'No security chip (TPM): the disk is not encrypted. If the relay goes missing, revoke it here at once.'}</p>` : '';
    const facts = [
      kind,
      chip(f.encrypted,'Disk encrypted','Disk not encrypted'),
      f.encrypted ? chip(f.unlock==='tpm','Opens only in this relay','Not tied to this relay','partial') : '',
      chip(f.secure_boot,'Secure Boot on','Secure Boot off'),
      chip(f.firewall,'Firewall on','Firewall off','partial'),
      chip(!f.accounts && !f.ssh,'Nobody can sign in',f.ssh ? 'SSH is on' : 'Has sign-in accounts','partial'),
      f.case==='none' ? '' : chip(f.case!=='open','Case closed','Case opened')
    ].join('');
    const open = box.events.filter(e=>!e.acknowledged), done = box.events.filter(e=>e.acknowledged);
    const line = e => `<li><b>${escapeText(e.title)}</b><small>${escapeText(date(e.at)+(e.detail ? ' · '+e.detail : ''))}</small><small>${escapeText(e.acknowledged
      ? 'Acknowledged by '+e.acknowledged_by+' '+date(e.acknowledged) : e.advice)}</small></li>`;
    return `<section class="box-panel" aria-label="Security of ${escapeText(name)}">
      <div class="box-facts">${facts}</div>
      ${box.watched ? '' : `<p class="uninstall-note"><span class="badge partial">Not watched</span> ${escapeText('The guard on this relay last reported '+date(box.reported)+'.')}</p>`}
      ${noChip}
      ${held}
      ${open.length ? `<p class="box-open"><span class="badge error">Check this relay</span></p><ul>${open.map(line).join('')}</ul>` : ''}
      <div class="box-actions">
        ${open.length ? `<button data-box-seen="${escapeText(id)}">Acknowledge</button>` : ''}
        ${box.recovery ? `<button data-box-key="${escapeText(id)}" data-name="${escapeText(name)}">Show disk recovery key</button>`
          : f.encrypted ? '<small>The disk recovery key has not arrived yet.</small>' : ''}
      </div>
      ${done.length ? `<details><summary>Earlier alerts · ${done.length}</summary><ul>${done.slice(0,20).map(line).join('')}</ul></details>` : ''}
    </section>`;
  }
  // Pairing needs a site network and a running hub. Say which is missing and
  // fix the site network right here instead of a dead end. A platform
  // administrator's network is allowed on the server as it is saved. Anybody else's
  // works through this site's Stratum Relay only (tenancy.relay_only).
  function readiness(setup, remote) {
    const box = $('connector-setup');
    if (!setup) { box.hidden = true; return true; }
    const network = !!site.networks, hub = ['ready','manual'].includes(setup.hub);
    const mark = (step, done, text, tone) => {
      const li = box.querySelector(`[data-step="${step}"]`);
      const badge = li.querySelector('.badge');
      badge.className = 'badge ' + (done ? 'online' : tone || 'pending');
      badge.textContent = done ? 'Done' : tone === 'error' ? 'Not running' : 'To do';
      li.querySelector('small').textContent = text;
    };
    mark('site', network, network ? site.networks
      : 'The network of the switches it will poll, such as 10.42.50.0/24.'
        + (platformAdmin ? setup.server_networks ? ' Allowed on this server: ' + setup.server_networks + '.' : ''
          : ' Entering it here is enough.'));
    mark('hub', hub, {
      ready: 'Stratum Relays dial this server on TCP 443.',
      manual: 'Runs with your own certificates. Save the code in the site’s pairing-code file.',
      starting: 'Starting. This takes a few seconds after Stratum starts.',
      down: 'It is set up but not running, so Stratum Relays cannot pair. Run this on the server:',
      off: 'Stratum Relays have no address to reach this server. Run this on the server:',
      ...(platformAdmin ? {} : {down:'It is not running, so Stratum Relays cannot pair. Ask a platform administrator to start it.',
        off:'No address for Stratum Relays yet. Ask a platform administrator to set it up.'})
    }[setup.hub] || '', setup.hub === 'down' ? 'error' : 'pending');
    const networkForm = $('site-network');
    networkForm.hidden = network;
    box.querySelector('.setup-command').hidden = hub || setup.hub === 'starting' || !platformAdmin;
    box.hidden = network && hub && (setup.hub === 'ready' || remote);
    return network && hub;
  }
  function render({remote,connectors,failover='shared',redundancy,updates='auto',release,uninstalled=[],setup}) {
    const updateStates = {current:['online','Up to date'],updating:['pending','Updating'],requested:['pending','Patch requested'],queued:['pending','Update queued'],
      available:['partial','Update available'],rolled_back:['error','Update rolled back'],incompatible:['error','Needs reinstall'],installer:['partial','Installer needed once'],
      blocked:['error','Cannot update'],unknown:['stale','Version unknown']};
    const states = {connected:['online','Connected'], offline:['stale','Offline'], pending:['pending','Pending'], expired:['error','Expired']};
    const roles = {active:'Active · polling',standby:'Standby · ready to take over',sharing:'Sharing the polling'};
    const activeCode = pairing && connectors.find(c=>c.id===pairing && c.state==='pending');
    if (!activeCode) clearCode();
    connectorState = connectors;
    const paired = connectors.filter(c=>c.fingerprint);
    const rows = connectors.map(c=>{
      const [tone,label] = states[c.state];
      const waits = c.claim && !c.last_seen;
      const when = waits ? c.fingerprint ? 'Claimed. It connects in a moment.' : 'Waiting for the relay with code '+c.claim+', until '+date(c.expires)
        : c.last_seen ? 'Last seen '+date(c.last_seen) : (c.state==='expired'?'Expired ':'Expires ')+date(c.expires);
      const serial = c.serial ? ' · Serial number '+c.serial : '';
      const work = c.fingerprint ? ' · '+(c.results||0)+' polls delivered'+(c.last_result ? ', last '+date(c.last_result) : '') : '';
      const role = c.role && paired.length > 1 ? `<span class="role">${escapeText(roles[c.role]||c.role)}</span>` : '';
      const tag = c.preferred && paired.length > 1 ? '<span class="role">Preferred</span>' : '';
      const valid = c.certificate_expires ? (c.certificate==='expired' ? ' · expired ' : ' · valid until ')+day(c.certificate_expires) : '';
      const cert = c.fingerprint ? `<details><summary>Certificate SHA-256${escapeText(valid)}</summary><code>${escapeText(c.fingerprint)}</code></details>` : '';
      const certWarn = {expired:['error','Certificate expired'],expiring:['partial','Certificate expires '+day(c.certificate_expires)]}[c.certificate];
      // Never seen yet: it has reported no version and no certificate rotation, which says
      // nothing about how old it is. Say so only once it has connected.
      const unseen = !c.last_seen && !c.version;
      const rot = unseen ? null : c.rotation;
      const selfRenewing = rot && rot.state !== 'manual';
      const certBadge = certWarn ? `<span class="badge ${certWarn[0]}" title="${selfRenewing ? 'It renews as soon as it connects.' : 'Pair a replacement, then revoke this one.'}">${escapeText(certWarn[1])}</span>` : '';
      const rotation = rot ? `<span class="version">${escapeText({
          automatic:`Certificate rotates every ${rot.every_days} days`+(rot.issued ? ' · current since '+day(rot.issued) : '')+(rot.next ? ' · next '+day(rot.next) : ''),
          rotating:'Certificate rotation in progress',
          problem:'Certificate rotation failed: '+(rot.problem || 'unknown problem')+'. It keeps its current certificate and tries again.',
          manual:'Certificate does not rotate: update or reinstall this Stratum Relay.'}[rot.state])}</span>` : '';
      // Where the connector keeps its private key (connector_keys.py). Unknown until it reports.
      const key = c.key || {};
      const keyText = {
        tpm:'Key in its host’s TPM: cannot be copied',
        'cng-tpm':'Key in its Windows host’s TPM: cannot be copied',
        cng:'Key in Windows key storage, export blocked (no TPM)',
        file:key.moving ? 'Private key is moving into protected storage'
          : 'Key in a file on its host (no TPM). Whoever copies the disk has the key'}[key.store];
      const keyLine = keyText ? `<span class="version">${escapeText(keyText)}</span>` : '';
      const retired = key.retired_used ? `<p class="uninstall-note"><span class="badge error">Old certificate used</span> ${escapeText(
        'An old certificate of this Stratum Relay was presented on '+date(key.retired_used)+' and refused. This happens after restoring its host from a backup. If you did not, someone may have a copy: remove it and pair it again.')}</p>` : '';
      const copied = c.copied ? `<p class="uninstall-note"><span class="badge error">Key was copied</span> ${escapeText(
        'Another computer tried to join with this relay\'s first key on '+date(c.copied)+' and was refused. One is a copy of the other: a clone, a copied disk or an old backup. If you do not know the other one, choose Swap, block the old one now, and install the relay again.')}</p>` : '';
      const rotate = rot && c.state==='connected' && ['automatic','problem'].includes(rot.state)
        ? `<button data-rotate="${escapeText(c.id)}" aria-label="Rotate certificate for ${escapeText(c.name)}" title="Swap this Stratum Relay's key and certificate now">Rotate certificate</button>` : '';
      const ports = c.fingerprint && !c.uninstall
        ? `<button data-intake="${escapeText(c.id)}" data-name="${escapeText(c.name)}" aria-label="Syslog and trap ports of ${escapeText(c.name)}">Ports</button>` : '';
      const hears = c.fingerprint && !c.uninstall
        ? `<button data-heard="${escapeText(c.id)}" data-name="${escapeText(c.name)}" aria-label="What ${escapeText(c.name)} receives" title="Syslog, SNMP traps, flow records and RADIUS that reach this Stratum Relay">What it receives</button>` : '';
      const prefer = c.fingerprint && !c.preferred && failover==='standby'
        ? `<button data-prefer="${escapeText(c.id)}" aria-label="Prefer ${escapeText(c.name)}">Make preferred</button>` : '';
      const [utone,ulabel] = updateStates[c.update] || [];
      const version = c.update && !unseen ? `<span class="version">${c.version ? 'Version '+escapeText(c.version) : 'Version not reported'}${c.runtime ? ' · '+escapeText({docker:'Docker',windows:'Windows service',native:'Linux service'}[c.runtime]||c.runtime) : ''}
        <span class="badge ${utone}">${ulabel}</span>${c.update_note ? ' '+escapeText(c.update_note) : ''}</span>` : '';
      const update = ['available','queued','rolled_back'].includes(c.update) ? `<button data-update="${escapeText(c.id)}" aria-label="Update ${escapeText(c.name)}">${c.update==='rolled_back' ? 'Retry update' : 'Update'}</button>` : '';
      const leaving = c.uninstall ? `<p class="uninstall-note"><span class="badge pending">Being removed</span> ${escapeText('It finishes its work and stops, within 10 minutes.')}</p>` : '';
      // The second connection opens a few seconds after the first.
      const settled = c.connected_since && Date.now()/1000 - c.connected_since > 45;
      const noRelay = c.relay === false && settled && !c.uninstall ? `<p class="uninstall-note"><span class="badge partial">${c.update==='current' ? 'No device traffic' : 'Update needed'}</span> ${escapeText(
        c.update==='current' ? 'Connected, but the connection that carries device traffic is not. Stratum cannot read devices through it until that is back.'
        : 'This version is too old to read devices: passwords now stay on the server. Update it.')}</p>` : '';
      const uninstall = c.fingerprint ? `<button data-uninstall="${escapeText(c.id)}" aria-label="Remove ${escapeText(c.name)}">${c.uninstall ? 'Remove now' : 'Remove'}</button>` : '';
      const heir = connectors.find(o=>o.replaces===c.id), before = c.replaces && connectors.find(o=>o.id===c.replaces);
      const swapNote = heir ? `<p class="uninstall-note"><span class="badge partial">Being swapped</span> ${escapeText(heir.name+(heir.serial ? ' ('+heir.serial+')' : '')+' takes over when it connects. This one is then blocked.')}</p>`
        : before ? `<p class="uninstall-note"><span class="badge pending">Replacement</span> ${escapeText('Takes over from '+before.name+(before.serial ? ' ('+before.serial+')' : '')+' when it connects, with its name and settings.')}</p>` : '';
      const swap = c.fingerprint && c.last_seen && !c.uninstall && !heir ? `<button data-swap="${escapeText(c.id)}" aria-label="Swap ${escapeText(c.name)}" title="Let another relay take over its site and settings, and block this one">Swap</button>` : '';
      const forget = c.fingerprint ? '' : `<button data-forget="${escapeText(c.id)}" aria-label="Cancel ${escapeText(c.name)}" title="Cancel this pairing code">${c.replaces ? 'Cancel swap' : 'Cancel code'}</button>`;
      return `<article data-connector="${escapeText(c.id)}"><div><strong>${escapeText(c.name)}</strong><span class="badge ${tone}">${label}</span>${certBadge}${tag}${role}
        <small>${escapeText(when+work+serial)}${c.address ? ' · '+escapeText(c.address) : ''}</small>${connectorTraffic.line(heard[c.id])}${version}${rotation}${keyLine}${cert}${retired}${copied}${noRelay}${swapNote}${leaving}${boxPanel(c.id,c.name)}</div>
        <div class="actions-row">${hears}${update}${rotate}${ports}${prefer}${swap}${uninstall}${forget}</div></article>`;
    }).join('') + uninstalled.map(u=>`<article class="uninstalled"><div><strong>${escapeText(u.name)}</strong><span class="badge stale">Removed</span>
        <small>${escapeText('Removed from Stratum '+date(u.at)+'. Its certificate is revoked.')}</small>${connectorSelf.cleanup(u.runtime)}</div></article>`).join('');
    // Compared with what was set: a browser hands the same page back in other words,
    // and drawing it again would close what someone just opened.
    if (list.shown !== rows || !list.children.length) { list.innerHTML = rows; list.shown = rows; }
    const up = paired.filter(c=>c.state==='connected').length;
    const summary = {
      redundant:['Redundant',`${up} of ${paired.length} Stratum Relays connected. One can fail without losing the site.`],
      degraded:['Degraded',`${up} of ${paired.length} Stratum Relays connected. No backup right now.`],
      single:['No backup',up ? 'One Stratum Relay. Pair a second on another machine for redundancy.' : ''],
      down:['Down','No Stratum Relay connected. Polling is paused.'],
    }[redundancy];
    $('connector-failover').hidden = !remote || !summary;
    if (summary) { $('redundancy-state').textContent = summary[0]; $('redundancy-detail').textContent = summary[1]; }
    if (document.activeElement !== $('failover-mode')) $('failover-mode').value = failover;
    $('connector-updates').hidden = !remote || !paired.length || !release;
    $('connector-trust').hidden = !remote || !paired.length;
    if (release) {
      const behind = paired.filter(c=>c.update && c.update!=='current').length;
      $('release-detail').textContent = !release.enabled ? 'Automatic updates are turned off on the hub.' :
        `Central offers ${release.label}. ${behind ? behind+' of '+paired.length+' Stratum Relays differ.' : 'Every Stratum Relay matches.'}`;
      $('release-key').hidden = !release.key;
      $('release-key').querySelector('code').textContent = release.key || '';
      $('update-mode').disabled = !release.enabled;
      if (document.activeElement !== $('update-mode')) $('update-mode').value = updates;
    }
    const backup = remote && connectors.some(c=>c.state!=='expired');
    $('add-relay-title').textContent = backup ? 'Add a backup Stratum Relay' : 'Add a Stratum Relay';
    const field = $('connector-name');
    if (backup && !field.value && document.activeElement !== field) field.value = nextName(connectors.map(c=>c.name));
    const ready = readiness(setup, remote);
    $('connector-help').textContent = !ready ? 'Finish these steps first.' :
      backup ? 'A backup goes on a separate computer. Polling continues.' :
      remote ? 'Only the Stratum Relays of this site poll it.' :
      'Monitoring of this site moves to the Stratum Relay. Polling pauses until it connects.';
    // With your own certificates there is only a bare code, so nothing to choose.
    byHand = setup?.hub === 'manual';
    $('issue-code').textContent = byHand ? 'Create pairing code' : 'Create setup code';
    $('add-relay').hidden = !ready || !!activeCode;
    showWay();
    restore.hidden = !remote || connectors.length>0;
    if (!$('claim-name').value && document.activeElement !== $('claim-name')) $('claim-name').value = connectors.length ? nextName(connectors.map(c=>c.name)) : 'relay-01';
    $('plain-snmp').hidden = !plainSnmp.length;
    $('plain-snmp').querySelector('small').textContent = plainSnmp.length ? plainSnmp.slice(0,5).join(', ')+(plainSnmp.length>5 ? ' and '+(plainSnmp.length-5)+' more' : '')
      +': SNMP version 2c sends its community string readable across the site’s network. Use SNMPv3 on these devices.' : '';
  }
  function showWay() {
    for (const b of $('relay-kinds').querySelectorAll('[data-relay]')) b.setAttribute('aria-pressed',b.dataset.relay===way);
    $('relay-kinds').hidden = byHand;
    $('relay-iso').hidden = byHand || way!=='iso';
    form.hidden = !byHand && way!=='linux' && way!=='windows';
    $('own-install-help').textContent = byHand ? '' : way==='windows'
      ? 'For a 64-bit Windows computer that stays on. No packet capture, intrusion detection, decoys or DNS blocking.'
      : 'For a 64-bit Linux computer that stays on. Does everything the installer does; hardening and encryption are up to you.';
  }
  function choose(next) {
    way=next;
    message('connector-error');
    showWay();
    if (way==='iso') fillStock();
  }
  function isoKind(kind) {
    for (const b of $('iso-kind').children) b.setAttribute('aria-pressed',b.dataset.kind===kind);
    for (const li of $('relay-iso').querySelectorAll('[data-for]')) li.hidden=li.dataset.for!==kind;
    $('box-image').dataset.kind=kind;
    $('box-image-help').hidden=true;
  }
  async function refresh() {
    const ticket=++generation;
    try {
      const [data,traffic,box]=await Promise.all([api('connectors?site='+encodeURIComponent(site.name)), connectorTraffic.load(site.name).catch(()=>null),
        api('connectors/box?site='+encodeURIComponent(site.name)).catch(()=>null)]);
      if (box) { boxes=Object.fromEntries(box.boxes.map(b=>[b.id,b])); plainSnmp=box.plain_snmp; }
      if (traffic) heard=Object.fromEntries(traffic.connectors.map(c=>[c.id,c]));
      if (modal.open && ticket===generation && data) render(data);
    } catch(err) {
      if (ticket===generation) message('connector-error',err.message);
    } finally {
      if (modal.open && ticket===generation) timer=setTimeout(refresh,4000);
    }
  }
  function showCode(result) {
    pairing=result.id;
    code.value=result.code;
    $('pairing-help').textContent=result.install
      ? 'For your own certificates, save this code in the site’s pairing-code file. Shown only once.'
      : 'Save this code in the site’s pairing-code file by '+date(result.expires)+'. It is shown only once.';
    if (result.install) showInstall(result.install,result.expires);
    $('connector-code').hidden=!!result.install;
  }
  // After a swap: what the replacement cannot take over by itself.
  function swapped(result) {
    if (!modal.open) return;
    way='';
    const left=[
      result.address && 'Give the replacement the address '+result.address+' in the site’s DHCP server, or point syslog and traps to its new address.',
      result.agents && 'Give '+(result.agents===1 ? 'the DHCP/DNS agent' : 'each of the '+result.agents+' DHCP/DNS agents')+' here a new setup code if it does not find the replacement.'].filter(Boolean);
    $('swap-left').hidden=!left.length;
    $('swap-left').textContent='After the swap: '+left.join(' ');
    if (result.code) showCode(result);
    clearTimeout(timer);
    refresh();
  }
  async function change(path,body) {
    const ticket=++generation;
    clearTimeout(timer);
    message('connector-error');
    submit.disabled=restore.disabled=true;
    list.querySelectorAll('button').forEach(b=>b.disabled=true);
    try {
      const result=await api(path,body);
      if (!modal.open || ticket!==generation) return;
      if (result?.code) {
        showCode(result);
        form.reset();
      }
    } catch(err) {
      if (ticket===generation) message('connector-error',err.message);
    } finally {
      if (modal.open && ticket===generation) {
        submit.disabled=restore.disabled=false;
        refresh();
      }
    }
  }
  $('connector-site').textContent=[site.name,site.networks].filter(Boolean).join(' · ');
  $('connector-help').textContent='Loading site assignment…';
  list.replaceChildren();
  message('connector-error');
  $('add-relay').hidden=restore.hidden=$('connector-failover').hidden=$('connector-updates').hidden=$('connector-setup').hidden=$('connector-trust').hidden=true;
  submit.disabled=restore.disabled=false;
  form.onsubmit=e=>{
    e.preventDefault();
    change('connectors',{site:site.name,name:$('connector-name').value.trim()});
  };
  $('plain-snmp').hidden=true;
  $('box-image').hidden=location.protocol==='file:';
  $('relay-kinds').onclick=e=>{ const b=e.target.closest('[data-relay]'); if (b) choose(b.dataset.relay) };
  $('iso-kind').onclick=e=>{ const b=e.target.closest('[data-kind]'); if (b) isoKind(b.dataset.kind) };
  $('relay-iso').querySelector('details').open=false;
  isoKind('physical');
  $('box-image').onclick=()=>{
    message('connector-error');
    downloadIso($('box-image').dataset.kind,$('box-image'),$('box-image-help')).catch(err=>message('connector-error',err.message));
  };
  $('swap-left').hidden=$('stock-box').hidden=true;
  const fillStock=()=>connectorStock.options().then(boxes=>{
    $('stock-box').hidden=!boxes.length;
    $('stock-serial').innerHTML=boxes.map(([serial,label])=>`<option value="${escapeText(serial)}">${escapeText(label)}</option>`).join('');
    if (!$('stock-name').value) $('stock-name').value=$('claim-name').value || 'relay-01';
  });
  $('stock-box').onsubmit=async e=>{
    e.preventDefault();
    const button=e.target.querySelector('button');
    button.disabled=true;
    message('connector-error');
    try {
      await api('connectors',{site:site.name,name:$('stock-name').value.trim(),serial:$('stock-serial').value});
      e.target.reset();
      choose('');
      clearTimeout(timer);
      refresh();
    } catch(err) { message('connector-error',err.message) }
    finally { button.disabled=false }
  };
  $('claim-box').onsubmit=async e=>{
    e.preventDefault();
    const button=e.target.querySelector('button');
    button.disabled=true;
    message('connector-error');
    try {
      await api('connectors',{site:site.name,name:$('claim-name').value.trim(),claim:$('claim-code').value.trim()});
      e.target.reset();
      choose('');
      clearTimeout(timer);
      refresh();
    } catch(err) { message('connector-error',err.message) }
    finally { button.disabled=false }
  };
  $('site-network-value').value='';
  $('site-network').onsubmit=async e=>{
    e.preventDefault();
    const button=e.target.querySelector('button');
    const networks=$('site-network-value').value.replace(/\s+/g,'');
    button.disabled=true;
    message('connector-error');
    try {
      await api('sites?original='+encodeURIComponent(site.name),
        {name:site.name,location:site.location||'',tags:site.tags||'',networks});
      site={...site,networks};
      $('connector-site').textContent=[site.name,site.networks].filter(Boolean).join(' · ');
      clearTimeout(timer);
      refresh();
    } catch(err) { message('connector-error',err.message) }
    finally { button.disabled=false }
  };
  const trust=$('device-trust');
  const trustState=held=>{
    $('trust-state').textContent=!held.updated ? 'Nothing is recorded for this site yet.'
      : held.source==='connector' ? 'Taken over from the Stratum Relay '+date(held.updated)+'.'
      : 'Changed by '+held.source+' '+date(held.updated)+'.';
  };
  const readTrust=async()=>{
    const held=await api('connectors/trust?site='+encodeURIComponent(site.name));
    $('trust-ca').value=held.ca;
    $('trust-hosts').value=held.hosts;
    trustState(held);
  };
  trust.open=false;
  $('device-trust-form').reset();
  trust.ontoggle=()=>{
    if (!trust.open) return;
    const save=$('device-trust-form').querySelector('button');
    // Saving a list that was never read would empty it.
    save.disabled=true;
    $('trust-state').textContent='Loading…';
    readTrust().then(()=>{ save.disabled=false },err=>{ $('trust-state').textContent=err.message });
  };
  $('device-trust-form').onsubmit=async e=>{
    e.preventDefault();
    const save=e.target.querySelector('button');
    save.disabled=true;
    try {
      await api('connectors/trust',{site:site.name,ca:$('trust-ca').value,hosts:$('trust-hosts').value});
      await readTrust();
    } catch(err) { $('trust-state').textContent=err.message }
    finally { save.disabled=false }
  };
  $('copy-setup').onclick=async()=>{
    try { await navigator.clipboard.writeText($('setup-command').textContent); $('copy-setup').textContent='Copied' }
    catch { message('connector-error','Select the command and copy it with your keyboard.') }
  };
  $('copy-code').onclick=async()=>{
    code.select();
    try { await navigator.clipboard.writeText(code.value); $('copy-code').textContent='Copied' }
    catch { message('connector-error','Copy the selected code with your keyboard.') }
  };
  $('failover-mode').onchange=e=>{
    const standby = e.target.value==='standby';
    if (confirm(standby ? 'Only the preferred Stratum Relay will poll. Others take over within about 15 seconds. Continue?'
      : 'Every connected Stratum Relay will share the polling. Continue?')) change('connectors/failover',{site:site.name,mode:e.target.value});
    else refresh();
  };
  $('update-mode').onchange=e=>{
    if (confirm(e.target.value==='test' ? 'This site takes every new version first, the others follow. Continue?'
      : e.target.value==='auto' ? 'Stratum Relays here will update automatically, one at a time. Continue?'
      : 'Stratum Relays here will update only when you choose Update. Continue?')) change('connectors/updates',{site:site.name,mode:e.target.value});
    else refresh();
  };
  // Every look is in the audit log, so it is asked for and not simply there.
  async function showRecovery(id,name) {
    if (!confirm('Show the disk recovery key of '+name+'?\n\nIt opens this relay\'s disk without its security chip, for when its firmware or main board changed. Looking is recorded in the audit log.')) return;
    message('connector-error');
    try {
      const {key}=await api('connectors/'+id+'/box/recovery',{});
      if (!modal.open) return;
      $('recovery-key').value=key;
      $('recovery-for').textContent='Type it at the relay when it asks for its disk passphrase ('+name+').';
      $('box-recovery').hidden=false;
      $('recovery-key').select();
    } catch(err) { message('connector-error',err.message) }
  }
  $('hide-recovery').onclick=()=>{ $('recovery-key').value=''; $('box-recovery').hidden=true };
  $('hide-recovery').onclick();
  list.onclick=e=>{
    const seen=e.target.closest('[data-box-seen]');
    if (seen) return change('connectors/'+seen.dataset.boxSeen+'/box/acknowledge',{});
    const unlock=e.target.closest('[data-box-key]');
    if (unlock) return showRecovery(unlock.dataset.boxKey,unlock.dataset.name);
    const upgrade=e.target.closest('[data-update]');
    if (upgrade) return change('connectors/'+upgrade.dataset.update+'/update',{});
    const receives=e.target.closest('[data-heard]');
    if (receives) return connectorTraffic.open(site.name,receives.dataset.heard,receives.dataset.name);
    const intake=e.target.closest('[data-intake]');
    if (intake) return intakePorts.open(site.name,intake.dataset.intake,intake.dataset.name);
    const rotateNow=e.target.closest('[data-rotate]');
    if (rotateNow) return change('connectors/'+rotateNow.dataset.rotate+'/rotate',{});
    const prefer=e.target.closest('[data-prefer]');
    if (prefer) return change('connectors/'+prefer.dataset.prefer+'/prefer',{});
    const replace=e.target.closest('[data-swap]');
    if (replace) return connectorStock.swap(connectorState.find(c=>c.id===replace.dataset.swap),swapped);
    const uninstall=e.target.closest('[data-uninstall]');
    if (uninstall) return connectorSelf.remove(uninstall.dataset.uninstall,()=>{ if (modal.open) { clearTimeout(timer); refresh() } }).catch(err=>message('connector-error',err.message));
    const forget=e.target.closest('[data-forget]');
    if (!forget) return;
    const entry = connectorState.find(c=>c.id===forget.dataset.forget);
    if (confirm(entry?.replaces ? 'Cancel this swap? The old Stratum Relay stays in use.' : entry?.claim ? 'Cancel this claim code?' : 'Cancel this pairing code?'))
      change('connectors/'+forget.dataset.forget+'/forget',{});
  };
  restore.onclick=()=>{
    if (confirm('Return monitoring to the organization’s polling worker?')) change('connectors/local',{name:site.name});
  };
  modal.onclose=()=>{
    generation++;
    clearTimeout(timer);
    clearCode();
    $('hide-recovery').onclick();
    $('claim-box').reset();
    list.replaceChildren();
    if (page==='connectors') sync().catch(()=>{});
    form.reset();
    sync();
  };
  modal.showModal();
  refresh();
}

// after: runs with what was entered once the dialog is closed and the console refreshed.
function editor(title,help,fields,submit,confirm='Save',after=null) {
  $('manage').classList.remove('one-button');
  $('editor-fields').onclick=null;
  $('manage-title').textContent=title;
  $('manage-help').textContent=help;
  $('apply').textContent=confirm;
  $('editor-fields').innerHTML=fields;
  $('editor-fields').querySelectorAll('[data-networks]').forEach(networkDraw);
  message('editor-error');
  $('editor').onsubmit=async e=>{
    e.preventDefault();
    $('apply').disabled=true;
    try {
      const entered = form('editor');
      await submit(entered);
      $('manage').close();
      await sync();
      after?.(entered);
    } catch(err) {
      message('editor-error',err.message);
    } finally { $('apply').disabled=false }
  };
  $('manage').showModal();
}
// A field in a closed "More options" cannot be reached by the browser's own check: open it first.
$('editor').addEventListener('invalid',e=>{ const box=e.target.closest('details'); if (box) box.open=true },true);
function moreOptions(fields,open=false) {
  return `<details class="more-options" ${open?'open':''}><summary>More options${icon('down')}</summary><div>${fields}</div></details>`;
}
$('manage').onclose = () => {
  // The browser reports a close a moment later: by then the next form may be open.
  if ($('manage').open) return;
  $('editor-fields').replaceChildren();
  $('editor').onsubmit=null;
};
// Management networks as a list with a guided "Add network" dropdown instead of a
// comma-separated text box. The hidden input carries what the form submits.
const networkSizes = [[8,'16.7 million'],[12,'1 million'],[16,'65,534'],[20,'4,094'],[21,'2,046'],[22,'1,022'],[23,'510'],[24,'254'],[25,'126'],[26,'62'],[27,'30'],[28,'14'],[29,'6'],[30,'2'],[32,'1']];
function networkParse(text,bits) {
  const typed = String(text || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\s*\/\s*(\d{1,2}))?$/);
  if (!typed) return null;
  const parts = typed.slice(1,5).map(Number), len = typed[5]===undefined ? Number(bits) : Number(typed[5]);
  if (parts.some(p=>p>255) || !Number.isInteger(len) || len<1 || len>32) return null;
  const address = parts.reduce((n,p)=>n*256+p,0), size = 2**(32-len), start = Math.floor(address/size)*size;
  const dotted = n => [24,16,8,0].map(s=>Math.floor(n/2**s)%256).join('.');
  const hosts = len>=31 ? size : size-2;
  return {cidr:dotted(start)+'/'+len,len,start,size,moved:start!==address,typed:dotted(address),
    first:dotted(len>=31 ? start : start+1),last:dotted(len>=31 ? start+size-1 : start+size-2),hosts};
}
function networkField(value,empty) {
  return `<div class="net-field" data-networks data-empty="${escapeText(empty)}">
    <span class="net-label">Management networks</span>
    <input type="hidden" name="networks" value="${escapeText(value ?? '')}">
    <div class="net-list" data-held="${escapeText(value ?? '')}"></div>
    <button type="button" class="net-open" data-net="open" aria-expanded="false">${icon('plus')}<span>Add network</span></button>
    <div class="net-drop"><div class="net-drop-inner">
      <div class="net-row"><label>Network address<input data-net="address" placeholder="10.42.10.0" inputmode="decimal" maxlength="18" autocomplete="off" spellcheck="false"></label>
      <label>Size<select data-net="size">${networkSizes.map(([n,count])=>`<option value="${n}" ${n===24?'selected':''}>/${n} · ${count} ${count==='1'?'address':'addresses'}</option>`).join('')}</select></label></div>
      <p class="net-preview" role="status">Any address in the network works.</p>
      <div class="net-actions"><button type="button" data-net="cancel">Cancel</button><button type="button" class="primary" data-net="add" disabled>Add network</button></div>
    </div></div>
  </div>`;
}
function networkDraw(box) {
  const list = box.querySelector('.net-list');
  const held = list.dataset.held.split(/[,;\s]+/).filter(Boolean);
  const chips = held.map(cidr=>{
    const net = networkParse(cidr);
    return `<span class="net-chip"><b class="mono">${escapeText(cidr)}</b><small>${net ? escapeText(net.len===32 ? 'One address' : net.first+' to '+net.last) : 'Not a network'}</small>
      <button type="button" data-net="remove" data-value="${escapeText(cidr)}" aria-label="Remove ${escapeText(cidr)}">${icon('close')}</button></span>`;
  }).join('') || `<span class="muted">${escapeText(box.dataset.empty)}</span>`;
  if (list.dataset.html!==chips) { list.dataset.html = chips; list.innerHTML = chips }
  // A valid network still in the dropdown is saved too, so Save never drops it.
  const pending = box.classList.contains('adding') ? networkPending(box) : null;
  box.querySelector('input[name=networks]').value = [...held,...(pending?.ok ? [pending.net.cidr] : [])].join(', ');
}
function networkPending(box) {
  const text = box.querySelector('[data-net=address]').value;
  const net = networkParse(text,box.querySelector('[data-net=size]').value);
  const held = box.querySelector('.net-list').dataset.held.split(/[,;\s]+/).filter(Boolean).map(c=>networkParse(c)).filter(Boolean);
  const clash = net && held.find(h=>net.start<h.start+h.size && h.start<net.start+net.size);
  return {text,net,clash,ok:!!net && !clash};
}
function networkPreview(box) {
  const p = networkPending(box), out = box.querySelector('.net-preview');
  const slash = p.text.match(/\/\s*(\d{1,2})\s*$/);
  if (slash && networkSizes.some(([n])=>n===Number(slash[1]))) box.querySelector('[data-net=size]').value = slash[1];
  out.className = 'net-preview'+(p.ok ? ' good' : p.text.trim() ? ' bad' : '');
  out.innerHTML = !p.text.trim() ? 'Any address in the network works.' :
    !p.net ? 'Enter an IPv4 address such as 10.42.10.0.' :
    p.clash ? `<b class="mono">${escapeText(p.net.cidr)}</b> overlaps <b class="mono">${escapeText(p.clash.cidr)}</b>, which is already in the list.` :
    `<b class="mono">${escapeText(p.net.cidr)}</b> · ${escapeText(p.net.len===32 ? 'one address' : p.net.first+' to '+p.net.last+' · '+formatCount(p.net.hosts)+' addresses')}`+
      (p.net.moved ? `<br>${escapeText(p.net.typed)} is inside this network, so it is added as ${escapeText(p.net.cidr)}.` : '');
  box.querySelector('[data-net=add]').disabled = !p.ok;
  networkDraw(box);
}
function networkOpen(box,open) {
  box.classList.toggle('adding',open);
  box.querySelector('[data-net=open]').setAttribute('aria-expanded',String(open));
  const address = box.querySelector('[data-net=address]');
  if (open) setTimeout(()=>address.focus(),60); else address.value = '';
  networkPreview(box);
}
function networkAdd(box) {
  const p = networkPending(box);
  if (!p.ok) return;
  const list = box.querySelector('.net-list');
  list.dataset.held = [...list.dataset.held.split(/[,;\s]+/).filter(Boolean),p.net.cidr].join(', ');
  networkOpen(box,false);
}
$('editor-fields').addEventListener('click',e=>{
  const act = e.target.closest('[data-net]'), box = e.target.closest('[data-networks]');
  if (!act || !box) return;
  const what = act.dataset.net;
  if (what==='open') networkOpen(box,!box.classList.contains('adding'));
  else if (what==='cancel') networkOpen(box,false);
  else if (what==='add') networkAdd(box);
  else if (what==='remove') {
    const list = box.querySelector('.net-list');
    list.dataset.held = list.dataset.held.split(/[,;\s]+/).filter(c=>c && c!==act.dataset.value).join(', ');
    networkPreview(box);
  }
});
$('editor-fields').addEventListener('input',e=>{
  const box = e.target.closest('[data-networks]');
  if (box && e.target.closest('[data-net]')) networkPreview(box);
});
$('editor-fields').addEventListener('keydown',e=>{
  const box = e.target.closest('[data-networks]');
  if (!box || e.key!=='Enter' || !e.target.closest('[data-net=address],[data-net=size]')) return;
  e.preventDefault();  // Enter adds the network, it does not save the whole form
  networkAdd(box);
});
function field(label,key,value='',attributes='') {
  return `<label>${label}<input name="${key}" value="${escapeText(value)}" ${attributes}></label>`;
}
function dropdown(label,key,choices,selected) {
  return `<label>${label}<select name="${key}">${choices.map(([v,text]) =>
    `<option value="${escapeText(v)}" ${selected===v?'selected':''}>${escapeText(text)}</option>`).join('')}</select></label>`;
}
// One form, and only the name is required. The organization is open as soon as it exists;
// Getting started then leads through networks, connectors and devices.
function addOrganization(name='') {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  editor('Add organization','Its own sites, devices and people. Only the name is needed now.',
    field('Organization name','name',name,'required maxlength="80" autocomplete="off" autofocus')+
    `<fieldset class="form-part"><legend>First site <small>optional</small></legend><div class="form-pair">
      ${field('Site name','site_name','','maxlength="80" autocomplete="off" placeholder="Headquarters"')}
      ${field('Address or city','site_location','','maxlength="160" autocomplete="off" placeholder="Dallas, TX"')}</div></fieldset>
    <fieldset class="form-part"><legend>First administrator <small>optional</small></legend>
      <div class="form-pair">${administratorFields()}</div></fieldset>`+
    moreOptions(networkField('','No networks yet. You can add them later.')+
      field('Display name','display_name','','maxlength="120"')+
      field('Customer identifier','customer_id','','pattern="[a-z0-9][a-z0-9\\-]{1,39}" placeholder="acme" title="Lowercase letters, numbers and hyphens"')+
      field('Primary contact','contact','','maxlength="200"')+
      field('Time zone','timezone',zone,'placeholder="America/Chicago"')+
      field('Collector pool','collector','local','required maxlength="48" pattern="[a-zA-Z0-9_.\\-]{1,48}"')+
      '<small>Leave “local” unless it has its own polling worker. Cannot be changed later.</small>')+
    (platformAdmin && !preview() && typeof onboardCustomer==='function'
      ? '<p class="form-aside">Will its people sign in with their own Microsoft 365? <button type="button" class="link" id="guided-org">Use the guided setup</button></p>' : ''),
    async data=>{
      const {site_name:site='',site_location:place='',...rest} = withAdministrator(data);
      if (!rest.customer_id) delete rest.customer_id;
      if (place.trim() && !site.trim()) throw Error('Give the first site a name, or clear its address.');
      const result = await api('organizations',{...rest,...(site.trim() ? {site:{name:site.trim(),location:place.trim()}} : {})});
      orgSummary = null;
      setHash('#/setup?org='+encodeURIComponent(result.id));
      switchTenant(result.id,true);
    },'Add organization');
  if ($('guided-org')) $('guided-org').onclick = () => {
    const typed = form('editor').name;
    $('manage').close();
    onboardCustomer(null,typed);
  };
}
function editOrg(row) {
  editor('Edit organization',row.name,
    field('Organization name','name',row.name,'required maxlength="80"')+
    networkField(row.networks,'No networks yet. Only platform administrators can enroll devices.')+
    '<small>Networks its devices are in. Also allowed on the server.</small>'+
    moreOptions(field('Collector pool','collector',row.collector || 'local','readonly')+'<small>Cannot be changed.</small>'),
    async data=>{
      await api('organizations/current',data);
      orgSummary = null;
    },'Save changes');
}
// Username and password of an organization administrator a platform administrator adds.
function administratorFields(required='') {
  return field('Username','admin_username','',required+' maxlength="100" autocomplete="off" pattern="[\\w.@\\-]+"')+
    field('Password for a new account','admin_password','','type="password" minlength="14" maxlength="512" autocomplete="new-password"')+
    '<small>New accounts need at least 14 characters. Leave blank to add an existing account.</small>';
}
function withAdministrator(data) {
  const {admin_username:username='', admin_password:password='', ...rest} = data;
  if (!username.trim()) return rest;
  return {...rest, administrator:{username:username.trim(), ...(password ? {password} : {})}};
}
// Add an administrator to any organization without opening it (platform administrators).
function addOrgAdmin(row) {
  if (!row) return;
  editor('Add administrator to '+row.name,
    'Full access to '+row.name+' only. Everything else about their access is managed inside '+row.name+'.',
    administratorFields('required'),
    async data=>{
      const {administrator} = withAdministrator(data);
      await api('organizations/administrators',{organization:row.id,...administrator});
      orgSummary = null;
      if (row.id===tenant) members = await api(peoplePath()) || members;
    },'Add administrator');
}
// Delete an organization. Like deleting a device, the button unlocks after a
// 10-second countdown. The server refuses while devices, connectors or archives remain.
function deleteOrg(row) {
  if (!row) return;
  const holds = [[row.devices,'device','devices'],[row.connectors,'connector','connectors']].filter(h=>h[0]).map(([n,one,many])=>formatCount(n)+' '+(n===1?one:many));
  const blocked = holds.length ? `<p class="error" role="alert">${escapeText(row.name)} still has ${holds.join(' and ')}. Delete or move them first. The devices themselves do not change.</p>` : '';
  editor('Delete '+row.name, 'This cannot be undone.',
    blocked+`<ul class="offboard-notes"><li>${formatCount(row.sites)} ${row.sites===1?'site':'sites'}, the access of ${formatCount(row.people)} ${row.people===1?'person':'people'}, alert rules, API tokens, logs and the audit log are deleted permanently.</li>
      <li>People keep their account and other organizations.</li>${row.id===tenant?'<li>You are working in this organization. Stratum then opens another one.</li>':''}</ul>`+
    `<input type="hidden" name="id" value="${escapeText(row.id)}"><input type="hidden" name="confirm" value="${escapeText(row.name)}">`,
    async data=>{
      await api('organizations/delete',data);
      orgSummary = null;
      if (row.id===tenant) { const next = currentUser.organizations.find(o=>o.id!==row.id && o.access!=='none'); if (next) switchTenant(next.id,true) }
    },'Delete');
  const go = $('apply');
  go.classList.add('danger');
  let left = 10;
  const tick = () => {
    if (!$('manage').open || $('manage-title').textContent!=='Delete '+row.name) { clearInterval(timer); go.classList.remove('danger'); go.disabled = false; return }
    go.textContent = left > 0 ? 'Delete in '+left+'s' : 'Delete organization';
    go.disabled = left > 0 || !!holds.length;
    if (left-- <= 0) clearInterval(timer);
  };
  const timer = setInterval(tick, 1000);
  tick();
}
function editSite(row=null,name='') {
  // A new site can start from an existing one's alert rules, like cloning a network.
  const copy = row || !locations.length ? '' : dropdown('Copy alert rules from','copy_alerts',[['','Start empty'],...locations.map(s=>[s.name,s.name])],'')+
    '<small>It starts with the same alert rules and channels.</small>';
  editor(row?'Edit site':'Add site',row ? activeOrganization().name : 'One building or location in '+activeOrganization().name+'. You can change all of this later.',
    field('Site name','name',row?.name ?? name,'required maxlength="80" autocomplete="off"'+(row?'':' autofocus'))+
    siteMap.locationFields(row)+
    networkField(row?.networks,'No networks yet. The site uses the organization\'s networks.')+
    '<small>Devices and syslog are accepted only from these networks.'+siteNetworksNote()+'</small>'+
    moreOptions(field('Tags','tags',row?.tags,'maxlength="400" placeholder="For example: retail east-region" spellcheck="false"')+
      '<small>Words that group sites. Access can be given by tag.</small>'+copy,!!row),
    async data=>{
      if (!data.copy_alerts) delete data.copy_alerts;
      await api('sites'+(row?'?original='+encodeURIComponent(row.name):''),siteMap.position(data));
      if (!row || siteChoice===row.name) chooseSite(data.name.trim());
    },row?'Save':'Add site',row ? null : siteReady);
  siteMap.wireLocation($('editor-fields'),!row);
}
// What an administrator below the platform enters on a site is reached through its
// Stratum Relay only: the server checks that again.
function siteNetworksNote() {
  return platformAdmin ? '' : ' A subnet new to your organization works through this site’s Stratum Relay.';
}
// An administrator of one site changes its subnets and nothing else.
function editSubnets(row) {
  editor('Edit subnets',row.name,
    networkField(row.networks,'No subnets yet. Add the ones devices are managed on.')+
      '<small>Devices and syslog are accepted only from these networks.'+siteNetworksNote()+'</small>',
    data=>api('sites?original='+encodeURIComponent(row.name),{name:row.name,networks:data.networks}),'Save');
}
// A new site shows nothing until something reads its devices, so ask that next.
function siteReady(entered) {
  if (preview()) return;
  // Another refresh may still be on its way: what was entered is enough to go on.
  const site = locations.find(s=>s.name===entered.name.trim()) || {...entered,name:entered.name.trim()};
  const choice = (id,mark,title,text,off='') => `<button type="button" class="next-choice" data-next="${id}" ${off?'disabled':''}>${mark==='connector' ? sensorLogo() : icon(mark)}<span><b>${title}</b><small>${off || text}</small></span>${icon('right')}</button>`;
  editor(site.name+' is added','How will Stratum reach the devices there?',
    choice('connector','connector','Set up a Stratum Relay','For a site elsewhere. A small program there connects out to Stratum.')+
    choice('device','plus','Add a device directly','For a site this server can already reach.',
      enrollmentEnabled ? '' : 'First add the organization’s management networks in Getting started.'),
    async()=>{},'Not now');
  $('manage').classList.add('one-button');
  $('editor-fields').onclick = e => {
    const next = e.target.closest('[data-next]')?.dataset.next;
    if (!next) return;
    $('manage').close();
    if (next==='connector') return manageConnectors(site);
    enroll(false,{site:site.name,note:'Adding the first device at '+site.name+'.'});
  };
}
// Administrators. Organization access is Full, Read-only or None. With None, a person
// gets privileges on chosen sites, or on every site carrying a tag. Each administrator
// grants only within their own access; the server checks every change again.
let peopleSite = '', peopleQuery = '';
const accessLevels = {
  full:['Organization · Full','Manages every site, device and administrator in this organization.'],
  read:['Organization · Read-only','Sees every site in this organization and changes nothing.'],
  none:['Site access','Only the sites or tags listed, each with its own privilege.']
};
const privilegeNames = {full:'Full',read:'Read-only',monitor:'Monitor-only'};
const privilegeHelp = 'Full manages the site. Read-only sees everything. Monitor-only sees device health, no clients.';
const siteTags = () => [...new Set(locations.flatMap(s=>String(s.tags||'').split(/\s+/)).filter(Boolean))].sort();
function delegated() {
  // Mirrors the server rules.
  const org = platformAdmin || currentUser.access === 'full';
  return org ? {access:['full','read','none'], privileges:['full','read','monitor'], site:null}
    : {access:['none'], privileges:['read','monitor'], site:currentUser.scope};
}
function grantText(m) {
  if (m.access !== 'none') return 'All sites';
  return [...m.sites.map(g=>escapeText(g.site)+' · '+privilegeNames[g.privilege]),
    ...m.tags.map(g=>'<span class="tag">'+escapeText(g.tag)+'</span> sites · '+privilegeNames[g.privilege])].join('<br>') || '—';
}
function canChange(row) {
  const rules = delegated();
  if (row.username===currentUser.name) return false;
  return !rules.site || (row.access==='none' && !row.tags.length && row.sites.length===1 &&
    row.sites[0].site===rules.site && rules.privileges.includes(row.sites[0].privilege));
}
function reaches(m, site) {
  if (m.access !== 'none') return true;
  const tags = String(locations.find(s=>s.name===site)?.tags || '').split(/\s+/);
  return m.sites.some(g=>g.site===site) || m.tags.some(g=>tags.includes(g.tag));
}
// The Administrators page reads /administrators (members plus sign-in facts,
// administrators.py); the offline demo only has /members.
const peoplePath = () => location.protocol==='file:' ? 'members' : 'administrators';
function drawPeople() {
  const org = activeOrganization();
  const rules = delegated();
  const q = peopleQuery.trim().toLowerCase();
  if (peopleSite && !locations.some(s=>s.name===peopleSite)) peopleSite = '';
  const rows = members.filter(m=>(!peopleSite || reaches(m,peopleSite)) && (!q || m.username.toLowerCase().includes(q)));
  const counts = Object.fromEntries(Object.keys(accessLevels).map(k=>[k,members.filter(m=>m.access===k).length]));
  $('create').hidden = false;
  $('create').innerHTML = icon('plus')+(rules.site ? 'Give access to this site' : 'Add administrator');
  $('create').onclick = () => rules.site || typeof addAdministrator!=='function' ? editMember() : addAdministrator();
  const intro = rules.site
    ? `You manage read-only and monitor-only access to ${escapeText(rules.site)}.`
    : `People with access to ${escapeText(org.name)}`+
      (platformAdmin ? ' Platform administrators have access everywhere and are not listed.' : '');
  const levels = Object.entries(accessLevels).filter(([k])=>!rules.site || k==='none');
  const rich = typeof personSignIn==='function';
  const table_ = rows.length ? table(['Person','Organization access','Sites',...(rich ? ['Sign-in','Last sign-in'] : []),''],rows.map(m=>{
    const self = m.username===currentUser.name;
    return [
      `<span class="person">${avatarHtml(m.username,m.picture)}<b>${escapeText(m.display_name || m.username)}</b>${self?'<small>You</small>':''}${
        m.display_name || m.email ? `<small class="muted">${escapeText([m.display_name ? m.username : '', m.email].filter(Boolean).join(' · '))}</small>` : ''}${
        m.disabled ? '<span class="badge error">Disabled</span>' : ''}</span>`,
      `<span class="access-level lvl-${m.access}">${{full:'Full',read:'Read-only',none:'None'}[m.access]}</span>`,
      `<span class="grants">${grantText(m)}</span>`,
      ...(rich ? [personSignIn(m), personLastSeen(m)] : []),
      `<span class="row-actions">${rich ? `<button data-person="${escapeText(m.username)}" data-do="details">Details</button>` : ''}${
        canChange(m) ? `<button data-person="${escapeText(m.username)}" data-do="edit">Change</button>`+
        `<button data-person="${escapeText(m.username)}" data-do="revoke">Remove</button>`
        : `<small class="muted">${self ? 'Ask another administrator' : 'Managed by organization admins'}</small>`}</span>`
    ];
  })) : empty('user',members.length ? 'No one matches' : 'No one has access yet',
    members.length ? 'Try another name or site.' : rules.site ? 'Give a colleague read-only access to this site.' : 'Add administrators, or people for some sites.');
  const sites = rules.site ? '' : `<select id="people-site" aria-label="Show people with access to a site"><option value="">Any site</option>${
    locations.map(s=>`<option ${s.name===peopleSite?'selected':''}>${escapeText(s.name)}</option>`).join('')}</select>`;
  const html = `<p>${intro}</p>
    <div class="access-levels">${levels.map(([k,[label,text]])=>`<div class="access-card"><span class="access-level lvl-${k}">${label}</span>
      <strong>${formatCount(counts[k])}</strong><small>${text}</small></div>`).join('')}</div>
    <section class="panel people">
      <div class="panel-title"><div class="records-label"><h2>Administrators</h2><span>${formatCount(rows.length)} of ${formatCount(members.length)}</span></div>
        <div class="field filter">${icon('search')}<input id="people-search" type="search" aria-label="Search people" placeholder="Search people" autocomplete="off"></div>${sites}</div>
      <div id="people-list">${table_}</div>
    </section>`;
  const focused = document.activeElement?.id;
  $('directory').innerHTML = html;
  paintAvatars($('directory'));
  $('people-search').value = peopleQuery;
  if (focused==='people-search') { $('people-search').focus(); $('people-search').setSelectionRange(peopleQuery.length,peopleQuery.length) }
  if (typeof drawPersonPanel==='function') drawPersonPanel();
  $('people-search').oninput = e => { peopleQuery = e.target.value; drawPeople() };
  if ($('people-site')) $('people-site').onchange = e => { peopleSite = e.target.value; drawPeople() };
  $('directory').onclick = e => {
    const button = e.target.closest('button[data-person]');
    if (!button) return;
    const row = members.find(m=>m.username===button.dataset.person);
    if (button.dataset.do==='details') return openPerson(row.username);
    if (button.dataset.do==='edit') editMember(row);
    else editor('Remove access','Remove '+row.username+' from '+org.name+'? They lose access at once. Their account and other organizations stay.',
      '',()=>api('members/revoke?username='+encodeURIComponent(row.username),{}),'Remove access');
  };
}
function editMember(row) {
  const rules = delegated();
  const choice = (name,current,options) => `<select name="${escapeText(name)}" aria-label="${escapeText(name.split(':').slice(1).join(':'))}">`+
    options.map(([v,t])=>`<option value="${v}" ${v===current?'selected':''}>${t}</option>`).join('')+'</select>';
  const privileges = [['','No access'],...rules.privileges.map(p=>[p,privilegeNames[p]])];
  const siteRows = (rules.site ? locations.filter(s=>s.name===rules.site) : locations).map(s=>{
    const current = row?.sites.find(g=>g.site===s.name)?.privilege || (!row && (s.name===rules.site || s.name===peopleSite) ? 'read' : '');
    return `<div class="grant-row"><span>${objectIcon('locations')}${escapeText(s.name)}${s.tags?` ${tagChips(s.tags)}`:''}</span>${choice('site:'+s.name,current,privileges)}</div>`;
  }).join('');
  const tagRows = rules.site ? '' : siteTags().map(t=>{
    const current = row?.tags.find(g=>g.tag===t)?.privilege || '';
    return `<div class="grant-row"><span>Every site tagged <span class="tag">${escapeText(t)}</span></span>${choice('tag:'+t,current,privileges)}</div>`;
  }).join('');
  editor(row?'Change access':rules.site?'Give access to '+rules.site:'Add administrator',
    activeOrganization().name+(rules.site?' · '+rules.site:''),
    field('Username','username',row?.username,row?'readonly':'required maxlength="100" autocomplete="off" pattern="[\\w.@\\-]+"')+
    (row?'':field('Password for a new account','password','','type="password" minlength="14" autocomplete="new-password"')+
      '<small>New accounts need at least 14 characters. Leave blank to add an existing account.</small>')+
    (rules.site ? '<input type="hidden" name="access" value="none">' :
      dropdown('Organization access','access',rules.access.map(k=>[k,{full:'Full',read:'Read-only',none:'None · access to some sites only'}[k]]),row?.access || 'none')+
      '<small>'+Object.values(accessLevels).map(([l,t])=>l+': '+t).join(' ')+'</small>')+
    `<fieldset class="grants-editor"><legend>Site access</legend><small>${privilegeHelp}</small>${siteRows || '<p class="muted">Create a site first.</p>'}
      ${tagRows ? '<h4>By tag</h4>'+tagRows : ''}</fieldset>`,
    data=>{
      const body = {username:data.username,access:data.access,sites:[],tags:[]};
      for (const [k,v] of Object.entries(data)) {
        if (!v) continue;
        if (k.startsWith('site:')) body.sites.push({site:k.slice(5),privilege:v});
        if (k.startsWith('tag:')) body.tags.push({tag:k.slice(4),privilege:v});
      }
      if (body.access==='none' && !body.sites.length && !body.tags.length) throw Error('Choose a site or tag, or give organization access.');
      if (data.password) body.password = data.password;
      return api('members',body);
    },row?'Save access':rules.site?'Give access':'Add administrator');
  const access = $('editor').querySelector('[name=access]');
  const grants = $('editor').querySelector('.grants-editor');
  const toggle = () => { grants.hidden = access.value !== 'none' };
  access.onchange = toggle;
  toggle();
}
function moveDevice(d) {
  editor('Move device',d.name+' · Its poll history moves with it.',
    dropdown('Destination site','name',locations.filter(s=>s.name!==d.site).map(s=>[s.name,s.name])),
    data=>api('devices/'+d.id+'/site',data),'Move device');
}

// Change an enrolled device in place. An empty sign-in field keeps what is stored.
function editDevice(d) {
  const snmp = snmpPolled(d), unifi = d.platform==='unifi', cloud = d.platform==='meraki' || !!d.hosted;
  const secret = (label,key,hint) => `<label>${label}<input type="password" name="${key}" maxlength="500" autocomplete="new-password" placeholder="Unchanged"><small>${hint}</small></label>`;
  const login = snmp ?
    dropdown('SNMP version','snmp',[['3','SNMPv3 (encrypted)'],['2c','SNMPv2c (community)']],'3')+
    field('SNMPv3 user','username','','maxlength="100" autocomplete="off" spellcheck="false" placeholder="Unchanged"')+
    (d.platform==='watchguard'?'':dropdown('Authentication protocol','auth',[['','Unchanged'],['sha256','SHA-256'],['sha','SHA-1'],['sha224','SHA-224'],['sha384','SHA-384'],['sha512','SHA-512']],''))+
    secret('Authentication password, or v2c community','password','Leave empty to keep the stored one.')+
    secret(`Privacy password (${d.platform==='watchguard'?'DES':'AES'})`,'privacy','Leave empty if it is the same.')
    : d.hosted ? '<p class="report-note">For a new key or password, open the report and choose Update sign-in. It applies to every site of this controller.</p>'
    : d.merakiNetwork ? '<p class="report-note">For a new API key, open the report and choose Access. It applies to every network that uses the old one.</p>'
    : field(unifi?'UniFi site':cloud?'Meraki organization ID or name':'Username','username','','maxlength="100" autocomplete="off" spellcheck="false" placeholder="Unchanged"')+
      secret(unifi||cloud?'API key':'Password','password','Leave empty to keep the stored one.');
  // FortiGate: an optional REST API token for routing, FortiSwitches and FortiAPs.
  // Palo Alto: an optional API key for the users of GlobalProtect.
  const palo = d.platform==='panos', forti = d.platform==='fortigate' || palo, hasApi = forti && (!!d.latest?.api_read || d.latest?.status==='error');
  const rest = forti ?
    (palo ? secret('PAN-OS API key (optional)','api_token','Shows GlobalProtect users. The key\'s administrator needs only Operational Requests in the XML API. Empty keeps the stored one.').replace('maxlength="500"','maxlength="2000"') : secret('FortiOS REST API token (optional)','api_token','Adds managed FortiSwitches and FortiAPs, and the routing table. FortiGate: System, Administrators, REST API Admin, with the Stratum Relay as trusted host. Profile: Read on Network, WiFi & Switch and VPN, or Read/Write to configure switches. Empty keeps the stored one.'))+
    field(palo?'API HTTPS port':'REST API HTTPS port','api_port','','inputmode="numeric" maxlength="5" placeholder="443 or unchanged"')+
    (hasApi?'<label class="check"><input type="checkbox" name="api_token_clear" value="1"> Remove the stored '+(palo?'API key':'REST API token')+'</label>':'') : '';
  editor('Edit '+d.name,'The device is polled again when you save.',
    field('Name','name',d.name,'required maxlength="64" pattern="[A-Za-z0-9_.\\-]{1,64}"')+
    (cloud?'':field('Management IPv4','address',d.address,'required maxlength="15" inputmode="decimal"'))+login+rest,
    data=>{
      const body={};
      if (data.name && data.name!==d.name) body.name=data.name.trim();
      if (data.address && data.address.trim()!==d.address) body.address=data.address.trim();
      if (data.username?.trim()) body.username=data.username.trim();
      if (snmp && data.snmp==='2c') {
        if (!data.password) throw new Error('Enter the community.');
        body.username='v2c'; body.password=data.password;
      } else if (snmp) {
        // A Firebox has SHA-1 and DES.
        if (d.platform==='watchguard' && body.username) body.username+=';auth=sha;priv=des';
        else if (data.auth) {
          if (!body.username) throw new Error('Enter the SNMPv3 user too when you change this protocol.');
          body.username+=';auth='+data.auth;
        }
        if (data.privacy && !data.password) throw new Error('Enter the authentication password too when you change this one.');
        if (data.password) body.password=data.password+'\n'+(data.privacy||data.password);
      } else if (data.password) body.password=data.password;
      if (forti) {
        if (data.api_token?.trim()) body.api_token=data.api_token.trim();
        if (data.api_token_clear) body.api_token_clear=true;
        if (data.api_port?.trim()) {
          const port=Number(data.api_port.trim());
          if (!Number.isInteger(port) || port<1 || port>65535) throw new Error('Enter an HTTPS port from 1 to 65535.');
          body.api_port=port;
        }
      }
      if (!Object.keys(body).length) throw new Error('Nothing was changed.');
      return api('devices/'+d.id+'/edit',body);
    },'Save changes');
}

// Profile pictures. An avatar shows the person's initials until their picture has
// loaded. Loaded pictures are kept by revision, so a refresh never asks twice.
const pictures = new Map();
function avatarHtml(name, picture='') {
  return `<span class="avatar" data-avatar="${escapeText(name)}" data-picture="${escapeText(picture)}" aria-hidden="true">${avatarFace(name,picture)}</span>`;
}
function avatarFace(name, picture) {
  const image = picture && pictures.get(name+' '+picture);
  return image && typeof image==='string' ? `<img src="${escapeText(image)}" alt="">` : escapeText(name.slice(0,2).toUpperCase());
}
function paintAvatar(el, name, picture='') {
  const face = avatarFace(name,picture);
  if (el.avatarFace !== face) { el.innerHTML = face; el.avatarFace = face }
  const key = name+' '+picture;
  if (!picture || pictures.has(key)) return;
  const loading = api('account/picture?username='+encodeURIComponent(name));
  pictures.set(key,loading);
  loading.then(r=>{
    pictures.set(key,r.image);
    paintPicture(name,picture);
  }).catch(()=>pictures.delete(key));
}
function paintPicture(name, picture) {
  if (currentUser?.name===name && currentUser.picture===picture) paintAvatar($('avatar'),name,picture);
  document.querySelectorAll('[data-avatar]').forEach(el=>{
    if (el.dataset.avatar===name && el.dataset.picture===picture) paintAvatar(el,name,picture);
  });
}
function paintAvatars(root) {
  root.querySelectorAll('[data-avatar]').forEach(el=>paintAvatar(el,el.dataset.avatar,el.dataset.picture));
}
