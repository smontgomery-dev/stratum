'use strict';

// Vendor marks for firewalls: on firewall cards, the Firewall logs list and VPN tunnels.
// Logos come from app_logos.js (Simple Icons, CC0 1.0); each is a trademark of its owner
// and is shown only to identify the product. Vendors whose logo is not in that set
// (WatchGuard, SonicWall, Sophos, Meraki) get a tile with initials in the brand colour.
// Keys are device platforms (platforms.py) and syslog formats (firewall_logs.VENDORS).
const firewallVendors = (() => {
  const logos = typeof appLogos === 'undefined' ? {} : appLogos;
  // key: [product name, logo name in appLogos or null, initials, brand colour]
  const marks = {
    fortigate: ['Fortinet FortiGate', 'Fortinet', 'F', '#ee3124'],
    asa: ['Cisco Secure Firewall ASA', 'Cisco', 'C', '#1ba0d7'],
    ftd: ['Cisco Secure Firewall Threat Defense', 'Cisco', 'C', '#1ba0d7'],
    panos: ['Palo Alto Networks', 'Palo Alto Networks', 'PA', '#f04e23'],
    paloalto: ['Palo Alto Networks', 'Palo Alto Networks', 'PA', '#f04e23'],
    watchguard: ['WatchGuard Firebox', null, 'WG', '#c8102e'],
    sonicwall: ['SonicWall', null, 'SW', '#ff791a'],
    sophos: ['Sophos Firewall', null, 'S', '#005bc8'],
    meraki: ['Cisco Meraki MX', null, 'M', '#67b346'],
    pfsense: ['pfSense', 'pfSense', 'pf', '#212121'],
    opnsense: ['OPNsense', 'OPNsense', 'OP', '#e44a20'],
    unifi: ['UniFi gateway', 'Ubiquiti', 'U', '#0559c9'],
    mikrotik: ['MikroTik RouterOS', 'MikroTik', 'MT', '#293239'],
    linux: ['Linux', 'Linux', 'L', '#fcc624'],
  };
  const e = s => String(s).replace(/[&<>"']/g, c => '&#'+c.charCodeAt(0)+';');
  const ink = hex => {
    const [r,g,b] = [1,3,5].map(i => parseInt(hex.slice(i,i+2),16)/255).map(v => v <= .03928 ? v/12.92 : ((v+.055)/1.055)**2.4);
    return .2126*r + .7152*g + .0722*b > .45 ? '#111' : '#fff';
  };
  // The vendor's mark for a platform or syslog format, or the generic firewall picture.
  function badge(key) {
    const mark = marks[key];
    if (!mark) return typeof objectIcon === 'function' ? objectIcon('firewall') : '';
    const [name, logoName, initials, fallback] = mark;
    const logo = logoName ? logos[logoName] : null;
    const colour = logo?.[0] || fallback;
    return `<span class="app-icon brand fw-logo" style="background:${colour};color:${ink(colour)}" title="${e(name)}" role="img" aria-label="${e(name)}">${logo ?
      `<svg class="logo" viewBox="0 0 24 24" aria-hidden="true"><path d="${logo[1]}"/></svg>` : e(initials)}</span>`;
  }
  return {badge, name: key => marks[key]?.[0] || null, keys: Object.keys(marks)};
})();
