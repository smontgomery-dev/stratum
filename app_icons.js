'use strict';

// The application icon database. Every picture is drawn here from data in this file:
// nothing is fetched, so the names of the applications and sites people use never
// leave the console. A known product gets its logo from app_logos.js (or, where the
// logo set does not carry it, its initials) on a tile in its own colour. A protocol or
// an unknown product gets the picture of its category.
const appIcons = (() => {
  // 24 x 24 outlines, one per category.
  const glyphs = {
    app:'M4 4h7v7H4ZM13 4h7v7h-7ZM4 13h7v7H4ZM13 13h7v7h-7Z',
    web:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
    secure:'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5ZM12 14.5v2',
    vpn:'M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6ZM12 9.5v5M9.5 12h5',
    video:'M3 6h13v12H3ZM16 10l5-2.5v9L16 14',
    music:'M9 18V6l10-2v12M9 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0ZM19 16a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0Z',
    chat:'M4 5h16v11H10l-5 4v-4H4Z',
    ai:'M11 3l2 6 6 2-6 2-2 6-2-6-6-2 6-2ZM18.5 3.5l.7 2 2 .7-2 .7-.7 2-.7-2-2-.7 2-.7Z',
    mail:'M3 6h18v12H3ZM3 7l9 6 9-6',
    dns:'M4 5h16v5H4ZM4 14h16v5H4ZM7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6',
    remote:'M3 5h18v11H3ZM8 20h8M12 16v4M10 8.5l4 2-4 2Z',
    file:'M6 3h8l4 4v14H6ZM14 3v4h4M9 13h6M9 16.5h6',
    game:'M7 8h10a4 4 0 0 1 4 4v3a2.5 2.5 0 0 1-4.6 1.4L15 14H9l-1.4 2.4A2.5 2.5 0 0 1 3 15v-3a4 4 0 0 1 4-4ZM7.5 10.5v3M6 12h3M16 11h.01M18 13h.01',
    social:'M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM3 20c0-3 3-5 6-5s6 2 6 5M16 11a2.5 2.5 0 1 0 0-5M21 19c0-2-1.5-3.5-3.5-4',
    cloud:'M7 18a4 4 0 0 1 0-8 5 5 0 0 1 9.6-1.3A4.5 4.5 0 0 1 17 18Z',
    voice:'M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a1 1 0 0 1-1 1A15 15 0 0 1 4 5a1 1 0 0 1 1-1Z',
    time:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 7v5l3 2',
    network:'M10 3h4v4h-4ZM3 17h4v4H3ZM10 17h4v4h-4ZM17 17h4v4h-4ZM12 7v10M5 17v-4h14v4',
    p2p:'M5 8h14M5 8l3-3M5 8l3 3M19 16H5M19 16l-3-3M19 16l-3 3',
    update:'M12 4v11M7 11l5 5 5-5M5 20h14',
    identity:'M9 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM3 21c0-3.5 2.5-6 6-6 1.5 0 2.8.4 3.8 1.200M16 15l2 2 4-4',
    shop:'M3 5h2.500l2 10h10l2-7H7M9.5 20h.01M17 20h.01',
    device:'M4 5h16v10H4ZM2 19h20',
    storage:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3ZM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'
  };
  const tones = {app:'#7c8aa0',web:'#3b82f6',secure:'#22a06b',vpn:'#8b5cf6',video:'#e5484d',music:'#1db954',chat:'#0ea5e9',ai:'#d97757',
    mail:'#f59e0b',dns:'#14b8a6',remote:'#ec4899',file:'#a3a3a3',game:'#84cc16',social:'#6366f1',cloud:'#38bdf8',voice:'#10b981',
    time:'#94a3b8',network:'#64748b',p2p:'#a855f7',update:'#0ea5e9',identity:'#eab308',shop:'#f97316',device:'#64748b',storage:'#78716c'};
  // Products: [name, initials, colour, category, words found in application names, host suffixes].
  const products = [
    ['Claude','C','#d97757','ai',['claude','anthropic'],['claude.ai','anthropic.com','claudeusercontent.com']],
    ['ChatGPT','AI','#10a37f','ai',['chatgpt','openai'],['openai.com','chatgpt.com','oaiusercontent.com','oaistatic.com']],
    ['Gemini','G','#4285f4','ai',['gemini','bard'],['gemini.google.com']],
    ['Copilot','Co','#7c5cff','ai',['copilot'],['copilot.microsoft.com','githubcopilot.com']],
    ['Perplexity','P','#20808d','ai',['perplexity'],['perplexity.ai']],
    ['OpenVPN','OV','#ea7e20','vpn',['openvpn'],['openvpn.net']],
    ['WireGuard','WG','#88171a','vpn',['wireguard'],[]],
    ['Tailscale','TS','#4b5563','vpn',['tailscale'],['tailscale.com','tailscale.io']],
    ['ZeroTier','ZT','#ffb441','vpn',['zerotier'],['zerotier.com']],
    ['NordVPN','N','#4687ff','vpn',['nordvpn'],['nordvpn.com']],
    ['Private Internet Access','PIA','#4bb749','vpn',['private.internet.access','privateinternetaccess','pia','piavpn'],['privateinternetaccess.com','piavpn.com']],
    ['ScreenConnect','SC','#d12d2d','remote',['screenconnect','connectwise'],['screenconnect.com','connectwise.com']],
    ['TeamViewer','TV','#0e8ee9','remote',['teamviewer'],['teamviewer.com']],
    ['AnyDesk','AD','#ef443b','remote',['anydesk'],['anydesk.com']],
    ['Splashtop','S','#3b6fb6','remote',['splashtop'],['splashtop.com']],
    ['LogMeIn','LM','#2a6ebb','remote',['logmein','gotomypc','goto'],['logmein.com','goto.com']],
    ['Plex','P','#e5a00d','video',['plex'],['plex.tv','plex.direct']],
    ['Netflix','N','#e50914','video',['netflix'],['netflix.com','nflxvideo.net','nflximg.net','nflxso.net']],
    ['YouTube','YT','#ff0000','video',['youtube'],['youtube.com','googlevideo.com','ytimg.com','youtu.be']],
    ['Twitch','T','#9146ff','video',['twitch'],['twitch.tv','ttvnw.net','jtvnw.net']],
    ['Disney+','D+','#113ccf','video',['disney'],['disneyplus.com','dssott.com','bamgrid.com']],
    ['Hulu','H','#1ce783','video',['hulu'],['hulu.com','hulustream.com']],
    ['Prime Video','PV','#00a8e1','video',['prime.video','primevideo','amazon.video'],['primevideo.com','aiv-cdn.net','amazonvideo.com']],
    ['Max','M','#002be7','video',['hbo','max'],['max.com','hbomax.com']],
    ['Spotify','S','#1db954','music',['spotify'],['spotify.com','scdn.co','spotifycdn.com']],
    ['Apple Music','AM','#fa243c','music',['apple.music','itunes'],['music.apple.com','itunes.apple.com']],
    ['Pandora','P','#3668ff','music',['pandora'],['pandora.com']],
    ['TikTok','TT','#fe2c55','social',['tiktok'],['tiktok.com','tiktokcdn.com','tiktokv.com','byteoversea.com']],
    ['Facebook','f','#1877f2','social',['facebook','meta'],['facebook.com','fbcdn.net','fb.com','facebook.net']],
    ['Instagram','IG','#e4405f','social',['instagram'],['instagram.com','cdninstagram.com']],
    ['WhatsApp','WA','#25d366','chat',['whatsapp'],['whatsapp.com','whatsapp.net']],
    ['Telegram','TG','#26a5e4','chat',['telegram'],['telegram.org','t.me']],
    ['Signal','S','#3a76f0','chat',['signal'],['signal.org']],
    ['Discord','D','#5865f2','chat',['discord'],['discord.com','discordapp.com','discord.gg','discord.media','discordapp.net']],
    ['Slack','S','#4a154b','chat',['slack'],['slack.com','slack-edge.com','slackb.com']],
    ['Microsoft Teams','T','#6264a7','chat',['teams','microsoft.teams','ms.teams'],['teams.microsoft.com','teams.live.com']],
    ['Zoom','Z','#2d8cff','voice',['zoom'],['zoom.us','zoom.com']],
    ['Webex','W','#00bceb','voice',['webex'],['webex.com']],
    ['Skype','S','#00aff0','voice',['skype'],['skype.com']],
    ['Reddit','R','#ff4500','social',['reddit'],['reddit.com','redd.it','redditmedia.com','redditstatic.com']],
    ['X','X','#536471','social',['twitter'],['twitter.com','x.com','twimg.com','t.co']],
    ['LinkedIn','in','#0a66c2','social',['linkedin'],['linkedin.com','licdn.com']],
    ['Pinterest','P','#bd081c','social',['pinterest'],['pinterest.com','pinimg.com']],
    ['Snapchat','SC','#f5d90a','social',['snapchat'],['snapchat.com','sc-cdn.net']],
    ['Gmail','M','#ea4335','mail',['gmail'],['mail.google.com','gmail.com']],
    ['Outlook','O','#0078d4','mail',['outlook','exchange','microsoft.outlook','ms.outlook','microsoft.exchange'],['outlook.com','outlook.office.com','outlook.office365.com','hotmail.com']],
    ['Microsoft 365','365','#d83b01','cloud',['office','office365','microsoft.office','microsoft.office.365','ms.office','ms.office.365','microsoft.sharepoint','microsoft.portal','office.365','o365','m365','microsoft.365','microsoft365','sharepoint'],['office.com','office365.com','office.net','sharepoint.com','microsoftonline.com']],
    ['OneDrive','OD','#0078d4','storage',['onedrive','microsoft.onedrive','ms.onedrive'],['onedrive.com','1drv.com','onedrive.live.com']],
    ['Windows Update','WU','#0078d4','update',['windows.update','microsoft.update','microsoft.windows.update','ms.windows.update','ms.update','wsus'],['windowsupdate.com','update.microsoft.com','delivery.mp.microsoft.com']],
    ['Azure','Az','#0089d6','cloud',['azure','microsoft.azure','ms.azure'],['azure.com','azureedge.net','windows.net','azure.net','cloudapp.net']],
    ['Microsoft','MS','#0078d4','cloud',['microsoft','msn','bing'],['microsoft.com','msn.com','bing.com','live.com','msftconnecttest.com','msedge.net']],
    ['Google Drive','GD','#1fa463','storage',['google.drive','google.docs'],['drive.google.com','docs.google.com']],
    ['Google Search','G','#4285f4','web',['google.search','google.web.search'],['www.google.com']],
    ['Google','G','#4285f4','web',['google'],['google.com','googleapis.com','gstatic.com','googleusercontent.com','1e100.net','gvt1.com','gvt2.com','doubleclick.net','google-analytics.com']],
    ['iCloud','iC','#3693f3','cloud',['icloud'],['icloud.com','icloud-content.com']],
    ['Apple','A','#8e8e93','cloud',['apple','ios','app.store'],['apple.com','mzstatic.com','cdn-apple.com','aaplimg.com','apple-dns.net']],
    ['Amazon Web Services','AWS','#ff9900','cloud',['aws','amazon.aws','amazon.cloudfront','cloudfront'],['amazonaws.com','cloudfront.net','awsstatic.com','aws.dev']],
    ['Amazon','a','#ff9900','shop',['amazon'],['amazon.com','media-amazon.com','ssl-images-amazon.com','amazon.dev']],
    ['Cloudflare','CF','#f38020','cloud',['cloudflare','warp'],['cloudflare.com','cloudflare.net','cloudflare-dns.com','argotunnel.com','cloudflareinsights.com','workers.dev','pages.dev']],
    ['Akamai','Ak','#0096d6','cloud',['akamai'],['akamai.net','akamaiedge.net','akamaihd.net','akamaized.net','edgekey.net','edgesuite.net']],
    ['Fastly','F','#ff282d','cloud',['fastly'],['fastly.net','fastlylb.net']],
    ['GitHub','GH','#6e7681','file',['github'],['github.com','githubusercontent.com','githubassets.com','github.io']],
    ['GitLab','GL','#fc6d26','file',['gitlab'],['gitlab.com']],
    ['Docker','D','#2496ed','file',['docker'],['docker.com','docker.io']],
    ['Dropbox','DB','#0061ff','storage',['dropbox'],['dropbox.com','dropboxapi.com','dropboxstatic.com']],
    ['Box','b','#0061d5','storage',['box'],['box.com','boxcdn.net']],
    ['Backblaze','BB','#e21e29','storage',['backblaze'],['backblaze.com','backblazeb2.com']],
    ['Steam','S','#1b6fa8','game',['steam','valve'],['steampowered.com','steamcommunity.com','steamcontent.com','steamstatic.com','valvesoftware.com']],
    ['Xbox','X','#107c10','game',['xbox'],['xbox.com','xboxlive.com']],
    ['PlayStation','PS','#003791','game',['playstation','psn'],['playstation.com','playstation.net','sonyentertainmentnetwork.com']],
    ['Nintendo','N','#e60012','game',['nintendo'],['nintendo.com','nintendo.net']],
    ['Epic Games','E','#4b5563','game',['epic.games','fortnite'],['epicgames.com','epicgames.dev','unrealengine.com']],
    ['Roblox','R','#335fff','game',['roblox'],['roblox.com','rbxcdn.com']],
    ['Battle.net','B','#148eff','game',['battle.net','blizzard'],['battle.net','blizzard.com']],
    // CDK Global (dealer management). No open logo set carries it, so it keeps initials.
    ['CDK Global','CDK','#00a94f','cloud',['cdk','cdk.global','cdkglobal','fortellis'],['cdk.com','cdkglobal.com','fortellis.io','dmotorworks.com']],
    ['Salesforce','SF','#00a1e0','cloud',['salesforce'],['salesforce.com','force.com']],
    ['Adobe','A','#fa0f00','cloud',['adobe'],['adobe.com','adobe.io','adobelogin.com']],
    ['Atlassian','A','#0052cc','cloud',['atlassian','jira','confluence'],['atlassian.com','atlassian.net']],
    ['Fortinet','F','#ee3124','network',['fortinet','fortiguard','forticloud','fortigate','fortiguard.service'],['fortinet.com','fortinet.net','fortiguard.com','fortiguard.net','forticloud.com']],
    ['Ubiquiti','U','#0559c9','network',['ubiquiti','unifi'],['ui.com','ubnt.com']],
    ['Cisco','C','#049fd9','network',['cisco','meraki','umbrella'],['cisco.com','meraki.com','opendns.com']],
    ['Sentry','S','#6c5fc7','cloud',['sentry'],['sentry.io']],
    ['Datadog','DD','#632ca6','cloud',['datadog'],['datadoghq.com']],
    ['BitTorrent','BT','#7a43b6','p2p',['bittorrent','torrent','utorrent'],[]],
    ['Ring','R','#1c9ad6','device',['ring'],['ring.com']],
    ['Nest','N','#00afd8','device',['nest'],['nest.com']],
    ['Roku','R','#6f1ab1','video',['roku'],['roku.com']],
    ['Sonos','S','#4b5563','music',['sonos'],['sonos.com']],
    ['DuckDuckGo','D','#de5833','web',['duckduckgo'],['duckduckgo.com']],
    ['Wikipedia','W','#6b7280','web',['wikipedia'],['wikipedia.org','wikimedia.org']],
    ['eBay','e','#e53238','shop',['ebay'],['ebay.com','ebaystatic.com']],
    ['PayPal','PP','#003087','shop',['paypal'],['paypal.com','paypalobjects.com']],
    ['Stripe','S','#635bff','shop',['stripe'],['stripe.com','stripe.network']]
  ];
  // Protocols and application categories, matched as whole words in a name.
  const protocols = [
    [['https','ssl','tls'],'secure'],[['http','web','browser','proxy'],'web'],[['quic'],'web'],
    [['dns','doh','dot','mdns','llmnr'],'dns'],[['ntp','sntp','time'],'time'],
    [['ipsec','ike','isakmp','l2tp','pptp','gre','vpn','tunnel'],'vpn'],
    [['ssh','telnet','rdp','vnc','remote'],'remote'],
    [['smtp','smtps','imap','imaps','pop3','pop3s','email','mail'],'mail'],
    [['smb','cifs','nfs','ftp','ftps','sftp','tftp','scp','rsync','webdav'],'file'],
    [['sip','rtp','rtcp','stun','turn','voip','h323'],'voice'],
    [['snmp','syslog','icmp','ping','dhcp','bootp','arp','bgp','ospf','netflow','ssdp','upnp','netbios'],'network'],
    [['ldap','ldaps','kerberos','radius','tacacs','saml','oauth'],'identity'],
    [['mqtt','coap','iot'],'device'],[['p2p'],'p2p'],[['update','updates'],'update'],
    [['video','streaming','media'],'video'],[['audio','music'],'music'],[['game','games','gaming'],'game'],
    [['social'],'social'],[['chat','im','messaging','collaboration'],'chat'],[['cloud','saas'],'cloud'],
    [['storage','backup'],'storage'],[['mysql','postgres','postgresql','mssql','oracle','redis','mongodb','sql'],'storage']
  ];
  // Well-known ports, for a name like "udp/7844" when the firewall names no application.
  const ports = {20:'file',21:'file',22:'remote',23:'remote',25:'mail',53:'dns',67:'network',68:'network',69:'file',80:'web',88:'identity',110:'mail',123:'time',
    137:'network',138:'network',139:'file',143:'mail',161:'network',162:'network',389:'identity',443:'secure',445:'file',465:'mail',500:'vpn',514:'network',
    587:'mail',636:'identity',853:'dns',993:'mail',995:'mail',1194:'OpenVPN',1433:'storage',1701:'vpn',1723:'vpn',1812:'identity',1883:'device',3306:'storage',
    3389:'remote',3478:'voice',4500:'vpn',5060:'voice',5061:'voice',5222:'chat',5228:'Google',5432:'storage',5900:'remote',6881:'BitTorrent',
    7844:'Cloudflare',8080:'web',8443:'secure',8883:'device',27015:'Steam',32400:'Plex',41641:'Tailscale',51820:'WireGuard'};
  const logos = typeof appLogos === 'undefined' ? {} : appLogos;
  // Full-colour logos (complete SVG documents), preferred over the single-colour ones.
  const colourLogos = typeof appColourLogos === 'undefined' ? {} : appColourLogos;
  const images = {};
  const image = name => images[name] ||= 'data:image/svg+xml,' + encodeURIComponent(colourLogos[name]);
  if (typeof appLogoProducts !== 'undefined') for (const [name, words, hosts] of appLogoProducts)
    if (!products.some(p => p[0] === name)) products.push([name, name.slice(0,2), logos[name]?.[0] || '#64748b', 'app', words, hosts]);
  const byName = Object.fromEntries(products.map(p => [p[0], p]));
  const e = s => String(s).replace(/[&<>"']/g, c => '&#'+c.charCodeAt(0)+';');
  // Dark text on a light tile, white on a dark one.
  const ink = hex => {
    const [r,g,b] = [1,3,5].map(i => parseInt(hex.slice(i,i+2),16)/255).map(v => v <= .03928 ? v/12.92 : ((v+.055)/1.055)**2.4);
    return .2126*r + .7152*g + .0722*b > .45 ? '#111' : '#fff';
  };
  const tile = p => {
    // Shown as an image, so the drawing can never run script or share gradient ids with another logo.
    if (colourLogos[p[0]]) return `<span class="app-icon brand colour" title="${e(p[0])}"><img src="${image(p[0])}" alt=""></span>`;
    const logo = logos[p[0]], colour = logo?.[0] || p[2];
    return `<span class="app-icon brand" style="background:${colour};color:${ink(colour)}" title="${e(p[0])}">${logo ?
      `<svg class="logo" viewBox="0 0 24 24" aria-hidden="true"><path d="${logo[1]}"/></svg>` : e(p[1])}</span>`;
  };
  const picture = kind => `<span class="app-icon" style="--tone:${tones[kind] || tones.app}" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="${glyphs[kind] || glyphs.app}"/></svg></span>`;
  const draw = found => byName[found] ? tile(byName[found]) : picture(found);
  function lookup(name) {
    const text = String(name || '').toLowerCase();
    if (!text) return 'app';
    const port = /^(?:tcp|udp|sctp)\/(\d+)$/.exec(text);
    if (port) return ports[port[1]] || 'network';
    const words = text.split(/[^a-z0-9]+/).filter(Boolean), joined = '.'+words.join('.')+'.';
    // The longest matching word wins, so "Google.Drive" is Google Drive and not Google.
    let best = null, size = 0;
    for (const p of products) for (const word of p[4])
      if (word.length > size && joined.includes('.'+word+'.')) { best = p[0]; size = word.length }
    if (best) return best;
    for (const [names, kind] of protocols) if (names.some(n => words.includes(n))) return kind;
    return 'app';
  }
  function lookupHost(host) {
    const name = String(host || '').toLowerCase().replace(/\.$/, '');
    if (!name.includes('.')) return name ? lookup(name) : 'web';
    let best = 'web', size = 0;
    for (const p of products) for (const s of p[5])
      if (s.length > size && (name === s || name.endsWith('.'+s))) { best = p[0]; size = s.length }
    return best;
  }
  return {
    // The picture for an application name as a firewall logs it ("OpenAI.ChatGPT", "udp/7844").
    app: name => draw(lookup(name)),
    // The picture for a destination, from its host name when one is known.
    host: name => draw(lookupHost(name)),
    device: () => picture('device'),
    // The product or category a name resolves to, for tests and tooltips.
    resolve: lookup, resolveHost: lookupHost, count: products.length,
    // Which picture a product gets: 'colour', 'logo' (single colour) or 'initials'.
    kind: name => colourLogos[name] ? 'colour' : logos[name] ? 'logo' : byName[name] ? 'initials' : null
  };
})();
