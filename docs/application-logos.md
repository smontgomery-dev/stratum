# Application logos

Applications and destinations in the Internet traffic panel and firewall views show a picture from a database bundled with Stratum. Nothing is fetched at run time, so the names of the applications and sites people use never leave the console.

## How a picture is chosen

`app_icons.js` resolves a firewall application name (`Microsoft.Teams`, longest whole word wins) or a host name (`login.microsoftonline.com`, longest suffix wins) to a product, then draws, in order of preference:

1. A **full-colour logo** from `appColourLogos` (in `app_logos.js`), shown as an `<img>` from a `data:` URL so it can never run script or share gradient ids with another logo.
2. A **single-colour logo** from `appLogos` on the brand colour.
3. **Initials** on the brand colour, for products no open logo set carries.
4. A category picture (video, VPN, mail, ...) for protocols and unknown names.

## Sources and licences

| Set | Licence | Used for |
|---|---|---|
| [SVG Logos](https://github.com/gilbarbara/logos) by Gil Barbara, via the `@iconify-json/logos` npm package | CC0 1.0 | Full-colour logos: Microsoft, Microsoft 365, Outlook, Teams, OneDrive, Windows Update, Azure, Skype, LinkedIn, ChatGPT, Slack, AWS, Adobe, Google, Google Search, Gmail, Google Drive/Meet/Maps/Photos/Play/Cloud, Chrome, Netflix, YouTube, Spotify, Zoom, Dropbox, WhatsApp, Instagram, Facebook, Discord, TikTok, Reddit, Twitch, Cloudflare and more |
| [Simple Icons](https://simpleicons.org) 16.41.0 | CC0 1.0 | Single-colour logos for about 200 products, and Private Internet Access in colour |

CC0 covers the drawings. The marks remain trademarks of their owners and are shown only to identify a product's traffic (nominative use). Limits:

- Microsoft's own product icon downloads (Office, Outlook, Word, Excel, SharePoint) are licensed for architecture diagrams, training and documentation only, not for use inside a product, so they are **not** bundled. Microsoft 365 and Outlook show the Microsoft logo instead.
- No open set carries **CDK Global**, Amazon (retail), Xbox, Nintendo, Disney+, Hulu, Prime Video, ScreenConnect, Splashtop or Nest; they show initials. To use a real logo, get permission or a licensed file from the owner and add it to `COLOUR`/`MONO` sources or by hand.

## Regenerating

```sh
mkdir /tmp/logos && cd /tmp/logos && npm pack @iconify-json/logos simple-icons && for f in *.tgz; do mkdir "${f%.tgz}" && tar xzf "$f" -C "${f%.tgz}"; done
python app_logos.py /tmp/logos/iconify-json-logos-*/package /tmp/logos/simple-icons-*/package
```

`app_logos.py` rewrites only the section of `app_logos.js` after its marker line. Product names must match `app_icons.js`; `test_hub_traffic.py` checks that and that no logo contains script, event handlers or external references.
