# Plugins

**Relays → Plugins** adds features to your Stratum Relays that not every site needs. Choose only some sites, or every site, including those you add later. [Stratum Flare](flare.md) is always chosen for each site by itself.

| Plugin | What it does |
|---|---|
| [Stratum Deception](decoys.md) | Fake services that nobody has a reason to touch, so whoever does stands out |
| [Stratum Intake](intake.md) | Reads a copy of a site's traffic: the port mirror setup, attacks inside connections, Call quality and Decrypted traffic |
| [Stratum Flare](flare.md) | An address that scans or attacks one firewall is known to every firewall |

- **Nothing to download.** A plugin is part of Stratum and reaches your Stratum Relays with the normal signed updates. Adding one turns it on, and a Stratum Relay picks that up at its next exchange.
- **Updates** come with those of the Stratum Relay. The page shows the state and version at each one.
- **Removing** a plugin stops it and hides its pages. Its settings and history stay, so adding it again goes on where it stopped.
- **Who.** Administrators. An administrator of one site changes that site only.

Every change is in the [audit log](audit-log.md).

## For developers

- `plugins.py`: `PLUGINS` is the only list. `on`, `sites` and `require` ask whether a site has a plugin, `visible` and `pages` tell the console which pages to show. `plugins.js` is the page.
- A site's own row (`plugin_sites`) wins over the organization's (`plugins.everywhere`). Migration 169.
- The hub enforces it: `connector_hub.site_config` leaves out the settings of a plugin that is off, and a Stratum Relay without settings runs nothing.
- To add one: a record in `PLUGINS`, `plugins.require` in its routes, `plugins.on` where the hub sends its settings, `single=True` when there must be no "every site", `trial` for the days somebody can begin with (`plugin_trial`), and in its module the optional functions `plugin_changed`, `plugin_chosen` and `plugin_state`, described at the top of `plugins.py`. A feature that sites already use needs a migration that installs it there, as 169 does.
- Tests: `test_plugins.py`.
