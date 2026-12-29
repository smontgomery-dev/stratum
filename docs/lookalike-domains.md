# Lookalike domains

Stratum warns you when somebody sets up a name that imitates a client's domain, such as `example-login.com` for `example.com`. A fake sign-in page needs a certificate, and every certificate is written to public records. Stratum reads those records and compares each new name with the domains you watch.

It is on **Security › Threat intelligence**, for administrators. Nothing is read until the first domain is added.

## Watch a domain

1. Choose **Add a domain**, then the site and the client's domains. Enter every domain the client owns, so that none counts as an imitation of another.
2. Leave the alert box ticked if the site already sends alerts. Otherwise choose the alert under **Alerts**.

Stratum sees certificates from that moment on. A lookalike that already has one shows when it is renewed, usually within three months.

## What it reports

| Weight | Why | Example for `northwind.com` |
|---|---|---|
| High | Looks the same | `northvvind.com`, `n0rthwind.net`, letters of another alphabet |
| High | Holds the whole domain | `northwind.com.verify.net` |
| High | Joins the name with a word phishing uses | `northwind-login.com`, `payrollnorthwind.com` |
| Medium | One keystroke away, or a hyphen more or less | `nortwind.com` |
| Medium | The name with a number | `northwind2026.com` |
| Medium | Another ending | `northwind.net` |
| Background | Only holds the name | `northwindtraders.com` |

High and medium show on the page and as a mark in the menu. Only high ones send an alert. Background names are kept under **Only hold the name**.

A name shorter than five letters is not compared by keystrokes, because `acme` is one letter from `acne`. Names of one or two letters cannot be watched. Big providers and the best known sites are never reported.

## File what you find

A lookalike is not always hostile. An honest company may simply have a similar name.

- **Handled**: you dealt with it. It comes back only if it gets more serious.
- **Harmless**: somebody else's honest name. It stays filed.
- **Ours**: the client owns it. Add it as a watched domain as well, so that it is protected too.

If it is hostile, block the name in the mail filter and the firewall, warn the client, and report it to the registrar.

## What leaves your server

No watched domain does. Stratum downloads the names of **all** new certificates, as any reader of the records can, and compares them on the server. The log operators see the address of your server and that it reads their log. A search service such as crt.sh would have to be told each client's domain, so Stratum uses none.

It asks two kinds of addresses: Chrome's list of logs (`www.gstatic.com`), once a day, and the logs that offer names without the certificates, about once a minute. The page shows how much was downloaded. On December 29, 2026 each large log came to about 0.6 GB a day, and four to six of them can be read. The addresses change with every half year. They are the `monitoring_url` entries of Chrome's list, for example `mon.sycamore.ct.letsencrypt.org` and `mon.willow.ct.letsencrypt.org`.

## What it cannot see

- A fake site without a certificate, or with a wildcard certificate for a harmless name: `northwind.somewhere.net` behind `*.somewhere.net`.
- A certificate written only to logs that do not offer the short files of names. Reading whole certificates would take about 30 GB a day for each log. In a check of 1,024 certificates on December 29, 2026 the two large logs of Let's Encrypt alone held about 9 in 10 of the certificates that Google's log held.
- Mail from a lookalike domain that has no website.
- Names left out by a log. The short files are not signed, so this is a warning system and not an audit of certificate authorities.

After a long stop Stratum catches up on the last 6 million certificates of each log, and the page says how many it left out.

## Settings on the server

| Variable | Meaning |
|---|---|
| `STRATUM_CT=0` | Turns the reading off. `STRATUM_THREAT_INTEL=0` and `STRATUM_THREAT_FEEDS=0` do too |
| `STRATUM_CT_CONTACT` | A mail or web address sent to the log operators with each request. They ask readers for one, and may slow down those without. Empty unless you set it |
| `STRATUM_CT_LIST_URL` | A mirror of Chrome's list of logs |

## For developers

`ct_names.py` reads the logs and `lookalikes.py` compares, stores and alerts. Tables `lookalike_watch` and `lookalike_found` (migration 177). The position in each log is in the `threat_intel` row `_ct_state`, and one worker reads at a time (`_ct_lease`).

| Address | What |
|---|---|
| `GET /lookalikes?site=` | watched domains, finds, how the reading goes |
| `GET /lookalikes/summary?site=` | open finds of high and medium weight, for the menu |
| `POST /lookalikes/watch` | `{site, domains, alert}` |
| `POST /lookalikes/remove` | `{watch}` |
| `POST /lookalikes/decide` | `{watch, name, state}` with `open`, `handled`, `harmless` or `ours` |

Tests: `test_lookalikes.py`, and `tests/lookalikes_app.py` in a browser.
