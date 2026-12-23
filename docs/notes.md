# Notes

Write down what the next person should know, on the thing it is about: that a switch feeds the
elevator phones, that a port is for the front desk printer, or that an access point needs a lift.
Notes stay in Stratum. Nothing is written to a device.

![Notes on a switch, with one pinned](notes.png)

## Where you find them

| On | Where |
|---|---|
| A site | Administration › Site settings |
| A device, any kind | Its device page, above the status |
| A switch or firewall port | The port's panel on the device page |
| An access point | Its panel, also while it is not joined |
| A VLAN at a site | Network › VLANs, unfold the VLAN |
| A client | Network › Clients, open the client |

**Operations › Notes** lists every note, last changed first, with a search and filters by site and
by what the note is about. Choose a name to open it. **Network › Search** also shows notes that
hold what you typed.

A small sign in the lists of sites, devices, interfaces, access points, VLANs and clients marks
what has notes.

## Write, pin, change and remove

**Add note** takes up to 4,000 characters and keeps your line breaks. Each note shows who wrote it
and when, and who changed it last. **Pin** keeps an important note on top. A panel shows three
notes and unfolds the rest.

Text you have not saved stays while the page refreshes, but not when you reload the browser. If
someone else changed the note in the meantime, saving is refused so neither text is lost.

Leave passwords and keys out: a note is stored as plain text and everyone with access to the site
can read it.

## Who can do what

| Account | Notes |
|---|---|
| Administrator of the site or organization | Reads, writes, pins and removes |
| Read-only | Reads all notes except those on clients |
| Monitor-only | Does not see notes, because they can name clients |

Notes on clients belong to the full MAC address at one site, which only administrators see. A
device that uses a private (randomized) MAC address becomes a new client when that address
changes, and the note stays with the old one.

## What happens to a note

- A device moved to another site takes its notes, and those on its ports and access points, along.
- Replaced hardware keeps the notes of the device it replaces.
- Deleting or offboarding a device, or removing a site, deletes its notes.
- The [audit log](audit-log.md) records every note that is added, changed, pinned or removed, with
  the text before and after. It names a client by its shortened MAC address.

## Other notes

Some records have a note of their own that means something there: subnets and IP addresses
([ipam.md](ipam.md)), warranties and contracts ([lifecycle.md](lifecycle.md)) and backup versions
([config-backups.md](config-backups.md)). They stay where they are and are not on the Notes page.
The description of a port is on the switch itself ([port-config.md](port-config.md)).

## Data

Table `notes` (migration 117), `notes.py`, `notes.js`. In another page, put an empty element where
the notes belong and call `notesView.mount(element, about)`. `notesView.mark(kind, place, ref)`
gives the sign for a list.

| Call | |
|---|---|
| `POST /notes/about` `{kind, site or device, ref}` | The notes on one thing |
| `POST /notes/search` `{q, site, kind}` | Every note the account may read, 300 at most |
| `GET /notes/marks` | How many notes each thing has |
| `POST /notes` `{kind, site or device, ref, text}` | Add |
| `POST /notes/{id}` `{text, version, pinned}` | Change, 409 when `version` is old |
| `POST /notes/{id}/remove` | Remove |

`kind` is `site`, `device`, `port`, `ap`, `vlan` or `client`. `ref` is the port name, access point
id, VLAN number or MAC address.
