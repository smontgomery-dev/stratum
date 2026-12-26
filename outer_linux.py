"""Updates of the Linux service install: its Python, packages, systemd unit and scripts.

outer_update.py holds the rules and the two signatures. This file adds the kind
"native" to them. It is apart, with its own version, so that a change here needs no
new Windows app or Docker image. A connector without this file (the ZIP package run
by hand) reports no install and is offered none.

site-service.sh runs "take" from the installed copy, as root.
"""

import sys
from pathlib import Path

if __name__ == "__main__":
    # python -I leaves this folder out. Only root can write here.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import outer_update
import outer_version

KIND = "native"
FILE = "linux.tar.gz"
VERSION = "2026.12.26.20"
# The oldest install that may replace this one (see outer_version.py).
MINIMUM = "2026.12.24.3"

outer_update.FILES[KIND] = (FILE,)
outer_update.SOURCES[FILE] = "stratum-outer-linux.tar.gz"
outer_version.NATIVE = VERSION  # type: ignore[attr-defined]


def main(argv=None):
    """take SOURCE TARGET --key FILE --issued N: prints KEY=VALUE lines for a script."""
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("take",))
    parser.add_argument("source")
    parser.add_argument("target")
    parser.add_argument("--key", required=True)
    parser.add_argument("--issued", type=int, default=0)
    options = parser.parse_args(argv)
    try:
        manifest, _, issued = outer_update.take(
            options.source,
            options.target,
            KIND,
            FILE,
            Path(options.key).read_text(encoding="ascii").strip(),
            minimum=MINIMUM,
            issued=options.issued,
        )
    except outer_update.Refused as problem:
        print(f"problem={problem}")
        return 1
    except (OSError, ValueError):
        print("problem=The update could not be checked.")
        return 1
    # Not signed: an administrator's wish to try a rejected version again. The
    # updater also wants a newer offer for that.
    offer = outer_update.read_small(Path(options.source) / outer_update.OFFER) or {}
    print(f"version={manifest['version']}")
    print(f"issued={issued}")
    print(f"installed={VERSION}")
    print(f"retry={int(offer.get('retry') is True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
