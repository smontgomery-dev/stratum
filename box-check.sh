#!/bin/sh
# Asked in the Ubuntu installer before the disk is touched (box-user-data.yaml): can
# this computer reach what the install needs, and the Stratum server afterwards?
# A problem here is one sentence on the screen. Later it would be a broken install.
set -u
HUB='@HUB@'
WAIT=${STRATUM_BOX_WAIT:-60}

fail() { printf '\nStratum box: %s Nothing was changed.\n\n' "$*" >&2; exit 1; }
reaches() { curl -sS --connect-timeout 10 --max-time 30 -o /dev/null "$@" 2>/dev/null; }

# A network cable that was just plugged in needs a moment for its address.
waited=0
until ip -4 route show default 2>/dev/null | grep -q .; do
    [ "$waited" -lt "$WAIT" ] ||
        fail "No network. Plug in a network cable that gives out addresses (DHCP) and has internet access, then start again. Wi-Fi is not used."
    sleep 2
    waited=$((waited + 2))
done

# shellcheck source=/dev/null
release=$(. /etc/os-release 2>/dev/null && printf '%s' "${VERSION_CODENAME:-}")
reaches -f "http://archive.ubuntu.com/ubuntu/dists/${release:-stable}/InRelease" ||
    fail "This network does not reach Ubuntu's package server (archive.ubuntu.com, TCP 80). Use a network with open internet access, then start again."

# At its first start the box fetches the parts of the Stratum Sensor from these two.
# Any answer will do here.
reaches "https://registry-1.docker.io/v2/" ||
    fail "This network does not reach Docker Hub (registry-1.docker.io, TCP 443), which the Stratum Sensor is built from. Allow it for this computer or use a network with open internet access, then start again."
reaches "https://pypi.org/simple/" ||
    fail "This network does not reach pypi.org (TCP 443), which the Stratum Sensor is built from. Allow it for this computer or use a network with open internet access, then start again."

# Any answer will do: only the Stratum Sensor itself checks who answers.
case $HUB in ''|@*) exit 0 ;; esac
reaches -k "https://$HUB/" ||
    fail "This network does not reach your Stratum server at $HUB on TCP 443. Check that the name is known here and the port is open, then start again."
