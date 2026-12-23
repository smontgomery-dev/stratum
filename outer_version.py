"""The version of the outer install this file ships in, and what it may go back to.

The outer install is everything around the agents' own code: the Windows app
(service, tray, setup, Python), or the Docker image and its Compose file. It is
named after the Stratum release it was built for, and it changes only when one
of its files does (outer_build.py says when). Signed releases never carry this
file, so an agent always reports the install it really runs in.
"""

WINDOWS = "2026.12.23.35"
DOCKER = "2026.12.23.35"
# The oldest outer install that may replace this one, for example when the
# server is rolled back. Raise it when an older build must not come back.
MINIMUM = "2026.12.23.35"
