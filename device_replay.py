"""Run the parsers again on a downloaded device capture, without the device.

python device_replay.py capture.json          what is read now, next to what was read then
python device_replay.py capture.json --accept writes today's result into the file as the
                                              one test_device_replay.py holds Stratum to

Captures that stay in the repository go in tests/compat/captures/. Look through a
capture before you commit it: its private data was replaced automatically.
See docs/device-testing.md.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

import device_capture


def load(path):
    capture = json.loads(Path(path).read_text())
    if capture.get("format") != device_capture.FORMAT:
        raise ValueError("This is not a capture this version can read")
    return capture


def expected(capture):
    """The result to hold the parsers to. A backup is never in a capture."""
    checks = capture.get("expect") or capture["checks"]
    return {k: v for k, v in checks.items() if k != "backup"}


def told(check):
    if not check:
        return "-"
    parts = [check["state"]]
    if check.get("count"):
        parts.append(str(check["count"]))
    if check.get("missing"):
        parts.append("without " + ", ".join(check["missing"]))
    return " ".join(parts)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("capture")
    parser.add_argument("--accept", action="store_true")
    args = parser.parse_args(argv)
    try:
        capture = load(args.capture)
        checks, result = asyncio.run(device_capture.replay(capture))
    except (OSError, ValueError, KeyError) as e:
        print(f"Cannot replay {args.capture}: {e}", file=sys.stderr)
        return 2
    before = expected(capture)
    print(f"{capture['platform']} {result.get('model')} {result.get('release')}")
    for name in {**before, **checks}:
        old, new = told(before.get(name)), told(checks.get(name))
        print(f"  {name:14}{new}" + ("" if old == new else f"   (was: {old})"))
    if args.accept:
        capture["expect"] = checks
        Path(args.capture).write_text(
            json.dumps(capture, indent=1, ensure_ascii=False) + "\n"
        )
        return 0
    return 0 if before == checks else 1


if __name__ == "__main__":
    sys.exit(main())
