import sys
from typing import List, Optional

from .checks import render
from .model import parse_scenario, show
from .rules import MAX_BYTES, USAGE


def fail(lines: List[str]) -> int:
    sys.stderr.write("".join(x + chr(10) for x in lines))
    return 2


def read(path: str) -> Optional[bytes]:
    try:
        if path == "-":
            return sys.stdin.buffer.read(MAX_BYTES + 1)
        with open(path, "rb") as fh:
            return fh.read(MAX_BYTES + 1)
    except OSError:
        return None


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] == "":
        return fail([USAGE])
    blob = read(argv[0])
    name = show(argv[0])
    if blob is None:
        return fail(["error: %s: cannot read the file" % name])
    if len(blob) > MAX_BYTES:
        return fail(["error: %s: over %d bytes" % (name, MAX_BYTES)])
    scenario, errors = parse_scenario(blob)
    if scenario is None:
        return fail(["error: %s: %s" % (name, e) for e in errors])
    text, blocked = render(scenario)
    sys.stdout.write(text)
    return 1 if blocked else 0


def main_cli() -> int:
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
