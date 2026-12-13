"""Set the console password (Phase 4B spec T6): `python -m ptyxiaki.dashboard.passwd`.

Asks twice with getpass (never an argument, so it is not in the shell history)
and writes only the scrypt hash to ~/.config/ptyxiaki/console.scrypt, mode 600.
"""

from __future__ import annotations

import getpass
import sys

from ptyxiaki.dashboard.auth import HASH_PATH, AuthError, make_record, write_record


def main() -> int:
    first = getpass.getpass("Νέος κωδικός κονσόλας: ")
    second = getpass.getpass("Ξανά: ")
    if first != second:
        print("error: οι δύο κωδικοί διαφέρουν", file=sys.stderr)
        return 2
    try:
        write_record(make_record(first))
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"ok: {HASH_PATH} (mode 600)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
