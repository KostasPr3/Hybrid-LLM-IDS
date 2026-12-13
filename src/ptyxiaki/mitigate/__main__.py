"""Operator CLI for the enforcing host's firewall: `python -m ptyxiaki.mitigate`.

    python -m ptyxiaki.mitigate setup   --target ssh://kostas@192.168.56.20 --ssh-key ~/.ssh/ptyxiaki_fw
    python -m ptyxiaki.mitigate status  --target ssh://kostas@192.168.56.20
    python -m ptyxiaki.mitigate unblock 192.168.56.10 --target ssh://kostas@192.168.56.20
    python -m ptyxiaki.mitigate flush   --target ssh://kostas@192.168.56.20

Each command is sent to ptyxiaki-fw-agent on the enforcing host, which
validates it and builds the nft script itself (see agent.py). `status`
prints the ptyxiaki table: each blocked address with its remaining timeout
and drop counter. `flush` deletes the whole table, so every block goes at
once and the host is back to its own firewall rules.
"""

import argparse
import logging
import sys

from ptyxiaki.mitigate.firewall import Firewall, build_never_block
from ptyxiaki.mitigate.runner import AGENT_PATH, MitigationError, runner_from_target


def add_target_arguments(parser: argparse.ArgumentParser, flag: str, required: bool) -> None:
    """The options that say where the firewall agent runs, shared with the detector CLI."""
    parser.add_argument(
        flag,
        dest="target",
        required=required,
        help="where blocks are enforced: ssh://user@host[:port], local, or dry-run",
    )
    parser.add_argument("--ssh-key", help="private key for ssh:// (under sudo, ssh would otherwise use /root/.ssh)")
    parser.add_argument("--ssh-known-hosts", help="known_hosts file for ssh://; host keys are checked strictly (default: known_hosts next to --ssh-key)")
    parser.add_argument("--agent", default=AGENT_PATH, help=f"local: path of the firewall agent (default: {AGENT_PATH})")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.mitigate", description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["setup", "status", "unblock", "flush"])
    parser.add_argument("ip", nargs="?", help="unblock: the address to unblock")
    add_target_arguments(parser, "--target", required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", force=True)

    if args.command == "unblock" and not args.ip:
        print("error: unblock needs an IP address", file=sys.stderr)
        return 2

    try:
        runner = runner_from_target(args.target, args.ssh_key, args.ssh_known_hosts, args.agent)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    firewall = Firewall(runner, build_never_block())
    try:
        if args.command == "setup":
            firewall.setup()
        elif args.command == "status":
            print(runner.run(["status"]), end="")
        elif args.command == "unblock":
            firewall.unblock(args.ip)
        else:
            runner.run(["flush"])
            logging.getLogger("ptyxiaki.mitigate").info("deleted table inet ptyxiaki")
    except (MitigationError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        runner.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
