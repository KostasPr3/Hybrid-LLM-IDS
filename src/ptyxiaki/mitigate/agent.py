#!/usr/bin/python3 -I
"""ptyxiaki-fw-agent: the only thing the Defender may run on the enforcing host.

Installed on the Victim as /usr/local/bin/ptyxiaki-fw-agent (root-owned, 0755)
and bound to the Defender's key as a forced command in authorized_keys:

    restrict,from="192.168.56.30",command="/usr/local/bin/ptyxiaki-fw-agent" ssh-ed25519 AAAA... ptyxiaki-fw@defender

with one sudoers rule that allows this program and nothing else:

    kostas ALL=(root) NOPASSWD: /usr/local/bin/ptyxiaki-fw-agent

The Defender never sends an nft script. It sends one of five commands, as the
SSH command line:

    setup                 create table inet ptyxiaki from scratch (empty blocklist)
    status                print the table: blocks, timeouts, drop counters
    flush                 delete the table
    block IP TTL          block IP for TTL seconds (a repeat refreshes the timeout)
    unblock IP            remove IP from the blocklist

Everything else is refused with exit status 2: an unknown command, a wrong
number of arguments, an address that is not a plain dotted-quad IPv4 inside
the lab network, a network or broadcast address, a protected or whitelisted
host, a TTL that is not a whole number of seconds in range. The agent builds
every nft script itself and touches only the `inet ptyxiaki` table.

Privilege: the forced command runs as the login user. sudo drops
SSH_ORIGINAL_COMMAND from the environment, so the agent validates the
command first, then re-executes itself through `sudo -n` with the validated,
canonical arguments. The root instance validates them again, because the
login user can also call sudo directly with arguments of their choosing.

Standard library only, one file: it is copied to the Victim as it is. The
same file is importable as ptyxiaki.mitigate.agent, which is how the tests
and the LocalRunner use it.
"""

import ipaddress
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

# Where this program is installed. The sudo re-exec uses this fixed path, never
# argv[0], so it matches the sudoers rule exactly.
INSTALL_PATH = "/usr/local/bin/ptyxiaki-fw-agent"
NFT = "/usr/sbin/nft"

# The lab. These are deliberately fixed in the agent rather than taken from
# the caller: the Defender cannot widen what it may block, or shrink what it
# may not. Keep NEVER_BLOCK equal to ptyxiaki.mitigate.firewall.DEFAULT_NEVER_BLOCK
# (a test checks it).
LAB_NETWORK = IPv4Network("192.168.56.0/24")
NEVER_BLOCK = frozenset(
    IPv4Address(ip)
    for ip in (
        "192.168.56.1",  # the Windows host
        "192.168.56.20",  # the Victim itself
        "192.168.56.30",  # the Defender: the control channel
    )
)

MAX_TTL_SECONDS = 86400
MAX_COMMAND_LENGTH = 128

FAMILY = "inet"
TABLE = "ptyxiaki"
ALLOW_SET = "allow"
BLOCK_SET = "blocklist"
# Upper bound on simultaneous blocks; once full, `add element` fails and the
# failure is reported to the Defender like any other.
BLOCK_SET_SIZE = 4096
# Before the default filter priority (0), so this table sees the packet first.
CHAIN_PRIORITY = "filter - 10"
_BLOCKLIST = f"{FAMILY} {TABLE} {BLOCK_SET}"

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_REFUSED = 2

_IPV4_TEXT = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
_TTL_TEXT = re.compile(r"[0-9]{1,6}")


class Refused(Exception):
    """The command is not allowed. Exit status 2; nothing was executed."""


@dataclass(frozen=True)
class Command:
    name: str
    ip: IPv4Address | None = None
    ttl: int | None = None

    def words(self) -> list[str]:
        """The canonical argument list, as passed to the root instance."""
        words = [self.name]
        if self.ip is not None:
            words.append(str(self.ip))
        if self.ttl is not None:
            words.append(str(self.ttl))
        return words


# --- validation ------------------------------------------------------------


def parse_ip(text: str) -> IPv4Address:
    """A blockable address, or Refused. ASCII dotted-quad only, inside the lab."""
    if not _IPV4_TEXT.fullmatch(text):
        raise Refused(f"not a dotted-quad IPv4 address: {text!r}")
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise Refused(f"invalid IPv4 address {text!r}: {exc}") from exc
    if ip in NEVER_BLOCK:
        raise Refused(f"{ip} is a protected or whitelisted host")
    if ip not in LAB_NETWORK:
        raise Refused(f"{ip} is outside the lab network {LAB_NETWORK}")
    if ip in (LAB_NETWORK.network_address, LAB_NETWORK.broadcast_address):
        raise Refused(f"{ip} is the network or broadcast address")
    return ip


def parse_ttl(text: str) -> int:
    if not _TTL_TEXT.fullmatch(text):
        raise Refused(f"TTL must be a whole number of seconds, got {text!r}")
    ttl = int(text)
    if not 1 <= ttl <= MAX_TTL_SECONDS:
        raise Refused(f"TTL must be between 1 and {MAX_TTL_SECONDS} seconds, got {ttl}")
    return ttl


def parse_command(words: list[str]) -> Command:
    """Validate a command line. Raises Refused for anything but the five commands."""
    if not words:
        raise Refused("no command (expected setup, status, flush, block IP TTL, unblock IP)")
    name, args = words[0], words[1:]
    if name in ("setup", "status", "flush"):
        if args:
            raise Refused(f"{name} takes no arguments")
        return Command(name)
    if name == "block":
        if len(args) != 2:
            raise Refused("usage: block IP TTL")
        return Command(name, parse_ip(args[0]), parse_ttl(args[1]))
    if name == "unblock":
        if len(args) != 1:
            raise Refused("usage: unblock IP")
        return Command(name, parse_ip(args[0]))
    raise Refused(f"unknown command {name[:32]!r}")


def split_ssh_command(text: str) -> list[str]:
    """Split SSH_ORIGINAL_COMMAND into words; nothing is ever passed to a shell."""
    if len(text) > MAX_COMMAND_LENGTH:
        raise Refused(f"command longer than {MAX_COMMAND_LENGTH} characters")
    try:
        return shlex.split(text)
    except ValueError as exc:
        raise Refused(f"unparsable command: {exc}") from exc


# --- nft scripts -----------------------------------------------------------


def setup_script() -> str:
    """Create the table from scratch. `add` first makes the `delete` safe on a fresh host.

    `allow` is checked before `blocklist`, so a never-block host - above all
    the Defender's control channel - is accepted by this table even if it
    somehow reached the blocklist.

    Two drop counters: each blocklist element has its own, but a refresh
    re-adds the element (see block_script) and so resets it to 0. The
    counter on the drop rule is never reset by a refresh; it totals every
    drop since `setup`, and is the one to read for "the attack stopped
    reaching the host" across a long attack.
    """
    allow = ", ".join(str(ip) for ip in sorted(NEVER_BLOCK))
    return (
        f"add table {FAMILY} {TABLE}\n"
        f"delete table {FAMILY} {TABLE}\n"
        f"table {FAMILY} {TABLE} {{\n"
        f"    set {ALLOW_SET} {{\n"
        "        type ipv4_addr\n"
        f"        elements = {{ {allow} }}\n"
        "    }\n"
        f"    set {BLOCK_SET} {{\n"
        "        type ipv4_addr\n"
        f"        size {BLOCK_SET_SIZE}\n"
        "        flags timeout\n"
        "        counter\n"
        "    }\n"
        "    chain input {\n"
        f"        type filter hook input priority {CHAIN_PRIORITY}; policy accept;\n"
        f"        ip saddr @{ALLOW_SET} accept\n"
        f"        ip saddr @{BLOCK_SET} counter drop\n"
        "    }\n"
        "}\n"
    )


def block_script(ip: IPv4Address, ttl: int) -> str:
    """Add, delete, add with the timeout, in one transaction.

    `add element` on an existing element keeps its old timeout, so a refresh
    needs the delete; the first add makes the delete safe when the element
    is not there. A set holds each address once, so repeating this never
    creates a duplicate. The re-add resets the element's own counter; the
    drop rule's counter keeps the running total (see setup_script).
    """
    return (
        f"add element {_BLOCKLIST} {{ {ip} }}\n"
        f"delete element {_BLOCKLIST} {{ {ip} }}\n"
        f"add element {_BLOCKLIST} {{ {ip} timeout {ttl}s }}\n"
    )


def unblock_script(ip: IPv4Address) -> str:
    return f"add element {_BLOCKLIST} {{ {ip} }}\ndelete element {_BLOCKLIST} {{ {ip} }}\n"


def teardown_script() -> str:
    return f"add table {FAMILY} {TABLE}\ndelete table {FAMILY} {TABLE}\n"


def list_script() -> str:
    return f"list table {FAMILY} {TABLE}\n"


def script_for(command: Command) -> str:
    if command.name == "setup":
        return setup_script()
    if command.name == "status":
        return list_script()
    if command.name == "flush":
        return teardown_script()
    if command.name == "block":
        return block_script(command.ip, command.ttl)
    if command.name == "unblock":
        return unblock_script(command.ip)
    raise Refused(f"unknown command {command.name!r}")


# --- execution -------------------------------------------------------------


def run_nft(script: str) -> str:
    """Run one script through nft. Raises RuntimeError with nft's message on failure."""
    completed = subprocess.run(
        [NFT, "-f", "-"], input=script, capture_output=True, text=True, timeout=10, check=False
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip() or "no output"
        raise RuntimeError(f"nft exited {completed.returncode}: {detail}")
    return completed.stdout


def reexec_as_root(words: list[str]) -> None:
    """Replace this process with the root instance. Does not return."""
    sys.stdout.flush()
    os.execv("/usr/bin/sudo", ["sudo", "-n", INSTALL_PATH, *words])


def _audit(message: str) -> None:
    """One line to syslog (auth facility) where there is one, and to stderr."""
    print(f"ptyxiaki-fw-agent: {message}", file=sys.stderr)
    try:
        import syslog

        syslog.openlog("ptyxiaki-fw-agent", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE, message)
    except ImportError:
        pass


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def main(
    argv: list[str] | None = None,
    environ: dict | None = None,
    is_root=_is_root,
    nft=run_nft,
    reexec=reexec_as_root,
) -> int:
    """Validate, then either hand over to the root instance or run nft.

    With arguments, they are the command (the root instance, or a local
    caller). Without, the command comes from SSH_ORIGINAL_COMMAND, which is
    how a forced command receives what the client asked for.
    """
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    try:
        words = argv if argv else split_ssh_command(environ.get("SSH_ORIGINAL_COMMAND", ""))
        command = parse_command(words)
    except Refused as exc:
        _audit(f"refused: {exc}")
        return EXIT_REFUSED

    if not is_root():
        reexec(command.words())
        return EXIT_FAILED  # only reached if reexec returns, which execv never does

    try:
        output = nft(script_for(command))
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        _audit(f"{' '.join(command.words())} failed: {exc}")
        return EXIT_FAILED
    if command.name != "status":
        _audit(" ".join(command.words()))
    sys.stdout.write(output)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
