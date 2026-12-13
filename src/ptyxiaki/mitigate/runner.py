"""How a command reaches the firewall agent: one interface, three transports.

The enforcing host runs ptyxiaki-fw-agent (agent.py), which accepts only
five commands - setup, status, flush, block IP TTL, unblock IP - and builds
every nft script itself. A runner sends one such command as a list of words
and returns the agent's stdout:

- SshRunner: over SSH to the Victim, where the Defender's key is bound to the
  agent as a forced command, so the words arrive as SSH_ORIGINAL_COMMAND;
- LocalRunner: runs the agent on this machine (an agent on the Victim, or a
  future inline box);
- DryRunRunner: records the commands and runs nothing.

Which one is used is a single `--mitigate` value (see `runner_from_target`), so
moving the enforcement point is a configuration change, not a code change.

A runner never hides a failure: a nonzero exit, a timeout or a missing
binary all raise MitigationError with the agent's (or ssh's) own message, and
an agent refusal (exit 2) raises MitigationRefused. Retrying is the
Firewall's job, not the runner's.
"""

import logging
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

from ptyxiaki.mitigate import agent as agent_module

logger = logging.getLogger(__name__)

# Where the agent is installed on the enforcing host, and its exit status for
# a refused command. Taken from the agent (standard library only) so they
# cannot drift from what it actually does.
AGENT_PATH = agent_module.INSTALL_PATH
AGENT_EXIT_REFUSED = agent_module.EXIT_REFUSED

# Upper bound on one agent call, SSH included. A hung call must turn into a
# reported failure, not a mitigation worker that never comes back.
DEFAULT_TIMEOUT_SECONDS = 10.0

# How long ssh waits for the TCP connection to the enforcing host.
SSH_CONNECT_TIMEOUT_SECONDS = 5


class MitigationError(Exception):
    """A command could not be applied. The message says why."""


class MitigationRefused(MitigationError):
    """The agent refused the command (exit 2). Retrying cannot help."""


class Runner(Protocol):
    """Sends one agent command to the enforcing host and returns its stdout."""

    description: str

    def run(self, command: list[str]) -> str: ...

    def close(self) -> None: ...


def _run(argv: list[str], timeout: float) -> str:
    """Run argv with no stdin; stdout on success, MitigationError otherwise."""
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise MitigationError(f"{argv[0]} not found: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise MitigationError(f"{argv[0]} timed out after {timeout:g} s") from exc
    except OSError as exc:
        raise MitigationError(f"{argv[0]} could not start: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip() or "no output"
        error = MitigationRefused if completed.returncode == AGENT_EXIT_REFUSED else MitigationError
        raise error(f"{argv[0]} exited {completed.returncode}: {detail}")
    return completed.stdout


class LocalRunner:
    """Run the agent on this machine: an agent on the Victim, or an inline box.

    The agent needs root for nft. Run as root it acts directly; run as any
    other user it re-executes itself through `sudo -n` (see agent.py), so the
    same single sudoers rule as the SSH path applies.
    """

    def __init__(self, agent: str = AGENT_PATH, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        self.agent = agent
        self.timeout = timeout
        self.description = f"local agent {agent}"

    def run(self, command: list[str]) -> str:
        return _run([self.agent, *command], self.timeout)

    def close(self) -> None:
        pass


class SshRunner:
    """Send agent commands to a remote host over SSH: `ssh user@host -- block IP TTL`.

    On the Victim the Defender's key is bound to the agent as a forced
    command, so the words arrive there as SSH_ORIGINAL_COMMAND and the agent
    validates them; no remote shell and no nft script is involved. Without
    that binding the words would reach a shell and fail as an unknown
    command, which is reported like any other failure.

    The detector runs under sudo on the Defender, so a bare `ssh` would use
    /root/.ssh. `key` and `known_hosts` name the operator's own files instead.
    Host keys are checked strictly and BatchMode is on: an unknown host key or
    a missing key fails the call rather than prompting on a terminal nobody
    is watching.

    One SSH connection is opened at `open()` and reused by every call through
    a ControlMaster socket in a private (0700) temporary directory, so a block
    costs one round trip rather than a full handshake - that time is part of
    the RQ2 attack-to-block measurement. If the master cannot start, calls
    still work, each over its own connection; that only costs latency, and it
    is logged. Calls use `ControlMaster=no`, so they never fork a background
    master of their own that would hold the output pipes open.

    The master is checked (`ssh -O check`, local to the socket, no network
    round trip) before every call (Phase 2C.1 spec R5). If it died, it is
    re-opened once, logged and counted in `stats["ssh_master_restarts"]`; if
    that fails too, calls fall back to their own connections as above. An SSH
    brute force against the Victim is exactly when a fresh handshake is
    slowest, so a live master matters most then.
    """

    def __init__(
        self,
        user: str,
        host: str,
        port: int | None = None,
        key: str | None = None,
        known_hosts: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.user = user
        self.host = host
        self.timeout = timeout
        self.description = f"ssh {user}@{host}" + (f":{port}" if port else "")

        self._control_dir: str | None = None
        self._control_path: str | None = None
        self._master_started = False
        self.stats: dict[str, int] = {"ssh_master_restarts": 0}

        options = [
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT_SECONDS}",
            "-o", "StrictHostKeyChecking=yes",
        ]
        if known_hosts is None and key:
            # Under sudo the default would be /root/.ssh/known_hosts, where the
            # Victim's host key is not; the key's own directory is where it is.
            known_hosts = str(Path(key).parent / "known_hosts")
        if known_hosts:
            options += ["-o", f"UserKnownHostsFile={known_hosts}"]
        if key:
            options += ["-i", key, "-o", "IdentitiesOnly=yes"]
        if port:
            options += ["-p", str(port)]
        self._options = options

    @property
    def destination(self) -> str:
        return f"{self.user}@{self.host}"

    def _control_options(self) -> list[str]:
        if self._control_path is None:
            return []
        return ["-o", f"ControlPath={self._control_path}"]

    def open(self) -> None:
        """Start the shared master connection. Never raises: without it, calls just cost more."""
        if self._control_path is not None:
            return
        self._control_dir = tempfile.mkdtemp(prefix="ptyxiaki-ssh-")
        self._control_path = str(Path(self._control_dir) / "cm")
        self._start_master()
        if not self._master_started:
            logger.warning(
                "no shared ssh connection to %s: every block pays a full ssh handshake", self.destination
            )

    def _start_master(self) -> None:
        """Run the master once; `_master_started` says whether it is up."""
        argv = [
            "ssh", *self._options, "-o", "ControlMaster=yes", *self._control_options(),
            "-o", "ControlPersist=yes", "-N", "-f", self.destination,
        ]
        try:
            # DEVNULL, not pipes: the master stays in the background, and a
            # pipe it inherited would never reach EOF. -N: the master opens no
            # session, so the forced command does not run for it.
            completed = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=self.timeout, check=False,
            )
            self._master_started = completed.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("ssh master to %s did not start: %s", self.destination, exc)
            self._master_started = False

    def _master_alive(self) -> bool:
        try:
            completed = subprocess.run(
                ["ssh", *self._options, *self._control_options(), "-O", "check", self.destination],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=self.timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return completed.returncode == 0

    def _ensure_master(self) -> None:
        """Re-open a master that died, once; fall back to direct calls if that fails."""
        if not self._master_started or self._master_alive():
            return
        self.stats["ssh_master_restarts"] += 1
        logger.warning("ssh master to %s is gone: re-opening it", self.destination)
        self._start_master()
        if not self._master_started:
            logger.warning(
                "could not re-open the ssh master to %s: every block from now on pays a full ssh handshake",
                self.destination,
            )

    def argv(self, command: list[str]) -> list[str]:
        """The ssh command line for one agent command.

        ssh joins the remote words with spaces into SSH_ORIGINAL_COMMAND, so
        each is quoted; the agent splits it with shlex and gets the same words.
        """
        return [
            "ssh", *self._options, "-o", "ControlMaster=no", *self._control_options(),
            self.destination, "--", *(shlex.quote(word) for word in command),
        ]

    def run(self, command: list[str]) -> str:
        self._ensure_master()
        return _run(self.argv(command), self.timeout)

    def close(self) -> None:
        """Stop the master connection and remove its socket directory."""
        if self._master_started:
            try:
                subprocess.run(
                    ["ssh", *self._options, *self._control_options(), "-O", "exit", self.destination],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=self.timeout, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                logger.warning("could not stop the ssh master to %s: %s", self.destination, exc)
            self._master_started = False
        if self._control_dir is not None:
            shutil.rmtree(self._control_dir, ignore_errors=True)
            self._control_dir = None
            self._control_path = None


class DryRunRunner:
    """Execute nothing; keep every command. For tests and for replaying a PCAP offline."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.description = "dry-run (nothing is executed)"

    def run(self, command: list[str]) -> str:
        self.commands.append(list(command))
        logger.info("dry-run agent command: %s", " ".join(command))
        return ""

    def close(self) -> None:
        pass


def parse_ssh_target(target: str) -> tuple[str, str, int | None]:
    """Split `ssh://user@host[:port]` into (user, host, port). ValueError if malformed."""
    rest = target[len("ssh://"):]
    user, sep, hostport = rest.partition("@")
    if not sep or not user or not hostport:
        raise ValueError(f"expected ssh://user@host[:port], got {target!r}")
    host, _, port_text = hostport.partition(":")
    port = None
    if port_text:
        if not port_text.isascii() or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ValueError(f"bad port in {target!r}")
        port = int(port_text)
    # ssh reads a leading '-' as an option; user and host must never be one.
    for part in (user, host):
        if not part or part.startswith("-") or any(ch.isspace() for ch in part):
            raise ValueError(f"bad user or host in {target!r}")
    return user, host, port


def runner_from_target(
    target: str,
    key: str | None = None,
    known_hosts: str | None = None,
    agent: str = AGENT_PATH,
) -> Runner:
    """Build the runner a `--mitigate` value names: `local`, `dry-run` or `ssh://user@host[:port]`."""
    if target == "local":
        return LocalRunner(agent)
    if target == "dry-run":
        return DryRunRunner()
    if target.startswith("ssh://"):
        user, host, port = parse_ssh_target(target)
        runner = SshRunner(user, host, port=port, key=key, known_hosts=known_hosts)
        runner.open()
        return runner
    raise ValueError(f"unknown mitigation target {target!r}: use local, dry-run or ssh://user@host")
