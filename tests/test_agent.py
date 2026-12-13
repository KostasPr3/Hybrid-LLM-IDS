"""ptyxiaki-fw-agent: everything it must refuse, and the nft it builds for what it accepts.

The agent is the security boundary on the Victim: whatever the Defender (or
someone holding its key, or the login user calling sudo directly) sends, only
the five commands with valid arguments may reach nft. nft, sudo and exec are
replaced throughout, so nothing here touches a firewall.
"""

from ipaddress import IPv4Address

import pytest

from ptyxiaki.mitigate import agent
from ptyxiaki.mitigate.firewall import DEFAULT_NEVER_BLOCK

ATTACKER = "192.168.56.10"


class Recorder:
    """Stands in for nft and for the sudo re-exec."""

    def __init__(self):
        self.scripts = []
        self.reexecs = []

    def nft(self, script):
        self.scripts.append(script)
        return ""

    def reexec(self, words):
        self.reexecs.append(words)


def run(argv=None, ssh_command=None, root=True):
    recorder = Recorder()
    environ = {} if ssh_command is None else {"SSH_ORIGINAL_COMMAND": ssh_command}
    code = agent.main(argv or [], environ, is_root=lambda: root, nft=recorder.nft, reexec=recorder.reexec)
    return code, recorder


# --- what it refuses -------------------------------------------------------


@pytest.mark.parametrize(
    "words",
    [
        [],
        ["reboot"],
        ["nft", "flush", "ruleset"],
        ["BLOCK", ATTACKER, "300"],
        ["block"],
        ["block", ATTACKER],
        ["block", ATTACKER, "300", "extra"],
        ["unblock"],
        ["unblock", ATTACKER, "300"],
        ["setup", "now"],
        ["status", "--all"],
        ["flush", "ruleset"],
    ],
)
def test_refuses_unknown_commands_and_wrong_arity(words):
    code, recorder = run(words)

    assert code == agent.EXIT_REFUSED
    assert recorder.scripts == [] and recorder.reexecs == []


@pytest.mark.parametrize(
    "ip",
    [
        # protected / whitelisted: the Windows host, the Victim, the Defender (control channel)
        "192.168.56.1", "192.168.56.20", "192.168.56.30",
        # outside the lab
        "8.8.8.8", "10.0.0.10", "127.0.0.1", "0.0.0.0", "255.255.255.255", "192.168.57.10",
        # network and broadcast of the lab
        "192.168.56.0", "192.168.56.255",
        # not a plain ASCII dotted quad
        "192.168.056.10", "192.168.56.010", "192.168.56.256", "192.168.56", "192.168.56.10.1",
        "192.168.56.10/32", "192.168.56.0/24", "0xC0.168.56.10", "3232249866", "::1",
        "::ffff:192.168.56.10", "１92.168.56.10", " 192.168.56.10", "192.168.56.10\n",
        "", "-1", "192.168.56.10;reboot", "$(reboot)",
    ],
)
def test_refuses_bad_or_protected_addresses(ip):
    for words in (["block", ip, "300"], ["unblock", ip]):
        code, recorder = run(words)
        assert code == agent.EXIT_REFUSED, words
        assert recorder.scripts == [] and recorder.reexecs == []


@pytest.mark.parametrize("ttl", ["0", "-1", "+5", "1.5", "1e3", "0x10", "86401", "9999999", "", " 5", "５", "300s"])
def test_refuses_bad_ttls(ttl):
    code, recorder = run(["block", ATTACKER, ttl])

    assert code == agent.EXIT_REFUSED
    assert recorder.scripts == []


@pytest.mark.parametrize(
    "ssh_command",
    [
        "",
        "block 192.168.56.10 300; nft flush ruleset",
        "block 192.168.56.10 300 && reboot",
        "block 192.168.56.10 `reboot`",
        "block '192.168.56.10 300",
        "status\nflush",
        "block 192.168.56.10 " + "1" * 200,
        "block 192.168.56.20 300",
    ],
)
def test_refuses_hostile_ssh_command_lines(ssh_command):
    code, recorder = run(ssh_command=ssh_command, root=False)

    assert code == agent.EXIT_REFUSED
    assert recorder.scripts == [] and recorder.reexecs == []


def test_the_root_instance_validates_again():
    # The login user can run `sudo ptyxiaki-fw-agent ...` directly, bypassing
    # the forced command, so the root path must refuse on its own.
    code, recorder = run(["block", "192.168.56.30", "300"], root=True)

    assert code == agent.EXIT_REFUSED
    assert recorder.scripts == []


# --- what it accepts -------------------------------------------------------


def test_forced_command_revalidates_then_reexecs_through_sudo_with_canonical_words():
    code, recorder = run(ssh_command="block '192.168.56.10' 300", root=False)

    assert recorder.reexecs == [["block", ATTACKER, "300"]]
    assert recorder.scripts == []


def test_reexec_uses_the_fixed_install_path(monkeypatch):
    calls = []
    monkeypatch.setattr(agent.os, "execv", lambda path, argv: calls.append((path, argv)))

    agent.reexec_as_root(["status"])

    assert calls == [("/usr/bin/sudo", ["sudo", "-n", agent.INSTALL_PATH, "status"])]


def test_arguments_take_precedence_over_the_ssh_command():
    code, recorder = run(["status"], ssh_command="flush")

    assert code == agent.EXIT_OK
    assert recorder.scripts == [agent.list_script()]


def test_block_script_is_one_idempotent_transaction_with_the_timeout():
    code, recorder = run(["block", ATTACKER, "300"])

    assert code == agent.EXIT_OK
    assert recorder.scripts == [
        "add element inet ptyxiaki blocklist { 192.168.56.10 }\n"
        "delete element inet ptyxiaki blocklist { 192.168.56.10 }\n"
        "add element inet ptyxiaki blocklist { 192.168.56.10 timeout 300s }\n"
    ]


def test_unblock_is_safe_when_the_address_is_not_blocked():
    run_code, recorder = run(["unblock", ATTACKER])

    assert recorder.scripts == [
        "add element inet ptyxiaki blocklist { 192.168.56.10 }\n"
        "delete element inet ptyxiaki blocklist { 192.168.56.10 }\n"
    ]


def test_setup_accepts_the_allow_set_before_the_blocklist_drops():
    script = agent.setup_script()

    assert script.index("ip saddr @allow accept") < script.index("ip saddr @blocklist counter drop")
    assert "elements = { 192.168.56.1, 192.168.56.20, 192.168.56.30 }" in script
    assert "type filter hook input priority filter - 10; policy accept;" in script
    assert "flags timeout" in script and "counter" in script


def test_every_script_touches_only_the_ptyxiaki_table():
    scripts = [
        agent.setup_script(),
        agent.block_script(IPv4Address(ATTACKER), 300),
        agent.unblock_script(IPv4Address(ATTACKER)),
        agent.teardown_script(),
        agent.list_script(),
    ]
    for script in scripts:
        for line in script.splitlines():
            first = line.strip().split(" ")[0]
            if first in ("add", "delete", "list", "table"):
                assert "inet ptyxiaki" in line, line
        assert "ruleset" not in script


def test_teardown_deletes_only_the_ptyxiaki_table():
    assert agent.teardown_script() == "add table inet ptyxiaki\ndelete table inet ptyxiaki\n"


def test_an_nft_failure_exits_1():
    def failing(script):
        raise RuntimeError("nft exited 1: Error: No such file or directory")

    assert agent.main(["flush"], {}, is_root=lambda: True, nft=failing, reexec=None) == agent.EXIT_FAILED


def test_the_agent_and_the_defender_agree_on_the_never_block_set():
    assert {str(ip) for ip in agent.NEVER_BLOCK} == set(DEFAULT_NEVER_BLOCK)


def test_the_drop_rule_keeps_a_counter_a_refresh_cannot_reset():
    assert "ip saddr @blocklist counter drop" in agent.setup_script()
