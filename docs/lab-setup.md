# Lab setup - isolated VirtualBox testbed

Goal: three VMs on a private network where we can safely run attacks.

Status: **built and verified** (Phase 0 complete).

## Prerequisites

- VirtualBox (latest)
- Host with >= 8 GB RAM
- ISOs: Kali Linux (Attacker), Ubuntu Server (Victim + Defender)

## VMs

| VM       | OS                | RAM    | Role                                        | Static IP      | User   |
|----------|-------------------|--------|---------------------------------------------|----------------|--------|
| Attacker | Kali Linux (Xfce) | 2 GB   | nmap, hping3, slowloris, hydra, tcpreplay   | 192.168.56.10  | kostas |
| Victim   | Ubuntu Server 24.04 | 2 GB | web (Apache/nginx) + SSH                    | 192.168.56.20  | kostas |
| Defender | Ubuntu Server 26.04 | 2-4 GB | Python + Scapy + LLM + iptables + Streamlit | 192.168.56.30  | kostas |
| Client   | Ubuntu Server (minimal) | 0.75-2 GB | benign background traffic (Phase 2D) | 192.168.56.40  | kostas |

Host (Windows) sits on the same host-only segment as `192.168.56.1`.

## Network

Each VM has **two** adapters:

| Adapter | Type                   | Purpose                                              |
|---------|------------------------|------------------------------------------------------|
| 1       | NAT                    | internet for `apt` / `pip` / `git` only              |
| 2       | Host-only Adapter      | the isolated lab segment `192.168.56.0/24`           |

Setup steps:

1. VirtualBox -> Tools -> Network -> Host-only Networks -> `VirtualBox Host-Only Ethernet Adapter`.
2. Range `192.168.56.0/24` (VirtualBox's Windows default), **DHCP server disabled** - we use static IPs.
3. Each VM: Settings -> Network -> Adapter 2 -> *Host-only Adapter*.
4. On the **Defender** adapter 2, set Promiscuous Mode -> **Allow All** (so Scapy can
   sniff the whole segment, not just its own traffic).
5. Assign static IPs inside each VM:
   - Ubuntu (Victim / Defender): netplan, `/etc/netplan/*.yaml`, `dhcp4: no` + `addresses`.
   - Kali (Attacker): NetworkManager via `sudo nmtui` -> Edit connection -> IPv4 Manual.

Interface names: `enp0s3` (NAT) / `enp0s8` (host-only) on Ubuntu, `eth0` / `eth1` on Kali.

On the **Defender**, the NAT interface is marked optional, so boot does not wait for it.
Without this, boot hangs for about 2 minutes in `systemd-networkd-wait-online` while
the NAT cable is unplugged, which is the normal state during experiments (see below).
The file is `/etc/netplan/99-nat-optional.yaml`, owned by root, `chmod 600`, because
netplan warns about world-readable config:

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      optional: true
```

Apply it with `sudo netplan apply`, or reboot.

## Remote access (quality of life)

`openssh-server` is installed on Victim and Defender, so from a Windows terminal:

```
ssh kostas@192.168.56.30   # Defender
ssh kostas@192.168.56.20   # Victim
```

This gives working copy/paste, which the raw VirtualBox console window does not.

## Mitigation channel: Defender -> Victim firewall agent (Phase 2B)

The Defender blocks attackers on the Victim's firewall through one program,
`ptyxiaki-fw-agent`. The Defender's key may run that program and nothing else.
Design and limits: `docs/specs/phase-2b-mitigation.md`, section 3.4. Do this
once. The NAT cable must be plugged in only if `nftables` is missing.

**1. Victim: nft, and the agent installed root-owned.** Copy
`src/ptyxiaki/mitigate/agent.py` from the repo to the Victim first, for example
with `scp` from Windows.

```
sudo apt install nftables          # only if `nft --version` fails
sudo install -o root -g root -m 0755 agent.py /usr/local/bin/ptyxiaki-fw-agent
head -1 /usr/local/bin/ptyxiaki-fw-agent   # must be: #!/usr/bin/python3 -I
```

The file must stay owned by root and not writable by `kostas`. If `kostas`
could edit it, sudo would run their edits as root.

**2. Victim: sudoers allows only the agent.**

```
echo 'kostas ALL=(root) NOPASSWD: /usr/local/bin/ptyxiaki-fw-agent' | sudo tee /etc/sudoers.d/ptyxiaki-fw-agent
sudo chmod 440 /etc/sudoers.d/ptyxiaki-fw-agent
sudo visudo -c                     # must print "parsed OK"
```

**3. Defender: a dedicated key, used only for the agent.**

```
ssh-keygen -t ed25519 -N '' -C ptyxiaki-fw@defender -f ~/.ssh/ptyxiaki_fw
cat ~/.ssh/ptyxiaki_fw.pub
```

**4. Victim: bind that key to the agent and to the Defender's address.**
Append one line to `~/.ssh/authorized_keys`, with the public key from step 3:

```
restrict,from="192.168.56.30",command="/usr/local/bin/ptyxiaki-fw-agent" ssh-ed25519 AAAA... ptyxiaki-fw@defender
```

- `restrict` turns off the pty and every kind of forwarding.
- `from=` makes the key useless from any other address.
- `command=` forces the agent, whatever the client asks to run.

**5. Defender: record the Victim's host key, then check the channel.**

```
ssh-keyscan -t ed25519 192.168.56.20 >> ~/.ssh/known_hosts
ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status            # exit 1: table not created yet
ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 bash; echo $?     # refused: 2
cd ~/ptyxiaki && .venv/bin/python -m ptyxiaki.mitigate setup \
    --target ssh://kostas@192.168.56.20 --ssh-key ~/.ssh/ptyxiaki_fw
```

Compare the host key with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`,
run on the Victim itself. On the Victim, `journalctl -t ptyxiaki-fw-agent`
shows every command the agent ran or refused.

## Phase 2C.1: Victim setup (Apache, test user, agent sshd on 2222)

What this adds and why: `docs/specs/phase-2c1-http-ssh.md`, R5 and R6. Do it once, in this
order. Step 1 is the only one that needs the NAT cable; unplug it as soon as step 1 is done.

**1. Victim: install Apache (NAT cable plugged in), then unplug the cable.**

```
sudo apt update && sudo apt install apache2
systemctl is-active apache2                     # active
ssh -V                                          # note the OpenSSH version (step 5)
```

Then unplug Adapter 1 (see the safety section below) and check that `ping -c 1 8.8.8.8` fails.

**2. Victim: the test site.** From Windows, in the repo:

```
scp -r scripts/victim/site kostas@192.168.56.20:/tmp/ptyxiaki-site
```

On the Victim:

```
sudo rm -rf /var/www/html/lab
sudo cp -r /tmp/ptyxiaki-site /var/www/html/lab
sudo chown -R root:root /var/www/html/lab
sudo chmod -R u=rwX,go=rX /var/www/html/lab
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.56.20/lab/          # 200
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.56.20/lab/img/tile8.svg   # 200
```

The `chmod` is needed: files copied from Windows arrive with modes 700/600, and Apache (user
`www-data`) then answers 403. It makes directories 755 and files 644.

The page has 10 assets (1 CSS, 1 JS, 8 images), so one page load is a small burst of
requests, like a browser's. Leave Apache on its defaults: KeepAlive on, `mod_reqtimeout` as
shipped, no `mod_evasive` (the thesis measures the network detector, not the web server). The
access log `/var/log/apache2/access.log` is the ground truth for the `http_requests` check
(spec R8).

**3. Victim: the test user `ptyxtest`.** Only the SSH brute force uses it.

```
sudo useradd --create-home --shell /usr/sbin/nologin ptyxtest
sudo passwd ptyxtest          # the lab-only password: entry 200 of the wordlist (spec R6)
id ptyxtest                   # no sudo, no other groups
```

The shell is `nologin`: authentication happens before the shell, so a guessed password is
still visible to the tool as a success, but it gives no shell. The password is used for
nothing else.

**4. Victim: password logins on port 22 only for `ptyxtest`.** Append this block to the
**end** of `/etc/ssh/sshd_config` itself, not to a file in `sshd_config.d/`: those files are
included at the top, and a `Match` block there would swallow every line after it.

The file-writing commands in steps 4 and 6 are one line each, with no heredoc: when a heredoc
is pasted through the Windows cmd console, the closing `CONF` arrives with spaces in front of
it, the shell never sees the end marker, and the command hangs or writes a broken file.

```
sudo sh -c 'printf "%s\n" "" "# ptyxiaki Phase 2C.1: the brute-force test user. Remove at the end of Phase 4." "Match User ptyxtest" "    PasswordAuthentication yes" "    KbdInteractiveAuthentication no" >> /etc/ssh/sshd_config'
tail -n 5 /etc/ssh/sshd_config                  # the comment, Match and its two lines
sudo sshd -t && sudo systemctl restart ssh
sudo sshd -T -C user=ptyxtest,host=x,addr=192.168.56.10 | grep -i '^passwordauthentication'   # yes
sudo sshd -T -C user=kostas,host=x,addr=192.168.56.10   | grep -i '^passwordauthentication'   # unchanged
```

If `sshd_config` has an `AllowUsers` line, add `ptyxtest` to it.

**5. Victim: sshd's own throttling.** If `ssh -V` (step 1) shows OpenSSH 9.8 or later, add
`PerSourcePenalties no` near the top of `/etc/ssh/sshd_config` (before any `Match`), run
`sudo sshd -t && sudo systemctl restart ssh`, and write it down for the report. Otherwise sshd
itself slows the attacker down and the measurement is no longer about the detector. Ubuntu
24.04 ships 9.6, where there is nothing to do.

**6. Victim: a separate sshd on port 2222, for the agent only.** Its own daemon has its own
`MaxStartups`, so a brute force that fills port 22's unauthenticated slots cannot reach it.
The `authorized_keys` line from the Phase 2B setup (step 4 above) is used as it is.

```
sudo sh -c 'printf "%s\n" "# ptyxiaki Phase 2C.1 (spec R5): the Defender block channel. Nothing else logs in here." "Port 2222" "ListenAddress 192.168.56.20" "PidFile /run/ptyxiaki-agent-sshd.pid" "HostKey /etc/ssh/ssh_host_ed25519_key" "AllowUsers kostas@192.168.56.30" "PermitRootLogin no" "PasswordAuthentication no" "KbdInteractiveAuthentication no" "AuthenticationMethods publickey" "UsePAM yes" > /etc/ssh/sshd_config_ptyxiaki'
sudo sh -c 'printf "%s\n" "[Unit]" "Description=ptyxiaki agent sshd on 192.168.56.20:2222 (Phase 2C.1)" "After=network-online.target" "Wants=network-online.target" "" "[Service]" "ExecStartPre=/usr/bin/mkdir -p /run/sshd" "ExecStartPre=/usr/sbin/sshd -t -f /etc/ssh/sshd_config_ptyxiaki" "ExecStart=/usr/sbin/sshd -D -f /etc/ssh/sshd_config_ptyxiaki" "Restart=on-failure" "" "[Install]" "WantedBy=multi-user.target" > /etc/systemd/system/ptyxiaki-agent-sshd.service'
cat /etc/ssh/sshd_config_ptyxiaki /etc/systemd/system/ptyxiaki-agent-sshd.service   # 11 lines, then 13 lines
sudo systemctl daemon-reload
sudo systemctl enable --now ptyxiaki-agent-sshd
sudo ss -ltnp | grep 2222                       # sshd listening on 192.168.56.20:2222
```

Why a separate unit: Ubuntu 24.04 starts the main sshd through `ssh.socket`, so a `Port 2222`
line in `sshd_config` would not give a second daemon, and would share `MaxStartups` anyway.
The host key is the same file as port 22's, so the fingerprint is the same.

**7. Defender: record the host key for port 2222, then check the channel.** known_hosts keys
entries by host *and* port, so the port 22 entry does not cover 2222.

```
ssh-keyscan -t ed25519 -p 2222 192.168.56.20 >> ~/.ssh/known_hosts
ssh-keygen -lF '[192.168.56.20]:2222'           # same fingerprint as for port 22
ssh -p 2222 -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status; echo $?        # the agent answers (1 = no table yet, fine)
ssh -p 2222 -o PubkeyAuthentication=no kostas@192.168.56.20; echo $?          # refused: 255
```

From the Attacker, `ssh -p 2222 kostas@192.168.56.20` must be refused too (`AllowUsers`
allows only the Defender's address).

**8. Snapshot.** Take a Victim snapshot `phase-2c1` once steps 1-7 pass.

### Removing the test user at the end of Phase 4

`ptyxtest` stays for Phases 2C, 2D, 3 and 4 (the LLM and hybrid evaluations reuse the brute
force). After Phase 4, on the Victim:

```
sudo userdel -r ptyxtest
sudo sed -i '/^# ptyxiaki Phase 2C.1: the brute-force test user/,$d' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl restart ssh
sudo sshd -T -C user=ptyxtest,host=x,addr=192.168.56.10 | grep -i '^passwordauthentication'   # back to the default
```

The `sed` deletes from the comment line to the end of the file, which is the block of step 4.
Check with `tail /etc/ssh/sshd_config` that nothing else was after it.

## Phase 2C.1: experiment order

One session, in this order. Each step starts only when the previous one passed. The details
of each run (rates, durations, what it fixes) are in the spec, R7 and section 4. Before any
traffic: `docs/safety-checklist.md`, and NAT unplugged on every VM.

1. **Update the Defender** to branch `phase-2c1-http-ssh` (pushed from Windows over SSH), and
   check it: `git log --oneline -1`, then `.venv/bin/python -m ptyxiaki.detect.rules --help`.
   `pytest` does not run there; the suite already passed on Windows.
2. **Victim setup** above, steps 1-8.
3. **Replay the Phase 2A.2 PCAPs** through the new extractor, before any new traffic (spec A5).
   On the Defender (adjust the names to what `ls ~/captures` shows):

   ```
   cd ~/ptyxiaki
   for name in baseline port_scan syn_flood udp_flood icmp_flood spread15; do
       .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/$name.pcap --cooldown 0 \
           > ~/captures/replay2c1_$name.jsonl 2> ~/captures/replay2c1_$name.log
   done
   grep -c . ~/captures/replay2c1_*.jsonl
   grep -l 'HTTP_FLOOD\|SSH_BRUTEFORCE' ~/captures/replay2c1_*.jsonl   # must print nothing
   ```

   Expected: the per-attack counts of the 2A.2 report's "Replay on the Defender" (SYN flood 6,
   UDP flood 5, ICMP flood 5, port scan 2, baseline 0, spread15 3 `SYN_FLOOD`), no alert for
   192.168.56.20, and **no `HTTP_FLOOD` or `SSH_BRUTEFORCE` anywhere**, above all on the SYN flood
   to port 80. If a count differs, first check the flags of the 2A.2 run.
4. **Write the traffic scripts** of spec R6 (the HTTP flood, the brute force, the two benign
   ones) at the start of the session, together, and check each one against `common.sh`'s
   `lab_guard`.
5. **Calibration captures** (spec R7), each with `scripts/attacks/capture.sh NAME` on the
   Defender while the run goes on the Attacker. Benign first, so a broken attack run cannot
   leave a block behind that hides benign traffic:
   1. benign web, light; 2. benign web, busy; 3. benign SSH;
   4. HTTP flood at the three rates, keep-alive on and off;
   5. SSH brute force at the slow and the normal pace;
   6. SYN flood on port 80, then on port 22.

   No detector runs during calibration, so nothing gets blocked; if a table is left over from
   an earlier session, `flush` it before the first run. Copy each JSONL to
   `data/calibration/2c1/`.
6. **Set the thresholds** offline on Windows from those JSONL (report
   `experiments/calibration-2c1-<date>.md`), commit, and update the Defender again.
7. **Live acceptance** (spec section 4). tcpdump in one Defender terminal, as in
   `docs/running-live.md`, and the detector in another, now on port 2222:

   ```
   sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 \
       --bpf "host 192.168.56.10 and host 192.168.56.20" \
       --mitigate ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw \
       --mitigation-log ~/captures/mitigation_2c1.jsonl \
       2> ~/captures/run_log_2c1.txt > ~/captures/alerts_2c1.jsonl
   ```

   In a third Defender terminal, the channel probe for the whole run:

   ```
   while sleep 1; do
       s=$(date +%s.%N)
       ssh -p 2222 -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status >/dev/null 2>&1; rc=$?
       echo "$s rc=$rc rtt=$(awk -v a="$s" -v b="$(date +%s.%N)" 'BEGIN{printf "%.3f", b-a}')"
   done | tee ~/captures/channel_probe_2c1.txt
   ```

   The runs below each get a fresh detector: stop it (Ctrl+C, the summary goes to the log),
   `flush` (it deletes the whole table), start it again. `flush` is
   `.venv/bin/python -m ptyxiaki.mitigate flush --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw`.
   Use a new log and PCAP name per run.
   1. benign web (busy), then benign SSH: 0 alerts, 0 blocks;
   2. HTTP flood at the calibrated rate: one block, `ipmac: "verified"`; afterwards no new
      requests from .10 in the Apache access log;
   3. SSH brute force at the normal pace: one block **before** the tool reaches entry 200 of
      the wordlist, which it must report as not found;
   4. SSH brute force again, and this time kill the ControlMaster once, mid-run:
      `pgrep -af ptyxiaki-ssh-` shows it, then `sudo kill <pid>`. The summary must show
      `ssh_master_restarts: 1` and the block must still land.

   After each run: `measure.py` as in `docs/running-live.md` on that run's PCAP and log.
   Compare `mitigation_s` with the Phase 2B runs (2B report): that is where the extra
   `ssh -O check` per block would show (spec section 7). In the channel probe, every line
   must be `rc=0` while a detector runs (between runs, after `flush`, it is `rc=1`: no table);
   note the largest `rtt`.
8. **Record** everything in `experiments/mitigation-acceptance-2c1-<date>.md` (same format as the
   2B report), with lab screenshots in `docs/figures/lab/<date>_2c1/`. The numbers go to
   Claude before the merge to `main`.
9. **Clean up:** `flush` the blocklist, stop the detector and the probe. `ptyxtest` and the
   port 2222 sshd stay (see above).

## Phase 2D: the benign client (.40) and the traffic orchestrator

Phase 2D adds a fourth node that generates **benign background traffic**, so the
evaluation captures hold normal traffic beside the attacks (true negatives and a
false-positive rate). The spec is `docs/specs/phase-2d-mixed-traffic.md`.

### R1 - the client VM (`192.168.56.40`)

Same isolation as the others: host-only adapter 2 on the lab segment, NAT (adapter 1)
only to install the handful of packages, then NAT **off** for every capture.

1. New VM, minimal Ubuntu Server (or Alpine if RAM is tight; L0/L1 are decided at this
   step from the host's free RAM). Adapter 2 = Host-only; static `192.168.56.40` via
   netplan (`dhcp4: no`, `addresses: [192.168.56.40/24]`), no gateway on adapter 2.
2. With NAT on, install only: `curl`, `openssh-client`, `sshpass`, `python3`, `iputils-ping`.
   No Apache, no attack tools. Then NAT **off**.
3. Put the repo at **`~/ptyxiaki`** (`/home/kostas/ptyxiaki`), the same path as on the
   Attacker: the forced command in A1 below runs
   `/home/kostas/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent`, and the wrapper finds the
   benign scripts relative to it. Either `git clone <repo> ~/ptyxiaki` with NAT on once, or
   from the Defender `ssh kostas@192.168.56.40 mkdir -p ptyxiaki` and then
   `scp -r ~/ptyxiaki/scripts kostas@192.168.56.40:ptyxiaki/`. A clone to any other folder
   (e.g. `~/ptyxiaki-main`, or `scp -r scripts` into `~/scripts`) leaves the forced command
   pointing at nothing.
4. Record the client's host-only MAC (`ip link show enp0s8`) into the bindings file
   (`data/lab/mac-bindings.json`, built from `data/lab/mac-bindings.example.json`). The
   bindings are a live-run concern only (spec A2): evaluation runs without `--mitigate`.
5. Snapshot `phase-2d-base`.

Acceptance A1: the client reaches the Victim's web (`curl http://192.168.56.20/lab/`) and
SSH, and has no internet route during a capture (`ping -c1 -W1 8.8.8.8` fails).

### A1 - the traffic orchestrator's restricted channel (Defender -> .10 / .40)

The orchestrator (`scripts/eval/run_scenario.py`) runs on the **Defender** and starts the
benign generator on `.40` and the attacks on `.10` over SSH. It is locked down exactly like
the Victim's firewall agent: a dedicated key per destination, a forced command to a
wrapper that only runs an allow-listed repo script with validated arguments, and a sudoers
rule that grants nothing else.

On **each** of the Attacker (`.10`) and the Client (`.40`):

1. On the Defender, make one key **per destination** (do not reuse the firewall key):

       ssh-keygen -t ed25519 -f ~/.ssh/ptyxiaki-traffic-attacker -N "" -C "ptyxiaki-traffic@defender"
       ssh-keygen -t ed25519 -f ~/.ssh/ptyxiaki-traffic-client   -N "" -C "ptyxiaki-traffic@defender"

2. On the destination, bind the matching public key to the wrapper as a forced command, so
   that key can run nothing else and only from the Defender. In `~/.ssh/authorized_keys`:

       restrict,from="192.168.56.30",command="/home/kostas/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent" ssh-ed25519 AAAA... ptyxiaki-traffic@defender

   `restrict` disables port/agent/X11 forwarding, a TTY and all else; `from=` ties the key
   to the Defender's address; `command=` forces the wrapper regardless of what is requested
   (the request is read from `SSH_ORIGINAL_COMMAND`).

3. Make the wrapper executable: `chmod 0755 ~/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent`.

4. **Only on the Attacker** (the four flood/scan scripts open raw sockets and need root),
   one sudoers rule per script, full path, `NOPASSWD`, and nothing else
   (`sudo visudo -f /etc/sudoers.d/ptyxiaki-traffic`):

       kostas ALL=(root) NOPASSWD: /home/kostas/ptyxiaki/scripts/attacks/port_scan.sh, /home/kostas/ptyxiaki/scripts/attacks/syn_flood.sh, /home/kostas/ptyxiaki/scripts/attacks/udp_flood.sh, /home/kostas/ptyxiaki/scripts/attacks/icmp_flood.sh

   The Client needs no sudoers rule: `background.sh`, `benign_web.sh` and `benign_ssh.sh`
   run unprivileged.

What the wrapper enforces (`scripts/eval/ptyxiaki-traffic-agent`): the first token must be a
script on its allow-list; every `--flag value` is checked (numbers in range, `--keepalive`
in {on,off}, `--ports` as `N`/`N-M` in 1..65535, `--path` an absolute restricted path with
no `..`, `--target` only the Victim `192.168.56.20`); `--wordlist` is refused outright (the default is
used); anything else exits non-zero. It performs no shell expansion of the request. So the
trust this phase adds is bounded: the Defender can start lab traffic on `.10`/`.40`, aimed only at
the Victim, with in-range parameters, and nothing more. This one line of added trust is noted in the
evaluation report.

## Phase 5D: eval-04, several benign addresses (spec N1, N2, N8)

The spec is `docs/specs/phase-5d-realistic-benign.md`. The client VM sends the benign traffic of
eval-04 from the pool `192.168.56.41`-`.51` (`scripts/benign/realistic.sh`); its own `.40` carries
only the orchestrator's SSH session. The Victim gains DNS, NTP, more static pages and a backup user.
Nothing that exists is changed: `background.sh`, `ptyxtest`, the 2222 sshd and the first site pages stay.

### Client (`.40`)

1. **Second vCPU (N2).** With the VM off: Settings -> System -> Processor -> 2 CPUs (or
   `VBoxManage modifyvm "<client VM>" --cpus 2`). No extra RAM. Check inside: `nproc` -> 2.
2. **The pool is free (N1).** On Windows: `VBoxManage list dhcpservers`. For the host-only network
   of the lab, either `Enabled: No`, or a range (`lowerIPAddress`-`upperIPAddress`) that does not
   hold .41-.51. Then from the Defender, before step 3: `for n in $(seq 41 51); do ping -c1 -W1
   192.168.56.$n >/dev/null && echo "IN USE .$n"; done` prints nothing.
3. **The addresses.** In the client's netplan file, the host-only interface keeps `.40` **first**
   (the source of the client's own connections) and adds the pool:

       addresses: [192.168.56.40/24, 192.168.56.41/24, 192.168.56.42/24, 192.168.56.43/24,
                   192.168.56.44/24, 192.168.56.45/24, 192.168.56.46/24, 192.168.56.47/24,
                   192.168.56.48/24, 192.168.56.49/24, 192.168.56.50/24, 192.168.56.51/24]

   `sudo netplan apply`, then `ip -4 -o addr show enp0s8` lists 12 addresses and
   `curl --interface 192.168.56.49 -s -o /dev/null -w '%{http_code}\n' http://192.168.56.20/lab/`
   prints 200 (after the Victim's site update below). The pool shares the client's MAC: the
   bindings file (2B.1) is not touched; eval-04 runs without `--mitigate`.
4. **The scripts.** Copy the branch's `scripts/` to `~/ptyxiaki/scripts` as in R1 step 3, then
   `chmod 0755 ~/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent ~/ptyxiaki/scripts/benign/realistic.sh`.
   Check: `~/ptyxiaki/scripts/benign/realistic.sh --print-plan` prints the plan and sends nothing.
   Needs `curl`, `openssh-client` (scp), `python3`, `iproute2` (all present since R1).
5. **The backup key (N8).** `ssh-keygen -t ed25519 -f ~/.ssh/ptyxiaki-backup -N "" -C "ptyxbackup@client"`.
   Its public key goes to the Victim (below). Then `ssh-keyscan -H 192.168.56.20 >> ~/.ssh/known_hosts`
   once, because the backup runs `scp` with `BatchMode=yes`.

### Victim (`.20`)

1. **Packages, NAT on for this step only.** Plug Adapter 1, then
   `sudo apt update && sudo apt install dnsmasq chrony bind9-dnsutils` (the last one for `dig`), then unplug it and check that
   `ping -c1 -W1 8.8.8.8` fails. (chrony replaces `systemd-timesyncd`; a failed first start of
   dnsmasq at install time is expected, because nothing binds it yet.)
2. **DNS and NTP, host-only interface only.** Check the interface name (`ip -o link`). The files assume
   `enp0s8`; if it differs, edit the copy, not the repo. From Windows, in the repo:

       scp scripts/victim/dnsmasq-lab.conf scripts/victim/chrony-lab.conf kostas@192.168.56.20:/tmp/

   On the Victim:

       sudo install -m 644 /tmp/dnsmasq-lab.conf /etc/dnsmasq.d/ptyxiaki-lab.conf
       sudo install -m 644 /tmp/chrony-lab.conf /etc/chrony/conf.d/ptyxiaki-lab.conf
       sudo systemctl restart dnsmasq chrony
       sudo ss -ulpn | grep -E ':(53|123) '      # 53 on 192.168.56.20 only (not 0.0.0.0); 123 on 192.168.56.20
       dig +short @192.168.56.20 n042.lab.internal   # 10.99.0.42 (or: nslookup n042.lab.internal 192.168.56.20)
       dig +short @192.168.56.20 example.com         # nothing: no upstream, no recursion
       chronyc tracking | grep Stratum               # 8 once it is serving from the local clock

   If `ufw` is active (`sudo ufw status`), allow 53/udp and 123/udp from 192.168.56.0/24.
3. **The site.** Redeploy it exactly as in Phase 2C.1 step 2 (the `pages/`, `health.txt` and `data.json`
   come with it), then `curl -s http://192.168.56.20/lab/health.txt` -> `ok` and
   `curl -s -o /dev/null -w '%{http_code}\n' http://192.168.56.20/lab/pages/p200.html` -> 200.
4. **The backup user `ptyxbackup` (key only, from .50 only).** Ubuntu already has a system user
   `backup`, so the lab user has its own name:

       sudo useradd --create-home --shell /bin/bash ptyxbackup
       sudo passwd -l ptyxbackup                       # no password login, ever
       sudo install -d -m 700 -o ptyxbackup -g ptyxbackup ~ptyxbackup/.ssh
       sudo -u ptyxbackup nano ~ptyxbackup/.ssh/authorized_keys
           # one line: restrict,from="192.168.56.50" ssh-ed25519 AAAA... ptyxbackup@client
           # (the key part is the client's  cat ~/.ssh/ptyxiaki-backup.pub)
       sudo chmod 600 ~ptyxbackup/.ssh/authorized_keys
       for i in $(seq -w 1 12); do
           sudo -u ptyxbackup head -c $(( (10#$i % 5 + 1) * 1048576 )) /dev/urandom \
               | sudo -u ptyxbackup tee ~ptyxbackup/backup-$i.bin >/dev/null
       done
       ls -l ~ptyxbackup/backup-*.bin                  # 12 files, 1-5 MB

   If `sshd_config` has an `AllowUsers` line, add `ptyxbackup`. Check from the client:
   `scp -o BindAddress=192.168.56.50 -i ~/.ssh/ptyxiaki-backup ptyxbackup@192.168.56.20:backup-01.bin /tmp/ && rm /tmp/backup-01.bin`
   works, and the same from `-o BindAddress=192.168.56.49` is refused (the `from=`).
5. Snapshot both VMs (`phase-5d-base`).

### After eval-04

`ptyxbackup`, dnsmasq and chrony stay until the thesis is done; to undo: `sudo userdel -r ptyxbackup`,
`sudo apt purge dnsmasq chrony` (NAT on), remove the pool from the client's netplan.

## SAFETY - NAT must be off during experiments

The NAT adapter exists **only** so the VMs can install packages. It is a route to the
real internet, so before generating any attack traffic:

> VM window -> Devices -> Network -> Network Adapter 1 -> **uncheck "Cable Connected"**

Re-check it only when packages need installing. Verify isolation with the checks below.
See `safety-checklist.md` before every experiment run.

## Snapshots

Once each VM is configured and reachable, take a snapshot named `clean`.
Restore to `clean` between experiment runs for reproducibility.

## Verify

- From Attacker: `ping 192.168.56.20` and `ping 192.168.56.30` must succeed. [verified]
- From Victim: `ping 192.168.56.30` must succeed. [verified]
- With NAT cable unplugged, from any VM: `ping 8.8.8.8` must **fail**
  (confirms no route off the lab segment).
