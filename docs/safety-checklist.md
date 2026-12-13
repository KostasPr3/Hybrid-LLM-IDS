# Safety checklist - run before ANY attack

Attacks are legal and safe **only** because the lab is fully isolated. Confirm every
item before generating attack traffic.

- [ ] All VMs are on the host-only segment `192.168.56.0/24` - Adapter 1 (NAT) has its
      "Cable Connected" unchecked on every VM before generating traffic.
- [ ] `ping 8.8.8.8` from the Attacker VM **fails** (no internet route).
- [ ] The target IP is a lab VM (192.168.56.0/24) - never a real or external host.
- [ ] You are running on your own VMs, for this thesis, with permission.
- [ ] VM snapshots (`clean`) exist so you can restore after the run.

## Rules

- Never point nmap / hping3 / slowloris / hydra / tcpreplay at anything outside 192.168.56.0/24.
- Never bridge the attack network to your home/campus LAN or the internet.
- Floods stay inside the virtual switch; they must not saturate the host NIC.

Unauthorized scanning or flooding of networks you do not own is illegal. Keep it in the lab.
