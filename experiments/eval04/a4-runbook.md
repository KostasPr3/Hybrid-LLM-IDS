# Φάση 5Δ: runbook του A4 (η λήψη του eval-04 και ο τεχνικός έλεγχος του N9)

Προϋπόθεση: η ετικέτα `prereg-eval-04` υπάρχει (spec `docs/specs/phase-5d-realistic-benign.md`, τροποποιήσεις
2026-11-27 (c) και (d)). Κάθε εντολή είναι μία γραμμή. Τις τρέχεις με τη σειρά. Κάθε βήμα με «Αναμενόμενο»
ελέγχεται πριν το επόμενο. Αν κάτι δεν ταιριάζει, σταμάτα και ρώτα. Κανένας ανιχνευτής δεν τρέχει πριν τελειώσει
το §4. Κάθε απόκλιση γράφεται με ώρα UTC.

`$vbm` στο PowerShell: `$vbm = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"` (ξανά σε κάθε νέο παράθυρο).

## 0) Windows, με όλα τα VMs κλειστά

| # | Πού | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 0.1 | Windows | `cd C:\Users\kostas\Desktop\Claude_project.V1` | |
| 0.2 | Windows | `git log -1 --oneline prereg-eval-04` | ο commit της ετικέτας |
| 0.3 | Windows | `git status --short` | κενό, ή μόνο `?? experiments/eval04/a4-runbook.md` |
| 0.4 | Windows | `$vbm = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"` | |
| 0.5 | Windows | `& $vbm modifyvm Attacker --memory 1536` | καμία έξοδος (τροποποίηση (d), σημείο 2) |
| 0.6 | Windows | `foreach ($v in "Defender","Victim","Attacker","client") { & $vbm showvminfo $v --machinereadable \| Select-String '^(memory\|cpus\|cableconnected1)=' \| ForEach-Object { "$v $_" } }` | memory Defender 2048, Victim 2048, Attacker 1536, client 768· cpus 1, 1, 1, 2· `cableconnected1="off"` και στα 4 (η κάρτα NAT αποσυνδεδεμένη) |
| 0.7 | Windows | `& $vbm list runningvms` | κενό |

## 1) Άνοιγμα VMs και έλεγχοι

| # | Πού | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 1.1 | Windows | `& $vbm startvm Victim` | |
| 1.2 | Windows | `& $vbm startvm Defender` | |
| 1.3 | Windows | `& $vbm startvm client` | |
| 1.4 | Windows | `& $vbm startvm Attacker` | |
| 1.5 | Windows | `git push defender phase-5d-realistic-benign prereg-eval-04` | push μόνο στο remote `defender` του lab (όχι στο GitHub) |
| 1.6 | Windows | `scp -r scripts kostas@192.168.56.40:ptyxiaki/` | τα scripts του tag στον client |
| 1.7 | Defender | `cd ~/ptyxiaki && git status --short` | κενό |
| 1.8 | Defender | `git checkout phase-5d-realistic-benign && git describe --tags` | `prereg-eval-04` (ή `prereg-eval-04-N-g...` αν έγινε commit μόνο αυτού του runbook) |
| 1.9 | Defender | `sha256sum config/hybrid-zones.json` | `81cb65316363...` |
| 1.10 | Defender | `ip route \| grep default \|\| echo "no default route: OK"` | `no default route: OK` |
| 1.11 | Defender | `ping -c1 -W2 8.8.8.8` | αποτυγχάνει |
| 1.12 | Victim | `ping -c1 -W2 8.8.8.8` | αποτυγχάνει |
| 1.13 | Victim | `systemctl is-active apache2 dnsmasq chrony` | τρεις φορές `active` |
| 1.14 | Victim | `dig +short @192.168.56.20 n042.lab.internal` | `10.99.0.42` |
| 1.15 | Attacker | `ping -c1 -W2 8.8.8.8` | αποτυγχάνει |
| 1.16 | Attacker | `free -m \| head -2` | `total` ≈ 1500 (τα 1536 MB) |
| 1.17 | Attacker | `grep -c -- 'hydra -I' ~/ptyxiaki/scripts/attacks/ssh_bruteforce.sh` | ≥ 1 (K11) |
| 1.18 | client | `ping -c1 -W2 8.8.8.8` | αποτυγχάνει |
| 1.19 | client | `ip -4 -o addr show enp0s8 \| awk '{print $4}' \| tr '\n' ' '` | 12 διευθύνσεις: πρώτη η `.40/24`, μετά `.41`-`.51` |
| 1.20 | client | `nproc && free -m \| head -2` | `2` και `total` ≈ 700 |
| 1.21 | client | `chmod 0755 ~/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent ~/ptyxiaki/scripts/benign/realistic.sh` | |
| 1.22 | client | `grep -c realistic.sh $(grep -o 'command="[^" ]*' ~/.ssh/authorized_keys \| cut -d'"' -f2)` | ≥ 1 (το κλειδί του Defender καλεί wrapper που ξέρει το `realistic.sh`· αν όχι, `sudo install -m 755 ~/ptyxiaki/scripts/eval/ptyxiaki-traffic-agent <διαδρομή>` και ξανά) |
| 1.23 | client | `~/ptyxiaki/scripts/benign/realistic.sh --target 192.168.56.20 --duration 1800 --seed 20261124 --f2-users 8 --dns-burst-min 2 --dns-burst-max 5 --print-plan` | `f2 at 480 len 60 users 8`, `burst 2-5`, `b1 at 660`, `b2 at 840`· δεν στέλνει τίποτα |
| 1.24 | client | `curl --interface 192.168.56.49 -s -o /dev/null -w '%{http_code}\n' http://192.168.56.20/lab/health.txt` | `200` |
| 1.25 | client | `pgrep -af 'realistic\|background.sh\|realistic_helper'` | κενό |
| 1.26 | Windows | `[math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1KB)` | **≥ 800** με τα 4 VMs ανοιχτά (τροποποίηση (d)). Αν λιγότερο: η λήψη δεν ξεκινά, σταμάτα και ρώτα. Γράψε την τιμή |

Κλείσε VS Code, Claude Code και browser για τη διάρκεια της λήψης (~31 λεπτά).

## 2) Λήψη

| # | Πού | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 2.1 | client (κονσόλα του VM) | `nohup vmstat -t 1 1900 > ~/eval-04-vmstat.txt 2>&1 &` | δείγμα ανά 1 s με ώρα, για όλη τη λήψη |
| 2.2 | Victim (κονσόλα) | `sudo tail -n0 -F /var/log/apache2/access.log > ~/eval-04-access.log` | μένει ανοιχτό ως το 3.3 |
| 2.3 | Defender · T1 | `cd ~/ptyxiaki && sudo -v && scripts/attacks/capture.sh eval-04 --bpf "not host 192.168.56.1"` | το tcpdump ακούει στο `enp0s8` |
| 2.4 | Defender · T2 | `cd ~/ptyxiaki && .venv/bin/python -u scripts/eval/run_scenario.py scenarios/eval-04.json eval-04 --attacker-key ~/.ssh/ptyxiaki-traffic-attacker --client-key ~/.ssh/ptyxiaki-traffic-client --manifest ~/captures/eval-04.manifest.jsonl 2>&1 \| tee ~/captures/eval-04.orchestrator.log; echo "orchestrator exit ${PIPESTATUS[0]}" \| tee -a ~/captures/eval-04.orchestrator.log` | ρωτά `capture running? [Enter]`: Enter. Μετά `realistic benign: 1800s toward 192.168.56.20 (seed 20261124, ...)` |
| 2.5 | Windows | στα ~500 s (μέσα στο F2): `[math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1KB)` | γράψε την τιμή (υπό φορτίο) |
| 2.6 | Defender · T2 | περίμενε `orchestrator exit` | `orchestrator exit 0` (~1.830 s μετά το Enter) |
| 2.7 | Defender · T1 | **ένα** Ctrl+C, 5 s μετά το 2.6 | το `capture.sh` εξάγει `~/captures/eval-04.jsonl` και τυπώνει τα drops |

## 3) Τεχνικός έλεγχος (N9 και τροποποίηση (d)), πριν από κάθε ανιχνευτή

| # | Πού | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 3.1 | Defender | `grep -i 'dropped by kernel' ~/captures/eval-04.tcpdump.txt` | `0 packets dropped by kernel` |
| 3.2 | Defender | `tail -1 ~/captures/eval-04.orchestrator.log` | `orchestrator exit 0` |
| 3.3 | Victim | Ctrl+C στο `tail` του 2.2 | |
| 3.4 | Defender | `grep -E 'Traceback\|ERROR\|refusing\|WARNING\|warning:' ~/captures/eval-04.orchestrator.log` | κενό |
| 3.5 | Defender | `grep -cE ' (f1\|f2\|b1\|b2) (start\|end)' ~/captures/eval-04.orchestrator.log` | `8` |
| 3.6 | Defender | `grep -E ' done \(deadline' ~/captures/eval-04.orchestrator.log` | μία γραμμή, λίγα δέκατα του s μετά το deadline |
| 3.7 | Defender | `grep -c '^udp 192.168.56' ~/captures/eval-04.orchestrator.log` | `11` |
| 3.8 | Defender | `grep -E '^(api\|tcpcheck) ' ~/captures/eval-04.orchestrator.log` | `api 192.168.56.45: ... 0 failed` και `tcpcheck 192.168.56.51: ... 0 failed` |
| 3.9 | Defender | `grep -c 'curl failed' ~/captures/eval-04.orchestrator.log` | γράψε τον αριθμό (βλ. 3.18) |
| 3.10 | Defender | `grep -c '"part"' ~/captures/eval-04.manifest.jsonl; grep -c '"attack_type"' ~/captures/eval-04.manifest.jsonl; grep -cE 'partial\|interrupted' ~/captures/eval-04.manifest.jsonl` | `11`, `8`, `0` |
| 3.11 | Defender | `.venv/bin/python scripts/eval/eval04_check.py windows ~/captures/eval-04.jsonl ~/captures/eval-04.manifest.jsonl \| tee ~/captures/eval-04.check-windows.txt` | `verdict: PASS` (κανένα κενό, το pool σε κάθε παράθυρο) |
| 3.12 | Defender | `sha256sum ~/captures/eval-04.pcap \| tee ~/captures/eval-04.pcap.sha256` | γράψε το hash |
| 3.13 | Victim | `awk '$1 ~ /^192\.168\.56\.(4[1-9]\|5[01])$/ {print $9}' ~/eval-04-access.log \| sort \| uniq -c \| tee ~/eval-04-access-codes.txt` | κυρίως `200`· γράψε κάθε άλλον κωδικό |
| 3.14 | client | `awk '$7 ~ /^[0-9]+$/ && ($7 + $8) > 0' ~/eval-04-vmstat.txt \| wc -l` | `0` (χωρίς swap) |
| 3.15 | Windows | `mkdir experiments\eval04\a4-check; scp kostas@192.168.56.30:captures/eval-04.manifest.jsonl data/evaluation/` | |
| 3.16 | Windows | `.venv\Scripts\python scripts\eval\eval04_check.py vboxlog data\evaluation\eval-04.manifest.jsonl "C:\Users\kostas\VirtualBox VMs\Defender\Logs\VBox.log" "C:\Users\kostas\VirtualBox VMs\Victim\Logs\VBox.log" E:\Attacker\Logs\VBox.log E:\client\Logs\VBox.log \| Tee-Object experiments\eval04\a4-check\eval-04.check-vboxlog.txt` | `verdict: PASS`, και κανένα log με `(does not cover the whole interval)` (αλλιώς ένα VM ξεκίνησε ξανά μέσα στη λήψη: πρόσθεσε το `VBox.log.1` του και ρώτα) |
| 3.17 | Windows | (μόνο ανάγνωση) οι γραμμές `listed, not a failure` του 3.16 | γράψ' τες στο note· δεν μετρούν (τροποποίηση (d)) |

**3.18 Κανόνας απόφασης.**

| Αποτέλεσμα | Τι κάνουμε |
|---|---|
| Όλα τα «Αναμενόμενο» του §3 | Κρατάμε τη λήψη. Συνέχεια στο §4 |
| **Τεχνική αποτυχία:** drops > 0 (3.1), `orchestrator exit` ≠ 0 ή γραμμή στο 3.4, stream ή event που δεν έτρεξε (3.5-3.8, 3.10), `FAIL` στο 3.11 ή στο 3.16 | **Μία** επανάληψη (3.19), χωρίς αλλαγή παραμέτρων |
| Τεχνική αποτυχία και στη δεύτερη λήψη | Δεν γίνεται τρίτη. Σταμάτα και ρώτα |
| `curl failed` > 0 (3.9), κωδικός εκτός 200 (3.13), swap (3.14) | Δεν είναι στη λίστα του N9. Γράψ' τα με τις ώρες τους και ρώτα πριν από την απόφαση (μπορεί να τα προκάλεσε η επίθεση του μέρους A) |

**3.19 Επανάληψη (μόνο για τεχνική αποτυχία, μία φορά).**

| # | Πού | Εντολή |
|---|---|---|
| a | Defender | `cd ~/captures && for f in eval-04.*; do mv "$f" "eval-04.try1.${f#eval-04.}"; done` |
| b | Victim | `mv ~/eval-04-access.log ~/eval-04.try1-access.log; mv ~/eval-04-access-codes.txt ~/eval-04.try1-access-codes.txt` |
| c | client | `pkill vmstat; mv ~/eval-04-vmstat.txt ~/eval-04.try1-vmstat.txt; pgrep -af 'realistic\|realistic_helper'` (κενό) |
| d | Windows | `Move-Item data\evaluation\eval-04.manifest.jsonl data\evaluation\eval-04.try1.manifest.jsonl; Move-Item experiments\eval04\a4-check\eval-04.check-vboxlog.txt experiments\eval04\a4-check\eval-04.try1.check-vboxlog.txt` |
| e | | ξανά 1.26, μετά 2.1-2.7 και §3 |

## 4) Αντιγραφή αρχείων (Windows, με τα VMs ακόμη ανοιχτά)

| # | Εντολή |
|---|---|
| 4.1 | `scp kostas@192.168.56.30:captures/eval-04.jsonl data/evaluation/` |
| 4.2 | `scp kostas@192.168.56.30:captures/eval-04.orchestrator.log kostas@192.168.56.30:captures/eval-04.tcpdump.txt kostas@192.168.56.30:captures/eval-04.check-windows.txt kostas@192.168.56.30:captures/eval-04.pcap.sha256 experiments/eval04/a4-check/` |
| 4.3 | `scp kostas@192.168.56.40:eval-04-vmstat.txt experiments/eval04/a4-check/` |
| 4.4 | `scp kostas@192.168.56.20:eval-04-access-codes.txt experiments/eval04/a4-check/` |
| 4.5 | `New-Item -ItemType Directory -Force E:\ptyxiaki-data\eval04\vbox` |
| 4.6 | `scp kostas@192.168.56.30:captures/eval-04.pcap E:\ptyxiaki-data\eval04\` |
| 4.7 | `(Get-FileHash E:\ptyxiaki-data\eval04\eval-04.pcap -Algorithm SHA256).Hash.ToLower()` (ίδιο με το 3.12) |
| 4.8 | `Copy-Item "C:\Users\kostas\VirtualBox VMs\Defender\Logs\VBox.log" E:\ptyxiaki-data\eval04\vbox\Defender.VBox.log` |
| 4.9 | `Copy-Item "C:\Users\kostas\VirtualBox VMs\Victim\Logs\VBox.log" E:\ptyxiaki-data\eval04\vbox\Victim.VBox.log` |
| 4.10 | `Copy-Item E:\Attacker\Logs\VBox.log E:\ptyxiaki-data\eval04\vbox\Attacker.VBox.log` |
| 4.11 | `Copy-Item E:\client\Logs\VBox.log E:\ptyxiaki-data\eval04\vbox\client.VBox.log` |

Σε επανάληψη αντιγράφονται και τα αρχεία `try1`. Το PCAP μένει και στον Defender (`~/captures/`). Μετά το §4
σταματάς: οι ετικέτες, το Parquet, το ιστόγραμμα και το `data/evaluation/README.md` (υπόλοιπο του A4) γίνονται
στο επόμενο βήμα, μαζί με το note του A4, με τις τιμές που έγραψες (1.26, 2.5, 3.9, 3.12, 3.13, 3.17).
