# Φάση 4Α: runbook για το A7 (live επίδειξη του υβριδικού H1b, mitigation ON)

01/11/2026 · Claude Code · branch `phase-4a-hybrid` · **Δεν έχει τρέξει τίποτα.** Οι εντολές είναι έτοιμες για το lab. Ο χρήστης ενέκρινε τις παραμέτρους των επιθέσεων στις 01/11/2026: SSH `-t 2` στα 60 s, HTTP 74 rps στα 360 s, `--block-ttl` 120, κενό 240 s, `--cooldown` 0, και `unblock` μόνο του .10 αν χρειαστεί.

Σκοπός (spec A7): live επίδειξη του υβριδικού H1b με `gemma3:4b` και **πραγματικό** mitigation στον Victim, με τον client .40 ενεργό. Γίνονται δύο επιθέσεις: μία SSH brute force χαμηλού παραλληλισμού και ένα HTTP flood κοντά στο κατώφλι, μέσα στη ζώνη.

Μετριούνται:
- ο πίνακας T8 (`python -m ptyxiaki.eval t8`): αναμονή ουράς p50/p95 μόνο για τα ESCALATE, `dropped`, `coalesced`, χρόνος από την αρχή κάθε επίθεσης ως την πρώτη απόφαση και ως το block, και τα λάθος blocks·
- το RQ2 από το PCAP (`python -m ptyxiaki.mitigate.measure`): πακέτα και απαντήσεις του Victim πριν και μετά το block.

Το A7 δεν είναι μετρική για το RQ4: είναι μία εκτέλεση, χωρίς επανάληψη. Το live τρέχει πάντα H1b (spec, 30/10/2026).

Τοπολογία: Kali .10 (επιθέσεις) · Victim .20 (Apache, sshd :22, agent sshd :2222) · Defender .30 (detector, capture, orchestrator) · Client .40 (καλοήθης κίνηση) · Windows .1 (Ollama :11434).

---

## Παράμετροι (εγκρίθηκαν 01/11/2026)

Σενάριο: `scenarios/a7-demo.json`, με test `tests/test_a7_scenario.py`. Το test ελέγχει τους κανόνες χρονισμού παρακάτω, ώστε μια αλλαγή να μην τους σπάσει σιωπηλά.

| Τι | Τιμή | Γιατί |
|---|---|---|
| Καλοήθης κίνηση του .40 | 450 s από το 0, `web_users` 10, `think` 0,5–2,0 s, `ssh_every_s` 120, χωρίς βαρύ μέρος | Η βασική κίνηση των eval-01/02/03. Καλύπτει και τις δύο επιθέσεις, μαζί με την ουρά 60 s του HTTP. |
| SSH brute force | στα 60 s, 60 s, `hydra -t 2` | Στο eval-03 (T4s) το `-t 2` δεν το έπιασαν οι κανόνες (0/19), ενώ το υβριδικό 4b το έπιασε στα 3,0 s (18/19). Εναλλακτικά `-t 1`: κανόνες 0/21, υβριδικό 19,0 s (14/21). |
| HTTP flood | στα 360 s, 30 s, 74 rps, keepalive on | Μέσα στη ζώνη ESCALATE του `http_flood` [45, 78), κάτω από το κατώφλι 78. Στο eval-03: κανόνες 0/11, υβριδικό 4b 3,0 s (10/11). |
| `--block-ttl` | 120 s (προεπιλογή 300) | Το block του .10 από το SSH πρέπει να έχει λήξει πριν από το HTTP. Αλλιώς ο Victim πετά τα πακέτα του .10, και το HTTP flood δεν μετριέται. |
| Κενό SSH → HTTP | 240 s (120 → 360 s) | ≥ τέλος του SSH + 60 s + TTL 120 s + 30 s περιθώριο = 330 s. Τα 60 s είναι η μνήμη του `recent_completed_conns_per_port`: τόσο αργά μπορεί να έρθει ακόμα ESCALATE του .10, άρα και block. |
| `--cooldown` | 0 | Όπως στο A4 και στο E7: κάθε παράθυρο φτάνει στο mitigation, άρα η χρονογραμμή του T8 είναι πλήρης. |

**Γιατί όχι flush ανάμεσα στις δύο επιθέσεις:** το `flush` σβήνει όλο τον πίνακα, άρα και ένα block του .40. Ένα block του .40 είναι λάθος block, μετριέται, και δεν αναιρείται. Το TTL λύνει το πρόβλημα χωρίς χειρισμό. Το `unblock 192.168.56.10` (μόνο ο .10) μένει ως εφεδρεία στο βήμα 2.8.

**Τι γίνεται αν μπλοκαριστεί ο .40.** Στο A4 (dry-run, PCAP του E7) το υβριδικό 4b έβγαλε block για τον .40. Αν συμβεί εδώ:
- ο Victim πετά τα πακέτα του .40 για 120 s·
- τα αιτήματα του .40 αποτυγχάνουν (`curl failed` στο log του orchestrator)·
- το block δεν αναιρείται και καταγράφεται.

Αν ο .40 ξαναβγεί σε ζώνη, μπορεί να μπλοκαριστεί ξανά (`block_applied` ή `block_refreshed`). Κάθε τέτοιο event μετρά στα λάθος blocks του T8.

---

## 0) Προετοιμασία

**0α. RAM** (όπως το 1α–1γ του runbook του E7). Τα VMs έχουν ήδη Victim 1024 / Client 768 / Attacker 1536 / Defender 2048 MB. Κλείσε VS Code, Claude Code και browser στη διάρκεια του run. Στα Windows, με όλα τα VMs ανοιχτά:
```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object @{n='FreeMB';e={[math]::Round($_.FreePhysicalMemory/1KB)}}
```
Το `Get-Counter` δεν δουλεύει σε ελληνικά Windows, γιατί τα ονόματα των counters είναι μεταφρασμένα. Η ίδια εντολή χρησιμοποιείται στα 1.5 και 1.9.
Αναμενόμενο: `FreeMB` ≥ 800. **Αν είναι λιγότερο, σταμάτα και ρώτα.** Το A7 χρειάζεται τον client ενεργό, άρα δεν υπάρχει η εφεδρεία «χωρίς Client» του E7.

**0β. Κώδικας στον Defender.** Στα Windows:
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
git push defender phase-4a-hybrid
```
Στον Defender:
```bash
cd ~/ptyxiaki
git status --short                   # πρέπει κενό· αλλιώς σταμάτα πριν από το checkout
git checkout phase-4a-hybrid
git log -1 --oneline                 # ο commit αυτού του runbook ή νεότερος: γράψ' τον στο note
sha256sum config/hybrid-zones.json   # πρέπει: 81cb65316363ed09... (το παγωμένο, H2)
test -f scenarios/a7-demo.json && echo OK
```

**0γ. Κώδικας στον Kali και στον Client .40.** Τα scripts δεν άλλαξαν μετά τον `76cfc91`, τον commit της λήψης του eval-03. Αρκεί να είναι εκεί ή νεότερα. Και στις δύο μηχανές:
```bash
cd ~/ptyxiaki && git log -1 --oneline     # 76cfc91 ή νεότερος του phase-4a-hybrid
grep -o 'command="[^"]*"' ~/.ssh/authorized_keys   # ποιο αρχείο καλεί το κλειδί του Defender
```
Μόνο στον Kali:
```bash
grep -c -- 'hydra -I' scripts/attacks/ssh_bruteforce.sh   # >= 1 (K11)
```
Μόνο στον .40:
```bash
pgrep -af background.sh                   # πρέπει κενό· αλλιώς pkill -f background.sh
```
Αν κάποια μηχανή είναι σε παλιότερο commit: κάνε το update του 0β του `a4-feasibility-runbook.md`, **πριν** από το 0δ. Το update χρειάζεται το NAT.

**0δ. Lab απομονωμένο.** Αποσύνδεσε το NAT (Adapter 1) σε **όλα** τα VMs (Attacker, Victim, Defender, Client). Στο παράθυρο κάθε VM: **Devices → Network → ξετσεκάρισε το «Connect Network Adapter 1»**. Το Adapter 2 (host-only) μένει συνδεδεμένο.

Εναλλακτικά, από τα Windows:
```powershell
VBoxManage controlvm "Attacker" setlinkstate1 off
VBoxManage controlvm "Victim"   setlinkstate1 off
VBoxManage controlvm "Defender" setlinkstate1 off
VBoxManage controlvm "Client"   setlinkstate1 off
```
Έλεγχος στον Kali, στον Victim και στον .40 (**πρέπει να αποτύχει**):
```bash
ping -c 2 -W 1 8.8.8.8          # αναμενόμενο: 100% packet loss ή Network is unreachable
```
Στον Defender:
```bash
ip route | grep default || echo "no default route: OK"
```
Αν απαντήσει κάποιο ping, σταμάτα και αποσύνδεσε το NAT. Ο orchestrator κάνει και δικό του `lab_guard`.

**0ε. Ollama μόνο στο host-only και προφόρτωμα.** Στα Windows:
```powershell
echo $env:OLLAMA_HOST            # πρέπει 192.168.56.1:11434 (ΠΟΤΕ 0.0.0.0)
ollama --version                 # γράψ' το στο note (eval-03: 0.40.13)
ollama list                      # gemma3:4b, ID 68ceab7e468a
ollama run gemma3:4b "ping"      # φορτώνει το μοντέλο· μετά Ctrl+D
ollama ps                        # gemma3:4b φορτωμένο
```
Στον Defender:
```bash
curl -s http://192.168.56.1:11434/api/tags | head -c 200; echo
```
Ο detector φορτώνει ξανά το μοντέλο στην εκκίνηση (`keep_alive` 30m). Ξεκινά τουλάχιστον 1 λεπτό πριν από τον orchestrator (βήμα 1.3), και το SSH είναι στα 60 s. Άρα το μοντέλο είναι φορτωμένο πριν από την πρώτη επίθεση.

**0στ. Static bindings** (Defender). Με `--mitigate`, το υβριδικό απαιτεί `--mac-bindings`, αλλιώς exit 2 (K12).
```bash
cd ~/ptyxiaki
test -f data/lab/mac-bindings.json && cat data/lab/mac-bindings.json   # οι πραγματικές MAC των .10/.20/.30/.40
```

**0ζ. Κανάλι mitigation καθαρό** (Defender). Παλιά SSH master από προηγούμενα runs επιζούν (`ControlPersist=yes`, μάθημα της 2Γ.1):
```bash
cd ~/ptyxiaki
pkill -f ptyxiaki-ssh- ; sleep 1
.venv/bin/python -m ptyxiaki.mitigate flush  --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
.venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
```
Αναμενόμενο: το `flush` πετυχαίνει. Το `status` δεν δείχνει κανέναν πίνακα `ptyxiaki` ή δείχνει άδειο `blocklist`. Αν αποτύχει η σύνδεση στο :2222, σταμάτα: ο agent sshd του Victim δεν τρέχει (`docs/lab-setup.md`, «Phase 2C.1: Victim setup»).

**0η. Σενάριο σε dry-run** (Defender, δεν στέλνει πακέτα):
```bash
cd ~/ptyxiaki && mkdir -p ~/captures/a7
.venv/bin/python scripts/eval/run_scenario.py scenarios/a7-demo.json a7-demo --dry-run \
    --manifest ~/captures/a7/a7-demo.dry-manifest.jsonl
```
Αναμενόμενο:
```
scenario scenarios/a7-demo.json: seed 20261102, benign 450s, 2 episodes
capture command (run on the Defender): ./capture.sh a7-demo --bpf "not host 192.168.56.1"
benign: ssh kostas@192.168.56.40 ptyxiaki-traffic-agent background.sh --target 192.168.56.20 --duration 450 --seed 20261102 --web-users 10 --ssh-every 120 --think-min 0.5 --think-max 2.0
[   60s] ssh kostas@192.168.56.10 ptyxiaki-traffic-agent ssh_bruteforce.sh --target 192.168.56.20 --duration 60 --tasks 2  (x1, ~60s)
[  360s] ssh kostas@192.168.56.10 ptyxiaki-traffic-agent http_flood.sh --target 192.168.56.20 --duration 30 --rate 74 --keepalive on  (x1, ~30s)
```
Όλοι οι στόχοι πρέπει να είναι `192.168.56.20`.

---

## 1) Εκτέλεση: μία εντολή τη φορά

Τερματικά: 4 στον Defender (T1 capture, T2 detector, T3 orchestrator, T4 έλεγχοι) και 1 στον Victim. Διάρκεια: ~8 λεπτά από το 1.6 ως το 1.11, και ~2 λεπτά ακόμα ως το κλείσιμο.

| # | Παράθυρο | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 1.1 | Victim .20 | `sudo tail -n0 -F /var/log/apache2/access.log > ~/a7-access.log` | Τρέχει ως το 1.13. Δείχνει μετά πότε σταμάτησαν τα αιτήματα του .10 και του .40. |
| 1.2 | Defender · T1 | `cd ~/ptyxiaki && sudo -v && scripts/attacks/capture.sh a7-demo --bpf "not host 192.168.56.1"` | tcpdump → `~/captures/a7-demo.pcap`. Μένει ανοιχτό. |
| 1.3 | Defender · T2 | `cd ~/ptyxiaki && sudo -v`, μετά η «Εντολή detector» παρακάτω | Το T2 είναι άλλο τερματικό από το capture, άρα το `sudo -v` του 1.2 δεν ισχύει εδώ. Χωρίς αυτό, η ερώτηση κωδικού του `sudo` μπλέκεται με το pipe του detector. Μετά ο detector φορτώνει το `gemma3:4b`, στήνει τον πίνακα στον Victim και περιμένει κίνηση. |
| 1.4 | Defender · T4 | `head -20 ~/captures/a7/run_log.txt` | Οι γραμμές του 1γ. **Αν λείπει το `ecb3d765b246`, το `81cb65316363` ή το `mitigation ready via ssh`, κάνε Ctrl+C στο T2 και σταμάτα.** |
| 1.5 | Windows | `Get-CimInstance Win32_OperatingSystem \| Select-Object @{n='FreeMB';e={[math]::Round($_.FreePhysicalMemory/1KB)}}` | Γράψε το `FreeMB` (εκκίνηση). |
| 1.6 | Defender · T3 | η «Εντολή orchestrator» παρακάτω, **≥ 60 s μετά το 1.3** | `lab_guard` περνά. Ξεκινά η καλοήθης κίνηση του .40, στα 60 s το SSH, στα 360 s το HTTP. |
| 1.7 | Defender · T4 | στα ~90–110 s του orchestrator: η «Εντολή status» | Γράψ' το. Αν ο .10 είναι στο `blocklist`, το block του SSH μπήκε. Γράψε και κάθε άλλη IP (π.χ. .40). |
| 1.8 | Defender · T4 | στα ~330–345 s του orchestrator: η «Εντολή status» | **Ο .10 δεν πρέπει να είναι στο `blocklist`.** Αν είναι, δες το 2.8. Ο .40 μένει όπως είναι. |
| 1.9 | Windows | στη διάρκεια του HTTP (~365–385 s): `Get-CimInstance Win32_OperatingSystem \| Select-Object @{n='FreeMB';e={[math]::Round($_.FreePhysicalMemory/1KB)}}` | Γράψε το `FreeMB` (υπό φορτίο). |
| 1.10 | Defender · T3 | (περίμενε) | Στα ~450 s τελειώνει ο orchestrator: `wrote manifest (measured times)` και `orchestrator exit 0`. |
| 1.11 | Defender · T2 | περίμενε **70 s** μετά το 1.10 (ουρά 60 s του HTTP και ουρά του LLM), μετά **ένα** Ctrl+C | Το summary στο τέλος του `run_log.txt`: `--- detection summary ---`. Περίμενε να γραφτεί ολόκληρο. |
| 1.12 | Defender · T1 | **ένα** Ctrl+C | Το `capture.sh` κλείνει το PCAP και εξάγει `~/captures/a7-demo.jsonl`. Γράψε τα `capture_kernel_drops`. Περίμενε το `done:`. Ένα δεύτερο Ctrl+C σκοτώνει τον extractor. |
| 1.13 | Victim .20 | Ctrl+C στο `tail` | `~/a7-access.log` |
| 1.14 | Windows | `ssh kostas@192.168.56.40 pgrep -af background.sh` | Κενό. Αν τρέχει ακόμα: `ssh kostas@192.168.56.40 pkill -f background.sh`. |

Στα 1.5 και 1.9 το `\|` είναι escape του πίνακα markdown. Στο PowerShell γράψε σκέτο `|`, όπως στο 0α.

**1α. Εντολή detector** (βήμα 1.3, Defender · T2):
```bash
cd ~/ptyxiaki
sudo -v      # στο T2, πριν από την εντολή: το T2 δεν έχει το sudo του T1
sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1" \
    --detector hybrid --llm-model gemma3:4b \
    --mitigate ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw --block-ttl 120 \
    --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/a7/mitigation.jsonl --hybrid-log ~/captures/a7/hybrid-log.jsonl \
    2> ~/captures/a7/run_log.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee ~/captures/a7/alerts.jsonl
```
- Το `~` αναπτύσσεται από το shell πριν από το `sudo`, άρα το `--ssh-key` δείχνει στο `/home/kostas/.ssh/ptyxiaki_fw` (`docs/running-live.md`).
- Αν αποτύχει το `setup` του πίνακα, ο detector βγαίνει με exit 2 και γράφει `mitigation could not start`. Σταμάτα.
- Το timestamp loop βάζει ώρα UTC μπροστά σε κάθε alert, όπως στο A4 και στο E7. Το T8 δεν τη χρειάζεται: διαβάζει τα `t_alert` / `t_applied` του mitigation log και το `logged_at` του hybrid log.

**1β. Εντολή orchestrator** (βήμα 1.6, Defender · T3):
```bash
cd ~/ptyxiaki
.venv/bin/python -u scripts/eval/run_scenario.py scenarios/a7-demo.json a7-demo \
    --attacker-key ~/.ssh/ptyxiaki-traffic-attacker --client-key ~/.ssh/ptyxiaki-traffic-client \
    --manifest ~/captures/a7/a7-demo.manifest.jsonl 2>&1 | tee ~/captures/a7/orchestrator.log
echo "orchestrator exit ${PIPESTATUS[0]}" | tee -a ~/captures/a7/orchestrator.log
```
Τα δύο `--*-key` είναι υποχρεωτικά. Χωρίς αυτά το ssh πέφτει σε password login και η forced command αποτυγχάνει.

**Εντολή status** (βήματα 1.7, 1.8, Defender · T4):
```bash
cd ~/ptyxiaki && .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw \
    | tee -a ~/captures/a7/status.txt
```
Κάθε γραμμή του `blocklist` δείχνει `expires` (αντίστροφη μέτρηση) και `counter packets N`. Ο μετρητής ανεβαίνει όσο ο Victim πετά πακέτα της IP.

**1γ. Τι ελέγχεις στην αρχή του `run_log.txt`** (βήμα 1.4):
- το buffer της λήψης (33554432 = 32 MiB, Phase 2A.1)·
- `hybrid zones 81cb65316363 (frozen): ssh_bruteforce ESCALATE [3, 9) CONFIRM [9, 12); http_flood ESCALATE [45, 78) CONFIRM [78, 98)`·
- `LLM gemma3:4b at http://192.168.56.1:11434 loaded in ... ms; prompt v2 ecb3d765b246`·
- `mitigation ready via ssh://kostas@192.168.56.20:2222 ...: ttl 120 s, never blocking 192.168.56.1, 192.168.56.20, 192.168.56.30; ip-mac policy learn, 4 static/learned bindings` (στο A4, σε dry-run, η ίδια γραμμή έγραφε `via dry-run` και `ttl 300 s`)·
- καμία γραμμή `ERROR`.

**1δ. Τι ελέγχεις στο summary στο τέλος του `run_log.txt`** (βήμα 1.11):
- `routed_clear_attack`, `routed_confirm`, `routed_escalate`, `routed_clear_benign`, `hybrid_coalesced`·
- `llm_decisions`, `llm_queue_dropped`, `llm_abandoned`, `llm_queue_wait_p50_ms` / `p95` (όλες οι διαδρομές του LLM), `llm_inference_p50_ms` / `p95`·
- `blocks_applied`, `blocks_refreshed`, `blocks_refused`, `blocks_failed`, `block_retries`, `ssh_master_restarts`·
- `ipmac_unverified_blocks` (αναμένεται 0, γιατί υπάρχουν στατικές δεσμεύσεις) και `capture_kernel_drops`.

Μια γραμμή `WARNING: N blocks FAILED` σημαίνει ότι κάποια blocks δεν μπήκαν ποτέ: γράψ' το στο note.

---

## 2) Μετά το run

**2α. Flush και έλεγχος** (Defender):
```bash
cd ~/ptyxiaki
.venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw | tee -a ~/captures/a7/status.txt
.venv/bin/python -m ptyxiaki.mitigate flush  --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
.venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
```
Το πρώτο `status` κρατά τους τελικούς μετρητές πακέτων. Μετά το `flush` κανένα block δεν πρέπει να μένει.

**2β. RQ2 από το PCAP** (Defender):
```bash
cd ~/ptyxiaki
.venv/bin/python -m ptyxiaki.mitigate.measure --pcap ~/captures/a7-demo.pcap --log ~/captures/a7/mitigation.jsonl \
    | tee ~/captures/a7/measure.jsonl
sha256sum ~/captures/a7-demo.pcap | tee ~/captures/a7/pcap-sha256.txt
```
Μία γραμμή για κάθε `block_applied`: `detection_s`, `mitigation_s`, `attack_to_block_s`, και οι απαντήσεις του Victim πριν και μετά.

**2γ. Replay των κανόνων στο ίδιο capture** (Defender, όπως στο E7, dry-run):
```bash
cd ~/ptyxiaki
sudo .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/a7-demo.pcap --pcap-realtime \
    --detector rules \
    --mitigate dry-run --block-ttl 120 --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/a7/mitigation_rules.jsonl \
    2> ~/captures/a7/run_log_rules.txt > ~/captures/a7/alerts_rules.jsonl
```
Τρέχει σε πραγματικό χρόνο (~8 λεπτά). Το capture έχει γραφτεί με πραγματικά blocks. Μετά από ένα block, ο Victim δεν απαντά στη μπλοκαρισμένη IP: η επίθεση μένει στο σύρμα, αλλά οι συνδέσεις δεν ολοκληρώνονται. Άρα το replay δείχνει τι θα έκαναν οι κανόνες σε **αυτή** την κίνηση, όχι σε κίνηση χωρίς block. Αυτό γράφεται στο note.

**2δ. Ο κωδικός του hydra** (Defender). Το παράδειγμα της 2Γ.1: ο σωστός κωδικός είναι στη θέση 200 της λίστας.
```bash
grep -E 'login:|valid password|successfully completed' ~/captures/a7/orchestrator.log
grep -c 'curl failed' ~/captures/a7/orchestrator.log      # αιτήματα του .40 που απέτυχαν (π.χ. όσο ήταν μπλοκαρισμένος)
```

**2ε. Αντιγραφή στα Windows:**
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
mkdir experiments/hybrid/a7
scp "kostas@192.168.56.30:captures/a7/*" experiments/hybrid/a7/
scp kostas@192.168.56.20:a7-access.log experiments/hybrid/a7/
```
Το PCAP και το `a7-demo.jsonl` μένουν στον Defender. Το SHA-256 του PCAP είναι στο `pcap-sha256.txt`. Το `a7-access.log` έχει μόνο IP του lab.

**2στ. T8** (Windows):
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
.venv\Scripts\python -m ptyxiaki.eval t8 --hybrid-log experiments/hybrid/a7/hybrid-log.jsonl `
    --mitigation-log experiments/hybrid/a7/mitigation.jsonl --manifest experiments/hybrid/a7/a7-demo.manifest.jsonl `
    --run-log experiments/hybrid/a7/run_log.txt -o experiments/hybrid/a7/t8.md
```
Το T8 ελέγχει τα πλήθη του hybrid log απέναντι στο summary του detector (`llm_decisions`, `hybrid_coalesced`, `llm_queue_dropped`, `llm_abandoned`) και γράφει «same» για καθένα. Μια γραμμή **no** γράφεται στο note και ψάχνεται πριν από κάθε ερμηνεία.

---

## Κανόνες απόφασης στη διάρκεια του run

| Αν | Τι κάνουμε |
|---|---|
| `FreeMB` < 800 στο 0α | Σταμάτα και ρώτα. Το A7 χρειάζεται τον client. |
| Ο detector βγαίνει με exit 2 (`mitigation could not start`) ή λείπουν γραμμές του 1γ | Σταμάτα πριν από τον orchestrator. Κανένα πακέτο επίθεσης δεν έχει σταλεί. |
| Ο .10 είναι ακόμα στο `blocklist` στο 1.8 | `.venv/bin/python -m ptyxiaki.mitigate unblock 192.168.56.10 --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw` **πριν από τα 360 s**. Μόνο ο .10, **ποτέ** `flush`. Γράψε την απόκλιση με την ώρα. Ο detector θα γράψει το block του HTTP ως `block_refreshed`, γιατί για αυτόν το block ισχύει ακόμα. Το T8 το μετρά κανονικά. |
| Ο .40 μπλοκάρεται | Δεν αναιρείται. Το run συνεχίζει. Μετρά ως λάθος block στο T8. |
| `blocks_failed` > 0 ή `ssh_master_restarts` > 0 | Το run συνεχίζει. Γράφεται στο note με τις ώρες από το `run_log.txt`. |
| Ο orchestrator βγαίνει με exit ≠ 0 ή ένα επεισόδιο δεν έτρεξε | Ctrl+C στον detector και στο capture, flush, και σταμάτα. Το run δεν επαναλαμβάνεται χωρίς απόφαση του χρήστη. |
| `capture_kernel_drops` > 0 | Γράφεται στο note. Το RQ2 από το PCAP υπομετρά. |
| Το hydra βρίσκει τον κωδικό | Γράφεται στο note με την ώρα, μαζί με την ώρα του block. |

---

## Τι μπαίνει στο repo

Στο `experiments/hybrid/a7/`:
- `run_log.txt`, `alerts.jsonl`, `mitigation.jsonl`, `hybrid-log.jsonl`, `status.txt`, `measure.jsonl`, `pcap-sha256.txt`·
- `orchestrator.log`, `a7-demo.manifest.jsonl`, `a7-demo.dry-manifest.jsonl`, `a7-access.log`·
- `run_log_rules.txt`, `alerts_rules.jsonl`, `mitigation_rules.jsonl`·
- `t8.md`.

Μαζί και το note `experiments/hybrid/a7-live-demo-<date>.md`, με:
- τον commit του Defender και την έκδοση του Ollama·
- τη RAM (0α, 1.5, 1.9) και τα `capture_kernel_drops`·
- τους χρόνους του manifest·
- τον πίνακα T8 και τις γραμμές του `measure.jsonl`·
- τη χρονογραμμή των κανόνων (`alerts_rules.jsonl`) δίπλα στο υβριδικό·
- τα λάθος blocks και τις αποκλίσεις.

**Δεν** μπαίνουν: το `a7-demo.pcap`, το `a7-demo.jsonl` και το `data/lab/mac-bindings.json` (gitignored).
