# Φάση 4Α: runbook για το A4 (live replay του υβριδικού) και τον τεχνικό έλεγχο του eval-03 (H10)

28/10/2026 · Claude Code · branch `phase-4a-hybrid` · **Δεν έχει τρέξει τίποτα.** Οι εντολές είναι έτοιμες για το lab.
**Αναθεώρηση 30/10/2026:** ο ξεχωριστός έλεγχος σκοπιμότητας του Μέρους Κ (παλιά §2, λήψη 180 s μόνο με καλοήθη κίνηση) καταργείται. Στη θέση του, κατά το H10 του spec (τροποποίηση 30/10): τεχνικός έλεγχος **μετά τη λήψη του eval-03, πριν από κάθε ανιχνευτή** (νέα §2).

Δύο βήματα:

- **A4** (πριν από την προκαταχώρηση `prereg-eval-03`): replay του υβριδικού `gemma3:4b` στον Defender, σε δύο PCAP. Σύγκριση με το A4 της 3Α και με το E7.
- **Τεχνικός έλεγχος του eval-03** (μετά την ετικέτα, στη λήψη του eval-03): άντεξε ο client .40 τη βαρύτερη καλοήθη κίνηση του Μέρους Κ, και είναι η λήψη τεχνικά καθαρή; Μία επανάληψη μόνο για τεχνική αποτυχία.

Κανένα από τα δύο δεν είναι μέτρηση για το RQ4. Το A4 τρέχει σε PCAP βαθμονόμησης και επίδειξης. Ο τεχνικός έλεγχος διαβάζει μόνο τα παράθυρα του .40 στο Κ και τα logs των μηχανών, και δεν τρέχει κανέναν ανιχνευτή.

---

## 0) Προετοιμασία

**0α. Κώδικας στον Defender.** Στα Windows:
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
git push defender phase-4a-hybrid
```
Ο Defender δεν κάνει `git fetch`/`merge`: λαμβάνει μόνο push από τα Windows. Στον Defender:
```bash
cd ~/ptyxiaki
git status --short                   # πρέπει κενό· αλλιώς σταμάτα πριν από το checkout
git checkout phase-4a-hybrid
git log -1 --oneline                 # ο commit αυτού του runbook ή νεότερος: γράψ' τον στο note
sha256sum config/hybrid-zones.json   # πρέπει: 81cb65316363ed09... (το παγωμένο, H2)
```

**0β. Κώδικας στον Client .40** (για το eval-03: χρειάζεται τα `--heavy-*` του `background.sh` και του wrapper, και το `lib_web.sh` που γράφει τα curl σφάλματα στο log):
```bash
cd ~/ptyxiaki && git fetch && git checkout phase-4a-hybrid && git merge --ff-only origin/phase-4a-hybrid
grep -c -- '--heavy-from' scripts/benign/background.sh scripts/eval/ptyxiaki-traffic-agent   # και τα δύο >= 1
pgrep -af background.sh               # πρέπει κενό· αλλιώς pkill -f background.sh
grep -o 'command="[^"]*"' ~/.ssh/authorized_keys   # ποιο αρχείο καλεί το κλειδί του Defender
```
Αν το `command=` δείχνει σε εγκατεστημένο αντίγραφο έξω από το repo (όχι στο `~/ptyxiaki/scripts/eval/`), το αντίγραφο δεν ενημερώνεται από το git. Αντικατάστησέ το και έλεγξέ το:
```bash
cd ~/ptyxiaki
sudo install -m 755 scripts/eval/ptyxiaki-traffic-agent <διαδρομή>
grep -c -- '--heavy-from' <διαδρομή>                  # >= 1
```
Ο Kali δεν χρειάζεται για το A4. Για το eval-03 χρειάζεται το ίδιο update, για το `hydra -I`. Αν και στον Kali το `authorized_keys` καλεί εγκατεστημένο αντίγραφο έξω από το repo, θα χρειαστεί και εκεί το ίδιο βήμα `sudo install` με τον ίδιο έλεγχο.

**0γ. Lab απομονωμένο** (Defender):
```bash
ip route | grep default || echo "no default route: OK"
```

**0δ. Ollama μόνο στο host-only.** Μόνο για το A4. Στα Windows:
```powershell
echo $env:OLLAMA_HOST            # πρέπει 192.168.56.1:11434 (ΠΟΤΕ 0.0.0.0)
ollama list                      # πρέπει να υπάρχει gemma3:4b
```
Στον Defender:
```bash
curl -s http://192.168.56.1:11434/api/tags | head -c 200; echo
```

**0ε. Static bindings και PCAP** (Defender). Με `--mitigate`, το υβριδικό απαιτεί `--mac-bindings`, αλλιώς exit 2 (K12).
```bash
cd ~/ptyxiaki
test -f data/lab/mac-bindings.json && cat data/lab/mac-bindings.json
ls -l ~/captures/ssh_bruteforce_t4.pcap ~/captures/e7-demo.pcap
mkdir -p ~/captures/a4-4a
sha256sum ~/captures/ssh_bruteforce_t4.pcap ~/captures/e7-demo.pcap | tee ~/captures/a4-4a/pcap-sha256.txt
# Το e7-demo.pcap πρέπει να είναι fac6980d9efa5377... (experiments/llm/e7/pcap-sha256.txt)
```

---

## 1) A4: replay του υβριδικού `gemma3:4b`

Ίδιες επιλογές με το A4 της 3Α και με το E7: `--pcap-realtime`, `--mitigate dry-run`, `--mac-bindings`, `--cooldown 0`. Η μόνη διαφορά είναι `--detector hybrid`. Οι δύο εντολές τρέχουν **η μία μετά την άλλη**: κάθε εντολή περιμένει στο τέλος να αδειάσει η ουρά του LLM.

**1α. `ssh_bruteforce_t4.pcap`** (21 παράθυρα × 2 πηγές, ~42 records):
```bash
cd ~/ptyxiaki
sudo .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/ssh_bruteforce_t4.pcap --pcap-realtime \
    --detector hybrid --llm-model gemma3:4b \
    --mitigate dry-run --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/a4-4a/mitigation_t4.jsonl \
    2> ~/captures/a4-4a/run_log_t4.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee ~/captures/a4-4a/alerts_t4.jsonl
```

**1β. `e7-demo.pcap`** (το capture του E7, με τον client .40 ενεργό):
```bash
cd ~/ptyxiaki
sudo .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/e7-demo.pcap --pcap-realtime \
    --detector hybrid --llm-model gemma3:4b \
    --mitigate dry-run --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/a4-4a/mitigation_e7.jsonl \
    2> ~/captures/a4-4a/run_log_e7.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee ~/captures/a4-4a/alerts_e7.jsonl
```

**1γ. Τι ελέγχεις στο log** (`run_log_*.txt`):
- `hybrid zones 81cb65316363 (frozen): ssh_bruteforce ESCALATE [3, 9) CONFIRM [9, 12); http_flood ESCALATE [45, 78) CONFIRM [78, 98)`
- `LLM gemma3:4b at http://192.168.56.1:11434 loaded in ... ms; prompt v2 ecb3d765b246`
- `mitigation ready via dry-run ... 4 static/learned bindings`
- Στο summary στο τέλος: `routed_clear_attack`, `routed_confirm`, `routed_escalate`, `routed_clear_benign`, `hybrid_coalesced`, `llm_decisions`, `llm_queue_dropped`, `llm_queue_wait_p50_ms` / `p95` (μόνο για τα παράθυρα που πήγαν στο LLM), `llm_inference_p50_ms` / `p95`, `blocks_*`, `ipmac_*`.

**1δ. Με τι συγκρίνεται** (για το note `experiments/hybrid/a4-live-replay-<date>.md`):

| | 3Α A4 (LLM-only, t4) | E7 (LLM-only, live) | 4Α A4 υβριδικό |
|---|---|---|---|
| κλήσεις LLM | 42 (όλα) | 123 αποφάσεις, 161 dropped, 10 whitelist | `llm_decisions` (μόνο CONFIRM/ESCALATE) |
| αναμονή ουράς p50 / p95 | 62 / 118 s | 208 / 280 s | `llm_queue_wait_*` |
| πρώτη απόφαση SSH μετά το `window_end` | ≈ 4 s | — | από το `alerts_t4.jsonl` (στήλη ώρας, `evidence.route`) |
| block σε αθώο | .20 (το απέρριψε το never-block) | .40 (dry-run) | `mitigation_*.jsonl`: blocks με `src_ip` .40 ή .20 |

Στο E7 μετρούν επιπλέον:
- το `hybrid_coalesced`, δηλαδή πόσα παράθυρα του .40 στη ζώνη αντικαταστάθηκαν από νεότερα·
- αν βγήκε κάποιο dry-run block για τον .40, που είναι λάθος block (T8).

**1ε. Αντιγραφή στα Windows:**
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
scp kostas@192.168.56.30:captures/a4-4a/* experiments/hybrid/a4/
```
Τα PCAP μένουν στον Defender. Το SHA-256 τους είναι στο `pcap-sha256.txt`.

---


## 2) Τεχνικός έλεγχος του eval-03 (H10, τροποποίηση 30/10/2026)

Δεν υπάρχει πια χωριστή λήψη σκοπιμότητας. Ο έλεγχος γίνεται πάνω στην ίδια τη λήψη του eval-03:

- **(α)** στη διάρκεια της λήψης τρέχει `vmstat` στον client .40·
- **(β)** αμέσως μετά, **πριν από κάθε ανιχνευτή** (κανόνες, υβριδικό, LLM-only, Gemini), διαβάζονται τα παράθυρα του .40 στο Μέρος Κ, τα curl σφάλματα, οι κωδικοί HTTP του .40 στον Victim και τα kernel drops·
- **(γ)** η λήψη επαναλαμβάνεται μία φορά μόνο, και μόνο για τεχνική αποτυχία (2γ).

Προϋποθέσεις: η ετικέτα `prereg-eval-03` υπάρχει και ο Defender είναι στον commit της (`git describe --tags`). Ο client .40 και ο Kali έχουν περάσει το 0β. Το `pgrep -af background.sh` στον .40 είναι κενό. Η λήψη ακολουθεί τα βήματα του `docs/running-live.md` (ενότητα «Evaluation captures (Phase 2D)»), με τις προσθήκες του πίνακα.

| # | Παράθυρο | Εντολή |
|---|---|---|
| 2.1 | Client .40 | `free -m > ~/eval-03-free.txt; vmstat -t 5 200 \| tee ~/eval-03-vmstat.txt` (1.000 s: όλη η λήψη και περιθώριο) |
| 2.2 | Victim .20 | `sudo tail -n0 -F /var/log/apache2/access.log > ~/eval-03-access.log` (σταματά με Ctrl+C στο 2.8) |
| 2.3 | Defender · T1 | `cd ~/ptyxiaki && sudo -v && scripts/attacks/capture.sh eval-03 --bpf "not host 192.168.56.1"` |
| 2.4 | Defender · T2 | ο orchestrator του 2α |
| 2.5 | Windows | στο Μέρος Κ (~800 s): `Get-Counter '\Memory\Available MBytes'` |
| 2.6 | Defender · T2 | όταν τελειώσει ο orchestrator, γράψε το `orchestrator exit` και περίμενε 5 s |
| 2.7 | Defender · T1 | **ένα** Ctrl+C. Το `capture.sh` εξάγει το `~/captures/eval-03.jsonl`. Γράψε τα `capture_kernel_drops` |
| 2.8 | Victim .20 | Ctrl+C στο `tail`, μετά οι εντολές του 2β (Victim) |
| 2.9 | Defender, Client | οι εντολές του 2β. Μετά ο κανόνας του 2γ |

**2α. Orchestrator** (Defender · T2). Το `-u` και το `2>&1 | tee` κρατούν σε log και την έξοδο του `background.sh` του .40, όπου γράφονται τα curl σφάλματα:
```bash
cd ~/ptyxiaki
.venv/bin/python -u scripts/eval/run_scenario.py scenarios/eval-03.json eval-03 \
    --attacker-key ~/.ssh/ptyxiaki-traffic-attacker --client-key ~/.ssh/ptyxiaki-traffic-client \
    --manifest ~/captures/eval-03.manifest.jsonl 2>&1 | tee ~/captures/eval-03.orchestrator.log
echo "orchestrator exit ${PIPESTATUS[0]}" | tee -a ~/captures/eval-03.orchestrator.log
```
Στο log πρέπει να φαίνεται η γραμμή `heavier part from 745s: +6 web users for 20s every 40s, ssh every 75s with 5 wrong passwords`.

**2β. Έλεγχος, αμέσως μετά τη λήψη.** Κανένας ανιχνευτής δεν τρέχει πριν τελειώσει αυτό το βήμα.

Defender:
```bash
cd ~/ptyxiaki
.venv/bin/python scripts/hybrid/feasibility_k.py ~/captures/eval-03.jsonl ~/captures/eval-03.manifest.jsonl \
    | tee ~/captures/eval-03.check.txt
echo "capture_kernel_drops: <από το 2.7>" >> ~/captures/eval-03.check.txt
grep '"part"' ~/captures/eval-03.manifest.jsonl | tee -a ~/captures/eval-03.check.txt   # χρόνοι των μερών, UTC
grep 'curl failed' ~/captures/eval-03.orchestrator.log | tee -a ~/captures/eval-03.check.txt
grep -E 'Traceback|ERROR|refusing' ~/captures/eval-03.orchestrator.log
sha256sum ~/captures/eval-03.pcap | tee -a ~/captures/eval-03.check.txt
```
Το `feasibility_k.py` κρατά μόνο τα παράθυρα του .40 που το μέσο τους πέφτει στο Μέρος Κ του manifest (ίδιος κανόνας με τον labeller). Κάθε γραμμή `curl failed (exit N) at <UTC>` είναι αίτημα του .40 που απέτυχε. Το exit 28 είναι το timeout των 5 s.

Victim .20 (κωδικοί HTTP του .40· η ώρα του access log είναι τοπική, με το offset της):
```bash
awk '$1=="192.168.56.40"{print $9}' ~/eval-03-access.log | sort | uniq -c | tee ~/eval-03-access-codes.txt
awk '$1=="192.168.56.40" && $9!="200"{print $4, $5, $9, $7}' ~/eval-03-access.log | tee -a ~/eval-03-access-codes.txt
```

Client .40 (swap και CPU από το `vmstat`· στήλες `si` = 7, `so` = 8, `id` = 15):
```bash
awk '$7 ~ /^[0-9]+$/ && ($7 + $8) > 0' ~/eval-03-vmstat.txt                        # πρέπει κενό: χωρίς swap
awk '$15 ~ /^[0-9]+$/ {u = 100 - $15; if (u > m) m = u} END {print "CPU max " m "%"}' ~/eval-03-vmstat.txt
```

**2γ. Κανόνας απόφασης** (H10, 30/10). Τα curl σφάλματα και οι κωδικοί εκτός 200 μετρούν όταν πέφτουν μέσα στο Μέρος Κ (χρόνοι του manifest).

| Αποτέλεσμα | Τι κάνουμε |
|---|---|
| Καμία τεχνική αποτυχία | Κρατάμε τη λήψη. Το verdict και ο ρυθμός web του .40 στο Κ γράφονται στο note όπως βγήκαν. Μέγιστο web εκτός 55–71 χωρίς τεχνική αποτυχία: κρατάμε τη λήψη και το αναφέρουμε ως εύρημα (H10), χωρίς επανάληψη. Μετά: labelling, Parquet, ανιχνευτές |
| **Τεχνική αποτυχία:** `curl failed` στο Κ, swap στον .40 (`si`/`so` ≠ 0), κωδικός εκτός 200 του .40 στο Κ, `capture_kernel_drops` > 0, σφάλμα του orchestrator (exit ≠ 0, traceback, επεισόδιο που δεν έτρεξε) | **Μία** επανάληψη της λήψης, με `burst_users` 4 (2δ) |
| Τεχνική αποτυχία και στη δεύτερη λήψη | Δεν γίνεται τρίτη λήψη. Σταμάτα και ρώτα |
| `curl failed` ή κωδικός εκτός 200 του .40 **έξω** από το Κ | Γράψ' τα και ρώτα πριν από την απόφαση. Μπορεί να τα προκάλεσε η επίθεση στον Victim (π.χ. HTTP flood 200), όχι ο client |
| `completed_22` > 7 | Δεν θα έπρεπε να γίνει (7 συνδέσεις ανά εκτέλεση, ≥ 65 s ανάμεσα). Σταμάτα και ρώτα πριν από κάθε ανιχνευτή |
| CPU του .40 ≥ 95% χωρίς swap, timeouts ή μη-200 | Δεν είναι τεχνική αποτυχία. Γράφεται στο note |

**2δ. Επανάληψη (μόνο για τεχνική αποτυχία, μία φορά).**
1. Η πρώτη λήψη δεν σβήνεται. Defender: `cd ~/captures && for f in eval-03.*; do mv "$f" "eval-03.try1.${f#eval-03.}"; done`. Victim: `mv ~/eval-03-access.log ~/eval-03.try1-access.log`. Client: `mv ~/eval-03-vmstat.txt ~/eval-03.try1-vmstat.txt`.
2. Windows: `burst_users` 6 → 4 στο `scenarios/eval-03.json` και `"--heavy-burst-users": "4"` στο `tests/test_eval03_scenario.py`. Μετά `pytest tests/test_eval03_scenario.py` και commit με μήνυμα που παραπέμπει στο H10 (30/10) και στον λόγο της αποτυχίας. Push στον Defender (`git push defender phase-4a-hybrid`, και `git checkout` του νέου commit εκεί). Η ετικέτα `prereg-eval-03` μένει στον αρχικό commit. Ο κανόνας είναι προκαταχωρημένος, άρα η αλλαγή δεν είναι post-hoc. Ο .40 και ο Kali δεν χρειάζονται αλλαγή, γιατί τα flags τα στέλνει ο orchestrator.
3. `pgrep -af background.sh` στον .40: κενό.
4. Ξανά 2.1–2.9, 2β, 2γ. Στο log του orchestrator πρέπει να φαίνεται `+4 web users`.

**2ε. Αντιγραφή στα Windows:**
```powershell
cd C:\Users\kostas\Desktop\Claude_project.V1
mkdir experiments/hybrid/eval-03-check
scp kostas@192.168.56.30:captures/eval-03.check.txt kostas@192.168.56.30:captures/eval-03.orchestrator.log experiments/hybrid/eval-03-check/
scp kostas@192.168.56.40:eval-03-vmstat.txt kostas@192.168.56.40:eval-03-free.txt experiments/hybrid/eval-03-check/
scp kostas@192.168.56.20:eval-03-access-codes.txt experiments/hybrid/eval-03-check/
```
Σε επανάληψη αντιγράφονται και τα αρχεία `try1`. Το PCAP και το πλήρες access log μένουν στις μηχανές. Το `eval-03.jsonl` και το manifest ακολουθούν το βήμα 6 του `docs/running-live.md` (`data/evaluation/`).
