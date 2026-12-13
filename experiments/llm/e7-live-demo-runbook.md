# E7 — Live demonstration runbook (gemma3:4b, dry-run)

**Κατάσταση: έτρεξε 2026-10-25 (Defender στο `08beae0`). Αποτελέσματα: `experiments/llm/e7-live-demo-note.md`.**

Σκοπός (spec `docs/specs/phase-3b-evaluation.md`, §E7): 1–2 πραγματικές επιθέσεις από το Kali
(SSH brute force **t4**, HTTP flood) κατά του Victim, με background client traffic ανοιχτό,
detector `--detector llm gemma3:4b`, `--mitigate dry-run`, `--mac-bindings`, και παράλληλη
καταγραφή (capture). Μετά, replay των **rules** πάνω στο ίδιο capture για side-by-side χρονογραμμή.
**Καμία πραγματική μπλοκαρίσματος από τον LLM στη Φάση 3** (dry-run μόνο· το block ανήκει στη Φάση 4).
Το E7 **δεν είναι μετρική** — είναι επίδειξη ότι το live μονοπάτι δουλεύει end-to-end και πόσο γρήγορα.

Βάση κώδικα: **main `bf54e96`** (Phase 3A merged, 3B base). Prompt v2 frozen,
`prompt_hash ecb3d765b246…`.

Τοπολογία (από `docs/lab-setup.md`):

| VM | IP | Ρόλος στο E7 | iface host-only |
|----|----|-------------|-----------------|
| Attacker (Kali) | 192.168.56.10 | πηγή επιθέσεων (hydra t4, http_flood) | eth1 |
| Victim (Ubuntu 24.04) | 192.168.56.20 | στόχος (web + sshd) | enp0s8 |
| Defender (Ubuntu 26.04) | 192.168.56.30 | detector + capture | enp0s8 |
| Client (Ubuntu min) | 192.168.56.40 | background traffic | enp0s8 |
| Windows host | 192.168.56.1 | Ollama `:11434` (gemma3:4b) | — |

Το whitelist του detector είναι by default η `.1` (Windows) και η `.30` (Defender)· ο Victim `.20`
είναι protected host. Δηλαδή `.10`, `.20`, `.40` αξιολογούνται όλα.

---

## 1) RAM — ρύθμιση ΠΡΙΝ το run (host 8 GB, γνωστό)

Ο host έχει **8 GB** (γνωστό). Τα 4 VMs με τις αρχικές τιμές (Attacker 2048, Victim 2048, Defender
έως 4096, Client έως 2048) + Ollama (~4 GB) + Windows OS **δεν χωράνε**. Εφαρμόζεται από πριν μείωση.

**1α. Ρύθμισε RAM ανά VM — ΟΛΑ τα VMs ΣΒΗΣΤΑ** (παράθυρο: Windows PowerShell):
```powershell
VBoxManage list vms                          # πρώτα τα ακριβή ονόματα των VMs
VBoxManage modifyvm "Victim"   --memory 1024
VBoxManage modifyvm "Client"   --memory 768
VBoxManage modifyvm "Attacker" --memory 1536
VBoxManage modifyvm "Defender" --memory 2048
```
Έλεγχος:
```powershell
VBoxManage showvminfo "Victim"   --machinereadable | Select-String "^memory="
VBoxManage showvminfo "Client"   --machinereadable | Select-String "^memory="
VBoxManage showvminfo "Attacker" --machinereadable | Select-String "^memory="
VBoxManage showvminfo "Defender" --machinereadable | Select-String "^memory="
```
Αναμενόμενο: `memory=1024 / 768 / 1536 / 2048`. Σύνολο VMs = **5376 MB**· μένουν ~2.6 GB για
Ollama + Windows — οριακό, γι' αυτό ο έλεγχος 1γ.

**1β. Κλείσε VS Code / Claude Code και browser κατά το run.** Οι εντολές του run τρέχουν στα **SSH
παράθυρα** (PowerShell/terminal) προς τα VMs — δεν χρειάζεται IDE ή browser ανοιχτό. Κλείσ' τα για να
ελευθερωθεί RAM στον host.

**1γ. Φόρτωσε το μοντέλο, άνοιξε ΟΛΑ τα VMs, μέτρησε Available** (Windows):
```powershell
echo $env:OLLAMA_HOST          # πρέπει: 192.168.56.1:11434
ollama run gemma3:4b "ping"    # φορτώνει το μοντέλο· μετά Ctrl+D για έξοδο
# ξεκίνα και τα 4 VMs από το VirtualBox
Get-Counter '\Memory\Available MBytes'
```

### Κανόνας απόφασης

- **Available ≥ 800 MB** (όλα τα VMs ανοιχτά + μοντέλο φορτωμένο) → προχώρα.
- **Available < 800 MB → fallback (1): χωρίς το Client VM.** Μην ξεκινήσεις το Client· η επίδειξη
  τρέχει χωρίς background traffic. **ΑΠΟΚΛΙΣΗ από το spec E7** ("background client traffic on") —
  καταγράφεται ρητά στο τελικό note.

**1δ. Μέτρηση Available στη ΜΕΣΗ του run** (για το note): κατά τη διάρκεια επίθεσης (π.χ. στο HTTP
flood, ~150–180 s), σε παράθυρο Windows:
```powershell
Get-Counter '\Memory\Available MBytes'
```
Γράψε την τιμή στο note — δείχνει το περιθώριο RAM υπό πλήρες φορτίο.

---

## 2) Προετοιμασία (κώδικας, δικτύωση, prompt)

**2α. Κώδικας ανά VM** (απόφαση χρήστη 2026-10-25):
- **Defender: ΜΕΝΕΙ στο `phase-3b-eval`.** Εκεί έγινε commit το `scenarios/e7-demo.json` και το
  runbook — **δεν υπάρχουν στο `bf54e96`**. Τράβα τον commit στον Defender:
  ```bash
  cd ~/ptyxiaki && git fetch && git checkout phase-3b-eval && git merge --ff-only origin/phase-3b-eval
  git rev-parse --short HEAD        # ο commit του E7 — γράψ' τον στο τελικό note
  test -f scenarios/e7-demo.json && echo OK
  ```
- **Attacker (Kali) & Client: main `bf54e96`** (ff-only). Χρειάζονται μόνο τα traffic scripts
  (`ptyxiaki-traffic-agent`, `background.sh`, `http_flood.sh`, `ssh_bruteforce.sh`), που υπάρχουν στο
  `bf54e96`· το σενάριο διαβάζεται **μόνο** στον Defender, όχι σε Kali/Client.
  ```bash
  cd ~/ptyxiaki && git fetch && git checkout main && git merge --ff-only origin/main
  git rev-parse --short HEAD        # bf54e96
  ```

**2β. Ollama δεσμευμένο μόνο στο host-only (Windows):**
```powershell
echo $env:OLLAMA_HOST            # πρέπει: 192.168.56.1:11434  (ΠΟΤΕ 0.0.0.0 — δεν έχει auth)
ollama list                      # πρέπει να υπάρχει gemma3:4b
```

**2γ. Ο Defender φτάνει το Ollama** (παράθυρο: Defender):
```bash
curl -s http://192.168.56.1:11434/api/tags | head -c 200; echo
```
Αναμενόμενο: JSON με τα models (περιλαμβάνει `gemma3:4b`). Αν αποτύχει, ο detector θα βγει με exit 2.

**2δ. `mac-bindings.json` στον Defender** (δεν είναι στο repo· μόνο το example):
```bash
cd ~/ptyxiaki
test -f data/lab/mac-bindings.json && cat data/lab/mac-bindings.json
```
Αναμενόμενο: αρχείο με τις **πραγματικές** MAC και των 4 VMs. Αν λείπει:
```bash
cp data/lab/mac-bindings.example.json data/lab/mac-bindings.json
# μετά βάλε την πραγματική MAC κάθε VM: τρέξε  ip link show enp0s8  (eth1 στο Kali) σε κάθε VM
```
Οι placeholder `.10/.30/.40` του example ΔΕΝ δουλεύουν — χρειάζονται οι αληθινές MAC.

**2ε. Freeze guard / prompt.** Το live `--iface` δεν έχει αρχείο για έλεγχο (spec note 26), οπότε ο
freeze guard δεν ενεργοποιείται· η επιβεβαίωση γίνεται στο startup log του detector, που τυπώνει
`prompt v2 ecb3d765b246`. Θα το ελέγξουμε στο βήμα 4 (στο `run_log_llm.txt`).

**2στ. Σενάριο E7** (σύντομο, ~4 λεπτά). Committed στο repo ως `scenarios/e7-demo.json`:
```json
{
  "seed": 20261025,
  "benign": {"duration_s": 240, "web_users": 10, "think": [0.5, 2.0], "ssh_every_s": 120},
  "episodes": [
    {"at_s": 30,  "type": "SSH_BRUTEFORCE", "src": "192.168.56.10", "duration_s": 60, "args": {"tasks": 4}},
    {"at_s": 150, "type": "HTTP_FLOOD",     "src": "192.168.56.10", "duration_s": 30, "args": {"rate": 200, "keepalive": "on"}}
  ]
}
```
`tasks: 4` = η επίθεση **t4** (hydra -t 4). HTTP flood με keepalive on, 30 s. Background 240 s ώστε να
καλύπτει και τις δύο επιθέσεις. (Νέο demo σενάριο — επιτρεπτό· το E8 απαγορεύει αλλαγές σε prompt/
thresholds/labels/filter, όχι τη δημιουργία σεναρίου επίδειξης.)

**2ζ. Επιβεβαίωση σεναρίου με dry-run (ΔΕΝ στέλνει πακέτα)** (παράθυρο: Defender):
```bash
cd ~/ptyxiaki
python scripts/eval/run_scenario.py scenarios/e7-demo.json e7-demo --dry-run \
    --manifest ~/captures/e7-demo.manifest.jsonl
```
Αναμενόμενο: τυπώνει το χρονοδιάγραμμα (SSH_BRUTEFORCE @30s, HTTP_FLOOD @150s), την capture εντολή,
την benign εντολή, και γράφει manifest (scheduled times). Έλεγξε ότι οι εντολές δείχνουν target
`192.168.56.20`. **Αυτό το dry-run του orchestrator δεν στέλνει τίποτα — είναι ασφαλές.**

---

## 3) Ασφάλεια — απομόνωση δικτύου (ΠΡΙΝ από κάθε επίθεση)

Οι επιθέσεις είναι νόμιμες/ασφαλείς **μόνο** επειδή το lab είναι απομονωμένο (`docs/safety-checklist.md`).

**3α. Αποσύνδεσε το NAT (Adapter 1) σε ΟΛΑ τα VMs.** Προτιμότερο από το GUI (Settings → Network →
Adapter 1 → *Cable Connected* OFF). Εναλλακτικά από Windows, ανά VM ενώ τρέχουν:
```powershell
VBoxManage controlvm "Attacker" setlinkstate1 off
VBoxManage controlvm "Victim"   setlinkstate1 off
VBoxManage controlvm "Defender" setlinkstate1 off
VBoxManage controlvm "Client"   setlinkstate1 off
```

**3β. Επιβεβαίωση ότι ΔΕΝ υπάρχει internet — το ping ΠΡΕΠΕΙ να αποτυγχάνει** (παράθυρο: Attacker/Kali):
```bash
ping -c 2 -W 1 8.8.8.8
```
**Αναμενόμενο: αποτυχία** (`100% packet loss` ή `Network is unreachable`). Αν απαντήσει, το NAT είναι
ακόμα συνδεδεμένο — σταμάτα και αποσύνδεσέ το. (Ο orchestrator κάνει επίσης αυτόματα `lab_guard`:
αρνείται να ξεκινήσει αν το `8.8.8.8` απαντά ή αν ο στόχος είναι εκτός `192.168.56.0/24`.)

**3γ.** Επιβεβαίωσε ότι υπάρχει snapshot `clean` σε κάθε VM για επαναφορά μετά.

---

## 4) Σειρά εκτέλεσης — ΜΙΑ εντολή τη φορά

Χρειάζονται **3 τερματικά στον Defender** (capture, detector, orchestrator). Οι επιθέσεις είναι
σύντομες (~4 λεπτά συνολικά). Εκτέλεση με τη σειρά· περίμενε το αναμενόμενο αποτέλεσμα πριν το επόμενο.

| # | Παράθυρο | Εντολή | Αναμενόμενο |
|---|----------|--------|-------------|
| 4.1 | Defender · T1 (capture) | `cd ~/ptyxiaki && ./capture.sh e7-demo --bpf "not host 192.168.56.1"` | Ξεκινά tcpdump → `~/captures/e7-demo.pcap`. Τυπώνει ότι καταγράφει· άφησέ το να τρέχει. |
| 4.2 | Defender · T2 (detector) | (μία γραμμή, βλ. παρακάτω «Εντολή detector») | Φορτώνει gemma3:4b (~25 s), log δείχνει `prompt v2 ecb3d765b246`. Μένει σε αναμονή για traffic. |
| 4.3 | Defender · T2 | Έλεγξε την πρώτη γραμμή: `head -5 ~/captures/run_log_llm.txt` (σε 4ο shell) | Δείχνει τον capture buffer (33554432 = 32 MiB) και `prompt v2 ecb3d765b246`. **Αν δεν δείχνει ecb3d765, σταμάτα.** |
| 4.4 | Attacker · Kali | `ping -c 6 192.168.56.20` | Ο Defender «μαθαίνει» το binding του attacker ΠΡΙΝ την επίθεση (2 ήσυχα παράθυρα). Επιτυχία (ο Victim απαντά). |
| 4.5 | Defender · T3 (orchestrator) | (μία γραμμή, βλ. «Εντολή orchestrator») | `lab_guard` περνά (8.8.8.8 unreachable). Ξεκινά background στον `.40`, μετά @30s SSH_BRUTEFORCE, @150s HTTP_FLOOD. Γράφει manifest με **μετρημένους** χρόνους. |
| 4.6 | Defender · T3 | (τίποτα — περίμενε) | Στο ~240s τελειώνει το background και ο orchestrator βγαίνει· τυπώνει `wrote manifest (measured times)`. |
| 4.7 | Defender · T2 | `Ctrl+C` στον detector | Γράφει το summary στο τέλος του `run_log_llm.txt` (llm_decisions, queue-wait/inference p50/p95, llm_queue_dropped, capture_kernel_drops). |
| 4.8 | Defender · T1 | `Ctrl+C` στο capture | `capture.sh` κλείνει το `e7-demo.pcap` και εξάγει `e7-demo.jsonl`. Ανέφερε 0 kernel drops. |
| 4.9 | Windows (SSH→Client) | `ssh kostas@192.168.56.40 pgrep -af background.sh` | Καμία έξοδος (ο benign generator τελείωσε). Αν τρέχει: `ssh kostas@192.168.56.40 pkill -f background.sh`. Ο έλεγχος γίνεται **απευθείας στον Client**, όχι μέσω Kali. |

**Εντολή detector (βήμα 4.2, μία γραμμή):**
```bash
cd ~/ptyxiaki
sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1" \
    --detector llm --llm-model gemma3:4b \
    --mitigate dry-run --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/mitigation_llm.jsonl \
    2> ~/captures/run_log_llm.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee ~/captures/alerts_llm.jsonl
```
- `--cooldown 0`: κρατά κάθε παράθυρο (για καθαρή χρονογραμμή, όπως στο A4).
- Το timestamp-loop (από `docs/running-live.md`) βάζει wall-clock μπροστά σε κάθε alert — έτσι
  μετριέται ο χρόνος της **πρώτης απόφασης LLM**.
- `--mitigate dry-run`: κανένα πραγματικό block· τα events γράφονται στο `mitigation_llm.jsonl`.

**Εντολή orchestrator (βήμα 4.5, μία γραμμή):**
```bash
cd ~/ptyxiaki
python scripts/eval/run_scenario.py scenarios/e7-demo.json e7-demo \
    --manifest ~/captures/e7-demo.manifest.jsonl \
    --attacker-key ~/.ssh/ptyxiaki-traffic-attacker \
    --client-key ~/.ssh/ptyxiaki-traffic-client
```
Τα δύο `--*-key` είναι **υποχρεωτικά** (αλλιώς πέφτει σε password login και η forced command αποτυγχάνει).

### Replay των rules στο ίδιο capture (μετά)

| # | Παράθυρο | Εντολή | Αναμενόμενο |
|---|----------|--------|-------------|
| 4.10 | Defender · T2 | (μία γραμμή, «Εντολή rules replay») | Τρέχει τον rule detector πάνω στο `e7-demo.pcap` με realtime pacing· γράφει `alerts_rules.jsonl`. |

**Εντολή rules replay (μία γραμμή):**
```bash
cd ~/ptyxiaki
sudo .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/e7-demo.pcap --pcap-realtime \
    --detector rules \
    --mitigate dry-run --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
    --cooldown 0 --mitigation-log ~/captures/mitigation_rules.jsonl \
    2> ~/captures/run_log_rules.txt > ~/captures/alerts_rules.jsonl
```
Ίδιο capture, ίδιο dry-run/mac-bindings, χωρίς τις επιλογές LLM. Έτσι η σύγκριση είναι στα ίδια δεδομένα.

---

## 5) Τι καταγράφεται (για το note)

Από το **manifest** `e7-demo.manifest.jsonl` (μετρημένοι χρόνοι):
- **Έναρξη κάθε επίθεσης** (`t_start`, `t_end`): SSH_BRUTEFORCE t4 και HTTP_FLOOD.

Από το **`alerts_llm.jsonl`** (με wall-clock prefix από το timestamp-loop):
- **Πρώτη απόφαση LLM**: το πρώτο alert SSH_BRUTEFORCE — `window_end`, το `reason` του μοντέλου, και ο
  wall-clock χρόνος που βγήκε. Ομοίως το πρώτο alert για το HTTP flood (ο LLM μπορεί να το πει
  HTTP_FLOOD ή άλλη κλάση — καταγράφουμε ό,τι λέει).

Από το τέλος του **`run_log_llm.txt`** (summary):
- **Queue wait p50/p95** και **inference p50/p95** (ms).
- **Drops**: `llm_queue_dropped` (γεμάτη ουρά), `llm_parse_failures`, `llm_transient_errors`,
  `llm_abandoned`, και `capture_kernel_packets` / `capture_kernel_drops` (αν >0, το capture
  υπομετρά — σημειώνεται).
- `llm_decisions`, `llm_skipped_filtered`.

Από το **`mitigation_llm.jsonl`** (dry-run):
- **Ποιες IP θα μπλοκάρονταν**: τα events block (dry-run) με `ipmac: verified` — αναμένεται ο
  attacker `.10`. Ο Victim `.20` περνά τον filter (protected) αλλά τον κόβει ο never-block guard
  (`ipmac: null`). Καταγράφεται ότι **κανένα πραγματικό block δεν έγινε** (Φάση 3).

**Χρονογραμμή side-by-side** (manifest + alerts_llm + alerts_rules):

| Γεγονός | manifest `t_start` | 1ο alert RULES (`alerts_rules`) | 1ο alert LLM (`alerts_llm`, wall-clock) |
|---|---|---|---|
| SSH_BRUTEFORCE t4 | … | … | … |
| HTTP_FLOOD | … | … | … |

Συμπληρώνεται από τα αρχεία μετά το run (όπως ο πίνακας στο `a4-live-replay-2026-10-19.md`). Αναμένεται,
όπως στο A4: ο LLM αποφασίζει νωρίς στην αρχή αλλά μένει πίσω (queue wait μεγαλώνει) σε παρατεταμένη
επίθεση — το gemma3:4b δεν προλαβαίνει τον live ρυθμό (~4 s/inference).

---

## 6) Τι μπαίνει στο repo / commit

Raw αρχεία → νέος φάκελος `experiments/llm/e7/` (όπως το `experiments/llm/a4/`):
- `run_log_llm.txt`, `alerts_llm.jsonl`, `mitigation_llm.jsonl`
- `run_log_rules.txt`, `alerts_rules.jsonl`, `mitigation_rules.jsonl`
- `e7-demo.manifest.jsonl`

Committed επίσης:
- `scenarios/e7-demo.json` (το demo σενάριο)
- `experiments/llm/e7-live-demo-note.md` — το note επίδειξης (B5): σύνοψη, ο πίνακας χρονογραμμής, ο
  **commit του Defender** (`git rev-parse` από §2α), οι τιμές RAM των VMs + Available (startup και
  mid-run, §1γ/§1δ), τυχόν αποκλίσεις από §1 (π.χ. χωρίς Client), και το SHA-256 του PCAP.
- Το ίδιο το runbook (`experiments/llm/e7-live-demo-runbook.md`).

**ΔΕΝ** μπαίνει στο commit:
- `e7-demo.pcap` (μεγάλο· σύμβαση Phase 2D — μένει τοπικά στον Defender). Αντ' αυτού κατέγραψε το hash:
  ```bash
  sha256sum ~/captures/e7-demo.pcap
  ```
  και γράψ' το στο note.
- `e7-demo.jsonl` (extracted records· τοπικό).
- `data/lab/mac-bindings.json` (περιέχει πραγματικές MAC· gitignored — μόνο το example είναι tracked).

Commit message (παράδειγμα, στο branch εργασίας):
```
Phase 3B E7: live demo note (B5) — gemma3:4b dry-run, SSH t4 + HTTP flood
```

---

## Αποφάσεις (εγκρίθηκαν 2026-10-25)

1. **Σενάριο**: `scenarios/e7-demo.json` ως έχει (SSH t4 60 s @30s, HTTP flood 200 rps keepalive 30 s
   @150s, background 240 s). Committed πριν το run.
2. **Βάση κώδικα**: Defender στο `phase-3b-eval` (έχει το `e7-demo.json` + runbook)· Kali/Client στο
   main `bf54e96` (ff-only). Ο commit του Defender γράφεται στο note.
3. **RAM**: host 8 GB· προ-ρύθμιση Victim 1024 / Client 768 / Attacker 1536 / Defender 2048 MB.
   Κανόνας Available ≥ 800 MB· αλλιώς fallback χωρίς Client (απόκλιση, καταγεγραμμένη). Μέτρηση
   Available και στη μέση του run για το note.
