# Runbook B3 — live κονσόλα με replay του A7 (Φάση 4Β)

**Κατάσταση: 1η προσπάθεια 04/11/2026 (Defender στον `bcd5d7b`), σημείωση `experiments/dashboard/b3-attempt1-2026-11-04.md`: ο detector δούλεψε, η κονσόλα όχι (bug 1, διορθώθηκε). Επόμενη: 2η προσπάθεια.** Κλάδος `phase-4b-dashboard`, ο τελευταίος commit του.

**2η προσπάθεια.**
- Νέος φάκελος `~/captures/b3-2` (στα Windows `experiments\dashboard\b3-2`). Ο `~/captures/b3` της 1ης μένει όπως είναι. Όλες οι εντολές παρακάτω γράφουν ήδη `b3-2`.
- Από το §0 χρειάζονται **μόνο** το push / checkout του §0.2 (χωρίς το `pip install` και τον έλεγχο εκδόσεων, που έγιναν στην 1η) και τα tests του §0.3 (κανόνας 0 failed, 0 skipped). Τα §0.1, §0.4 και §0.5 δεν ξαναγίνονται· ο έλεγχος NAT off της §0.5 ισχύει ακόμα αν δεν άνοιξε NAT από τότε.
- Στην κονσόλα: όσο είναι ανοιχτό το παράθυρο επιβεβαίωσης η σελίδα δεν ανανεώνεται· ξαναρχίζει μετά από «Ναι», «Όχι» ή κλείσιμο. Μετά το «Ναι» η απάντηση του detector φαίνεται πάνω από τα εκκρεμή (εγκρίθηκε / ο detector το αρνήθηκε, π.χ. «έληξε»).
Spec: `docs/specs/phase-4b-dashboard.md` (B3, B3b, τροποποιήσεις Τ2, Τ5, Τ6, Τ9, Τ10, Τ11).

B3: υβριδικό 4b H1b, `--pcap-realtime` του `~/captures/a7-demo.pcap`, `--llm-block approve`, πραγματικό mitigation προς τον agent του Victim
(το replay δεν στέλνει κίνηση στον Victim: το block δοκιμάζει τη διαδρομή ελέγχου, όχι την αποκοπή κίνησης), TTL 120 s. Μηχανές: Defender,
Victim, Ollama στα Windows. **Χωρίς Kali και client .40.**

## Παράθυρα

| Παράθυρο | Πού | Τι τρέχει | Prompt |
|---|---|---|---|
| **PowerShell 1** | Windows | SSH tunnel προς τη σελίδα (μένει ανοιχτό) | `PS C:\Users\kostas>` |
| **PowerShell 2** | Windows → `ssh kostas@192.168.56.30` | η σελίδα (Streamlit) | `kostas@defender:~$` |
| **PowerShell 3** | Windows → `ssh kostas@192.168.56.30` | ο detector | `kostas@defender:~$` |
| **PowerShell 4** | Windows, και `ssh` στον Defender όπου γράφεται | Ollama, RAM, έλεγχοι, `status` / `flush` του agent | `PS C:\Users\kostas\Desktop\Claude_project.V1>` ή `kostas@defender:~$` |
| **Victim** | κονσόλα του VM στο VirtualBox | μόνο ο έλεγχος NAT (§0.5) | `kostas@Victim:~$` (επιβεβαιώνεται στο lab) |

Κάθε εντολή παρακάτω γράφεται μαζί με το prompt όπου τρέχει. Αν το όνομα του host στο prompt διαφέρει, μετράει η μηχανή, όχι το όνομα.
Στο PowerShell 2 και 3 η μεταβλητή `RUN` ορίζεται **σε κάθε παράθυρο** (κάθε `ssh` είναι νέο shell).

---

## 0. Προετοιμασία (μία φορά, με NAT on μόνο στον Defender)

**0.1 NAT on στον Defender.** VirtualBox → Defender → Devices → Network → Adapter 1 (NAT, `enp0s3`): **Connect Network Adapter**
(`docs/lab-setup.md`). Ο host-only adapter 2 (`enp0s8`) μένει όπως είναι.

**0.2 Κώδικας στον Defender: push από τα Windows, όχι pull.**
```powershell
PS C:\Users\kostas\Desktop\Claude_project.V1> git status --short                      # κενό
PS C:\Users\kostas\Desktop\Claude_project.V1> git push defender phase-4b-dashboard
```
```bash
kostas@defender:~$ cd ~/ptyxiaki
kostas@defender:~/ptyxiaki$ git status --short            # κενό· αλλιώς σταμάτα πριν από το checkout
kostas@defender:~/ptyxiaki$ git checkout phase-4b-dashboard
kostas@defender:~/ptyxiaki$ git log -1 --oneline          # ο ίδιος με `git log -1` στα Windows: γράψ' τον στο note
kostas@defender:~/ptyxiaki$ git status --short            # κενό
kostas@defender:~/ptyxiaki$ .venv/bin/pip install -e '.[dashboard]' pytest
kostas@defender:~/ptyxiaki$ .venv/bin/python -c "import streamlit, altair; print(streamlit.__version__, altair.__version__)"   # 1.66.1 ...
```

**0.3 Tests του Τ9 στον Defender, πριν από το run** (ως `kostas`, ΟΧΙ sudo: ο έλεγχος ιδιοκτήτη θέλει απλό χρήστη). Και τα 6 tests που
στα Windows παραλείπονται (POSIX only) είναι στο `tests/test_approval.py`:
- `test_console_dir_refuses_a_symlink_a_wrong_mode_or_owner` (Τ9)
- `test_console_dir_never_follows_a_request_symlink` (Τ9)
- `test_audit_append_refuses_a_hard_link` (review, #6)
- `test_stats_file_replaces_a_planted_symlink_and_never_writes_through_it` (Τ11, Β)
- `test_records_log_refuses_a_symlink_or_a_hard_link` (Τ11, Β)
- `test_an_output_folder_that_is_a_symlink_is_refused` (Τ11, Β)
```bash
kostas@defender:~/ptyxiaki$ .venv/bin/python -m pytest -q -rs tests/test_approval.py
```
Κανόνας: **0 failed και 0 skipped**· ο αριθμός των passed γράφεται στο note όπως βγει. Αν κάποιο αποτύχει ή παραλειφθεί, **δεν τρέχουμε** το B3.

**0.4 Feature records του A7 στο `data/lab/a7/`** (spec Τ3· για τα γραφήματα ρυθμού πακέτων και ζωνών του a7 στην Αξιολόγηση):
```bash
kostas@defender:~/ptyxiaki$ mkdir -p data/lab/a7 && cp ~/captures/a7-demo.jsonl data/lab/a7/
kostas@defender:~/ptyxiaki$ sha256sum ~/captures/a7-demo.jsonl data/lab/a7/a7-demo.jsonl     # ίδιο hash και στα δύο
kostas@defender:~/ptyxiaki$ wc -l data/lab/a7/a7-demo.jsonl                                  # 536 (σημείωση A7)
```
```powershell
PS C:\Users\kostas\Desktop\Claude_project.V1> New-Item -ItemType Directory -Force data\lab\a7 | Out-Null
PS C:\Users\kostas\Desktop\Claude_project.V1> scp kostas@192.168.56.30:ptyxiaki/data/lab/a7/a7-demo.jsonl data\lab\a7\
PS C:\Users\kostas\Desktop\Claude_project.V1> (Get-FileHash -Algorithm SHA256 data\lab\a7\a7-demo.jsonl).Hash.ToLower()   # ίδιο με τον Defender
```
Γράψε το hash, τη μέρα και τις γραμμές στο `data/lab/a7/README.md`.

**0.5 NAT off παντού και έλεγχος** (`docs/safety-checklist.md`). Αποσύνδεσε το Adapter 1 του Defender (Connect Network Adapter
ξε-τσεκαρισμένο). Ο Victim πρέπει να έχει επίσης το NAT αποσυνδεδεμένο.
```bash
kostas@defender:~$ ip route                                   # μόνο 192.168.56.0/24, καμία default route μέσω NAT
kostas@defender:~$ ping -c 1 -W 2 8.8.8.8 || echo "OK: no internet"
```
```bash
kostas@Victim:~$ ping -c 1 -W 2 8.8.8.8 || echo "OK: no internet"    # ΠΡΕΠΕΙ να αποτύχει
```
Αν απαντήσει κάποιο ping, σταμάτα και αποσύνδεσε το NAT.

---

## 1. Tunnel (PowerShell 1)

Η σελίδα ακούει **μόνο** σε `127.0.0.1:8501` του Defender (Τ6). Δεν υπάρχει TLS: την κρυπτογράφηση τη δίνει το SSH (αλλαγή D7/D10, 03/11).
```powershell
PS C:\Users\kostas> ssh -N -L 8501:localhost:8501 kostas@192.168.56.30
```
Μένει ανοιχτό ως το τέλος. Η σελίδα δεν τρέχει ποτέ με `sudo` και αρνείται το `--console` αν το `server.address` δεν είναι `127.0.0.1`.

## 2. Κωδικός της κονσόλας (μία φορά, PowerShell 2)

```bash
kostas@defender:~$ cd ~/ptyxiaki && .venv/bin/python -m ptyxiaki.dashboard.passwd   # getpass δύο φορές → ~/.config/ptyxiaki/console.scrypt (600)
```
Ο κωδικός δεν γράφεται ποτέ σε εντολή, αρχείο του repo ή chat.

---

## 3. Εκτέλεση B3: με τη σειρά, μία εντολή τη φορά

Σειρά: **Ollama και RAM → φάκελος και agent καθαρός → σελίδα → σύνδεση στην κονσόλα → detector.** Ο detector ξεκινά τελευταίος, ώστε ο
χειριστής να είναι ήδη συνδεδεμένος όταν βγει το πρώτο εκκρεμές (TTL εκκρεμούς 120 s).

| # | Παράθυρο | Εντολή | Αναμενόμενο |
|---|---|---|---|
| 3.1 | PowerShell 4 | §3α Ollama | `gemma3:4b` φορτωμένο· ο Defender βλέπει το Ollama |
| 3.2 | PowerShell 4 | §3β RAM (Windows και Defender) | γράψε `FreeMB` και `free -m` (αρχή) |
| 3.3 | PowerShell 2 | §3γ φάκελος του run | `drwx------ kostas kostas` για `console` και `console/requests` |
| 3.4 | PowerShell 4 (ssh Defender) | §3δ agent καθαρός | `flush` πετυχαίνει, `status` χωρίς blocks |
| 3.5 | PowerShell 2 | §3ε σελίδα | `URL: http://127.0.0.1:8501` |
| 3.6 | browser (Windows) | `http://localhost:8501` → **Απόκριση** → κωδικός της §2 | «Συνδεδεμένος: kostas»· προειδοποιήσεις «δεν υπάρχει» για τα αρχεία είναι αναμενόμενες ως το 3.7. Μετά το πρώτο record η μπάρα γράφει «LIVE · b3-2 · χρόνοι κίνησης μετατοπισμένοι κατά +Χ» |
| 3.7 | PowerShell 3 | §3ζ detector | ο detector ξεκινά το replay (~12½ λεπτά· τα πρώτα ~3½ είναι ησυχία, δες τη σημείωση κάτω από το §3ζ) |
| 3.8 | PowerShell 4 (ssh Defender) | §3η αρχή του `run_log.txt` | οι γραμμές του §3η· αλλιώς Ctrl+C στο PowerShell 3 και σταμάτα |
| 3.9 | browser | §3θ ενέργειες | εγκρίσεις .10, απορρίψεις .40, ένα unblock με `status` πριν και μετά |
| 3.10 | PowerShell 3 | (περίμενε) | στο τέλος του PCAP ο detector τελειώνει μόνος του και γράφει το summary |
| 3.11 | PowerShell 4 | §3ι κλείσιμο | `status`, `flush`, `status`· RAM τέλους |
| 3.12 | PowerShell 2 | Ctrl+C | η σελίδα κλείνει· PowerShell 1: Ctrl+C στο tunnel |

**3α. Ollama: προφόρτωμα και έλεγχος** (όπως στο 0ε του A7):
```powershell
PS C:\Users\kostas> echo $env:OLLAMA_HOST          # 192.168.56.1:11434 (ΠΟΤΕ 0.0.0.0)
PS C:\Users\kostas> ollama --version               # γράψ' το στο note
PS C:\Users\kostas> ollama list                    # gemma3:4b, ID 68ceab7e468a
PS C:\Users\kostas> ollama run gemma3:4b "ping"    # φορτώνει το μοντέλο· μετά Ctrl+D
PS C:\Users\kostas> ollama ps                      # gemma3:4b φορτωμένο
PS C:\Users\kostas> ssh kostas@192.168.56.30
```
```bash
kostas@defender:~$ curl -s http://192.168.56.1:11434/api/tags | head -c 200; echo     # JSON με το gemma3:4b
```

**3β. RAM** (αρχή· ξανά στο §3ι):
```powershell
PS C:\Users\kostas> [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1KB)   # MB ελεύθερα
```
```bash
kostas@defender:~$ free -m
```

**3γ. Φάκελος του run και της κονσόλας** (PowerShell 2, ως `kostas`, ΟΧΙ sudo):
```bash
kostas@defender:~$ RUN=~/captures/b3-2
kostas@defender:~$ mkdir -p $RUN/console/requests && chmod 700 $RUN/console $RUN/console/requests
kostas@defender:~$ ls -ld $RUN/console $RUN/console/requests      # drwx------ kostas kostas και τα δύο
```
Ο detector ελέγχει στην εκκίνηση (Τ9): όχι symlink, ιδιοκτήτης ο `--console-user`, mode 0700· αλλιώς exit 2 με `console folder refused`.
Τα `--stats-file` και `--records-log` γράφονται με την ίδια προστασία (Τ11)· αν ο φάκελος λείπει ή δεν είναι ασφαλής, exit 2 με
`dashboard output could not open`, πριν ξεκινήσει οτιδήποτε.

**3δ. Agent του Victim καθαρός** (PowerShell 4, ssh στον Defender· όπως το 0ζ του A7):
```bash
kostas@defender:~$ cd ~/ptyxiaki && RUN=~/captures/b3-2
kostas@defender:~/ptyxiaki$ pkill -f ptyxiaki-ssh- ; sleep 1
kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate flush  --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw | tee -a $RUN/status.txt
```
Αναμένεται: το `flush` πετυχαίνει· το `status` δείχνει άδειο `blocklist`. Αν αποτύχει η σύνδεση στο :2222, σταμάτα: ο agent sshd του
Victim δεν τρέχει (`docs/lab-setup.md`).

**3ε. Σελίδα** (PowerShell 2, ως `kostas`, ΟΧΙ sudo· από τη ρίζα του repo, για το `.streamlit/config.toml`):
```bash
kostas@defender:~$ cd ~/ptyxiaki && RUN=~/captures/b3-2
kostas@defender:~/ptyxiaki$ .venv/bin/streamlit run src/ptyxiaki/dashboard/app.py \
    --server.address 127.0.0.1 --server.headless true --browser.gatherUsageStats false \
    -- --live-dir $RUN --manifest ~/captures/a7/a7-demo.manifest.jsonl --console
```
Μετά, στον browser των Windows: `http://localhost:8501` → **Απόκριση** → σύνδεση με τον κωδικό της §2.

**3ζ. Detector** (PowerShell 3, T2):
```bash
kostas@defender:~$ cd ~/ptyxiaki && RUN=~/captures/b3-2
kostas@defender:~/ptyxiaki$ sudo -v
kostas@defender:~/ptyxiaki$ sudo .venv/bin/python -m ptyxiaki.detect.rules --pcap ~/captures/a7-demo.pcap --pcap-realtime \
    --detector hybrid --llm-model gemma3:4b \
    --mitigate ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw --block-ttl 120 \
    --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json --cooldown 0 \
    --llm-block approve --console-dir $RUN/console --console-user kostas --pending-ttl 120 --reject-silence 600 \
    --mitigation-log $RUN/mitigation.jsonl --hybrid-log $RUN/hybrid-log.jsonl \
    --records-log $RUN/records.jsonl --stats-file $RUN/stats.json \
    2> $RUN/run_log.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee $RUN/alerts.jsonl
```
Το `RUN` και το `~` αναπτύσσονται από το shell του `kostas` πριν από το `sudo`, άρα όλες οι διαδρομές είναι `/home/kostas/...`.

**Ησυχία στην αρχή του PCAP.** Το `a7-demo.pcap` ξεκινά στις 14:21:02Z (η καταγραφή άρχισε πριν από τον orchestrator), η κίνηση στις ~14:24:30Z και τελειώνει στις 14:33:40Z. Με `--pcap-realtime` τα πρώτα ~3½ λεπτά δεν έρχεται σχεδόν τίποτα (6 records από .20/.30/.40) και η σελίδα μένει άδεια· αυτό είναι αναμενόμενο, όχι κόλλημα. Όλο το replay κρατά ~12½ λεπτά (B3 04/11: 758 s). Οι χρόνοι του §3θ μετριούνται από την αρχή της κίνησης: πρόσθεσε ~3½ λεπτά για χρόνο από την εκκίνηση του detector.

**3η. Αρχή του `run_log.txt`** (PowerShell 4, ssh στον Defender):
```bash
kostas@defender:~/ptyxiaki$ head -20 $RUN/run_log.txt
```
Πρέπει να φαίνονται:
- `hybrid zones 81cb65316363 (frozen)`·
- `LLM gemma3:4b ... loaded`, `prompt v2 ecb3d765b246`·
- `mitigation ready via ssh://kostas@192.168.56.20:2222 ...: ttl 120 s`·
- `console: approvals in /home/kostas/captures/b3-2/console (pending 120 s, reject silence 600 s)`;
- `pcap-realtime: wall time = traffic time + X s (the dashboard shifts the traffic times it shows by this)`: γράψε το X στο note (spec, τροποποίηση 03/11 «ρολόι του replay»)·
- καμία γραμμή `ERROR`.

**3θ. Ενέργειες στην κονσόλα (browser, σελίδα Απόκριση).** Κάθε ενέργεια ζητά επιβεβαίωση· η απάντηση φαίνεται στο Ημερολόγιο (audit) και στη
ροή γεγονότων. Ένα εκκρεμές λήγει 120 s μετά την τελευταία ανανέωσή του.
- **.10, SSH** (~60–120 s από την αρχή της κίνησης, ~4½–5½ λεπτά από την εκκίνηση): **Έγκριση block** σε κάθε εκκρεμές του .10. Το block λήγει μόνο του μετά από 120 s.
- **.40, HTTP** (όποτε βγει): **Απόρριψη (ψευδής)** σε κάθε εκκρεμές του .40. Η επιβεβαίωση γράφει «σιγούν για 10′».
- **.10, HTTP** (~360–390 s από την αρχή της κίνησης, ~9½–10 λεπτά από την εκκίνηση): **Έγκριση block**.
- **Ένα unblock: ο .10, ~20 s μετά το block του HTTP**, με `status` πριν και μετά (PowerShell 4, ssh στον Defender):
  ```bash
  kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw | tee -a $RUN/status.txt   # πριν: ο .10 στο blocklist
  ```
  Στη σελίδα: Απόκριση → Ενεργά blocks → **Unblock** στον .10 → Ναι. Μετά:
  ```bash
  kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw | tee -a $RUN/status.txt   # μετά: ο .10 δεν είναι στο blocklist
  ```
  Στο Ημερολόγιο: `unblock` / `unblocked`. Στο `mitigation.jsonl`: ένα `"event": "unblocked"` για τον .10.

**3ι. Κλείσιμο** (μετά το summary στο PowerShell 3· PowerShell 4, ssh στον Defender, όπως το 2α του A7):
```bash
kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw | tee -a $RUN/status.txt
kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate flush  --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw
kostas@defender:~/ptyxiaki$ .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw   # κανένα block
kostas@defender:~/ptyxiaki$ free -m
```
```powershell
PS C:\Users\kostas> [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1KB)
```

**3κ. Μετρήσεις** (α)–(η) του B3:
- (α) καθυστέρηση σελίδας ≤ ~3 s πίσω από τα logs (ώρα της κάρτας / του γεγονότος στη σελίδα έναντι της γραμμής του log);
- (β) από το `mitigation.jsonl`: `block_pending` / `pending_approved` / `pending_rejected` / `pending_expired` ανά IP;
- (γ) `pending_approved.t` − το `t` του πρώτου `block_pending` του ίδιου `id` (χρόνος αντίδρασης)· **attack→block με έγκριση** με τη
  μετατόπιση του replay (spec, τροποποίηση 03/11 «ρολόι του replay»), μετά την αντιγραφή της §3λ:
  ```powershell
  PS C:\Users\kostas\Desktop\Claude_project.V1> .venv\Scripts\python -c "from ptyxiaki.dashboard import soc; r = soc.LiveSource('experiments/dashboard/b3-2', 'experiments/hybrid/a7/a7-demo.manifest.jsonl').load(); k = soc.kpis(r, r.end); print('offset', r.traffic_offset); print('attack->decision', k.mttd_parts); print('attack->block', k.ttb_parts)"
  ```
  Το `offset` πρέπει να είναι ίδιο με το X της §3η. `attack->decision`: με approve μετρά ως τη δημιουργία του εκκρεμούς (spec,
  τροποποίηση 04/11), σύγκριση με 15,2 / 7,0 s του T8 του A7 (1η προσπάθεια: 11,5 / 7,1 s). `attack->block`: σύγκριση με 14,9 / 7,1 s του A7· το replay αφήνει έξω την καθυστέρηση σφράγισης του
  παραθύρου (~0,5–2,5 s live), άρα ο χρόνος βγαίνει λίγο μικρότερος· γράφεται στο note·
- (δ) ο .40 χωρίς block· (ε) τα `status` συμφωνούν με την κονσόλα· (στ) `$RUN/console/audit.jsonl` πλήρες·
- (ζ) στο summary: `llm_queue_dropped` 0, `llm_queue_wait_p95_ms` της τάξης A4/A7 (τροποποίηση Τ5)· (η) RAM αρχής και τέλους.

**3λ. Αντιγραφή στα Windows:**
```powershell
PS C:\Users\kostas\Desktop\Claude_project.V1> New-Item -ItemType Directory -Force experiments\dashboard\b3-2 | Out-Null
PS C:\Users\kostas\Desktop\Claude_project.V1> scp "kostas@192.168.56.30:captures/b3-2/*.*" experiments\dashboard\b3-2\
PS C:\Users\kostas\Desktop\Claude_project.V1> scp kostas@192.168.56.30:captures/b3-2/console/audit.jsonl experiments\dashboard\b3-2\
```
Το `records.jsonl` είναι μεγάλο και μένει στον Defender, αν δεν χρειαστεί.

### Κανόνες απόφασης

| Αν | Τι κάνουμε |
|---|---|
| Τα tests της §0.3 δεν δίνουν 0 failed και 0 skipped | Δεν τρέχουμε. |
| Κάποιο ping της §0.5 απαντά | Σταμάτα, αποσύνδεσε το NAT. |
| Ο detector βγαίνει με exit 2 ή λείπουν γραμμές της §3η | Σταμάτα. Τίποτα δεν έχει μπλοκαριστεί. |
| Η σελίδα ζητά ξανά κωδικό | Αποσύνδεση μετά από 10′ χωρίς ενέργεια (Τ6): ξανά σύνδεση. 5 λάθος κωδικοί κλειδώνουν για 5′. |
| Ένα εκκρεμές του .10 έληξε πριν την έγκριση | Γράφεται στο (β)· το run συνεχίζει. |
| Ο .40 μπλοκαρίστηκε | Γράφεται (δ). Unblock μόνο αν το ζητήσει ο χρήστης, και γράφεται. |
| `blocks_failed` > 0 ή `ssh_master_restarts` > 0 | Το run συνεχίζει· γράφεται με τις ώρες από το `run_log.txt`. |

---

## 4. B3b (προαιρετικό) — πλήρες live run όπως το A7, με έγκριση

Scenario `scenarios/a7-demo.json`, όλα τα VMs (Kali, Victim, Defender, client .40), NAT off σε όλα. Ο έλεγχος NAT του 0δ του A7 ισχύει σε
όλα: στον Kali, στον Victim και στον .40, `ping -c 1 -W 2 8.8.8.8` πρέπει να αποτύχει, πριν από τις επιθέσεις.

**Έλεγχος RAM πριν την εκκίνηση (υποχρεωτικός).** Άνοιξε όλα τα VMs, το tunnel (PowerShell 1) και τον browser στο `http://localhost:8501`,
και μέτρα:
```powershell
PS C:\Users\kostas> [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1KB)   # MB ελεύθερα
```
**Αν είναι < 800 MB, ΔΕΝ τρέχουμε.** Κλείσε ό,τι άλλο είναι ανοιχτό και μέτρα ξανά. Γράψε την τιμή στη σημείωση του run.

Ίδια σειρά με το B3: Ollama (§3α) → φάκελος και agent καθαρός (§3γ, §3δ, με `RUN=~/captures/b3b`) → σελίδα (§3ε) → σύνδεση → detector →
capture και orchestrator όπως στο A7 (1.1, 1.2, 1.6 του `experiments/hybrid/a7-runbook.md`, με `~/captures/b3b`). Detector (PowerShell 3):
```bash
kostas@defender:~$ cd ~/ptyxiaki && RUN=~/captures/b3b
kostas@defender:~/ptyxiaki$ sudo -v
kostas@defender:~/ptyxiaki$ sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1" \
    --detector hybrid --llm-model gemma3:4b \
    --mitigate ssh://kostas@192.168.56.20:2222 --ssh-key ~/.ssh/ptyxiaki_fw --block-ttl 120 \
    --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json --cooldown 0 \
    --llm-block approve --console-dir $RUN/console --console-user kostas --pending-ttl 120 --reject-silence 600 \
    --mitigation-log $RUN/mitigation.jsonl --hybrid-log $RUN/hybrid-log.jsonl \
    --records-log $RUN/records.jsonl --stats-file $RUN/stats.json \
    2> $RUN/run_log.txt \
    | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done | tee $RUN/alerts.jsonl
```
Live όλοι οι χρόνοι είναι η ώρα του run (κανένα θέμα ρολογιού).
- Ενέργειες χρήστη: **εγκρίνει** κάθε εκκρεμές του .10, **απορρίπτει** κάθε εκκρεμές του .40. Στο τέλος `status`, `flush`, `status` (§3ι)
  και `free -m`.
- Μετρήσεις:
  - attack→block με έγκριση για SSH και HTTP, έναντι 14,9 s και 7,1 s του A7 (`measure.py` με το mitigation log, όπως στο A7)·
  - blocks του .40 = 0·
  - `curl failed` του .40 ≈ 0, έναντι 801 στο A7 (ίδια μέτρηση με τη σημείωση του A7)·
  - ελεύθερη RAM του host και `free -m` του Defender πριν και στο τέλος.
