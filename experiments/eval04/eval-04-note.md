# Φάση 5Δ: note του eval-04 (λήψη 29/11/2026, A4)

Εδώ γράφονται ο τεχνικός έλεγχος της λήψης (N9 και τροποποίηση 2026-11-27 (d)), οι ετικέτες και κάθε απόκλιση
από το runbook `experiments/eval04/a4-runbook.md`, με ημερομηνία. Κανένας ανιχνευτής δεν έτρεξε πριν από τον
έλεγχο ούτε ως το τέλος αυτού του note (A5 δεν έχει ξεκινήσει).

## Λήψη

- 29/11/2026, πρώτη προσπάθεια. Δεν έγινε επανάληψη (3.19).
- Κλάδος `phase-5d-realistic-benign`, ετικέτα `prereg-eval-04` (`3001d0d`). Μετά την ετικέτα υπάρχει μόνο ο
  commit του runbook (`605a9bd`), που δεν αλλάζει κώδικα.
- `capture.sh eval-04 --bpf "not host 192.168.56.1"` και ο orchestrator του 2.4. Mitigation off.
- Διάστημα των μερών (manifest, UTC): 19:43:21–20:13:21. Μέρη: N 19:43:21–19:48:21 · F1 –19:50:21 · N2 –19:51:21 ·
  F2 –19:52:21 · N3 –19:54:21 · B1 –19:55:21 · N4 –19:57:21 · B2 –19:58:21 · N5 –20:03:21 · A –20:12:21 ·
  N6 –20:13:21.
- PCAP: `7ea88ec8d465baf34c0c8b78f359a60aab7e5d1712dba230062b8ed9096509df` (3.12). Το αντίγραφο στο
  `E:\ptyxiaki-data\eval04\eval-04.pcap` (387.372.942 bytes) δίνει το ίδιο hash (4.7, ξαναμετρήθηκε 30/11).
- Αρχεία του ελέγχου στο `experiments/eval04/a4-check/`: `eval-04.orchestrator.log`, `eval-04.tcpdump.txt`,
  `eval-04.check-windows.txt`, `eval-04.check-vboxlog.txt`, `eval-04.pcap.sha256`, `eval-04-vmstat.txt`,
  `eval-04-access-codes.txt`. Τα τέσσερα `VBox.log` στο `E:\ptyxiaki-data\eval04\vbox\`.
- Το `eval-04.check-vboxlog.txt` είναι UTF-16 LE με BOM (το `Tee-Object` του PowerShell 5.1). Το περιεχόμενο
  είναι σωστό· για `grep` θέλει μετατροπή.

## Τεχνικός έλεγχος (§3 του runbook)

Οι τιμές 3.1–3.8, 3.10, 3.12 και 3.14 ξαναμετρήθηκαν στα Windows από τα αντίγραφα των αρχείων (30/11) και ταιριάζουν.

| # | Έλεγχος | Αποτέλεσμα | Τεχνική αποτυχία; |
|---|---|---|---|
| 3.1 | kernel drops | `0 packets dropped by kernel` (2.288.275 πακέτα) | όχι |
| 3.2 | orchestrator | `orchestrator exit 0` | όχι |
| 3.4 | `Traceback`/`ERROR`/`refusing`/`WARNING`/`warning:` | **όχι κενό**: δύο γραμμές `[WARNING] Restorefile (ignored ...)` του hydra (βλ. παρακάτω (α)) | όχι |
| 3.5 | γραμμές events | 8 | όχι |
| 3.6 | `done (deadline` | 20:13:22.026Z, 0,22 s μετά το deadline | όχι |
| 3.7 | γραμμές `udp` | 11 | όχι |
| 3.8 | api / tcpcheck | `api 192.168.56.45: 1799 requests, 0 failed` · `tcpcheck 192.168.56.51: 180 checks, 0 failed` | όχι |
| 3.9 | `curl failed` | 0 | — |
| 3.10 | manifest | 11 μέρη, 8 επεισόδια, 0 `partial`/`interrupted` | όχι |
| 3.11 | `eval04_check.py windows` | `verdict: PASS`, 10.394 records | όχι |
| 3.13 | κωδικοί HTTP του pool στον Victim | 198.036 × `200`, κανένας άλλος | — |
| 3.14 | swap στον client | 0 γραμμές | — |
| 3.16 | `eval04_check.py vboxlog` | `verdict: PASS`· κανένα log με `(does not cover the whole interval)` | όχι |
| 3.17 | γραμμές `listed, not a failure` | 8, όλες του client (βλ. παρακάτω) | δεν μετρούν (τροπ. (d)) |

Events (log του `realistic.sh`, UTC): f1 19:48:21.825–19:50:21.871 (0,07 s μετά το deadline) · f2 19:51:21.871–
19:52:21.869 (0,07 s) · b1 19:54:21.838–19:54:31.046 (9,2 s) · b2 19:57:21.840–19:57:44.618 (22,8 s). Καμία γραμμή
`warning:` (καθυστέρηση event πάνω από 2 s).

**Απόφαση (3.18): καμία τεχνική αποτυχία, κρατάμε τη λήψη.** Οι γραμμές της κατηγορίας «ρώτα πριν από την απόφαση»
(3.9, 3.13, 3.14) είναι όλες 0 / μόνο 200 / 0.

### (α) Οι δύο γραμμές του 3.4: το restore file του hydra (K11)

```
[WARNING] Restorefile (ignored ...) from a previous session found, to prevent overwriting, ./hydra.restore
```

Μία γραμμή σε κάθε στάδιο SSH (γραμμές 32698 και 32709 του log). Είναι η ειδοποίηση του `hydra -I`
(`scripts/attacks/ssh_bruteforce.sh`, γραμμή 67): το παλιό `./hydra.restore` αγνοείται και δεν υπάρχει η αναμονή
10 s του K11. Το hydra δεν συνεχίζει ποτέ μόνο του μια παλιά συνεδρία (μόνο με `-R`). Και τα δύο στάδια ξεκίνησαν
από την αρχή της λίστας:

| Στάδιο | Επεισόδιο (manifest) | Εκκίνηση hydra (ώρα Kali, UTC−5) | `[DATA]` | Πρώτο παράθυρο του .10 με SYN στη 22 |
|---|---|---|---|---|
| `-t 4` | 20:07:21–20:08:21 | 15:07:24 = 20:07:24Z | `250 login tries (l:1/p:250), ~63 tries per task` | 20:07:22 (5 νέες, 5 ολοκληρωμένες) |
| `-t 2` | 20:09:31–20:10:31 | 15:09:33 = 20:09:33Z | `250 login tries (l:1/p:250), ~125 tries per task` | 20:09:32 (3 νέες, 3 ολοκληρωμένες) |

- Το `-t 2` γράφει και `[STATUS] 32.00 tries/min, 32 tries in 00:01h, 218 to do`: 32 + 218 = 250, όλη η λίστα.
- Το hydra ξεκινά 2–3 s μετά το `t_start`, και οι πρώτες συνδέσεις στη 22 είναι στο πρώτο παράθυρο του επεισοδίου.
  Αναμονή 10 s δεν υπάρχει.
- Οι ίδιες δύο γραμμές υπάρχουν και στο log του eval-03 (γραμμές 31145 και 31154 του
  `experiments/hybrid/eval-03-check/eval-03.orchestrator.log`, στάδια `-t 1` και `-t 2`). Το note του eval-03 το
  γράφει ως «Το `hydra -I` αγνόησε το παλιό restore file (K11)».
- Άρα η γραμμή δεν είναι σφάλμα του orchestrator ούτε stream που δεν έτρεξε. Το «κενό» του 3.4 στο runbook δεν
  προέβλεψε αυτή την ειδοποίηση. **Απόκλιση από το runbook, όχι τεχνική αποτυχία.**

### Οι 8 γραμμές του 3.17 (client, `TM: Giving up catch-up attempt at a 60 s lag`)

| Γραμμή (UTC) | Κάλυψη | Ώρα VM | new total |
|---|---|---|---|
| 19:43:22 | 19:42:22–19:43:22 | 00:16:18 | 720 s |
| 19:47:13 | 19:46:13–19:47:13 | 00:20:08 | 780 s |
| 19:51:47 | 19:50:47–19:51:47 | 00:24:43 | 840 s |
| 19:56:21 | 19:55:21–19:56:21 | 00:29:16 | 900 s |
| 20:01:03 | 20:00:03–20:01:03 | 00:33:59 | 960 s |
| 20:05:41 | 20:04:41–20:05:41 | 00:38:36 | 1.020 s |
| 20:10:23 | 20:09:23–20:10:23 | 00:43:19 | 1.080 s |
| 20:13:43 | 20:12:43–20:13:43 | 00:46:38 | 1.140 s |

- Μία γραμμή ανά 200–282 s. Το `new total` είναι ήδη 720 s στην πρώτη, άρα ~660 s τέτοιας καθυστέρησης είχαν
  γραφτεί στη συνεδρία του client (από 19:27:09Z) πριν από τη λήψη.
- Δεν μετρούν ως αποτυχία (τροποποίηση (d)). Ότι ο client δεν σταμάτησε το δείχνουν και άλλα τρία: το `windows`
  check (3.11, το pool σε κάθε παράθυρο, κανένα κενό), τα deadlines (0,07–0,22 s), και το `vmstat` του client, που
  έχει 1.900 δείγματα από 19:42:08 ως 20:13:56 χωρίς κενό πάνω από 2 s.
- Στο f2d οι ίδιες γραμμές ήταν μία ανά ~72 s. Εδώ είναι πιο αραιές.

### Client (`eval-04-vmstat.txt`, δείγματα ανά μέρος)

| Μέρος | idle διάμεσος | run queue διάμεσος (max) | ελάχιστη ελεύθερη μνήμη |
|---|---|---|---|
| N | 0% | 9 (38) | 55 MB |
| F1 | 0% | 41 (52) | 65 MB |
| F2 | 27% | 4 (10) | 122 MB |
| N2, N3, B1 | 0% | 8–9 (19–29) | 111 MB |
| N4, B2, N5, A, N6 | 1% | 8–9 (15–22) | 117 MB |

Χωρίς swap (`swpd` 0 σε όλα τα δείγματα). Ο client είναι CPU-bound σε όλη τη βασική κίνηση, όπως στο f2d (idle 1%
πριν και μετά το F2, 30% μέσα στο F2). Δεν είναι τεχνική αποτυχία κατά N9· κατά N2 μετράει ό,τι έφτασε ο client.

**Περιορισμός (απόφαση του χρήστη, 30/11, spec «Amendment of 2026-11-30» σημείο 1):** δεν γίνεται επανάληψη (N9,
το 3.11 PASS). Οι ρυθμοί της βασικής κίνησης του eval-04 είναι οι μετρημένοι, περιορισμένοι από τις 2 vCPU του
client. Γράφεται και στη σύνοψη.

### (β) Η μνήμη half-open του extractor

Η εξαγωγή του `capture.sh` στον Defender έγραψε:

```
half-open connection memory full (1024 per source, 16384 in total) at a SYN from 192.168.56.10: ...
extractor memory caps hit: pending_syn_dropped=11539 recent_state_evictions=0
```

**Τι κάνει το όριο** (`features/extractor.py`, `_track_pending`). Ένα SYN πάνω από το όριο μετράει κανονικά στα
`new_conns` / `new_conns_per_port`, αλλά δεν μπαίνει στη λίστα αναμονής. Άρα δεν μπορεί να μετρηθεί ως ολοκληρωμένο
αν έρθει αργότερα το ACK της πηγής. Το μόνο που μπορεί να αλλάξει είναι τα `completed_conns_per_port` και
`recent_completed_conns_per_port`.

**eval-04, replay στα Windows (30/11).** Το `eval-04.pcap` (E:) πέρασε μία φορά από δύο aggregators: τον κώδικα όπως
είναι, με μετρητή ανά πηγή και παράθυρο, και ένα αντίγραφο χωρίς τα δύο όρια half-open. Το script είναι προσωρινό,
εκτός repo.

- Τα records με το όριο είναι byte προς byte ίδια με το `data/evaluation/eval-04.jsonl` του Defender (10.394).
- **Τα records χωρίς όριο είναι byte προς byte ίδια με αυτά με το όριο.** Το όριο δεν άλλαξε κανένα feature,
  άρα καμία ετικέτα, κανένα ιστόγραμμα και καμία μέτρηση του A5.
- Και οι 11.539 απορρίψεις είναι του .10, από το όριο ανά πηγή. Το συνολικό όριο (16.384) δεν πιάστηκε: μέγιστο
  1.027 εκκρεμή, από τα οποία 1.024 του .10· κάθε πηγή του pool είχε το πολύ 3.
- Πού: 976 + 1.000 στα παράθυρα του port scan (20:03:32, 20:03:34) και 9.563 στα 10 παράθυρα του SYN flood
  (20:03:52–20:04:10). Τα SYN αυτά δεν θα ολοκληρώνονταν ούτως ή άλλως: το `nmap -sS` κλείνει με RST, και το
  `hping3 --syn` δεν στέλνει ACK (ο kernel του Kali απαντά στο SYN-ACK με RST, που ο extractor δεν μετράει ως
  ολοκλήρωση).

**eval-03 και eval-01/02.** Το `eval-03.pcap` είναι μόνο στον Defender (κλειστός), άρα replay δεν έγινε. Οι
απορρίψεις όμως βγαίνουν από τα ίδια τα records: όσο η πηγή δεν ολοκληρώνει τίποτα, τα εκκρεμή της είναι τα SYN
του προηγούμενου και του τρέχοντος παραθύρου, ως 1.024. Αυτό το μοντέλο δίνει για το eval-04 ακριβώς 11.539, και
ακριβώς τον ίδιο αριθμό ανά παράθυρο με το replay. Για τα άλλα:

| Λήψη | Απορρίψεις (μοντέλο) | Πού |
|---|---|---|
| eval-01 | 8.679 | .10, PORT_SCAN και SYN_FLOOD |
| eval-02 | 10.958 | .10, SYN_FLOOD (θύρα 22) και PORT_SCAN |
| eval-03 | 9.769 | .10, port scan και SYN flood του μέρους Σ (16:26:16–16:26:50) |

Σε όλα, τα παράθυρα με απορρίψεις έχουν 0 ολοκληρωμένες συνδέσεις, με τα ίδια scripts και ορίσματα (`nmap -sS`,
`hping3 --syn`, 2.000/s). Το ίδιο είχε συμβεί λοιπόν σε κάθε λήψη αξιολόγησης από την 2C.1. Το note του eval-03 δεν το
γράφει: η προειδοποίηση πάει στο stderr της εξαγωγής και δεν κρατήθηκε σε αρχείο. **Δεν επηρεάζει καμία μέτρηση:**
στο eval-04 αποδεδειγμένα (replay), και στα eval-01/02/03 κατά το επιχείρημα αυτό, που το replay του eval-04
επιβεβαιώνει για τα ίδια επεισόδια. Αν χρειαστεί απόδειξη και για το eval-03, το ίδιο replay τρέχει στον Defender
πάνω στο `~/captures/eval-03.pcap`.

## Τιμές που δεν γράφτηκαν

- **1.26** (ελεύθερη RAM του host πριν από τη λήψη) και **2.5** (στα ~500 s): μετρήθηκαν τη στιγμή που έπρεπε, αλλά
  οι τιμές δεν σημειώθηκαν. Η 1.26 ήταν ≥ 800 MB, αφού η λήψη ξεκίνησε (ο κανόνας της τροποποίησης (d)). Δεν
  υπάρχει αριθμός σε αρχείο.
- Τεκμήριο ότι κανένα VM δεν πάγωσε: το 3.16 `PASS` (και το 3.11) και το 3.14 swap 0.
- **Απόκλιση από το runbook (1.26, 2.5: «γράψε την τιμή»).**

## Ετικέτες και αρχεία (30/11/2026)

- `python -m ptyxiaki.eval label eval-04.jsonl eval-04.manifest.jsonl -o eval-04.labelled.jsonl --parquet eval-04.parquet`,
  στο `data/evaluation/`. Ο labeller δεν άλλαξε (N9).
- 10.394 records, 15 πηγές: .10, .20, .30, .40 και το pool .41–.51.
- Ετικέτες: BENIGN 10.291 · SSH_BRUTEFORCE 41 · HTTP_FLOOD 27 · SYN_FLOOD 11 · UDP_FLOOD 11 · ICMP_FLOOD 11 ·
  PORT_SCAN 2. Όλες οι επιθέσεις είναι του .10 και μέσα στο μέρος A. Κάθε record του pool είναι BENIGN.
- Ιστογράμματα ανά πηγή και ανά μέρος στο `data/evaluation/README.md` (ενότητα «Phase 5D: `eval-04`»).
- Ανά μέρος: N 1.694 · F1 703 · N2 347 · F2 309 · N3 679 · B1 353 · N4 674 · B2 348 · N5 1.709 · A 3.213 · N6 342 ·
  χωρίς μέρος 23. Τα 23 είναι τα παράθυρα 20:13:20 και 20:13:22, μετά το τέλος του N6, όλα BENIGN (όπως τα 12 του
  eval-03 μετά το Κ).
- Τα 5 BENIGN παράθυρα του .10 ξεκινούν στο ή μετά το `t_end` ενός επεισοδίου (ο κανόνας majority-overlap, όπως στα
  eval-01/02/03): 20:03:34 (1.016 πακέτα, το τρίτο port scan), 20:05:02 (5), 20:08:24 (4), 20:10:32 (2),
  20:12:02 (22). Το eval-03 είχε 8 τέτοια. Μετρούν στα BENIGN του T1. Αν το T2 («A-background») τα κρατήσει ή όχι,
  αποφασίζεται στο A5, πριν τρέξει ανιχνευτής.
- Τα 12 records του .40: το ping του `lab_guard` (1 ICMP, 19:43:22) και 1–15 πακέτα TCP σε παράθυρα που συμπίπτουν
  με τις γραμμές `start`/`end` των events και με την αρχή και το τέλος του run. Πιθανότατα είναι η έξοδος του
  `realistic.sh` στη συνεδρία SSH προς τον Defender (τα records δεν έχουν προορισμό, άρα δεν επιβεβαιώνεται από αυτά).
  Κανένα δεν έχει νέα σύνδεση. Το N1 επιτρέπει από τον .40 μόνο το ping προς τον Victim.
- Τα features του labelled JSONL είναι ίδια με του `eval-04.jsonl`. Το Parquet διαβάζεται πίσω ίδιο με το labelled
  JSONL εκτός από το `part` (10.394 records).
- SHA-256 (30/11): `eval-04.jsonl` `551820fee569…` · `eval-04.manifest.jsonl` `f80bc562000e…` ·
  `eval-04.labelled.jsonl` `0ac917f7cc3b…` · `eval-04.parquet` `e6410e8f4573…`. Το hash του PCAP μπήκε στο
  `data/evaluation/eval-sha256.txt`.

## Αποφάσεις πριν από το A5 (30/11/2026)

Ο χρήστης αποφάσισε τα τέσσερα ανοιχτά σημεία του A4. Είναι στο spec, «Amendment of 2026-11-30», και μπήκαν σε commit
πριν από κάθε run του A5:

1. CPU του client: όχι επανάληψη, περιορισμός στο note (παραπάνω) και στη σύνοψη.
2. `EXPECTED_ROWS["eval-04"] = 10394` στο `detect/llm/offline.py`, με το test του.
3. Οι ετικέτες δεν αλλάζουν. T1 όπως στο eval-03 (όλα τα παράθυρα, και τα 5 BENIGN του .10 και τα 23 χωρίς μέρος).
   T2: `A-background` μόνο το pool .41–.51 του A· τα 5 του .10 και τα 23 χωρίς μέρος σε δικές τους γραμμές.
4. Όριο κλήσεων LLM του υβριδικού 3.000 → 10.394 (όσα τα records): προϋπολογισμός χρόνου, όχι παράμετρος του
   ανιχνευτή.

## A5: runs των γρήγορων ανιχνευτών (30/11/2026)

Όλα μετά τον commit `16f945d` (amendment της 30/11). Κανένα δεν ξανατρέχει. Τα σκορ θα τα βγάλει η σύνοψη του eval-04
από αυτά τα αρχεία, όπως στο eval-03.

**Κανόνες.** Δεν έχουν αρχείο run: όπως στο eval-03, τρέχουν μέσα στη σύνοψη (`compare.score_rules`, κατώφλια του
lab, `evaluation_filter`). Ντετερμινιστικοί.

**Random Forest και XGBoost** (τα παγωμένα μοντέλα της 5Α, όχι εκπαίδευση).
- `.venv\Scripts\python scripts\eval\eval04_ml.py`: ο κώδικας του run του eval-03 (`ml_eval03.predict_capture`), με
  έλεγχο hash κάθε μοντέλου πριν από το unpickle και έλεγχο εκδόσεων βιβλιοθηκών (`models.json`: Python 3.14.4,
  numpy 2.5.4, scikit-learn 1.9.1, xgboost 3.4.1). Χρόνος ~5 λεπτά.
- Το driver `scripts/eval/eval04_ml.py` μπήκε σε commit μετά το run· ο κώδικας που προβλέπει είναι του `16f945d`
  (αυτόν γράφει το header).
- `experiments/ml/eval-04.rf.predictions.jsonl` `2970166ee510…` (rf.pkl `007ff7f8734f…`) ·
  `experiments/ml/eval-04.xgb.predictions.jsonl` `1b54da0500ea…` (xgb.pkl `245ed919cd2f…`). 10.394 γραμμές το καθένα,
  `labelled_sha256` `0ac917f7cc3b…`.

**Suricata default και tuned.**
- Ο Defender άνοιξε μόνος του (headless) για αυτό, στον `prereg-eval-04-1-g605a9bd`, και έκλεισε μετά. Suricata 8.0.3,
  χωρίς `suricata-update`.
- Πριν: `sha256sum -c` με ολόκληρα hashes: ET Open `abf634328488…6d692a` OK, `local.rules` `9abfb12adc87…13df899` OK,
  `eval-04.pcap` `7ea88ec8d465…09df` OK.
- Εντολές (`experiments/suricata/eval-04/run.sh`): `suricata -r eval-04.pcap -k none`,
  `HOME_NET=[192.168.56.20]`, `EXTERNAL_NET=!$HOME_NET`· tuned και `-s .../local.rules`. Όπως στο eval-03.
- Κανόνες: default 1 αρχείο, 53.222 · tuned 2 αρχεία, 53.228 · 0 failed, threshold config 0. Και τα δύο διάβασαν
  2.288.275 πακέτα, όσα κατέγραψε το tcpdump. Exit 0 και τα δύο.
- Alerts: default 3.631, tuned 4.183 (ίδια με τις γραμμές του `fast.log` και του `eve-alerts.json.gz`).
- Στο repo: `experiments/suricata/eval-04/{home20,tuned}/` (`eve-alerts.json.gz` = οι γραμμές `alert` του `eve.json`,
  logs, `suricata-sha256.txt`). Το `eve.json` (~440 MB το καθένα) είναι στο `E:\ptyxiaki-data\eval04\suricata\`
  (default `0ab1f394b3ad…`, tuned `fe1c67d4119d…`, ίδια hash με του Defender).
- `eve-alerts.json.gz`: default `19754529801c…`, tuned `49a6847c3ad8…`.

**Ollama πριν από το υβριδικό.** Το spec παγώνει prompt, ζώνες και μοντέλο (digest `68ceab7e468a`), όχι την έκδοση
του Ollama. Η έκδοση και το digest γράφονται πριν και μετά το run. Το eval-03 έτρεξε με 0.40.13 και το B3 με 0.40.14.

- **Διόρθωση (01/12/2026).** Εδώ έγραφε ότι το υβριδικό θα τρέξει με **0.40.17**. Αυτή ήταν η έκδοση στον έλεγχο
  της 30/11 το απόγευμα. Πριν από το run ο χρήστης ενημέρωσε το Ollama, άρα **όλο το run έτρεξε με 0.40.19**.
- `logs/ollama-before.txt` (30/11 22:48 ώρα Ελλάδας, πριν από το run): `ollama version is 0.40.19`, και
  `gemma3:4b` `68ceab7e468a`.
- `logs/ollama-after.txt`: μετά το run (01/12 09:31) ο χρήστης κατέγραψε μόνο την έκδοση, `ollama version is
  0.40.19`. Το `ollama list` το πρόσθεσε αργότερα, την 01/12 (το αρχείο γράφτηκε τελευταία στις 09:51), επίσης μετά
  το run: `gemma3:4b` `68ceab7e468a`, το ίδιο digest με πριν.
- Δεν γράφτηκε το Id της διεργασίας `ollama`. Άρα δεν φαίνεται από αρχείο αν το Ollama ξεκίνησε ξανά κατά το run.
  Δεν υπάρχει transient γραμμή, οπότε καμία κλήση δεν απέτυχε.

## A5: το υβριδικό gemma3:4b (30/11/2026)

- Εντολή: `python -m ptyxiaki.detect.hybrid run data/evaluation/eval-04.parquet --backend ollama --model gemma3:4b
  --limit 10394` (amendment της 30/11, σημείο 4). Τα VMs ήταν κλειστά και το Ollama έτρεχε στον host.
- Ένα invocation, χωρίς resume (`0 already done`, `runs: 1`), exit 0. Log: `logs/hybrid-4b.log`.
- Header `created` 2026-11-30T20:51:45Z, κώδικας `35b1b9e`, zones `81cb65316363`, prompt v2 `ecb3d765b246`,
  `temperature` 0, `seed` 42, `num_ctx` 8192, `num_predict` 96.
- Το log δεν γράφει ώρα τέλους. Το αρχείο και το log γράφτηκαν τελευταία στις 23:59:44 ώρα Ελλάδας (21:59:44Z),
  άρα το run κράτησε περίπου 1 ώρα και 8 λεπτά. Το άθροισμα του latency των κλήσεων είναι 4.078 s (68 λεπτά).
- Αρχείο: `experiments/hybrid/eval/eval-04.hybrid.ollama.gemma3-4b.predictions.jsonl`, SHA-256
  `c97ee9b4e9c423019a2cb9d4528076758f1ccca955a3ff7236d2f2b57b7227ce`.
- Δρομολόγηση: CLEAR_BENIGN 8.428 · ESCALATE 959 · CONFIRM 36 · CLEAR_ATTACK 971. Άρα 995 κλήσεις LLM (9,6% των
  10.394). Το όριο των 10.394 κλήσεων δεν έφτασε.
  - Οι 890 από τις 995 κλήσεις είναι το monitoring `.51` (ESCALATE σε ζώνη SSH).
  - Οι 901 CLEAR_ATTACK του Victim `.20` είναι `PORT_SCAN` των απαντήσεων του Victim. Τις κόβει το φίλτρο
    αξιολόγησης (protected host), όπως στους κανόνες.
- **Έλεγχος (E2):** `python -m ptyxiaki.detect.hybrid check <αρχείο> --input data/evaluation/eval-04.labelled.jsonl`
  pass. Πρώτα με `--allow-uncommitted`, και ξανά χωρίς αυτό μετά τον commit `f94f2bf` (01/12):
  - 10.394 γραμμές, όλες decided·
  - 0 parse failures, 0 transient, 0 http_400, 0 truncated·
  - 995 γραμμές LLM, και 0 απαντήσεις απορρίφθηκαν από το H1b (`rejected_inconsistent`).
- Latency ανά κλήση p50 4.333 ms, p95 4.566 ms. Κατά μέσο όρο 2.698 tokens prompt και 51 tokens απάντησης.
- Δεν έγινε έλεγχος ντετερμινισμού: το N10 δεν τον ζητά.

## Σύνοψη του eval-04 (A5, 01/12/2026)

- Αρχείο: `experiments/evaluation-5d-eval04-summary.md`, από `python -m ptyxiaki.eval compare-eval04` στον
  `f94f2bf` (καθαρό δέντρο, χωρίς `--allow-uncommitted`).
- Ο κώδικας (`src/ptyxiaki/eval/eval04_summary.py`, test `tests/test_eval04_summary.py`) γράφτηκε μετά τα runs.
  Συνθέτει τις συναρτήσεις των συνόψεων του eval-03 (`eval/compare.py`, `eval/hybrid_compare.py`,
  `eval/ml_eval03.py`, `eval/eval03_summary.py`) και δεν ορίζει νέα μετρική. Οι πίνακες είναι οι T1–T6 του N12 και οι
  προσδοκίες E1–E5 του N11.
- Το FPR και το recall του eval-03 στο T1 και στο E4 βγαίνουν ξανά από τα committed predictions του eval-03. Ο
  κώδικας ελέγχει ότι κάθε τιμή υπάρχει στη γραμμή T1 του ίδιου ανιχνευτή στις committed συνόψεις.
- Το H1 (ablation) προβλέπει κάθε παράθυρο όπως το H1b (0 απορρίψεις), οπότε δεν έχει δική του γραμμή.
- Δύο ερμηνείες που γράφει η σύνοψη, όχι νέα κριτήρια:
  - E2 «καμία ψευδής ειδοποίηση στο F1»: μετριούνται τα `.41`–`.48` στο F1, δηλαδή η κίνηση του F1. Οι 12 του `.51`
    στο F1 είναι το monitoring και γράφονται δίπλα.
  - E4 «μέσα στο διάστημα»: το σημείο του recall του eval-04 μέσα στο 95% Wilson του eval-03.

## A6: `/code-review` (01/12/2026)

- Τα ευρήματα, οι διορθώσεις και τα known issues είναι στο spec, «Branch review of 2026-12-01 (A6)».
- **Για το eval-04 (K36):** ο σπόρος `20261124` αναπαράγει τα profiles και τη σειρά, όχι τους χρόνους σκέψης.
  - Το `realistic.sh` διάβαζε το `$RANDOM` μέσα σε `$(...)`, που το bash το ξαναδίνει τυχαίο σπόρο. Άρα οι
    χρόνοι σκέψης του eval-04 δεν βγαίνουν ξανά από τον σπόρο.
  - Το ίδιο ισχύει για τα eval-01/02/03, μέσω του `lib_web.sh`.
  - Κανένα νούμερο δεν αλλάζει: όλα βγαίνουν από τη λήψη, όχι από την αναπαραγωγή της.
- Το `sleep` με αρνητικό χρόνο στο API poller και στο monitor διορθώθηκε. Στο eval-04 δεν συνέβη (έλεγχος 3.8:
  `api .45: 1799 requests, 0 failed`, `tcpcheck .51: 180 checks, 0 failed`).

## A6: tests στον Defender (02/12/2026)

- `tests/test_realistic_benign.py` στον Defender (Ubuntu 26.04): 87 passed, 1 failed, 0 skipped.
- Τα δύο POSIX tests (FIFO του UDP helper, SIGTERM του helper) πέρασαν.
- Η αποτυχία: το `fmt_us` με το uutils `date` 0.8.0 βγάζει 9 δεκαδικά αντί για 3. Known issue K39 στο spec,
  διορθώθηκε. Το eval-04 δεν επηρεάστηκε: ο client είχε GNU `date` (13 χρονοσφραγίδες στο orchestrator log, όλες
  με 3 δεκαδικά).
- Η διόρθωση του `fmt_us` ελέγχθηκε στα Windows (Git Bash: όλο το αρχείο, 86 passed, 2 skipped) και με ψεύτικο
  `date` που μιμείται το uutils (9 δεκαδικά). **Δεν ξανάτρεξε στον Defender (Ubuntu 26.04)**, απόφαση του χρήστη
  (02/12/2026).
