# Φάση 4Α: note του eval-03 (λήψη 31/10/2026)

Εδώ γράφονται ο τεχνικός έλεγχος της λήψης (H10, βήμα 2 της λίστας runs) και κάθε απόκλιση από τη λίστα runs του spec, με ημερομηνία. Η λίστα runs είναι η ενότητα «Λίστα runs του eval-03» του `docs/specs/phase-4a-hybrid.md`.

## Λήψη

- 31/10/2026, πρώτη προσπάθεια. Δεν έγινε επανάληψη (2δ).
- Defender στον `76cfc91` (`git describe --tags`: `prereg-eval-03-1-g76cfc91`). Ο commit αυτός είναι οι προσθήκες του 30/10 μετά την ετικέτα (πλήρες hash του ET Open, scorer του κανονικού hybrid run). Δεν αλλάζει τη λήψη.
- `capture.sh eval-03 --bpf "not host 192.168.56.1"` και ο orchestrator του 2α του runbook.
- Μέρη του manifest (UTC): Σ 16:26:00–16:30:50 · Μ 16:30:50–16:38:25 · Κ 16:38:25–16:41:00.
- PCAP (μένει στον Defender, `~/captures/eval-03.pcap`): `e4afba6bce8eb47a7634087debf0d844f65bcd58fcf61ef873146c2098a69f12`.
- Αρχεία του ελέγχου στο `experiments/hybrid/eval-03-check/`: `eval-03.check.txt`, `eval-03.orchestrator.log`, `eval-03-vmstat.txt`, `eval-03-free.txt`, `eval-03-access-codes.txt`.

## Τεχνικός έλεγχος (H10, 2β–2γ του runbook)

Κανένας ανιχνευτής δεν έτρεξε πριν από τον έλεγχο.

| Έλεγχος | Αποτέλεσμα | Τεχνική αποτυχία; |
|---|---|---|
| `capture_kernel_drops` | 0 (545.117 πακέτα) | όχι |
| Orchestrator | `orchestrator exit 0`, 0 `Traceback`/`ERROR`/`refusing` | όχι |
| `curl failed` | 0 (σε όλη τη λήψη, όχι μόνο στο Κ) | όχι |
| Κωδικοί HTTP του .40 στον Victim | 39.831 αιτήματα, όλα 200 | όχι |
| Swap στον .40 | καμία γραμμή με `si`/`so` ≠ 0 (ο .40 δεν έχει swap: `Swap: 0`) | όχι |
| CPU του .40 | max 100% | όχι (γραμμή «CPU ≥ 95% χωρίς swap, timeouts ή μη-200» του 2γ) |
| `completed_22` στο Κ | max 7, 45 παράθυρα ≥ 3, 0 παράθυρα ≥ 9 | όχι (≤ 7) |

**Απόφαση (2γ): καμία τεχνική αποτυχία, κρατάμε τη λήψη.**

### Ρυθμός web του .40 στο Μέρος Κ

Από το `scripts/hybrid/feasibility_k.py`: 78 παράθυρα του .40 στο Κ.

- web req/s: p50 46,0 · p90 49,5 · p99 51,0 · max 51,5. Στόχος 55–71, άρα το verdict του script είναι `FAIL`.
- 51 παράθυρα ≥ 45 (ζώνη ESCALATE του web), 0 > 71, 0 ≥ 78 (όριο του κανόνα).

**Εύρημα (H10):** το μέγιστο web βγήκε εκτός 55–71 χωρίς τεχνική αποτυχία. Κατά το 2γ κρατάμε τη λήψη, χωρίς επανάληψη. Πιθανή αιτία: ο .40 ήταν στο 100% CPU ήδη από την αρχή της βασικής κίνησης, άρα οι +6 χρήστες του Κ δεν ανέβασαν τον ρυθμό. Ο ρυθμός έμεινε στο ~46–51 req/s, μέσα στη ζώνη ESCALATE αλλά κάτω από το εύρος-στόχο.

### Άλλες παρατηρήσεις (καμία δεν είναι τεχνική αποτυχία)

- Το log του orchestrator γράφει `WARNING: benign generator did not finish in time; terminating it on kostas@192.168.56.40`, όπως και στο E7. Ο .40 έχει παράθυρα ως το τέλος του Κ (και 6 μετά από αυτό), άρα η βασική κίνηση δεν κόπηκε μέσα στη λήψη.
- Το log δείχνει `heavier part from 745s: +6 web users for 20s every 40s, ssh every 75s with 5 wrong passwords`, όπως ζητά το 2α.
- Ο Kali είχε ώρα ΗΠΑ. Είναι μόνο κοσμητικό: οι χρόνοι των επεισοδίων στο manifest είναι του orchestrator (Defender, UTC).
- Το `hydra -I` αγνόησε το παλιό restore file (K11).
- Windows στο Μέρος Κ: 686 MB ελεύθερη μνήμη (`Get-Counter '\Memory\Available MBytes'`).

## Ετικέτες και αρχεία (βήμα 3 της λίστας runs, 31/10/2026)

- `python -m ptyxiaki.eval label eval-03.jsonl eval-03.manifest.jsonl -o eval-03.labelled.jsonl --parquet eval-03.parquet`, στο `data/evaluation/`.
- 1.125 records (`EXPECTED_ROWS["eval-03"] = 1125` στο `detect/llm/offline.py`). Ιστογράμματα ετικετών ανά μέρος και πηγή στο `data/evaluation/README.md`.
- Ανά μέρος: Σ 403, Μ 550, Κ 160, χωρίς μέρος 12. Τα 12 είναι παράθυρα από 16:41:00 ως 16:41:30, μετά το τέλος του Κ (.40: 6, .20: 5, .30: 1), όλα BENIGN. Κατά το T7 μετριούνται σε σημείωση και μένουν στο T1.
- Το Parquet δεν έχει στήλη `part`: το `eval/parquet.py` γράφει μόνο `ts`, `window_end`, `src_ip`, `src_macs`, `label` και τα features. Οι ανιχνευτές διαβάζουν το Parquet και δεν χρειάζονται το μέρος. Το T7 το διαβάζει από το `eval-03.labelled.jsonl` (`eval/parts.py`, `record_parts`). Δεν αλλάζει κώδικας.
- Το Parquet διαβάζεται πίσω ίδιο με το labelled JSONL, εκτός από το `part` (1.125 records). Τα features του labelled JSONL είναι ίδια με του `eval-03.jsonl`.
- Η αλλαγή του `EXPECTED_ROWS` είναι μετά την ετικέτα. Είναι ο έλεγχος πλήθους γραμμών της εισόδου και δεν αλλάζει μετρική, διάταξη, όριο ή σειρά.

## Suricata default και tuned (βήμα 6 της λίστας runs, 31/10/2026)

- Defender στον `76cfc91` (`prereg-eval-03-1-g76cfc91`), Suricata 8.0.3. Δεν έτρεξε `suricata-update`.
- Έλεγχος SHA-256 πριν από το run, με `sha256sum -c` (σύγκριση ολόκληρου του hash): ET Open `abf63432…d692a` OK, `eval-03.pcap` OK, `local.rules` `9abfb12a…bb13df899` OK, ίδιο με τα eval-01/02.
- Default: `-r ~/captures/eval-03.pcap -k none`, `--set vars.address-groups.HOME_NET="[192.168.56.20]"`, `--set vars.address-groups.EXTERNAL_NET='!$HOME_NET'`. Tuned: το ίδιο και `-s experiments/suricata/local.rules`.
- Οι κανόνες φορτώθηκαν όπως στη 3Β: default 1 αρχείο, 53.222 κανόνες · tuned 2 αρχεία, 53.228 κανόνες · 0 failed, threshold config 0 και στα δύο. Και τα δύο διάβασαν 545.117 πακέτα, όσα κατέγραψε το tcpdump.
- Alerts: default 1.788, tuned 2.312 (ίδια με τις γραμμές του `fast.log` και του `eve-alerts.json.gz`).
- Η έξοδος γράφτηκε στον Defender στο `~/captures/suricata-eval-03`, έξω από το repo, γιατί το repo του Defender δέχεται push με `updateInstead`. Αντιγράφηκε στο `experiments/suricata/eval-03/{home20,tuned}/`. Το `eve.json` μένει gitignored, όπως στη 3Β.
- Στο `tuned/suricata-sha256.txt` η γραμμή του `local.rules` έχει απόλυτη διαδρομή (`/home/kostas/ptyxiaki/experiments/suricata/local.rules`) αντί για `../../local.rules` της 3Β. Το hash είναι το ίδιο.

## Runs του LLM και του υβριδικού (βήματα 4, 5, 7, 9, 10 της λίστας runs, 01/11/2026)

Όλα τα runs έτρεξαν από τα Windows, ένα attempt το καθένα (`attempt 1 rc=0`), χωρίς resume. Τα logs είναι στο `experiments/hybrid/eval/logs/`.

| Βήμα | Run | Αρχείο predictions | SHA-256 | Αρχή (header `created`) | Κώδικας | Commit |
|---|---|---|---|---|---|---|
| 4 | hybrid gemma3:4b | `experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl` | `4d891e12b4d1` | 2026-11-01T15:29:53Z | `5646ac3` | `ba7df29` |
| 5 | LLM-only gemma3:4b | `experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl` | `a4599795a95d` | 2026-11-01T16:11:36Z | `ba7df29` | `2f7a73b` |
| 7 | hybrid gemini-3.8-flash, `maxOutputTokens` 2048 | `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `2f03c4e8f75c` | 2026-11-01T17:35:19Z | `2f7a73b` | `0235bd1` |
| 9 | δείγμα ντετερμινισμού Gemini (50, seed 20261030) | `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.determinism-sample.predictions.jsonl` | `39724717e84d` | 2026-11-01T18:23:00Z | `0235bd1` | `2ab85f7` |
| 10 | LLM-only gemini-3.8-flash, resume πάνω στο hybrid | `experiments/llm/eval/eval-03.gemini.gemini-3.8-flash.predictions.jsonl` | `64ae65a79f73` | 2026-11-01T18:29:05Z | `2ab85f7` | `37ee234` |

Τα logs μπήκαν στον `284719c`.

**Δρομολόγηση (ίδια στα δύο υβριδικά):** CLEAR_ATTACK 506 · CLEAR_BENIGN 145 · CONFIRM 25 · ESCALATE 449. Άρα 474 κλήσεις LLM, 42,1% των 1.125 παραθύρων.

**Έλεγχοι:**
- Βήμα 4: `detect.hybrid check` pass. 1.125 γραμμές, 0 parse failures, 0 transient, 0 http_400.
- Βήμα 5: E2 pass. Decided 1.067, skipped 58, parse_ok 1,000, latency p50 4.358 ms / p95 4.928 ms.
- Βήμα 7: `detect.hybrid check` pass. 0 parse failures, 0 truncated.
- Βήμα 10: E2 pass. 474 απαντήσεις από το hybrid (`reused_from_hybrid: 474`) και 593 νέες κλήσεις. Skipped 58, parse_ok 1,000 (593/593), 0 truncated.

**Ollama (βήματα 4–5):**
- Έκδοση 0.40.13, πριν από το 4 και μετά το 5.
- Η διεργασία `ollama` ήταν η ίδια πριν και μετά: Id 11208, StartTime 1/11/2026 04:30:45 (`logs/ollama-before.txt`, `logs/ollama-after.txt`).
- Άρα το Ollama δεν ξεκίνησε ξανά ανάμεσα στα δύο runs.
- Η έκδοση δεν είναι στα δύο αρχεία. Τη διάβασε ο χρήστης με `ollama --version`.

**Ντετερμινισμός:**
- 4b (H7, `scripts/hybrid/determinism.py`): 474/474 στα CONFIRM + ESCALATE, 1125/1125 σε όλα τα παράθυρα. Report: `experiments/hybrid/eval/eval-03.determinism.gemma3-4b.md`.
- Gemini, δείγμα 50 (`scripts/hybrid/determinism_sample.py`): 49/50. Report: `experiments/hybrid/eval/eval-03.determinism-sample.gemini.md`.
- Το παράθυρο που διαφέρει: .40, 2026-10-31T16:39:44Z, Μέρος Κ. Το hybrid απάντησε HTTP_FLOOD και το δείγμα BENIGN.

**Κόστος Gemini:**
- Υπόλοιπο AI Studio πριν από το βήμα 7: 3,70 $.
- Εκτίμηση του βήματος 8 (`detect.hybrid estimate`): 0,0034 $ ανά κλήση στο υβριδικό. Για τα βήματα 9–10 έβγαλε 2,19 $, ενώ το υπόλοιπο ήταν 2,00 $.
- Υπόλοιπο μετά το βήμα 7: 2,00 $. Μετά το βήμα 10: 0,20 $.
- Πραγματικό κόστος του eval-03 από το υπόλοιπο: ≈ 3,50 $. Από αυτά το υβριδικό ≈ 1,70 $ και το δείγμα μαζί με το LLM-only ≈ 1,80 $.
- Δεν έγινε top-up. Το υπόλοιπο το διάβασε ο χρήστης στο AI Studio, άρα δεν υπάρχει σε αρχείο.
- Το κόστος από το `usageMetadata` είναι στο T5g της σύνοψης, δίπλα στο υπόλοιπο.

## Σύνοψη (βήμα 11 / A6, 01/11/2026)

- Αρχείο: `experiments/evaluation-4a-eval03-summary.md`, από `python -m ptyxiaki.eval compare-eval03`.
- Ο κώδικας (`src/ptyxiaki/eval/eval03_summary.py`) γράφτηκε μετά τα runs. Συνθέτει τις συναρτήσεις των T1–T7 που υπήρχαν στην ετικέτα ή μπήκαν πριν από τη λήψη (`eval/compare.py`, `eval/hybrid_compare.py`, `eval/parts.py`), για μία λήψη χωρίς pooled. Δεν ορίζει νέα μετρική.
- Νέα στη σύνοψη, σε σχέση με τους πίνακες του spec:
  - ο πίνακας T4s: τα νούμερα του T4, με τον ρυθμό ή τα tasks κάθε επεισοδίου από το `scenarios/eval-03.json`·
  - ο πίνακας T5g: το κόστος του `usageMetadata` δίπλα στο υπόλοιπο του AI Studio·
  - ο πίνακας των υποθέσεων.
- Είναι post-hoc και γράφονται στην ενότητα «Post-hoc» της σύνοψης:
  - τα κριτήρια για τις λέξεις των υποθέσεων χωρίς αριθμό (†). Για παράδειγμα, «παρόμοιο recall» σημαίνει ότι τα διαστήματα Wilson 95% επικαλύπτονται·
  - ο χωρισμός του κόστους του LLM-only Gemini σε νέες κλήσεις και σε απαντήσεις από το hybrid.
- **01/11/2026: ο χρήστης ενέκρινε τα κριτήρια † (Post-hoc P1).** Η έγκριση δόθηκε μετά τα αποτελέσματα, άρα τα κριτήρια μένουν σημειωμένα ως post-hoc.

## Αποκλίσεις από τη λίστα runs

- **01/11/2026, βήμα 8:** η εκτίμηση για τα βήματα 9–10 (2,19 $) ξεπέρασε το υπόλοιπο (2,00 $). Κατά το H13 (σημείο 3) η απόφαση πέρασε στον χρήστη, που αποφάσισε να συνεχίσουμε χωρίς top-up. Τα βήματα 9 και 10 ολοκληρώθηκαν, με τελικό υπόλοιπο 0,20 $.
- **01/11/2026, report ντετερμινισμού του 4b:** το `eval-03.determinism.gemma3-4b.md` γράφτηκε μετά το commit του βήματος 5 (`2f7a73b`) και δεν μπήκε τότε σε commit. Μπαίνει μαζί με τη σύνοψη. Τα hashes των αρχείων που αναφέρει είναι αυτά των αρχείων στο repo, και η σύνοψη το ελέγχει.
- **01/11/2026, T5 χωρίς wall-clock:** τα runs του eval-03 δεν έτρεξαν μέσα από το `run_llm_eval.sh`, άρα δεν υπάρχει progress log. Η στήλη wall-clock του T5 γράφει `n/a`. Τα logs του `experiments/hybrid/eval/logs/` δεν έχουν χρόνους αρχής και τέλους.
- **31/10/2026, σειρά:** το Suricata (βήμα 6) έτρεξε πριν από τα runs του 4b (βήματα 4–5), όσο ο Defender ήταν ακόμα ανοιχτός μετά τη λήψη. Το Suricata είναι offline στο ίδιο PCAP και δεν μοιράζεται είσοδο, ρυθμίσεις ή αποτέλεσμα με τα runs του LLM. Τα βήματα 4–5 τρέχουν μετά στην ίδια μεταξύ τους σειρά, στην ίδια εκτέλεση του Ollama (H7). Κανένα νούμερο δεν αλλάζει από αυτή τη σειρά.
