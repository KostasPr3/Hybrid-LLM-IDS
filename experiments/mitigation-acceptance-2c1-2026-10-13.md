# Live αποδοχή μετριασμού — Phase 2C.1 (HTTP flood + SSH brute force)

**Ημερομηνία:** 2026-10-13 · **Περιβάλλον:** VirtualBox host-only `192.168.56.0/24`, Adapter 2 (`enp0s8`), NAT αποσυνδεδεμένο.
**Κόμβοι:** Kali `.10` (επιτιθέμενος) · Victim `.20` (Apache :80 `/lab/`, OpenSSH, 2ος sshd `:2222` για agent) · Defender `.30` (promiscuous).
**Ανιχνευτής:** `ptyxiaki.detect.rules --iface enp0s8 --bpf "host 192.168.56.10 and host 192.168.56.20" --mitigate ssh://kostas@192.168.56.20:2222`.
**Κατώφλια (βαθμονόμηση 2026-10-04):** `min_http_rate 78` req/s · `min_attempts 9` completed conns/22 ανά 60 s.
**Μέθοδος:** 4 γύροι, φρέσκος ανιχνευτής ανά γύρο (Ctrl+C → flush → restart), 3 τερματικά στον Defender
(T1 `capture.sh`, T2 ανιχνευτής με `--mitigate`, T3 probe `ssh -p 2222 … status`). Captures: `~/captures/{mitigation,run_log,alerts}_<γύρος>.*`.

## Σύνοψη αποτελεσμάτων

| Γύρος | Σενάριο | alerts_fired | blocks_applied | ipmac | mitigation_s | Κριτήριο αποδοχής |
|---|---|---|---|---|---|---|
| 1 | benign busy web + benign ssh | 0 | 0 | — | — | 0 alerts, 0 blocks ✓ |
| 2b | HTTP flood 200 req/s (με warm-up) | 1 | 1 | verified | 0,499 | 1 block verified, Apache → 0 ✓ |
| 3 | SSH brute force normal (`-t 4`, 60 s) | 2 | 1 (+1 refresh) | verified | 0,340 | block πριν τη θέση 200 ✓ |
| 4d | SSH brute force + θάνατος ControlMaster | 2 | 1 (+1 refresh) | verified | 0,578 | `ssh_master_restarts 1`, block μπαίνει ✓ |

Όλα τα `mitigation_s` (0,22–0,58 s) εμπίπτουν στο εύρος της Phase 2B (0,21–0,85 s): ο επιπλέον έλεγχος `ssh -O check`
πριν από κάθε block δεν προσθέτει μετρήσιμη καθυστέρηση.

## Γύρος 1 — benign (έλεγχος ψευδώς θετικών)

`live1_benign`: `records_seen` benign web (busy προφίλ) + benign ssh. **`alerts_fired 0`, `blocks_applied 0`,
`capture_kernel_drops 0`, `ipmac_bindings 2`.** Οι μετρητές `alerts_raised 60 / alerts_protected 60` αφορούν απαντήσεις
του Victim `.20` προς εφήμερες θύρες του `.10` (μοιάζουν με port_scan από `.20`), που τις κόβει το φίλτρο
προστατευόμενου κόμβου — δεν φτάνουν ποτέ σε κανόνα. Κανένα HTTP_FLOOD/SSH_BRUTEFORCE.

**Παγίδα:** διπλό Ctrl+C στο `capture.sh` σκότωσε τον extractor στη μέση (το PCAP έμεινε ακέραιο, 0 drops)· ξανατρέξαμε
τον extractor χειροκίνητα. **Κανόνας: ένα μόνο Ctrl+C, αναμονή για `done:`.**

## Γύρος 2 — HTTP flood

**2a (cold start, `live2_httpflood`):** το block μπήκε `ipmac: "unverified"` (`ipmac_unverified_blocks 1`). Ο ανιχνευτής
ξεκίνησε από το μηδέν και η πρώτη κίνηση που είδε από το `.10` ήταν η ίδια η επίθεση, οπότε το ζεύγος IP↔MAC μαθεύτηκε
από «ήσυχο» παράθυρο **μετά** το block. Σωστή fail-safe συμπεριφορά: μπλοκάρει ακόμη κι όταν δεν έχει προλάβει να
επαληθεύσει. **Εύρημα για §6.6.**

**2b (με warm-up, `live2b_httpflood`):** 5 ήρεμα αιτήματα + 5 s πριν την επίθεση ώστε να μάθει το binding από ήσυχο
παράθυρο. Αποτέλεσμα: `alerts_fired 1`, `blocks_applied 1`, **`ipmac: "verified"`**, `ipmac_unverified_blocks 0`,
`mitigation_s 0,499`. Το alert έφερε `http_requests: 400` σε παράθυρο 2 s (= 200 req/s, πάνω από το κατώφλι 78).

**R8 (έκλεισε):** στο `access.log` του Victim, το τελευταίο αίτημα από `.10` είναι στις 22:55:14 και το block μπήκε στις
22:55:14.5· κανένα αίτημα από `.10` μετά. Επιβεβαιώνει ότι το feature `http_requests` αντιστοιχεί στα πραγματικά
αιτήματα του Apache και ότι ο μετριασμός σταμάτησε πράγματι την επίθεση στο επίπεδο δικτύου.

## Γύρος 3 — SSH brute force (κανονικός ρυθμός)

`live3_sshbrute` (`-t 4`, 60 s, λίστα 250 εγγραφών με τον κωδικό στη θέση 200): 2 alerts `ssh_bruteforce`,
`blocks_applied 1` + `blocks_refreshed 1`, **`ipmac: "verified"`**, `mitigation_s 0,340`. Το block μπήκε πολύ πριν
φτάσει η επίθεση στη θέση 200 — ο κωδικός δεν βρέθηκε ποτέ. (`capture_kernel_drops 8`, αμελητέο.)

## Γύρος 4 — SSH brute force με θάνατο του καναλιού διαχείρισης

Στόχος: να επιβεβαιωθεί ότι, αν πεθάνει το SSH ControlMaster κανάλι προς τον agent, ο ανιχνευτής το ξαναστήνει μόνος
του και το block εξακολουθεί να μπαίνει.

Τελική επιτυχημένη εκτέλεση (`live4d_sshbrute_kill`): καθαρίσαμε τα παλιά master (`pkill -f ptyxiaki-ssh-`), ξεκινήσαμε
τον ανιχνευτή (ανοίγει το κανάλι στην εκκίνηση) και **σκοτώσαμε το master πριν** την επίθεση. Το πρώτο block βρήκε το
κανάλι νεκρό, το ξανάνοιξε και μπήκε κανονικά:
- **`ssh_master_restarts: 1`**, `blocks_applied 1` + `blocks_refreshed 1`, **`ipmac: "verified"`**, `blocks_failed 0`.
- `mitigation_s 0,578` στο πρώτο block (πιο αργό από το κανονικό 0,22–0,34 s, ακριβώς λόγω του ανοίγματος νέου καναλιού)·
  το επόμενο refresh 0,339 s (κανονικό, κανάλι ήδη ζωντανό). Το μετρήσιμο κόστος της επανεκκίνησης ≈ 0,24 s.

**Αποτυχημένες προσπάθειες (καταγράφονται για διαφάνεια):**
- 4 (`--tasks 1`, αργός ρυθμός): 0 alerts — ο ρυθμός έμεινε κάτω από το κατώφλι 9. Ίδιο low-and-slow τυφλό σημείο με τη
  βαθμονόμηση (t1 = 5). Δεύτερη επιβεβαίωση του περιορισμού §6.6.
- 4b/4c (`--tasks 4`): το block μπήκε κανονικά αλλά `ssh_master_restarts 0` — σκοτώθηκε λάθος/παλιός PID, γιατί το κανάλι
  χρησιμοποιεί `ControlPersist=yes` και παλιά master από προηγούμενους γύρους έμεναν ζωντανά. Λύση: `pkill` καθάρισμα +
  kill πριν την επίθεση (4d).

## Παγίδες & κανόνες διαδικασίας (για τον οδηγό)
- **Ένα Ctrl+C** στο `capture.sh`, αναμονή για `done:` (το δεύτερο σκοτώνει τον extractor).
- **`sudo -v`** πριν από κάθε `capture.sh`/ανιχνευτή (η cache του sudo λήγει).
- **Warm-up πριν την επίθεση** (5 αθώα αιτήματα) ώστε το binding IP↔MAC να μαθευτεί από ήσυχο παράθυρο → `verified` block.
  Το binding δεν εξαρτάται από πρωτόκολλο, οπότε HTTP warm-up αρκεί και για SSH γύρο.
- **Probe T3:** `rc=0` από την εκκίνηση του ανιχνευτή (φτιάχνει άδειο πίνακα), όχι από το block. Χρήσιμο μόνο για `rc=1`
  μετά από flush. Πραγματική απόδειξη block = το mitigation log.
- **ControlPersist=yes:** παλιά master επιβιώνουν μεταξύ γύρων· `pkill -f ptyxiaki-ssh-` πριν από έλεγχο επανεκκίνησης.
- **`hydra.restore`** στον Kali: `rm -f` πριν από κάθε νέα εκτέλεση brute force (αλλιώς 10 s αναμονή / resume).

## Συμπέρασμα
Και οι 4 γύροι πέρασαν τα κριτήρια αποδοχής. Ο μετριασμός 2B (nftables, 300 s, επαλήθευση IP↔MAC, προστασία
`.1/.20/.30`) λειτουργεί με τους δύο νέους κανόνες 2C.1 (`http_flood`, `ssh_bruteforce`): μηδέν ψευδώς θετικά σε βαριά
κανονική κίνηση, verified blocks σε flood/brute, ανθεκτικότητα στον θάνατο του καναλιού διαχείρισης, και καθυστέρηση
μετριασμού ίδια με την 2B. Ο επιβεβαιωμένος περιορισμός low-and-slow (αργό flood/brute κάτω από τα κατώφλια) τεκμηριώνει
το κίνητρο για την προσέγγιση LLM (RQ1) και μπαίνει στη §6.6.

## Αρχεία

Logs της αποδοχής (κείμενο μόνο, χωρίς PCAP), αντιγραμμένα από το `~/captures/` του Defender, στο
`experiments/results/2c1-2026-10-13/`:
- `run_log_live{1,2,2b,3,4,4b,4c,4d}.txt` — έξοδος του ανιχνευτή ανά γύρο (σύνοψη, `mitigation_s`, restarts).
- `alerts_live{…}.jsonl` — τα alerts ανά γύρο.
- `mitigation_live{…}.jsonl` — οι ενέργειες μετριασμού ανά γύρο (block/refresh, `ipmac`).

Τα `alerts_live1`, `mitigation_live1` (γύρος 1, κανονική κίνηση) και `alerts_live4`, `mitigation_live4` (αργός brute
force κάτω από το κατώφλι) είναι άδεια: σε αυτούς τους γύρους δεν υπήρξε alert, που είναι και το αποτέλεσμα.

Screenshots στο `docs/figures/lab/2026-10-13_2c1/`:
- `02a_httpflood_coldstart_unverified_summary.png`, `02a_apache_accesslog_last_request.png` — γύρος 2 (cold start, `unverified`).
- `02b_httpflood_verified_summary.png`, `02b_apache_accesslog_R8.png` — γύρος 2b (`verified`, διασταύρωση R8 με το access.log).
- `03_sshbrute_verified_summary.png` — γύρος 3.
- `04_sshbrute_slow_no_alerts_lowandslow.png` — γύρος 4 (low-and-slow, 0 alerts).
- `04d_controlmaster_pid_before_kill.png`, `04d_master_restart_1_summary.png` — γύρος 4d (θάνατος ControlMaster, `ssh_master_restarts: 1`).
