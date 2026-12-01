# Crypto Defence CA4 — B9AI106 Organisational and Societal Cybersecurity

**Module:** B9AI106, Dublin Business School
**Assessment:** CA ONE, Task 4 — Cryptographic Defence Analysis (Dictionary and Brute-Force Attack Simulation)

## Scope
Supports Task 4 of the CA ONE portfolio: controlled dictionary/brute-force attacks using Hashcat and John the Ripper against the RockYou.txt wordlist, targeting a hash set carried forward from Assessment 3 (real breach credentials), supplemented by a deliberately-designed credential set spanning multiple hashing algorithms (lecturer-approved).

## Data disclosure
- `data/real/` — genuine hash(es) from the Assessment 3 compromise (YRpreyPHP), provided by the group's penetration-testing lead
- `data/designed/` — a deliberately-designed supplementary credential set (md5crypt, sha256crypt, sha512crypt, bcrypt, yescrypt), created to broaden algorithm coverage beyond the real dataset alone
- Real and designed data are never blended or mislabelled in results, logs, or reporting

## Tools
- Hashcat v8.0.0 (GPU/CPU)
- John the Ripper Jumbo v1.9.1-ce

## Structure
- `data/` — hash files (real + designed, kept separate)
- `src/pipeline/` — validate → load → select tool → execute → log → analyse
  - `wordlist_gen.py` generates the company-pattern wordlist used for the profile-based attack below
- `src/dashboard/` — Streamlit live evidence dashboard (incl. multi-page PDF export)
- `evidence/` — SQLite evidence log (`cracklab.db`) + screenshots

The written report and Security Policy Brief are submitted separately
through the module's own submission process — they are not kept in this
repo.

## Setup

```powershell
git clone https://github.com/nithyanands/crypto-defence-ca4.git
cd crypto-defence-ca4
pip install -r requirements.txt
```

Hashcat and John the Ripper are not bundled — install separately and point
`--hashcat-path` / `--john-path` at your own install location. The RockYou
wordlist(s) are also not in the repo (too large for git).

## Run a cracking pass

All commands run from the repo root.

**Dictionary attack (Hashcat — md5crypt/sha256crypt/bcrypt):**
```powershell
python -m src.pipeline.executor --hash-file "data/designed/md5crypt.hashes" --wordlist "<path-to-rockyou.txt>" --tool hashcat --hashcat-path "<path-to-hashcat.exe>" --db "evidence/cracklab.db"
```

**Dictionary attack (John the Ripper — yescrypt, unsupported by Hashcat v8.0.0):**
```powershell
python -m src.pipeline.executor --hash-file "data/designed/yescrypt.hashes" --wordlist "<path-to-rockyou_top100k.txt>" --tool john --john-path "<path-to-john.exe>" --john-fork 12 --db "evidence/cracklab.db"
```

**sha512crypt two-pass method** (Hashcat's `-O` caps candidates at 15 bytes; the second pass without it catches longer passphrases):
```powershell
python -m src.pipeline.executor --hash-file "data/designed/sha512crypt.hashes" --wordlist "<path-to-rockyou.txt>" --tool hashcat --hashcat-path "<path-to-hashcat.exe>" --db "evidence/cracklab.db" --two-pass-sha512crypt
```

**Brute-force / mask attack** (Hashcat only, e.g. a 6-digit PIN):
```powershell
python -m src.pipeline.executor --hash-file "data/designed/bruteforce_demo.hashes" --tool hashcat --hashcat-path "<path-to-hashcat.exe>" --db "evidence/cracklab.db" --mode bruteforce --mask "?d?d?d?d?d?d"
```

**Profile-based / company-pattern dictionary attack** (custom wordlist from org name, role keywords, leetspeak substitutions, rotation-cycle dates — `data/designed/company_pattern_wordlist.txt`):
```powershell
python -m src.pipeline.executor --hash-file "data/designed/bcrypt.hashes" --wordlist "data/designed/company_pattern_wordlist.txt" --tool hashcat --hashcat-path "<path-to-hashcat.exe>" --db "evidence/cracklab.db"
```

See `python -m src.pipeline.executor --help` for the full flag set.

## View results

```powershell
python -m streamlit run src/dashboard/app.py
```

Reads live from `evidence/cracklab.db` — no separate setup, safe to leave
running while other cracking jobs run in parallel. Includes a multi-page
PDF export of the full evidence report (needs `fpdf2` + `kaleido`).

## Populate forensic pattern analysis

Run after any new cracks, to update the dashboard's composition/dictionary-word/reuse findings:
```powershell
python -c "from src.pipeline import analysis; words = analysis.load_dictionary_words(r'<path-to-rockyou.txt>'); n = analysis.analyze_all_runs('evidence/cracklab.db', words); print(f'Analyzed {n} cracked runs')"
```

## Note on scratch files

`data/designed/livedemo_*.hashes` and `evidence/dryrun_scratch.db` are
gitignored — disposable hashes/DB used for live-demo rehearsal, regenerated
before each run. They're not part of the evidence record.

## Status
Core pipeline is built and in active use: all designed algorithms
(md5crypt, sha256crypt, sha512crypt, bcrypt, yescrypt) and the real
Assessment 3 hash set have been tested end-to-end, logged to
`evidence/cracklab.db`, and analysed. The live dashboard (with PDF export)
and forensic pattern-analysis pass are both working.
