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
- `src/dashboard/` — Streamlit live evidence dashboard
- `evidence/` — SQLite evidence log + screenshots
- `reports/` — Technical Analysis Report and Security Policy Brief
- `docs/` — design notes

## Status
Work in progress — setup/run instructions will be added once the pipeline is built.
