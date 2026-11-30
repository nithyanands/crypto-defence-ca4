"""
Automated password-pattern analysis — the brief's required forensic
correlation (length/composition/dictionary-reuse/predictable substitution).
Runs ONLY against genuine cracked_plaintext values already in the runs
table; never against the ground-truth answer key (that file should never
even be read by this codebase).
"""

import re
import sqlite3
from pathlib import Path

from . import logger


# Common leetspeak substitutions, used to check whether a cracked password
# is a dictionary word with predictable character swaps (e.g. "p@ssw0rd").
SUBSTITUTIONS = {
    "@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
    "0": "o", "$": "s", "5": "s", "7": "t",
}


def _normalize_substitutions(password: str) -> tuple[str, list[str]]:
    """Returns (de-substituted string, list of substitutions applied)."""
    applied = []
    chars = []
    for ch in password:
        lower = ch.lower()
        if lower in SUBSTITUTIONS:
            applied.append(f"{ch}->{SUBSTITUTIONS[lower]}")
            chars.append(SUBSTITUTIONS[lower])
        else:
            chars.append(lower)
    return "".join(chars), applied


def analyze_plaintext(plaintext: str, dictionary_words: set[str],
                       all_other_plaintexts: list[str]) -> dict:
    """dictionary_words: a set of lowercase words to check membership against
    (e.g. loaded from the wordlist actually used, or a small common-word list —
    NOT the ground-truth answer key). all_other_plaintexts: every other
    cracked plaintext across the run, for reuse detection."""
    length = len(plaintext)
    has_upper = any(c.isupper() for c in plaintext)
    has_digit = any(c.isdigit() for c in plaintext)
    has_symbol = any(not c.isalnum() for c in plaintext)

    is_dictionary_word = plaintext.lower() in dictionary_words

    normalized, substitutions = _normalize_substitutions(plaintext)
    substitution_pattern = None
    if not is_dictionary_word and substitutions and normalized in dictionary_words:
        substitution_pattern = ", ".join(substitutions)
        is_dictionary_word = True  # it IS a dictionary word once de-substituted

    reused_across_accounts = plaintext in all_other_plaintexts

    return dict(
        length=length,
        has_upper=has_upper,
        has_digit=has_digit,
        has_symbol=has_symbol,
        is_dictionary_word=is_dictionary_word,
        substitution_pattern=substitution_pattern,
        reused_across_accounts=reused_across_accounts,
    )


def load_dictionary_words(wordlist_path: str, limit: int | None = None) -> set[str]:
    """Loads a wordlist into a lowercase set for membership checks.
    For large wordlists, pass a `limit` to cap memory use — the point here
    is pattern analysis, not re-validating the whole cracking run."""
    words = set()
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if limit and i >= limit:
                break
            words.add(line.strip().lower())
    return words


def analyze_all_runs(db_path: str, dictionary_words: set[str]) -> int:
    """Walks every 'cracked' run in the DB, computes pattern analysis, logs it.
    Returns the number of rows analyzed. Safe to re-run — uses INSERT OR REPLACE."""
    runs = logger.fetch_all_runs(db_path)
    cracked = [r for r in runs if r["outcome"] == "cracked" and r["cracked_plaintext"]]
    all_plaintexts_by_id = {r["id"]: r["cracked_plaintext"] for r in cracked}

    count = 0
    for run in cracked:
        others = [pt for rid, pt in all_plaintexts_by_id.items() if rid != run["id"]]
        result = analyze_plaintext(run["cracked_plaintext"], dictionary_words, others)
        logger.log_pattern_analysis(db_path, run["id"], **result)
        count += 1
    return count
