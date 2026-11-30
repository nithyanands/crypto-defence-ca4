"""
SQLite evidence trail. Two tables:
  runs             — one row per attempt, EVERY outcome (cracked/exhausted/
                     error), never silently dropped. This is the actual
                     evidence index the brief wants.
  pattern_analysis — derived only from cracked plaintexts, computed by
                     analysis.py after the fact. Never hand-edited.

Deliberately plain sqlite3 stdlib — no ORM. This is a CA evidence log for
a handful of hash entries, not a production system; an ORM would be
unjustified complexity for what proportionality calls for here.
"""

import sqlite3
from pathlib import Path
from contextlib import contextmanager


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    real_or_designed TEXT NOT NULL,
    tool TEXT NOT NULL,
    tool_flags TEXT,
    wordlist_used TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    elapsed_seconds REAL NOT NULL,
    throughput REAL,
    outcome TEXT NOT NULL,
    cracked_plaintext TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS pattern_analysis (
    run_id INTEGER PRIMARY KEY REFERENCES runs(id),
    length INTEGER,
    has_upper INTEGER,
    has_digit INTEGER,
    has_symbol INTEGER,
    is_dictionary_word INTEGER,
    substitution_pattern TEXT,
    reused_across_accounts INTEGER
);
"""


def init_db(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)


@contextmanager
def connect(db_path: str):
    conn = sqlite3.connect(db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def log_run(db_path: str, *, username: str, algorithm: str, real_or_designed: str,
            tool: str, tool_flags: str, wordlist_used: str, start_time: str,
            end_time: str, elapsed_seconds: float, throughput: float | None,
            outcome: str, cracked_plaintext: str | None, notes: str = "") -> int:
    with connect(db_path) as conn:
        cur = conn.execute(
            """INSERT INTO runs
               (username, algorithm, real_or_designed, tool, tool_flags,
                wordlist_used, start_time, end_time, elapsed_seconds,
                throughput, outcome, cracked_plaintext, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (username, algorithm, real_or_designed, tool, tool_flags,
             wordlist_used, start_time, end_time, elapsed_seconds,
             throughput, outcome, cracked_plaintext, notes),
        )
        return cur.lastrowid


def log_pattern_analysis(db_path: str, run_id: int, *, length: int, has_upper: bool,
                          has_digit: bool, has_symbol: bool, is_dictionary_word: bool,
                          substitution_pattern: str | None, reused_across_accounts: bool) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """INSERT OR REPLACE INTO pattern_analysis
               (run_id, length, has_upper, has_digit, has_symbol,
                is_dictionary_word, substitution_pattern, reused_across_accounts)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (run_id, length, int(has_upper), int(has_digit), int(has_symbol),
             int(is_dictionary_word), substitution_pattern, int(reused_across_accounts)),
        )


def fetch_all_runs(db_path: str) -> list[sqlite3.Row]:
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM runs ORDER BY id DESC").fetchall()
