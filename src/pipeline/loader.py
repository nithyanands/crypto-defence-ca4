"""
Parses hash files in `username:hash` format and auto-detects the algorithm
from each hash's prefix. Also tags each entry real/designed based on which
folder it came from — this tag is derived structurally from the file path,
never typed manually per run, which is the whole point: it should be
impossible to accidentally mislabel real Task 3 evidence as designed or
vice versa.
"""

from dataclasses import dataclass
from pathlib import Path


# Order matters: check longer/more specific prefixes before shorter ones
# where there's any ambiguity (there isn't much here, but kept explicit).
PREFIX_TO_ALGO = [
    ("$2b$", "bcrypt"),
    ("$2y$", "bcrypt"),
    ("$2a$", "bcrypt"),
    ("$y$", "yescrypt"),
    ("$6$", "sha512crypt"),
    ("$5$", "sha256crypt"),
    ("$1$", "md5crypt"),
]


@dataclass
class HashEntry:
    username: str
    hash_value: str
    algorithm: str | None   # None if unrecognized — validate.py decides what to do with that
    real_or_designed: str   # "real" | "designed" | "unknown"
    source_path: str


def detect_algorithm(hash_value: str) -> str | None:
    for prefix, algo in PREFIX_TO_ALGO:
        if hash_value.startswith(prefix):
            return algo
    return None


def tag_real_or_designed(path: str) -> str:
    normalized = path.replace("\\", "/")
    if "data/real/" in normalized:
        return "real"
    if "data/designed/" in normalized:
        return "designed"
    return "unknown"  # deliberately not defaulting to either — forces the
    # caller to notice a file living outside the expected folder structure
    # rather than silently guessing its provenance


def load_hash_file(path: str) -> list[HashEntry]:
    """Reads a `username:hash` file. Raises FileNotFoundError / ValueError
    via validate.py's checks, which should run BEFORE this is called —
    this function assumes the file already passed validation."""
    entries: list[HashEntry] = []
    tag = tag_real_or_designed(path)
    with open(path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                continue  # validate.py should have already flagged this; skip defensively
            username, _, hash_value = line.partition(":")
            algorithm = detect_algorithm(hash_value)
            entries.append(HashEntry(
                username=username,
                hash_value=hash_value,
                algorithm=algorithm,
                real_or_designed=tag,
                source_path=path,
            ))
    return entries
