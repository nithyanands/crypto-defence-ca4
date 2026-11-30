"""
The scope/failure validation gate. Runs BEFORE anything executes.
Nothing in executor.py should call a tool adapter without a passing
ValidationResult from here first.

Checks, and why each exists:
 1. Hash file exists and is non-empty — this is exactly the bug that bit
    us manually tonight (a Set-Content that silently didn't create the
    file, discovered only because hashcat's error message was cryptic).
 2. Every line's hash matches a recognized algorithm prefix — anything
    that doesn't is rejected with a clear reason instead of being passed
    to a tool that will fail mysteriously.
 3. The chosen tool actually supports every algorithm present — this is
    where the yescrypt-must-go-to-John finding becomes an enforced rule,
    not just a comment in a planning doc.
 4. Wordlist exists and its size is sane for the algorithm(s) involved —
    guards against accidentally pointing bcrypt/yescrypt at the full
    133MB rockyou.txt and losing 50+ hours by mistake.
 5. real_or_designed tag resolved for every entry (not "unknown") —
    refuses to proceed on a file sitting outside data/real/ or
    data/designed/, since that tag is supposed to be structurally
    guaranteed, not optional.
"""

from dataclasses import dataclass, field
from pathlib import Path

from .loader import load_hash_file, HashEntry


# Rough per-algorithm "this wordlist is getting too big for this cost
# profile" thresholds, in bytes. Not a precise model — a deliberately
# simple guardrail, sized from tonight's actual measurements:
#   sha512crypt/sha256crypt/md5crypt: fine against full rockyou.txt (~133MB)
#   bcrypt/yescrypt: capped to rockyou_top100k.txt-scale (~1MB) by default
WORDLIST_SIZE_LIMIT_BYTES = {
    "md5crypt": None,          # no limit — full rockyou.txt is fine (~21 min/hash with -O)
    "sha256crypt": None,
    "sha512crypt": None,       # two-pass methodology handles this; no blanket cap
    "bcrypt": 2_000_000,       # ~2MB ceiling by default (top100k is ~0.8MB)
    "yescrypt": 2_000_000,
}


@dataclass
class ValidationResult:
    ok: bool
    entries: list[HashEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def validate_hash_file(path: str, declared_tool_supports) -> ValidationResult:
    """declared_tool_supports: a callable, typically adapter.supports,
    e.g. pass `hashcat_adapter.supports` or `john_adapter.supports`."""
    errors: list[str] = []
    warnings: list[str] = []

    p = Path(path)
    if not p.exists():
        return ValidationResult(ok=False, errors=[f"Hash file not found: {path}"])
    if p.stat().st_size == 0:
        return ValidationResult(ok=False, errors=[f"Hash file is empty: {path}"])

    entries = load_hash_file(path)
    if not entries:
        return ValidationResult(ok=False, errors=[f"No parseable username:hash lines in {path}"])

    for entry in entries:
        if entry.algorithm is None:
            errors.append(f"Unrecognized hash format for '{entry.username}': {entry.hash_value[:20]}...")
        elif not declared_tool_supports(entry.algorithm):
            errors.append(
                f"'{entry.username}' is {entry.algorithm}, which the selected tool does not support "
                f"(known case: yescrypt must go to John the Ripper, not hashcat)"
            )
        if entry.real_or_designed == "unknown":
            errors.append(
                f"'{entry.username}' is in a file outside data/real/ or data/designed/ "
                f"({path}) — real_or_designed tag cannot be resolved"
            )

    return ValidationResult(ok=len(errors) == 0, entries=entries, errors=errors, warnings=warnings)


def validate_wordlist(path: str, algorithm: str, override: bool = False) -> ValidationResult:
    p = Path(path)
    if not p.exists():
        return ValidationResult(ok=False, errors=[f"Wordlist not found: {path}"])

    size = p.stat().st_size
    limit = WORDLIST_SIZE_LIMIT_BYTES.get(algorithm)
    if limit is not None and size > limit and not override:
        return ValidationResult(
            ok=False,
            errors=[
                f"Wordlist '{path}' is {size / 1_000_000:.1f}MB, which exceeds the "
                f"sane-default ceiling for {algorithm} ({limit / 1_000_000:.1f}MB). "
                f"Tonight's measurements: {algorithm} at this cost factor can take 30+ hours "
                f"against a wordlist this size. Pass override=True if this is intentional."
            ],
        )
    return ValidationResult(ok=True)
