"""
Orchestrates one full pipeline run: validate -> load -> execute via the
chosen adapter -> log every outcome -> (optionally) run pattern analysis.

Design note: operates at the FILE level (e.g. data/designed/sha512crypt.hashes,
which holds several usernames of the same algorithm), not per single hash.
One tool invocation processes the whole file; fetch_plaintext() then tells
us which usernames were cracked. Everyone else in that file is logged as
"exhausted" using the SAME run's elapsed time/throughput — that's what
"genuinely attempted against this wordlist and not found" means forensically.
This also matches how hashcat/JtR actually work (they check their potfile
and skip already-cracked entries automatically on repeat runs), so running
a two-pass methodology (e.g. sha512crypt: -O then pure-kernel) against the
SAME file twice is efficient, not wasteful — already-cracked entries are
skipped internally by the tool itself.
"""

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import validate, loader, logger
from .adapters import HashcatAdapter, JohnAdapter


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_hash_file(hash_file: str, wordlist: str, tool_adapter, db_path: str,
                   extra_flags: list[str] | None = None,
                   wordlist_line_count: int | None = None,
                   override_wordlist_size: bool = False,
                   pass_label: str = "") -> list[int]:
    """Returns the list of inserted run_id values (one per username in the file)."""
    val_result = validate.validate_hash_file(hash_file, tool_adapter.supports)
    if not val_result.ok:
        print(f"[REJECTED] {hash_file}:")
        for err in val_result.errors:
            print(f"   - {err}")
        return []

    # All entries in one of our per-algorithm files share an algorithm by
    # construction; take the first entry's for the wordlist-size check.
    algorithm = val_result.entries[0].algorithm
    wl_result = validate.validate_wordlist(wordlist, algorithm, override=override_wordlist_size)
    if not wl_result.ok:
        print(f"[REJECTED] wordlist check for {hash_file}:")
        for err in wl_result.errors:
            print(f"   - {err}")
        return []

    start_time = _now_iso()
    result = tool_adapter.run(hash_file, wordlist, algorithm, extra_flags=extra_flags)
    end_time = _now_iso()

    cracked_map: dict[str, str] = {}
    if result.outcome in ("cracked", "exhausted"):
        cracked_map = tool_adapter.fetch_plaintext(hash_file, algorithm)

    flags_str = " ".join(extra_flags or [])
    if pass_label:
        flags_str = f"{flags_str} [{pass_label}]".strip()

    # Derived throughput for tools/passes that don't report one directly
    # (JtR's non-interactive stdout, mainly) — labelled clearly as derived
    # in the notes field, not presented as a tool-reported figure.
    throughput = result.throughput
    notes = result.notes
    if throughput is None and wordlist_line_count and result.elapsed_seconds > 0 \
            and result.outcome in ("exhausted", "cracked"):
        throughput = wordlist_line_count / result.elapsed_seconds
        notes = (notes + "; " if notes else "") + "throughput derived as wordlist_size/elapsed_seconds"

    run_ids = []
    for entry in val_result.entries:
        if result.outcome == "error":
            entry_outcome = "error"
        elif entry.username in cracked_map:
            entry_outcome = "cracked"
        else:
            entry_outcome = "exhausted"

        run_id = logger.log_run(
            db_path,
            username=entry.username,
            algorithm=entry.algorithm,
            real_or_designed=entry.real_or_designed,
            tool=tool_adapter.name,
            tool_flags=flags_str,
            wordlist_used=wordlist,
            start_time=start_time,
            end_time=end_time,
            elapsed_seconds=result.elapsed_seconds,
            throughput=throughput,
            outcome=entry_outcome,
            cracked_plaintext=cracked_map.get(entry.username),
            notes=notes,
        )
        run_ids.append(run_id)

    print(f"[{result.outcome.upper()}] {hash_file} via {tool_adapter.name} "
          f"({len(cracked_map)}/{len(val_result.entries)} cracked, "
          f"{result.elapsed_seconds:.1f}s)")
    return run_ids


def run_two_pass_sha512crypt(hash_file: str, wordlist: str, hashcat_adapter, db_path: str,
                              wordlist_line_count: int | None = None) -> list[int]:
    """The methodology from tonight's testing: -O first (fast, 15-byte cap),
    then a pure-kernel pass (slower, no cap) for anything -O's pass missed."""
    ids = run_hash_file(hash_file, wordlist, hashcat_adapter, db_path,
                         extra_flags=["-O"], wordlist_line_count=wordlist_line_count,
                         pass_label="pass 1: -O optimized kernel, 15-byte cap")
    ids += run_hash_file(hash_file, wordlist, hashcat_adapter, db_path,
                          extra_flags=[], wordlist_line_count=wordlist_line_count,
                          pass_label="pass 2: pure kernel, catches 16+ byte candidates")
    return ids


def run_bruteforce(hash_file: str, mask: str, hashcat_adapter, db_path: str,
                    timeout_seconds: int | None = None) -> list[int]:
    """Genuine brute-force / keyspace search (-a 3) -- distinct from every
    other run in this pipeline, which are all dictionary attacks (-a 0).
    Only sane against a deliberately small, known-short demo hash; never
    point this at the real Task 3 hash set or the full designed corpus."""
    val_result = validate.validate_hash_file(hash_file, hashcat_adapter.supports)
    if not val_result.ok:
        print(f"[REJECTED] {hash_file}:")
        for err in val_result.errors:
            print(f"   - {err}")
        return []

    algorithm = val_result.entries[0].algorithm
    command = hashcat_adapter.build_command_bruteforce(hash_file, algorithm, mask)

    start_time = _now_iso()
    result = hashcat_adapter.run(hash_file, wordlist=None, algorithm=algorithm,
                                  command_override=command, timeout_seconds=timeout_seconds)
    end_time = _now_iso()

    cracked_map: dict[str, str] = {}
    if result.outcome in ("cracked", "exhausted"):
        cracked_map = hashcat_adapter.fetch_plaintext(hash_file, algorithm)

    run_ids = []
    for entry in val_result.entries:
        if result.outcome == "error":
            entry_outcome = "error"
        elif entry.username in cracked_map:
            entry_outcome = "cracked"
        else:
            entry_outcome = "exhausted"

        run_id = logger.log_run(
            db_path,
            username=entry.username,
            algorithm=entry.algorithm,
            real_or_designed=entry.real_or_designed,
            tool=hashcat_adapter.name,
            tool_flags="-a 3 [brute-force]",
            wordlist_used=f"mask:{mask}",
            start_time=start_time,
            end_time=end_time,
            elapsed_seconds=result.elapsed_seconds,
            throughput=result.throughput,
            outcome=entry_outcome,
            cracked_plaintext=cracked_map.get(entry.username),
            notes=result.notes,
        )
        run_ids.append(run_id)

    print(f"[{result.outcome.upper()}] {hash_file} via {hashcat_adapter.name} brute-force "
          f"(mask={mask}) ({len(cracked_map)}/{len(val_result.entries)} cracked, "
          f"{result.elapsed_seconds:.1f}s)")
    return run_ids


def main():
    parser = argparse.ArgumentParser(description="Run one cracking pipeline pass")
    parser.add_argument("--hash-file", required=True)
    parser.add_argument("--wordlist", default=None,
                         help="Required for dictionary mode; unused for brute-force mode")
    parser.add_argument("--tool", choices=["hashcat", "john"], required=True)
    parser.add_argument("--hashcat-path", default="hashcat.exe")
    parser.add_argument("--john-path", default="john.exe")
    parser.add_argument("--john-fork", type=int, default=12)
    parser.add_argument("--db", default="evidence/cracklab.db")
    parser.add_argument("--two-pass-sha512crypt", action="store_true",
                         help="Run hashcat's -O then pure-kernel pass (sha512crypt only)")
    parser.add_argument("--override-wordlist-size", action="store_true",
                         help="Bypass the bcrypt/yescrypt wordlist-size guardrail")
    parser.add_argument("--mode", choices=["dictionary", "bruteforce"], default="dictionary",
                         help="dictionary (default, needs --wordlist) or bruteforce (needs --mask, hashcat only)")
    parser.add_argument("--mask", default=None,
                         help="Hashcat mask for --mode bruteforce, e.g. ?d?d?d?d?d?d for a 6-digit PIN")
    args = parser.parse_args()

    logger.init_db(args.db)

    if args.tool == "hashcat":
        adapter = HashcatAdapter(binary_path=args.hashcat_path)
    else:
        adapter = JohnAdapter(binary_path=args.john_path, fork_count=args.john_fork)

    if args.mode == "bruteforce":
        if args.tool != "hashcat":
            print("--mode bruteforce currently only supports --tool hashcat", file=sys.stderr)
            sys.exit(1)
        if not args.mask:
            print("--mode bruteforce requires --mask", file=sys.stderr)
            sys.exit(1)
        run_bruteforce(args.hash_file, args.mask, adapter, args.db)
    elif args.two_pass_sha512crypt:
        if args.tool != "hashcat":
            print("--two-pass-sha512crypt only applies to hashcat", file=sys.stderr)
            sys.exit(1)
        if not args.wordlist:
            print("--two-pass-sha512crypt requires --wordlist", file=sys.stderr)
            sys.exit(1)
        run_two_pass_sha512crypt(args.hash_file, args.wordlist, adapter, args.db)
    else:
        if not args.wordlist:
            print("dictionary mode requires --wordlist", file=sys.stderr)
            sys.exit(1)
        run_hash_file(args.hash_file, args.wordlist, adapter, args.db,
                       override_wordlist_size=args.override_wordlist_size)


if __name__ == "__main__":
    main()
