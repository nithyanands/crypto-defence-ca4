"""
John the Ripper adapter.

Encodes tonight's empirical findings:
  - the generic `--format=crypt` auto-detects all five of our algorithms
    (confirmed for yescrypt specifically, via the "Cost 1 (algorithm
    [...10:yescrypt...])" line JtR prints on load) — so supports() returns
    True for everything, unlike hashcat
  - `--fork=12` is our tuned default (measured ~190 c/s burst / ~149 c/s
    sustained on yescrypt, beating --fork=22's ~140 c/s, because 12 forks
    land on the 6 P-cores rather than spilling onto the weaker E-cores/
    LP-cores — confirmed via live per-core clock monitoring). Caller can
    override via extra_flags for a different machine/CPU topology.
  - JtR checks its potfile BEFORE attempting anything — if a hash was
    already cracked (even via a different wordlist), it reports "already
    cracked" instantly rather than re-running. parse_result below treats
    that as 'cracked' correctly, but be aware: it does NOT mean the
    wordlist given in this call was what found it. Use a fresh/unseen
    hash if you need to measure genuine throughput against a specific list.

Confidence note: same caveat as hashcat_adapter.py — written against
observed JtR behaviour from tonight's manual testing, not executed against
the real binary from this environment. Smoke-test parse_result's cracked/
exhausted detection against one already-known case (e.g. tata_root_bak,
password "password") before trusting it for real evidence runs.
"""

import re
from typing import Optional
from .base import ToolAdapter


DEFAULT_FORK = 12


class JohnAdapter(ToolAdapter):
    name = "john"

    def __init__(self, binary_path: str, fork_count: int = DEFAULT_FORK):
        self.binary_path = binary_path
        self.fork_count = fork_count

    def supports(self, algorithm: str) -> bool:
        # JtR's generic crypt(3) format handles all five via auto-detection.
        return algorithm in {"md5crypt", "sha256crypt", "sha512crypt", "bcrypt", "yescrypt"}

    def build_command(self, hash_file: str, wordlist: str,
                       algorithm: str, extra_flags: Optional[list[str]] = None) -> list[str]:
        cmd = [self.binary_path, "--format=crypt", f"--wordlist={wordlist}"]
        if self.fork_count and self.fork_count > 1:
            cmd.append(f"--fork={self.fork_count}")
        if extra_flags:
            cmd += list(extra_flags)
        cmd.append(hash_file)
        return cmd

    def parse_result(self, stdout: str, stderr: str, returncode: int) -> tuple[str, Optional[float]]:
        lower = stdout.lower()

        # Potfile short-circuit: "Cracked 1 password hash (is in /run/john.pot)"
        already_cracked = "cracked" in lower and "password hash" in lower and "is in" in lower
        # Live crack during this run: a line like "password         (tata_root_bak)"
        # — plaintext, whitespace, username in parens. Distinct from JtR's own
        # status/summary lines, which don't follow this shape.
        live_crack = re.search(r"^\S+\s+\(\S+\)\s*$", stdout, re.MULTILINE) is not None

        if already_cracked or live_crack:
            return "cracked", None  # throughput not meaningful for a potfile hit
        if "session completed" in lower:
            return "exhausted", None  # None here: see executor.py for the
            # wordlist-size / elapsed_seconds derived-throughput calculation —
            # JtR's non-interactive stdout doesn't reliably expose a clean
            # aggregate c/s figure the way pressing a key for --status does.
        if returncode != 0:
            return "error", None
        return "error", None  # unrecognized completion shape — don't guess

    def fetch_plaintext(self, hash_file: str, algorithm: str) -> dict[str, str]:
        import subprocess
        cmd = [self.binary_path, hash_file, "--show"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        results: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            # JtR --show prints "username:plaintext", then a summary line
            # like "1 password hash cracked, 0 left" with no colon — skip that.
            username, _, plaintext = line.partition(":")
            if username and plaintext:
                results[username] = plaintext
        return results
