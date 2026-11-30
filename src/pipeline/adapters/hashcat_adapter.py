"""
Hashcat adapter — encodes tonight's empirical findings as config, not magic
numbers scattered through the pipeline:
  - mode numbers confirmed by hand: md5crypt=500, sha256crypt=7400,
    sha512crypt=1800, bcrypt=3200
  - yescrypt is NOT supported by this hashcat build (confirmed: `--help`
    has no yescrypt mode) -> supports() returns False, pipeline must route
    yescrypt to JohnAdapter instead
  - sha512crypt's two-pass methodology (-O for speed/15-byte cap, then a
    pure-kernel pass for longer passphrases) is NOT hidden inside this
    adapter — it's an orchestration decision, so executor.py calls run()
    twice with different extra_flags. This adapter just knows how to build
    one hashcat invocation correctly, whatever flags it's given.

Confidence note: build_command and parse_result are written against
documented/observed hashcat behaviour, but have not been run against the
real binary from this environment (no hashcat install here). Before
relying on this for real evidence collection, smoke-test fetch_plaintext's
output parsing against one already-cracked test hash (e.g. the bcrypt
tata_sec01/sunshine case from tonight) and adjust the regex if the real
--show line format differs from what's assumed below.
"""

import re
from typing import Optional
from .base import ToolAdapter


ALGO_TO_MODE = {
    "md5crypt": 500,
    "sha256crypt": 7400,
    "sha512crypt": 1800,
    "bcrypt": 3200,
    # yescrypt deliberately absent — see supports() below
}


class HashcatAdapter(ToolAdapter):
    name = "hashcat"

    def __init__(self, binary_path: str, potfile_path: Optional[str] = None):
        self.binary_path = binary_path
        self.potfile_path = potfile_path  # None -> hashcat uses its own default potfile

    def supports(self, algorithm: str) -> bool:
        return algorithm in ALGO_TO_MODE

    def build_command(self, hash_file: str, wordlist: str,
                       algorithm: str, extra_flags: Optional[list[str]] = None) -> list[str]:
        if algorithm not in ALGO_TO_MODE:
            raise ValueError(
                f"hashcat does not support '{algorithm}' in this build "
                f"(known-missing: yescrypt). Route this algorithm to JohnAdapter instead."
            )
        mode = ALGO_TO_MODE[algorithm]
        cmd = [self.binary_path, "-m", str(mode), "-a", "0", "--username", hash_file, wordlist]
        if self.potfile_path:
            cmd += ["--potfile-path", self.potfile_path]
        if extra_flags:
            cmd += list(extra_flags)
        return cmd

    def build_command_bruteforce(self, hash_file: str, algorithm: str, mask: str,
                                  extra_flags: Optional[list[str]] = None) -> list[str]:
        if algorithm not in ALGO_TO_MODE:
            raise ValueError(
                f"hashcat does not support '{algorithm}' in this build "
                f"(known-missing: yescrypt). Route this algorithm to JohnAdapter instead."
            )
        mode = ALGO_TO_MODE[algorithm]
        cmd = [self.binary_path, "-m", str(mode), "-a", "3", "--username", hash_file, mask]
        if self.potfile_path:
            cmd += ["--potfile-path", self.potfile_path]
        if extra_flags:
            cmd += list(extra_flags)
        return cmd

    def parse_result(self, stdout: str, stderr: str, returncode: int) -> tuple[str, Optional[float]]:
        # hashcat prints a "Status...........: <X>" line in its final summary
        # block; take the LAST match since progress updates can repeat it.
        status_matches = re.findall(r"Status\.+:\s*(\S+)", stdout)
        status = status_matches[-1] if status_matches else None

        speed_match = re.search(r"Speed\.#\d+\.+:\s*([\d.]+)\s*([kKmMgG]?)H/s", stdout)
        throughput = None
        if speed_match:
            value = float(speed_match.group(1))
            multiplier = {"": 1, "k": 1e3, "K": 1e3, "m": 1e6, "M": 1e6,
                          "g": 1e9, "G": 1e9}.get(speed_match.group(2), 1)
            throughput = value * multiplier
        if "all hashes found as potfile" in stdout.lower():
            return "cracked", throughput
        if status and status.lower() == "cracked":
            return "cracked", throughput
        if status and status.lower() == "exhausted":
            return "exhausted", throughput
        if returncode != 0:
            return "error", throughput
        # No recognizable status line and a zero return code is unexpected —
        # log it as an error rather than guess, so it surfaces for review
        # rather than being silently misclassified.
        return "error", throughput

    def fetch_plaintext(self, hash_file: str, algorithm: str) -> dict[str, str]:
        import subprocess
        # Use the CALLER-SUPPLIED algorithm directly instead of guessing by
        # trying every mode — trying wrong modes produced hashcat's own
        # "Hash parsing error... Token length exception" diagnostic text,
        # which a naive colon-split misread as a real username:plaintext
        # line (confirmed via real testing tonight). Single correct mode,
        # plus a defensive filter against error-looking lines as backup.
        mode = ALGO_TO_MODE[algorithm]
        cmd = [self.binary_path, "-m", str(mode), "--username", hash_file, "--show"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        results: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            lowered = line.lower()
            if "error" in lowered or "exception" in lowered:
                continue
            left, _, plaintext = line.rpartition(":")
            username = left.split(":")[0] if left else None
            if username:
                results[username] = plaintext
        return results
