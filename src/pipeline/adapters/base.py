"""
Common interface that every cracking-tool adapter implements.

Why this exists: the pipeline (executor.py) should never know whether it's
talking to Hashcat or John the Ripper. It just calls supports() / build_command()
/ run() / parse_result() on whatever adapter was selected, and gets back a
RunResult. Adding a third tool later means writing one new adapter class,
not touching the pipeline.
"""

from dataclasses import dataclass, field
from typing import Optional
import subprocess
import time
import queue
import threading


@dataclass
class RunResult:
    """Everything the pipeline needs to log one attempt, win or lose."""
    tool: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_seconds: float
    outcome: str              # "cracked" | "exhausted" | "error"
    cracked_plaintext: Optional[str] = None
    throughput: Optional[float] = None   # candidates/sec, if the tool reported one
    notes: str = ""


class ToolAdapter:
    """Base class. Subclasses: HashcatAdapter, JohnAdapter."""

    name: str = "base"

    def supports(self, algorithm: str) -> bool:
        """Return True if this tool can handle the given algorithm name
        (e.g. 'sha512crypt', 'bcrypt', 'yescrypt').
        Empirical fact this encodes: hashcat v8.0.0 has no yescrypt mode,
        so HashcatAdapter.supports('yescrypt') must return False."""
        raise NotImplementedError

    def build_command(self, hash_file: str, wordlist: str,
                       algorithm: str, extra_flags: Optional[list[str]] = None) -> list[str]:
        """Build the exact CLI argument list (no shell string - subprocess
        gets a list so there's no quoting/escaping ambiguity, which is the
        exact class of bug we hit with PowerShell $-interpolation tonight)."""
        raise NotImplementedError

    def parse_result(self, stdout: str, stderr: str, returncode: int) -> tuple[str, Optional[float]]:
        """Parse raw tool output into (outcome, throughput).
        outcome is one of 'cracked' / 'exhausted' / 'error'.
        Deliberately does NOT try to scrape the plaintext out of transient
        terminal output - both tools print cracked pairs inconsistently
        depending on display settings. fetch_plaintext() below does that
        reliably instead, via each tool's own --show mechanism (the same
        pattern used manually during tonight's testing)."""
        raise NotImplementedError

    def fetch_plaintext(self, hash_file: str, algorithm: str) -> dict[str, str]:
        """Query the tool's own potfile/--show mechanism for {username: plaintext}
        pairs already recorded for this hash file. Called after a 'cracked'
        outcome rather than trying to parse it out of the live run's stdout."""
        raise NotImplementedError

    def run(self, hash_file: str, wordlist: str, algorithm: str,
            extra_flags: Optional[list[str]] = None, timeout_seconds: Optional[int] = None,
            command_override: Optional[list[str]] = None) -> RunResult:
        command = command_override if command_override is not None else self.build_command(hash_file, wordlist, algorithm, extra_flags)
        started = time.monotonic()
        try:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, bufsize=1)
        except FileNotFoundError as exc:
            return RunResult(tool=self.name, command=command, returncode=-1,
                stdout="", stderr=str(exc), elapsed_seconds=0.0,
                outcome="error", cracked_plaintext=None, throughput=None)

        output_lines: list[str] = []
        line_queue: "queue.Queue" = queue.Queue()

        def _reader():
            for line in proc.stdout:
                line_queue.put(line)
            line_queue.put(None)  # sentinel: stream closed

        threading.Thread(target=_reader, daemon=True).start()

        timed_out = False
        while True:
            try:
                line = line_queue.get(timeout=0.5)
            except queue.Empty:
                if timeout_seconds is not None and (time.monotonic() - started) > timeout_seconds:
                    proc.kill()
                    timed_out = True
                    break
                continue
            if line is None:
                break
            output_lines.append(line)
            print(line, end="", flush=True)

        proc.wait()
        elapsed = time.monotonic() - started
        full_output = "".join(output_lines)

        if timed_out:
            return RunResult(tool=self.name, command=command, returncode=-1,
                stdout=full_output, stderr="", elapsed_seconds=elapsed,
                outcome="error", cracked_plaintext=None, throughput=None)

        outcome, throughput = self.parse_result(full_output, "", proc.returncode)
        plaintext = None
        if outcome == "cracked":
            try:
                shown = self.fetch_plaintext(hash_file, algorithm)
                if len(shown) == 1:
                    plaintext = next(iter(shown.values()))
                elif shown:
                    plaintext = str(shown)
            except Exception:
                plaintext = None

        return RunResult(tool=self.name, command=command, returncode=proc.returncode,
            stdout=full_output, stderr="", elapsed_seconds=elapsed,
            outcome=outcome, cracked_plaintext=plaintext, throughput=throughput)
