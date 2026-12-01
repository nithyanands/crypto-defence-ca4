"""
Targeted candidate-password generator for a hypothesis-driven dictionary
attack — NOT a RockYou.txt replacement, and not a brute-force expansion.

Models a specific, well-documented weak-password pattern: users satisfy
character-class complexity policies (upper/lower/digit/symbol, min length)
with predictable, guessable choices anchored to things an attacker can
learn cheaply (company name, role/department, the current date) rather
than genuine randomness. Two concrete sub-patterns are modelled:

1. Date-as-digit-run: a policy that checks "contains a digit" is happily
   satisfied by a digit run that is actually a year or a month+year
   (e.g. "Tata@2026", "Tata@062027") rather than a random sequence.
2. Leetspeak substitution: a policy that checks "contains a symbol/digit"
   is satisfied by swapping letters for look-alike symbols/digits in an
   otherwise-dictionary word (a->@, i->1/l, o->0, s->$, e->3, t->7),
   which doesn't defeat a wordlist that already contains the swapped form,
   and doesn't add real entropy.

Reusable for any company name + role/username list, not just one target.
"""

from __future__ import annotations

from datetime import date

# Single-character substitutions users commonly apply to a dictionary
# word to satisfy a "must contain a digit/symbol" policy rule without
# changing what the word actually is.
LEET_SUBS: dict[str, list[str]] = {
    "a": ["a", "@", "4"],
    "e": ["e", "3"],
    "i": ["i", "1", "l", "!"],
    "o": ["o", "0"],
    "s": ["s", "$", "5"],
    "t": ["t", "7"],
}

MONTH_NAMES = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
]

COMMON_SUFFIXES = ["", "123", "1", "!", "@", "#", "&"]
COMMON_SEPARATORS = ["", "@", "_", "-", "."]


def leet_variants(word: str, max_variants: int = 6) -> list[str]:
    """Bounded set of single-substitution variants of `word` — one swap
    at a time, not a full combinatorial explosion across every letter at
    once (that would stop being a "short, explainable list" and start
    being a second brute-force problem)."""
    variants = {word}
    chars = list(word)
    subbable_positions = [i for i, c in enumerate(chars) if c.lower() in LEET_SUBS]

    for pos in subbable_positions:
        lower = chars[pos].lower()
        for alt in LEET_SUBS[lower][1:]:  # [0] is the identity option, already in `variants`
            new_chars = chars.copy()
            new_chars[pos] = alt
            variants.add("".join(new_chars))
            if len(variants) >= max_variants:
                return list(variants)
    return list(variants)


def date_patterns(
    years: list[int] | None = None,
    current_period_only: bool = True,
    rotation_months: int | None = None,
    reference_date: date | None = None,
    lookback_periods: int = 2,
    lookahead_periods: int = 1,
) -> list[str]:
    """Month/year 'rotation' digit patterns — the specific blind spot
    where a digit run equals a calendar date rather than a random
    sequence.

    Two modes:

    - `rotation_months` set (e.g. 6 or 12): models an actual forced
      password-reset cadence. Walks back `lookback_periods` reset
      cycles from today and forward `lookahead_periods`, from
      `reference_date` (the policy's/account's start date — defaults
      to 1 Jan this year if not given), producing the date pattern a
      user would plausibly have used at *each* past reset plus the
      upcoming one. This is the relevant mode for the "last 3
      passwords not allowed" policy point: each reset produces a
      different literal string (passes a reuse check) while following
      the same guessable pattern every time.

    - `rotation_months=None` (default): simpler fallback — just the
      current (and optionally surrounding) year/month, for a one-off
      guess rather than a modelled reset history."""
    today = date.today()

    if rotation_months:
        ref = reference_date or date(today.year, 1, 1)
        months_since_ref = (today.year - ref.year) * 12 + (today.month - ref.month)
        current_period_index = months_since_ref // rotation_months

        patterns: list[str] = []
        seen: set[str] = set()
        for offset in range(-lookback_periods, lookahead_periods + 1):
            period_index = current_period_index + offset
            total_months = (ref.month - 1) + period_index * rotation_months
            period_year = ref.year + total_months // 12
            period_month = total_months % 12 + 1
            for value in (f"{period_month:02d}{period_year}", str(period_year)):
                if value not in seen:
                    seen.add(value)
                    patterns.append(value)
        return patterns

    if years is None:
        years = [today.year, today.year + 1]

    patterns = []
    months = [today.month] if current_period_only else list(range(1, 13))
    for year in years:
        for month_num in months:
            patterns.append(f"{month_num:02d}{year}")
        patterns.append(str(year))
    return patterns


# Fixed, curated templates — intentionally a short list of the specific
# constructions real users type, not a mechanical sep x suffix x date
# cross-product (which produces mostly-implausible noise like "Word-@&").
# "{w}" is a base word or its leetspeak variant; "{d}" is a date pattern.
SUFFIX_TEMPLATES = ["{w}@123", "{w}123", "{w}123&", "{w}!", "{w}@", "{w}#"]
DATE_TEMPLATES = ["{w}{d}", "{w}@{d}"]
PREFIX_TEMPLATES = ["Welcome@{w}"]


def generate_candidates(
    company: str,
    roles: list[str] | None = None,
    years: list[int] | None = None,
    extra_words: list[str] | None = None,
    include_months: bool = False,
    current_period_only: bool = True,
    rotation_months: int | None = None,
    reference_date: date | None = None,
    lookback_periods: int = 2,
    lookahead_periods: int = 1,
    leet_variants_per_word: int = 1,
    max_total: int = 200,
) -> list[str]:
    """Deduplicated candidate list for `company` (+ optional `roles` /
    `extra_words`), built from a small set of curated real-world
    templates (word+suffix, word+date, prefix+word) rather than a full
    cross-product of every separator/suffix/date combination.

    Breadth-first by word: every base word gets its full template set
    before leetspeak variants are added for any word, so every
    company/role name is represented even if `max_total` trims the
    (more repetitive) substitution-variant tail.

    `leet_variants_per_word` caps how many substituted forms per word
    get their own template pass (default 1 — just enough to demonstrate
    the technique per word, not an explosion)."""
    base_words = [company]
    if company.replace(" ", "") != company:
        base_words.append(company.replace(" ", ""))
    if roles:
        base_words.extend(roles)
    if extra_words:
        base_words.extend(extra_words)
    if include_months:
        base_words.extend(MONTH_NAMES)

    dates = date_patterns(
        years,
        current_period_only=current_period_only,
        rotation_months=rotation_months,
        reference_date=reference_date,
        lookback_periods=lookback_periods,
        lookahead_periods=lookahead_periods,
    )

    candidates: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> bool:
        """Returns False once max_total is hit, so callers can stop early."""
        if value not in seen:
            seen.add(value)
            candidates.append(value)
        return len(candidates) < max_total

    def emit_templates_for(word: str) -> bool:
        for template in SUFFIX_TEMPLATES + PREFIX_TEMPLATES:
            if not add(template.format(w=word)):
                return False
        for template in DATE_TEMPLATES:
            for d in dates:
                if not add(template.format(w=word, d=d)):
                    return False
        return True

    # Pass 1: every base word, plain form — full breadth first.
    for word in base_words:
        if not emit_templates_for(word):
            return candidates

    # Pass 2: a bounded number of leetspeak variants per word, same templates.
    for word in base_words:
        variants = [v for v in leet_variants(word) if v != word][:leet_variants_per_word]
        for variant in variants:
            if not emit_templates_for(variant):
                return candidates

    return candidates


def write_wordlist(candidates: list[str], out_path: str) -> int:
    """Writes candidates to a plain-text wordlist, one per line, ready
    for `hashcat -a 0 ... <out_path>` or John's `--wordlist=<out_path>`.
    Returns the number of lines written."""
    with open(out_path, "w", encoding="utf-8") as f:
        for c in candidates:
            f.write(c + "\n")
    return len(candidates)


def interactive_generate() -> list[str]:
    """Prompts for the specific facts a real attacker would gather
    during recon before building a candidate list — rather than
    mechanically widening the template set to cover every
    possibility. Mirrors a plausible reset-policy cadence if the user
    provides one."""
    print("Targeted password-candidate generator — answer what you know; leave blank to skip.\n")

    company = input("Company / organisation name: ").strip()
    roles_raw = input("Known usernames or roles (comma-separated): ").strip()
    roles = [r.strip() for r in roles_raw.split(",") if r.strip()] or None

    extra_raw = input("Other keywords — products, department names, slogans (comma-separated): ").strip()
    extra_words = [w.strip() for w in extra_raw.split(",") if w.strip()] or None

    rotation_raw = input("Password reset cadence in months, if known (e.g. 6 or 12; blank = skip): ").strip()
    rotation_months = int(rotation_raw) if rotation_raw.isdigit() else None

    reference_date = None
    if rotation_months:
        ref_raw = input("Approximate policy/account start date (YYYY-MM-DD; blank = 1 Jan this year): ").strip()
        if ref_raw:
            try:
                reference_date = date.fromisoformat(ref_raw)
            except ValueError:
                print("Couldn't parse that date — defaulting to 1 Jan this year.")

    max_total_raw = input("Max candidates to generate (blank = 200): ").strip()
    max_total = int(max_total_raw) if max_total_raw.isdigit() else 200

    candidates = generate_candidates(
        company=company,
        roles=roles,
        extra_words=extra_words,
        rotation_months=rotation_months,
        reference_date=reference_date,
        max_total=max_total,
    )

    out_path = input("Output path (blank = data/designed/company_pattern_wordlist.txt): ").strip()
    out_path = out_path or "data/designed/company_pattern_wordlist.txt"
    n = write_wordlist(candidates, out_path)
    print(f"\nWrote {n} candidates to {out_path}")
    return candidates


if __name__ == "__main__":
    import sys

    if "--interactive" in sys.argv:
        interactive_generate()
        raise SystemExit

    # Tata Electronics case: company name + the role tags for every
    # account that has resisted every RockYou.txt run so far, modelled
    # against a plausible 6-month reset policy starting 1 Jan 2026.
    resistant_roles = ["Security", "CISO", "Ops", "Finance", "Eng", "SysAdmin"]
    candidates = generate_candidates(
        company="Tata",
        roles=resistant_roles,
        extra_words=["TataElectronics", "Welcome", "Password"],
        rotation_months=6,
        reference_date=date(2026, 1, 1),
        lookback_periods=2,
        lookahead_periods=1,
        max_total=300,
    )
    n = write_wordlist(candidates, "data/designed/company_pattern_wordlist.txt")
    print(f"Wrote {n} candidates to data/designed/company_pattern_wordlist.txt")
