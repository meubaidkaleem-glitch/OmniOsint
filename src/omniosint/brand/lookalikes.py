"""Names that look like a domain (Phase 11): the candidates a lookalike check
asks DNS about.

Each candidate is made by one technique applied to the domain's label (the
part before its public suffix), or by changing the suffix. The list is
deterministic, ordered by how often each technique is seen in impersonation,
and cut at a limit so the number of DNS queries is known in advance.

Nothing here contacts anything.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from omniosint.indicators.web import domain_facts

# Keys next to each other on a QWERTY keyboard.
_ADJACENT = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij",
    "i": "uok", "o": "ipl", "p": "o", "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc",
    "g": "fthv", "h": "gyjb", "j": "hukn", "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc",
    "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u",
    "8": "79i", "9": "80o", "0": "9p",
}  # fmt: skip
# Characters, or pairs, that read alike in common fonts.
_ASCII_HOMOGLYPHS = {
    "o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"),
    "m": ("rn",), "w": ("vv",), "e": ("3",), "a": ("4",), "s": ("5",), "g": ("9", "q"),
    "b": ("6",), "z": ("2",), "d": ("cl",), "u": ("v",), "v": ("u",),
}  # fmt: skip
_PAIR_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d"}
# Latin letters and the Cyrillic letters drawn the same way (IDN homographs).
_CYRILLIC = {
    "a": "\u0430", "c": "\u0441", "e": "\u0435", "o": "\u043e", "p": "\u0440",
    "x": "\u0445", "y": "\u0443", "i": "\u0456", "j": "\u0458", "s": "\u0455",
}  # fmt: skip
_VOWELS = "aeiou"
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
# Suffixes commonly used instead of the real one.
_SUFFIXES = (
    "com", "net", "org", "co", "io", "info", "biz", "app", "online", "site", "shop",
    "xyz", "top", "us", "uk", "co.uk", "de", "eu", "ru", "cn",
)  # fmt: skip

TECHNIQUES = {
    "suffix": "the same name under another public suffix",
    "omission": "one character left out",
    "repetition": "one character doubled",
    "transposition": "two neighbouring characters swapped",
    "replacement": "one character replaced by a key next to it",
    "homoglyph": "characters that look alike swapped (0 for o, rn for m)",
    "idn_homograph": "Latin letters replaced by identical-looking Cyrillic ones",
    "insertion": "a key next to a character added",
    "hyphenation": "a hyphen added",
    "vowel_swap": "one vowel replaced by another",
    "bitsquatting": "one bit of one character flipped",
}
DEFAULT_LIMIT = 150
MAX_LIMIT = 400


@dataclass(frozen=True, slots=True)
class Candidate:
    domain: str  # ASCII (punycode for IDN)
    technique: str
    display: str  # as it would be read (Unicode for IDN)


def _valid_label(label: str) -> bool:
    if not 1 <= len(label) <= 63 or label.startswith("-") or label.endswith("-"):
        return False
    if len(label) >= 4 and label[2:4] == "--" and not label.startswith("xn--"):
        return False
    return all((char.isalnum() and char.isascii()) or char == "-" for char in label)


def _omission(label: str) -> Iterator[str]:
    for index in range(len(label)):
        yield label[:index] + label[index + 1 :]


def _repetition(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        if char != "-":
            yield label[:index] + char + label[index:]


def _transposition(label: str) -> Iterator[str]:
    for index in range(len(label) - 1):
        if label[index] != label[index + 1]:
            yield label[:index] + label[index + 1] + label[index] + label[index + 2 :]


def _replacement(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        for near in _ADJACENT.get(char, ""):
            yield label[:index] + near + label[index + 1 :]


def _insertion(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        for near in _ADJACENT.get(char, ""):
            yield label[:index] + near + char + label[index + 1 :]
            yield label[: index + 1] + near + label[index + 1 :]


def _homoglyph(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        for other in _ASCII_HOMOGLYPHS.get(char, ()):
            yield label[:index] + other + label[index + 1 :]
    for pair, single in _PAIR_HOMOGLYPHS.items():
        start = label.find(pair)
        while start != -1:
            yield label[:start] + single + label[start + len(pair) :]
            start = label.find(pair, start + 1)


def _hyphenation(label: str) -> Iterator[str]:
    for index in range(1, len(label)):
        if "-" not in (label[index - 1], label[index]):
            yield label[:index] + "-" + label[index:]


def _vowel_swap(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        if char in _VOWELS:
            for other in _VOWELS:
                if other != char:
                    yield label[:index] + other + label[index + 1 :]


def _bitsquatting(label: str) -> Iterator[str]:
    for index, char in enumerate(label):
        for bit in range(8):
            flipped = chr(ord(char) ^ (1 << bit))
            if flipped in _LABEL_CHARS:
                yield label[:index] + flipped + label[index + 1 :]


def _idn(label: str) -> Iterator[tuple[str, str]]:
    """(punycode label, Unicode label) with one letter replaced."""
    for index, char in enumerate(label):
        other = _CYRILLIC.get(char)
        if other is None:
            continue
        unicode_label = label[:index] + other + label[index + 1 :]
        try:
            yield unicode_label.encode("idna").decode("ascii"), unicode_label
        except UnicodeError:
            continue


def candidates(domain: str, *, limit: int = DEFAULT_LIMIT) -> tuple[list[Candidate], int]:
    """Lookalikes of ``domain``, at most ``limit``, and how many there were in all."""
    facts = domain_facts(domain)
    if facts is None or not facts.registrable:
        raise ValueError("Lookalikes are made for a registrable domain such as example.com.")
    registrable = facts.registrable
    suffix = registrable.split(".", 1)[1]
    label = registrable.split(".", 1)[0]
    seen = {registrable}
    by_technique: dict[str, list[Candidate]] = {name: [] for name in TECHNIQUES}

    def add(name: str, technique: str, display: str | None = None) -> None:
        if name in seen:
            return
        labels = name.split(".")
        if not all(_valid_label(item) for item in labels) or len(name) > 253:
            return
        seen.add(name)
        by_technique[technique].append(Candidate(name, technique, display or name))

    for other in _SUFFIXES:
        if other != suffix:
            add(f"{label}.{other}", "suffix")
    generators = {
        "omission": _omission,
        "repetition": _repetition,
        "transposition": _transposition,
        "replacement": _replacement,
        "homoglyph": _homoglyph,
        "insertion": _insertion,
        "hyphenation": _hyphenation,
        "vowel_swap": _vowel_swap,
        "bitsquatting": _bitsquatting,
    }
    for technique in TECHNIQUES:
        if technique == "idn_homograph":
            for ascii_label, unicode_label in _idn(label):
                add(f"{ascii_label}.{suffix}", technique, f"{unicode_label}.{suffix}")
        elif technique in generators:
            for item in generators[technique](label):
                add(f"{item}.{suffix}", technique)
    # One of each technique in turn, so a short list still covers them all.
    found: list[Candidate] = []
    queues = [list(items) for items in by_technique.values() if items]
    while queues:
        for queue in queues:
            found.append(queue.pop(0))
        queues = [queue for queue in queues if queue]
    total = len(found)
    return found[: max(1, min(limit, MAX_LIMIT))], total
