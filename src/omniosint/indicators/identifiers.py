"""Registry identifiers with check digits: LEI, DOI and ORCID iD (Phase 9).

Each has a published format, so a match is a strong reading:

* LEI (ISO 17442): 20 characters, letters and digits, the last two check
  digits by ISO 7064 MOD 97-10 (the whole code read as a number, letters as
  10-35, leaves 1 when divided by 97).
* DOI (ISO 26324): ``10.`` then a registrant code of digits and dots, a
  slash, and a suffix. DOIs are case-insensitive and are kept lower-case.
  ``doi:`` and ``https://doi.org/`` prefixes are accepted.
* ORCID iD (ISO 27729): 16 characters in four groups, the last a check
  character by ISO 7064 MOD 11-2 (``X`` for 10). ``https://orcid.org/``
  prefixes are accepted.
"""

from __future__ import annotations

import re

from omniosint.indicators.model import Candidate, candidate
from omniosint.indicators.types import IndicatorType

_LEI_RE = re.compile(r"^(?:LEI[:\s]*)?([0-9A-Z]{18}[0-9]{2})$", re.IGNORECASE)
_DOI_RE = re.compile(
    r"^(?:doi:\s*|https?://(?:dx\.)?doi\.org/)?(10\.\d{4,9}(?:\.\d+)*/\S{1,300})$", re.IGNORECASE
)
_ORCID_RE = re.compile(
    r"^(?:https?://orcid\.org/)?(\d{4})-?(\d{4})-?(\d{4})-?(\d{3}[\dX])$", re.IGNORECASE
)


def lei_valid(code: str) -> bool:
    digits = "".join(str(int(char, 36)) for char in code.upper())
    return len(code) == 20 and int(digits) % 97 == 1


def orcid_check(base: str) -> str:
    """The check character of the first 15 digits of an ORCID iD."""
    total = 0
    for digit in base:
        total = (total + int(digit)) * 2
    result = (12 - total % 11) % 11
    return "X" if result == 10 else str(result)


def parse_lei(text: str) -> list[Candidate]:
    match = _LEI_RE.match(text.strip())
    if not match:
        return []
    code = match[1].upper()
    if not lei_valid(code):
        return []
    return [
        candidate(
            IndicatorType.LEI,
            code,
            rank="strong",
            reason="A legal entity identifier (LEI) with valid check digits.",
        )
    ]


def parse_doi(text: str) -> list[Candidate]:
    match = _DOI_RE.match(text.strip())
    if not match:
        return []
    doi = match[1].rstrip(".,;").lower()
    return [
        candidate(
            IndicatorType.DOI,
            doi,
            rank="strong",
            reason="A digital object identifier (DOI).",
            display=match[1].rstrip(".,;"),
        )
    ]


def parse_orcid(text: str) -> list[Candidate]:
    match = _ORCID_RE.match(text.strip())
    if not match:
        return []
    groups = [group.upper() for group in match.groups()]
    digits = "".join(groups)
    if orcid_check(digits[:15]) != digits[15]:
        return []
    return [
        candidate(
            IndicatorType.ORCID,
            "-".join(groups),
            rank="strong",
            reason="An ORCID iD with a valid check character.",
        )
    ]
