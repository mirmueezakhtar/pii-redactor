"""Find personal data in text. Regex plus checksums plus a few context rules."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int
    text: str


def luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        total += d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2)
    return total % 10 == 0


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s", "", raw).upper()
    if not 15 <= len(s) <= 34 or (s.startswith("PK") and len(s) != 24):
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def card_ok(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    return 13 <= len(digits) <= 19 and digits[0] in "3456" and luhn(digits)


def ip_ok(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


def cnic_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    return d[0] in "1234567" and len(set(d)) > 2  # first digit is the province


HONORIFIC = r"(?:Mr|Mrs|Ms|Miss|Dr|Prof|Engr|Sir|Madam|Syed|Syeda)\.?"
NAME_WORD = r"[A-Z][a-z]{1,20}"
NAME = rf"{NAME_WORD}(?:[ ](?:(?:bin|bint|ul|ur|al|de)[ ])?{NAME_WORD}){{0,3}}"

# order matters: earlier kinds win when two matches overlap
PATTERNS: list[tuple[str, re.Pattern, object]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), None),
    ("API_KEY", re.compile(
        r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{40,}|AKIA[0-9A-Z]{16}|AIza[\w-]{35}"
        r"|hf_[A-Za-z0-9]{30,}|xox[baprs]-[\w-]{10,}|[rs]k_(?:live|test)_\w{16,}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,})"), None),
    ("PASSWORD", re.compile(r"(?i:\b(?:password|passwd|pwd|pin code|otp)\b\s*(?:is|:|=)\s*)([^\s,;]{4,})"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), iban_ok),
    ("CNIC", re.compile(r"(?<![\d-])\d{5}-\d{7}-\d(?![\d-])|(?i:(?<=cnic )|(?<=cnic: )|(?<=cnic no ))\d{13}\b"), cnic_ok),
    ("CARD", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"), card_ok),
    ("PHONE", re.compile(
        r"(?<![\w+])(?:\+92|0092|92)[ -]?\(?0?\)?3\d{2}[ -]?\d{3}[ -]?\d{4}\b"      # +92 3xx
        r"|(?<![\w+-])03\d{2}[ -]?\d{3}[ -]?\d{4}\b"                                 # 03xx
        r"|(?<![\w+])(?:\+92|0092)[ -]?\d{2,3}[ -]?\d{6,8}\b"                        # +92 landline
        r"|(?<![\w+-])0\d{2,3}[ -]\d{7,8}\b"                                         # 051-1234567
        r"|(?<![\w+])\+(?!92)\d{1,3}[ -.]?\(?\d{2,4}\)?(?:[ -.]?\d{2,4}){2,3}\b"     # international
        r"|(?<![\w+.-])\(?\d{3}\)?[ -.]\d{3}[-.]\d{4}\b"), None),                    # US
    ("IP", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)|(?<![\w:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![\w:])"), ip_ok),
    ("DOB", re.compile(
        r"(?i:\b(?:dob|date of birth|born(?: on)?|d\.o\.b\.?)\b\s*(?:is|:|=)?\s*)"
        r"(\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}|\d{1,2}(?:st|nd|rd|th)?\s+[A-Z][a-z]+,?\s+\d{4}|[A-Z][a-z]+\s+\d{1,2},?\s+\d{4})"), None),
    ("ADDRESS", re.compile(
        r"\b(?:House|Flat|Plot|Apartment|Apt|Office|Shop|H)\.?[ ]?(?:No\.?|#)?[ ]?[\w/-]{1,8},?[ ]"
        r"(?:(?:Street|St|Lane|Gali|Block|Sector|Phase|Road|Mohalla)\b\.?[ ]?(?:No\.?[ ]?|#[ ]?)?[\w/-]{1,12}"
        r"(?:[ ](?:Town|Colony|Road|Block))?(?:,[ ]?)?){1,4}"
        r"(?:[A-Z][\w-]+(?:[ ][A-Z][\w-]+){0,3}(?:,[ ]?[A-Z][a-z]+)?)?"
        r"|\b\d{1,5}[ ](?:[A-Z][a-z]+[ ]){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd)\b\.?"), None),
    ("NAME", re.compile(
        rf"(?i:\b(?:my name is|name is|name:|i am|this is|patient:?|customer:?|student:?|dear|regards,|sincerely,|contact person:?|account title:?)\s+)"
        rf"(?:{HONORIFIC}[ ])?({NAME})\b"), None),
    ("NAME", re.compile(rf"\b{HONORIFIC}[ ]({NAME})\b"), None),
]
KINDS = list(dict.fromkeys(k for k, _, _ in PATTERNS))
# words that follow "I am" or "Dear" but are not names
NOT_NAMES = {"The", "This", "That", "Sir", "Madam", "Team", "Customer", "Student", "Sorry", "Happy", "Looking", "Working", "Writing",
             "From", "Pakistani", "Pakistan", "Interested", "Not", "Here", "Also", "Very", "Facing", "Trying", "Unable", "All", "Hiring",
             "Manager", "Friends", "Valued", "Applicant", "User", "Hr", "Professor", "Colleagues", "An", "A", "In", "On", "My", "Your"}


def find(text: str, kinds=None, allow=()) -> list[Match]:
    """All matches, left to right, without overlaps."""
    unknown = set(kinds or ()) - set(KINDS)
    if unknown:
        raise ValueError(f"unknown kind: {', '.join(sorted(unknown))}. Known: {', '.join(KINDS)}")
    allow = {a.lower() for a in allow}
    taken: list[Match] = []
    for kind, rx, check in PATTERNS:
        if kinds and kind not in kinds:
            continue
        for m in rx.finditer(text):
            g = 1 if m.lastindex else 0
            start, end = m.span(g)
            value = text[start:end].rstrip(" ,")
            end = start + len(value)
            if not value or value.lower() in allow or (check and not check(value)):
                continue
            if kind == "NAME" and value.split()[0] in NOT_NAMES:
                continue
            if any(start < t.end and t.start < end for t in taken):
                continue
            taken.append(Match(kind, start, end, value))

    # a full name found once is also redacted where it appears without the clue words
    for name in {t.text for t in taken if t.kind == "NAME" and " " in t.text}:
        for m in re.finditer(rf"\b{re.escape(name)}\b", text):
            if not any(m.start() < t.end and t.start < m.end() for t in taken):
                taken.append(Match("NAME", m.start(), m.end(), name))
    return sorted(taken, key=lambda t: t.start)
