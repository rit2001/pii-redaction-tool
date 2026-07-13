#!/usr/bin/env python3
"""PII redaction for text-based PDFs.

The tool combines high-precision regular expressions with lightweight,
document-level entity discovery.  It permanently removes matched text from the
PDF content stream and writes deterministic synthetic replacements on top.

No originals are written to the audit report.  The same original value always
maps to the same fake value for a given seed.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Sequence

import fitz  # PyMuPDF


PII_TYPES = (
    "FULL_NAME",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "COMPANY_NAME",
    "PHYSICAL_ADDRESS",
    "SSN",
    "CREDIT_CARD",
    "DATE_OF_BIRTH",
    "IP_ADDRESS",
)


@dataclass(frozen=True)
class WordToken:
    text: str
    rect: fitz.Rect
    block_no: int
    line_no: int
    word_no: int
    start: int
    end: int


@dataclass
class PageText:
    text: str
    words: list[WordToken]

    @classmethod
    def from_page(cls, page: fitz.Page) -> "PageText":
        return cls.from_raw_words(page.get_text("words", sort=True))

    @classmethod
    def from_raw_words(cls, raw_words: Sequence[Sequence]) -> "PageText":
        pieces: list[str] = []
        words: list[WordToken] = []
        cursor = 0
        for raw in raw_words:
            token = str(raw[4]).strip()
            if not token:
                continue
            if pieces:
                pieces.append(" ")
                cursor += 1
            start = cursor
            pieces.append(token)
            cursor += len(token)
            words.append(
                WordToken(
                    text=token,
                    rect=fitz.Rect(raw[:4]),
                    block_no=int(raw[5]),
                    line_no=int(raw[6]),
                    word_no=int(raw[7]),
                    start=start,
                    end=cursor,
                )
            )
        return cls("".join(pieces), words)

    @classmethod
    def by_block(cls, page: fitz.Page) -> list["PageText"]:
        grouped: dict[int, list[Sequence]] = defaultdict(list)
        for raw in page.get_text("words", sort=True):
            grouped[int(raw[5])].append(raw)
        return [
            cls.from_raw_words(sorted(items, key=lambda word: (word[6], word[7])))
            for _, items in sorted(grouped.items())
        ]

    @classmethod
    def contact_sequences(cls, page: fitz.Page) -> list["PageText"]:
        """Build short same-column sequences for contacts split across blocks."""
        raw_words = page.get_text("words", sort=True)
        grouped: dict[tuple[int, int], list[Sequence]] = defaultdict(list)
        for raw in raw_words:
            grouped[(int(raw[5]), int(raw[6]))].append(raw)
        lines: list[dict] = []
        for key, items in grouped.items():
            items = sorted(items, key=lambda word: word[7])
            rect = fitz.Rect(items[0][:4])
            for item in items[1:]:
                rect |= fitz.Rect(item[:4])
            lines.append(
                {
                    "key": key,
                    "items": items,
                    "rect": rect,
                    "text": " ".join(str(item[4]) for item in items),
                }
            )
        lines.sort(key=lambda line: (line["rect"].y0, line["rect"].x0))

        sequences: list[PageText] = []
        for index, line in enumerate(lines):
            if not re.search(r"(?i)\b(?:telephone|phone|mobile|e-?mail)\b", line["text"]):
                continue
            chosen = [line]
            current = line
            for candidate in lines[index + 1:]:
                gap = candidate["rect"].y0 - current["rect"].y1
                if gap > 4.0:
                    break
                overlap = max(
                    0.0,
                    min(current["rect"].x1, candidate["rect"].x1)
                    - max(current["rect"].x0, candidate["rect"].x0),
                )
                if overlap / max(1.0, min(current["rect"].width, candidate["rect"].width)) >= 0.30:
                    chosen.append(candidate)
                    current = candidate
                    if len(chosen) == 3:
                        break
            if len(chosen) > 1:
                combined = [item for selected in chosen for item in selected["items"]]
                sequences.append(cls.from_raw_words(combined))
        return sequences

    def word_indices_for_range(self, start: int, end: int) -> list[int]:
        return [
            index
            for index, word in enumerate(self.words)
            if word.end > start and word.start < end
        ]

    def rects_for_indices(self, indices: Sequence[int]) -> list[fitz.Rect]:
        """Return one bounding rectangle per PDF line."""
        grouped: dict[tuple[int, int], fitz.Rect] = {}
        for index in indices:
            word = self.words[index]
            key = (word.block_no, word.line_no)
            grouped[key] = (
                word.rect if key not in grouped else grouped[key] | word.rect
            )
        return [fitz.Rect(rect) for rect in grouped.values()]


@dataclass
class Detection:
    pii_type: str
    original: str
    rects: list[fitz.Rect]
    replacement: str = ""
    source: str = "regex"
    confidence: float = 1.0
    color: tuple[float, float, float] = (0.0, 0.0, 0.0)

    @property
    def union_rect(self) -> fitz.Rect:
        rect = fitz.Rect(self.rects[0])
        for other in self.rects[1:]:
            rect |= other
        return rect

    @property
    def placement_rect(self) -> fitz.Rect:
        """Choose a replacement box without spanning unrelated columns."""
        if len(self.rects) == 1:
            return fitz.Rect(self.rects[0])
        if self.pii_type == "PHYSICAL_ADDRESS":
            candidates = self.rects
            widest = max(rect.width for rect in candidates)
            if candidates[0].width < widest * 0.45:
                candidates = candidates[1:]
            rect = fitz.Rect(candidates[0])
            for other in candidates[1:]:
                rect |= other
            return rect
        if self.pii_type in {"EMAIL_ADDRESS", "PHONE_NUMBER"}:
            return self.union_rect
        first = self.rects[0]
        first_line = [rect for rect in self.rects if abs(rect.y0 - first.y0) <= 2.0]
        first_line_rect = fitz.Rect(first_line[0])
        for other in first_line[1:]:
            first_line_rect |= other
        if len(first_line) == len(self.rects):
            return first_line_rect
        overlap_ok = all(
            max(0.0, min(first.x1, rect.x1) - max(first.x0, rect.x0))
            / max(1.0, min(first.width, rect.width))
            >= 0.30
            for rect in self.rects[1:]
        )
        return self.union_rect if overlap_ok else first_line_rect


@dataclass
class EntityCatalog:
    people: set[str] = field(default_factory=set)
    companies: set[str] = field(default_factory=set)


class FakeFactory:
    """Deterministic, non-production replacements for every required PII type."""

    FIRST_NAMES = (
        "Aarav", "Anaya", "Arjun", "Diya", "Ishaan", "Kavya", "Mira", "Neel",
        "Riya", "Rohan", "Saanvi", "Vihaan",
    )
    LAST_NAMES = (
        "Kapoor", "Mehta", "Nair", "Patel", "Rao", "Sen", "Shah", "Verma",
    )
    COMPANIES = (
        "Aster Ridge Technologies Limited",
        "Blue Oak Systems Private Limited",
        "Cedar Peak Analytics LLP",
        "Nova Crest Industries Limited",
        "Orion Harbor Services Private Limited",
    )
    ADDRESSES = (
        "42 Lakeview Road, Pune 411001, Maharashtra, India",
        "18 Sunrise Avenue, Mumbai 400001, Maharashtra, India",
        "7 Green Park Lane, Bengaluru 560001, Karnataka, India",
        "25 Riverfront Street, Kolkata 700001, West Bengal, India",
    )

    def __init__(self, seed: str = "scaler-ai-labs-assignment") -> None:
        self.seed = seed
        self._cache: dict[tuple[str, str], str] = {}

    @staticmethod
    def canonical(value: str) -> str:
        return re.sub(r"\s+", " ", value.strip()).casefold()

    def _digest(self, pii_type: str, original: str) -> bytes:
        payload = f"{self.seed}|{pii_type}|{self.canonical(original)}".encode()
        return hashlib.sha256(payload).digest()

    def replacement(self, pii_type: str, original: str) -> str:
        key = (pii_type, self.canonical(original))
        if key not in self._cache:
            digest = self._digest(pii_type, original)
            self._cache[key] = self._generate(pii_type, digest)
        return self._cache[key]

    def _generate(self, pii_type: str, digest: bytes) -> str:
        if pii_type == "FULL_NAME":
            return f"{self.FIRST_NAMES[digest[0] % len(self.FIRST_NAMES)]} " \
                f"{self.LAST_NAMES[digest[1] % len(self.LAST_NAMES)]}"
        if pii_type == "EMAIL_ADDRESS":
            first = self.FIRST_NAMES[digest[0] % len(self.FIRST_NAMES)].lower()
            last = self.LAST_NAMES[digest[1] % len(self.LAST_NAMES)].lower()
            return f"{first}.{last}{digest[2] % 97:02d}@example.com"
        if pii_type == "PHONE_NUMBER":
            suffix = int.from_bytes(digest[:4], "big") % 10_000_000
            return f"+91 900{suffix:07d}"
        if pii_type == "COMPANY_NAME":
            return self.COMPANIES[digest[0] % len(self.COMPANIES)]
        if pii_type == "PHYSICAL_ADDRESS":
            return self.ADDRESSES[digest[0] % len(self.ADDRESSES)]
        if pii_type == "SSN":
            return f"900-{70 + digest[0] % 10:02d}-{int.from_bytes(digest[1:3], 'big') % 10_000:04d}"
        if pii_type == "CREDIT_CARD":
            # Stripe/Visa documentation test number; never a live account.
            return "4242 4242 4242 4242"
        if pii_type == "DATE_OF_BIRTH":
            return f"{1 + digest[0] % 28:02d} January {1980 + digest[1] % 20}"
        if pii_type == "IP_ADDRESS":
            # RFC 5737 TEST-NET-2 is reserved for documentation.
            return f"198.51.100.{1 + digest[0] % 253}"
        raise ValueError(f"Unsupported PII type: {pii_type}")


def normalize_spaces(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip(" \t\r\n,;:-")


def is_luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def is_valid_person_name(candidate: str) -> bool:
    candidate = normalize_spaces(candidate)
    parts = candidate.replace("/", " ").split()
    if not 2 <= len(parts) <= 4:
        return False
    blocked = {
        "address", "applicable", "bank", "banks", "board", "book", "companies",
        "company", "compliance", "corporate", "director", "exchange", "funds",
        "including", "india", "insurance", "life", "limited", "manager", "mutual",
        "joint", "non", "non-executive", "offer", "off", "officer", "pallod", "pension", "private", "provide",
        "registrar", "regulations", "securities", "shall", "sponsor", "trust", "wealth",
    }
    if any(part.casefold().strip(".,") in blocked for part in parts):
        return False
    return all(re.fullmatch(r"[A-Za-z][A-Za-z'’-]*", part) for part in parts)


def extract_entity_catalog(doc: fitz.Document) -> EntityCatalog:
    """Discover repeated people and organisations before page-level redaction.

    The rules deliberately require role/company context.  This has much better
    precision on financial prose than treating every capitalised phrase as PII.
    """
    catalog = EntityCatalog()
    page_texts = [page.get_text("text", sort=True) for page in doc]

    # Organisation names with legal suffixes. Work on visual PDF lines rather
    # than flattened page text to avoid combining adjacent table columns.
    company_word = (
        r"(?!(?:Limited|Trust|LLP|LLC|Inc|Corporation|Corp)\b)"
        r"(?:[A-Z][A-Za-z0-9.'’&()-]*|[A-Z]{2,}|of|and|the)"
    )
    company_pattern = re.compile(
        r"(?<![A-Za-z0-9])"
        rf"((?:{company_word}\s+){{1,8}}"
        r"(?:Private\s+Limited|Limited|L\.?L\.?P\.?|LLC|Inc\.?|Corporation|Corp\.?|Family\s+Trust|Trust))\b"
    )
    leading_noise = {
        "and", "company", "corporate", "formerly", "offer", "our", "promoter", "the"
    }
    legal_only = {
        "corp", "corporation", "family", "inc", "limited", "llc", "llp", "private", "trust"
    }
    for page in doc:
        for block in page.get_text("dict", sort=True).get("blocks", []):
            for raw_line_obj in block.get("lines", []):
                raw_line = "".join(
                    span.get("text", "") for span in raw_line_obj.get("spans", [])
                )
                line = normalize_spaces(raw_line)
                for match in company_pattern.finditer(line):
                    tokens = normalize_spaces(match.group(1)).split()
                    while tokens and tokens[0].casefold().strip(".,") in leading_noise:
                        tokens.pop(0)
                    if len(tokens) >= 3 and tokens[0].casefold() == tokens[1].casefold():
                        tokens.pop(0)
                    company = " ".join(tokens)
                    meaningful = [
                        token for token in tokens
                        if token.casefold().strip(".,") not in legal_only
                    ]
                    if meaningful and 2 <= len(tokens) <= 10 and len(company) >= 5:
                        catalog.companies.add(company)

    collapsed_pages = [normalize_spaces(text) for text in page_texts]
    role_tail = (
        r"Chairman(?:\s+and\s+Executive\s+Director)?|Managing\s+Director|"
        r"Joint\s+Managing\s+Director|Independent\s+Director|Whole-time\s+Director|"
        r"Company\s+Secretary|Chief\s+Executive\s+Officer|Chief\s+Financial\s+Officer"
    )
    role_pattern = re.compile(
        rf"\b([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){{1,3}})\s+(?:is\s+our\s+)?(?:{role_tail})\b"
    )
    contextual_pattern = re.compile(
        r"\b(?:being|namely)\s+([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){1,3})\b"
    )
    honorific_pattern = re.compile(
        r"\b(?:Mr|Ms|Mrs|Dr)\.?\s+([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){1,3})\b"
    )
    contact_pattern = re.compile(
        r"\bContact\s+[Pp]erson\s*:\s*([^;\n]+?)(?=\s+(?:SEBI|Email|E-mail|Telephone|Website|Investor)\b|$)"
    )

    for page, raw, collapsed in zip(doc, page_texts, collapsed_pages):
        visual_chunks = [collapsed]
        for block in page.get_text("dict", sort=True).get("blocks", []):
            chunk = normalize_spaces(
                " ".join(
                    "".join(span.get("text", "") for span in line.get("spans", []))
                    for line in block.get("lines", [])
                )
            )
            if chunk:
                visual_chunks.append(chunk)
        for chunk in visual_chunks:
            for pattern in (role_pattern, contextual_pattern, honorific_pattern):
                for match in pattern.finditer(chunk):
                    name = normalize_spaces(match.group(1))
                    if is_valid_person_name(name):
                        catalog.people.add(name)

        for match in contact_pattern.finditer(raw):
            for item in re.split(r"\s*/\s*|\s+and\s+", match.group(1)):
                name = normalize_spaces(item)
                if is_valid_person_name(name):
                    catalog.people.add(name)

        # Promoter lists are unusually strong name context in an RHP.  Stop at
        # the next section header and exclude trusts/companies.
        promoter = re.search(
            r"OUR\s+PROMOTERS\s*:\s*(.+?)(?=DETAILS\s+OF|NAME\s+OF\s+THE|\Z)",
            raw,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if promoter:
            for item in re.split(r",|\bAND\b", promoter.group(1), flags=re.IGNORECASE):
                name = normalize_spaces(item).title()
                if is_valid_person_name(name):
                    catalog.people.add(name)

    return catalog


class Redactor:
    EMAIL_RE = re.compile(
        r"(?i)(?<![\w.+-])[A-Z0-9._%+-]+\s*@\s*[A-Z0-9-]+"
        r"(?:\.[A-Z0-9-]+)+"
    )
    PHONE_RE = re.compile(
        r"(?<![A-Za-z0-9])(?:\+\s*)?(?:\d[\s().-]*){8,13}\d(?![A-Za-z0-9])"
    )
    SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
    CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
    DOB_RE = re.compile(
        r"(?i)\b(?:date\s+of\s+birth|birth\s+date|DOB|born\s+on)\s*[:=-]?\s*"
        r"(?P<value>(?:\d{1,2}[./-]){2}\d{2,4}|"
        r"\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
        r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
        r"\s+\d{4})\b"
    )
    IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    PIN_RE = re.compile(r"\b[1-9]\d{2}\s?\d{3}\b")

    def __init__(self, catalog: EntityCatalog, factory: FakeFactory) -> None:
        self.catalog = catalog
        self.factory = factory

    def detect_page(self, page: fitz.Page) -> list[Detection]:
        page_text = PageText.from_page(page)
        detections: list[Detection] = []

        for block_text in PageText.by_block(page) + PageText.contact_sequences(page):
            detections.extend(self._regex_detections(page, block_text))
        detections.extend(
            self._catalog_detections(page, "FULL_NAME", self.catalog.people)
        )
        detections.extend(
            self._catalog_detections(page, "COMPANY_NAME", self.catalog.companies)
        )
        detections.extend(self._address_detections(page))

        detections = self._deduplicate(detections)
        for detection in detections:
            detection.replacement = self.factory.replacement(
                detection.pii_type, detection.original
            )
            detection.color = self._text_color(page, detection.union_rect)
        return detections

    def _regex_detections(
        self, page: fitz.Page, page_text: PageText
    ) -> list[Detection]:
        detections: list[Detection] = []

        # Emails. PDF extraction occasionally splits '.com' as '.co m'. Extend
        # that specific split without accepting arbitrary trailing words.
        for match in self.EMAIL_RE.finditer(page_text.text):
            start, end = match.span()
            raw = match.group()
            compact = re.sub(r"\s+", "", raw)
            if compact.casefold().endswith(".co"):
                tail = re.match(r"\s+m\b", page_text.text[end:], re.IGNORECASE)
                if tail:
                    end += tail.end()
                    raw = page_text.text[start:end]
                    compact = re.sub(r"\s+", "", raw)
            if re.fullmatch(r"(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}", compact):
                found = self._detection_from_range(
                    page_text, "EMAIL_ADDRESS", raw, start, end, "regex-email"
                )
                if found:
                    detections.append(found)

        for match in self.PHONE_RE.finditer(page_text.text):
            raw = match.group()
            digits = re.sub(r"\D", "", raw)
            context = page_text.text[max(0, match.start() - 28): match.end() + 10]
            labelled = bool(re.search(r"(?i)telephone|phone|mobile|contact", context))
            explicit_country = raw.lstrip().startswith("+") or digits.startswith("91")
            if not 10 <= len(digits) <= 12:
                continue
            if not (labelled or explicit_country or (len(digits) == 10 and digits[0] in "6789")):
                continue
            if re.search(r"(?i)\b(?:CIN|DIN|registration|application|account)\b", context) and not labelled:
                continue
            found = self._detection_from_range(
                page_text, "PHONE_NUMBER", raw, *match.span(), "regex-phone"
            )
            if found:
                detections.append(found)

        for match in self.SSN_RE.finditer(page_text.text):
            found = self._detection_from_range(
                page_text, "SSN", match.group(), *match.span(), "regex-ssn"
            )
            if found:
                detections.append(found)

        for match in self.CARD_RE.finditer(page_text.text):
            raw = match.group()
            context = page_text.text[max(0, match.start() - 30): match.end() + 12]
            if is_luhn_valid(raw) and re.search(r"(?i)credit|debit|card", context):
                found = self._detection_from_range(
                    page_text, "CREDIT_CARD", raw, *match.span(), "regex-card-luhn"
                )
                if found:
                    detections.append(found)

        for match in self.DOB_RE.finditer(page_text.text):
            start, end = match.span("value")
            found = self._detection_from_range(
                page_text,
                "DATE_OF_BIRTH",
                match.group("value"),
                start,
                end,
                "regex-dob-context",
            )
            if found:
                detections.append(found)

        for match in self.IP_RE.finditer(page_text.text):
            raw = match.group()
            try:
                ipaddress.ip_address(raw)
            except ValueError:
                continue
            found = self._detection_from_range(
                page_text, "IP_ADDRESS", raw, *match.span(), "regex-ipv4"
            )
            if found:
                detections.append(found)

        return detections

    def _catalog_detections(
        self,
        page: fitz.Page,
        pii_type: str,
        values: Iterable[str],
    ) -> list[Detection]:
        detections: list[Detection] = []
        for value in sorted(values, key=len, reverse=True):
            found_rects = sorted(page.search_for(value), key=lambda rect: (rect.y0, rect.x0))
            groups: list[list[fitz.Rect]] = []
            for rect in found_rects:
                rect = fitz.Rect(rect)
                if not groups:
                    groups.append([rect])
                    continue
                previous = groups[-1][-1]
                same_wrapped_occurrence = (
                    (
                        abs(rect.y0 - previous.y0) <= 2.0
                        and 0 <= rect.x0 - previous.x1 <= 22.0
                    )
                    or (
                        -1.0 <= rect.y0 - previous.y1 <= max(3.0, previous.height * 0.35)
                        and rect.x0 <= previous.x1 + 20.0
                    )
                )
                if same_wrapped_occurrence:
                    groups[-1].append(rect)
                else:
                    groups.append([rect])
            for rects in groups:
                detections.append(
                    Detection(
                        pii_type,
                        value,
                        rects,
                        source="document-entity-catalog",
                        confidence=0.96,
                    )
                )
        return detections

    def _address_detections(self, page: fitz.Page) -> list[Detection]:
        """Find multi-line Indian postal addresses using line geometry.

        A postal code plus country/state acts as the anchor.  We walk upward in
        the same visual column, stopping at headings, company names, or contact
        fields.  This handles tables and fragmented text on the supplied RHP.
        """
        lines: list[dict] = []
        for block in page.get_text("dict", sort=True).get("blocks", []):
            for line in block.get("lines", []):
                text = normalize_spaces("".join(span.get("text", "") for span in line.get("spans", [])))
                if text:
                    lines.append({"text": text, "rect": fitz.Rect(line["bbox"])})
        lines.sort(key=lambda item: (item["rect"].y0, item["rect"].x0))

        address_keywords = re.compile(
            r"(?i)\b(?:apartment|avenue|block|building|bungalow|centre|colony|complex|"
            r"district|farm|flat|floor|gat|gymkhana|house|lane|marg|nagar|park|plot|road|"
            r"society|station|street|taluka|tower|village|wing)\b"
        )
        stop_line = re.compile(
            r"(?i)\b(?:telephone|phone|e-?mail|website|contact\s+person|SEBI\s+registration)\b"
        )
        heading_line = re.compile(
            r"(?i)^(?:registered|corporate)\s+office\s+of|^address\s+of|^board\s+of|"
            r"^general\s+information$|^for\s+details\b"
        )
        company_suffix = re.compile(r"(?i)\b(?:limited|LLP|LLC|Inc\.?|Corporation|Trust)$")

        detections: list[Detection] = []
        used_anchors: set[int] = set()
        for anchor_index, line in enumerate(lines):
            if not re.search(r"(?i)\bIndia\b", line["text"]):
                continue
            if anchor_index in used_anchors:
                continue

            selected = [anchor_index]
            current = anchor_index
            for _ in range(6):
                current_rect = lines[current]["rect"]
                candidates: list[tuple[float, int]] = []
                for previous in range(current - 1, -1, -1):
                    previous_rect = lines[previous]["rect"]
                    vertical_gap = current_rect.y0 - previous_rect.y1
                    if vertical_gap > 5.0:
                        break
                    overlap = max(
                        0.0,
                        min(current_rect.x1, previous_rect.x1)
                        - max(current_rect.x0, previous_rect.x0),
                    )
                    denom = max(1.0, min(current_rect.width, previous_rect.width))
                    if overlap / denom >= 0.30:
                        candidates.append((overlap / denom, previous))
                if not candidates:
                    break
                _, previous = max(candidates)
                previous_text = lines[previous]["text"]
                if stop_line.search(previous_text) or heading_line.search(previous_text):
                    break
                if company_suffix.search(previous_text):
                    break
                if len(previous_text.split()) > 18 and not address_keywords.search(previous_text):
                    break
                selected.append(previous)
                current = previous

            selected.sort()
            combined = normalize_spaces(" ".join(lines[index]["text"] for index in selected))
            if not self.PIN_RE.search(combined):
                continue
            if not (address_keywords.search(combined) or re.search(r"\d", combined)):
                continue
            rects = [fitz.Rect(lines[index]["rect"]) for index in selected]
            # A company and its street address may share one visual line. Keep
            # the company recognizer responsible for the prefix and start the
            # address rectangle immediately after it.
            first_text = lines[selected[0]]["text"]
            for company in sorted(self.catalog.companies, key=len, reverse=True):
                if first_text.casefold().startswith(company.casefold() + " "):
                    for company_rect in page.search_for(company):
                        if (company_rect & rects[0]).get_area() > 0:
                            rects[0].x0 = min(rects[0].x1, company_rect.x1 + 0.8)
                            break
                    break
            detections.append(
                Detection(
                    "PHYSICAL_ADDRESS",
                    combined,
                    rects,
                    source="layout-address",
                    confidence=0.92,
                )
            )
            used_anchors.update(selected)
        return detections

    @staticmethod
    def _detection_from_range(
        page_text: PageText,
        pii_type: str,
        original: str,
        start: int,
        end: int,
        source: str,
    ) -> Detection | None:
        indices = page_text.word_indices_for_range(start, end)
        rects = page_text.rects_for_indices(indices)
        if not rects:
            return None
        return Detection(pii_type, normalize_spaces(original), rects, source=source)

    @staticmethod
    def _deduplicate(detections: Sequence[Detection]) -> list[Detection]:
        result: list[Detection] = []
        seen: set[tuple] = set()
        for detection in sorted(
            detections,
            key=lambda item: (
                item.union_rect.y0,
                item.union_rect.x0,
                -item.union_rect.get_area(),
            ),
        ):
            rect = detection.union_rect
            key = (
                detection.pii_type,
                round(rect.x0, 1),
                round(rect.y0, 1),
                round(rect.x1, 1),
                round(rect.y1, 1),
            )
            if key in seen:
                continue
            # Prefer the widest, most specific entity when catalog entries
            # overlap (e.g. "National Stock Exchange ... Limited" versus the
            # suffix "Exchange ... Limited").
            nested = False
            for existing in result:
                if existing.pii_type != detection.pii_type:
                    continue
                intersection = sum(
                    (left & right).get_area()
                    for left in existing.rects
                    for right in detection.rects
                )
                existing_area = sum(item.get_area() for item in existing.rects)
                detection_area = sum(item.get_area() for item in detection.rects)
                smaller = min(existing_area, detection_area)
                if smaller > 0 and intersection / smaller >= 0.78:
                    nested = True
                    break
            if not nested:
                seen.add(key)
                result.append(detection)
        return result

    @staticmethod
    def _text_color(page: fitz.Page, rect: fitz.Rect) -> tuple[float, float, float]:
        best_overlap = 0.0
        best_color = (0.0, 0.0, 0.0)
        for block in page.get_text("dict").get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    span_rect = fitz.Rect(span["bbox"])
                    overlap = (span_rect & rect).get_area()
                    if overlap > best_overlap:
                        best_overlap = overlap
                        best_color = tuple(fitz.sRGB_to_pdf(int(span.get("color", 0))))
        return best_color


def _safe_rect(rect: fitz.Rect, page_rect: fitz.Rect) -> fitz.Rect:
    expanded = fitz.Rect(rect.x0 - 0.7, rect.y0 - 0.5, rect.x1 + 0.7, rect.y1 + 0.5)
    return expanded & page_rect


def _insert_replacement(page: fitz.Page, detection: Detection) -> bool:
    rect = _safe_rect(detection.placement_rect, page.rect)
    replacement = detection.replacement
    if detection.pii_type == "PHYSICAL_ADDRESS" and rect.height > 20:
        replacement = replacement.replace(", ", ",\n", 1)

    max_size = min(10.0, max(4.0, rect.height * 0.58))
    for font_size in (max_size, max_size - 0.7, max_size - 1.4, 4.0, 3.5):
        if font_size <= 0:
            continue
        rc = page.insert_textbox(
            rect,
            replacement,
            fontsize=font_size,
            fontname="helv",
            color=detection.color,
            lineheight=1.0,
            overlay=True,
        )
        if rc >= 0:
            return True
    # Very narrow table cells get a compact marker instead of silent failure.
    compact = {
        "FULL_NAME": "Synthetic Name",
        "EMAIL_ADDRESS": "user@example.com",
        "PHONE_NUMBER": "+91 9000000000",
        "COMPANY_NAME": "Synthetic Co.",
        "PHYSICAL_ADDRESS": "Synthetic Address",
    }.get(detection.pii_type, "Synthetic Value")
    return page.insert_textbox(
        rect,
        compact,
        fontsize=3.2,
        fontname="helv",
        color=detection.color,
        lineheight=1.0,
        overlay=True,
    ) >= 0


def redact_pdf(
    input_path: Path,
    output_path: Path,
    report_path: Path,
    seed: str,
) -> dict:
    doc = fitz.open(input_path)
    if doc.needs_pass:
        raise ValueError("Encrypted PDFs are not supported without a password.")
    if not any(page.get_text().strip() for page in doc):
        raise ValueError("No searchable text found. Run OCR before using this tool.")

    catalog = extract_entity_catalog(doc)
    factory = FakeFactory(seed)
    redactor = Redactor(catalog, factory)
    counts: Counter[str] = Counter()
    pages_by_type: dict[str, set[int]] = defaultdict(set)
    insertion_failures = 0

    for page_index, page in enumerate(doc):
        detections = redactor.detect_page(page)
        for detection in detections:
            for rect in detection.rects:
                page.add_redact_annot(_safe_rect(rect, page.rect), fill=False, cross_out=False)
        if detections:
            page.apply_redactions(
                images=fitz.PDF_REDACT_IMAGE_NONE,
                graphics=fitz.PDF_REDACT_LINE_ART_NONE,
                text=fitz.PDF_REDACT_TEXT_REMOVE,
            )
            for detection in detections:
                if not _insert_replacement(page, detection):
                    insertion_failures += 1
                counts[detection.pii_type] += 1
                pages_by_type[detection.pii_type].add(page_index + 1)

    metadata = doc.metadata or {}
    metadata.update(
        {
            "title": "Redacted Red Herring Prospectus",
            "author": "PII Redaction Tool",
            "subject": "Synthetic PII replacement",
            "keywords": "redacted, synthetic data",
        }
    )
    doc.set_metadata(metadata)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(output_path, garbage=4, deflate=True, clean=True)
    doc.close()

    report = {
        "input_file": input_path.name,
        "input_sha256": hashlib.sha256(input_path.read_bytes()).hexdigest(),
        "output_file": output_path.name,
        "pages_processed": len(fitz.open(output_path)),
        "total_detections": sum(counts.values()),
        "counts_by_type": {pii_type: counts.get(pii_type, 0) for pii_type in PII_TYPES},
        "pages_by_type": {
            pii_type: sorted(pages_by_type.get(pii_type, set())) for pii_type in PII_TYPES
        },
        "catalog_summary": {
            "unique_people": len(catalog.people),
            "unique_companies": len(catalog.companies),
        },
        "replacement_insertion_failures": insertion_failures,
        "privacy": {
            "original_values_logged": False,
            "replacements_are_deterministic_synthetic_values": True,
        },
        "limitations": [
            "Image-only text requires OCR before processing.",
            "Context rules intentionally exclude unlabeled dates and business identifiers to reduce false positives.",
        ],
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Replace PII in a searchable PDF with deterministic fake values."
    )
    parser.add_argument("input", type=Path, help="Input searchable PDF")
    parser.add_argument("output", type=Path, help="Output redacted PDF")
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="JSON audit report path (default: <output>.report.json)",
    )
    parser.add_argument(
        "--seed",
        default="scaler-ai-labs-assignment",
        help="Seed controlling consistent fake replacements",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.input.suffix.casefold() != ".pdf":
        print("error: input must be a PDF", file=sys.stderr)
        return 2
    if not args.input.is_file():
        print(f"error: input file not found: {args.input}", file=sys.stderr)
        return 2
    report_path = args.report or args.output.with_suffix(".report.json")
    try:
        report = redact_pdf(args.input, args.output, report_path, args.seed)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"Redacted {report['pages_processed']} pages with "
        f"{report['total_detections']} replacements."
    )
    print(f"Output: {args.output}")
    print(f"Report: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
