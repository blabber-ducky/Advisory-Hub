"""Split a PDF's text into its labelled sections.

The regulator's template is fixed: OVERVIEW, TECHNICAL DETAILS, RECOMMENDATIONS,
REFERENCES, PLEASE NOTE, and ACTION appear in 132-135 of the 135 corpus PDFs.
Every extractor is scoped to a section — a document-wide URL regex returns 216
hits across the corpus, almost all of them REFERENCES citations rather than
indicators. See D-016.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import patterns


@dataclass(slots=True)
class Section:
    heading: str
    body: str
    start: int
    #: The heading line is ordinary text too, so it stays in `content_text`
    #: (search, CVE scan). True for the mixed-case IOC headings and labels
    #: that were never headings before parser v4: splitting on them must not
    #: change an advisory's searchable text.
    in_text: bool = False

    #: The heading as it appeared, for `in_text` sections.
    heading_line: str = ""

    @property
    def is_affected_products(self) -> bool:
        return bool(patterns.AFFECTED_HEADING.match(self.heading))

    @property
    def is_ioc(self) -> bool:
        return bool(patterns.IOC_HEADING.match(self.heading))

    @property
    def is_references(self) -> bool:
        return bool(patterns.REFERENCES_HEADING.match(self.heading))

    @property
    def is_campaign(self) -> bool:
        return bool(patterns.CAMPAIGN_HEADING.match(self.heading))

    @property
    def is_boilerplate(self) -> bool:
        return bool(patterns.BOILERPLATE_HEADING.match(self.heading))


@dataclass(slots=True)
class SectionedDocument:
    sections: list[Section] = field(default_factory=list)
    preamble: str = ""

    def get(self, *names: str) -> Section | None:
        wanted = {n.upper() for n in names}
        for s in self.sections:
            if s.heading.upper() in wanted:
                return s
        return None

    def find(self, predicate: str) -> list[Section]:
        return [s for s in self.sections if getattr(s, predicate)]

    def headings(self) -> list[str]:
        return [s.heading for s in self.sections]

    @property
    def content_text(self) -> str:
        """Everything except boilerplate — what goes into search and CVE scan."""
        parts = [self.preamble] if self.preamble.strip() else []
        for s in self.sections:
            if not s.is_boilerplate:
                parts.append(f"{s.heading_line}\n{s.body}" if s.in_text else s.body)
        return "\n".join(p for p in parts if p.strip())


def strip_page_furniture(text: str) -> str:
    """Remove the repeating page header, classification banner, and Arabic runs.

    The ``Advisory Number: … Published on: …`` header repeats on every page; left
    in, it double-counts in every extractor. Arabic is bilingual boilerplate that
    pdfplumber emits in reversed logical order — excluded rather than reordered.
    """
    out = patterns.PAGE_HEADER.sub("", text)
    out = patterns.CLASSIFICATION.sub("", out)
    kept = [ln for ln in out.splitlines() if not _is_mostly_arabic(ln)]
    return "\n".join(kept)


def _is_mostly_arabic(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    arabic = len(patterns.ARABIC.findall(stripped))
    return arabic > 0 and arabic / max(len(stripped.replace(" ", "")), 1) > 0.3


def split_sections(text: str) -> SectionedDocument:
    """Split on ALL-CAPS headings that sit alone on a line, plus IOC headings
    in any case (`patterns.IOC_HEADING_LINE`)."""
    cleaned = strip_page_furniture(text)
    found: dict[int, tuple[int, int, str, bool]] = {}
    for m in patterns.SECTION_HEADING.finditer(cleaned):
        heading = m.group(1).strip().rstrip(":").strip()
        if _is_plausible_heading(heading):
            found[m.start()] = (m.start(), m.end(), heading, False)
    for m in patterns.IOC_HEADING_LINE.finditer(cleaned):
        if m.start() not in found:
            found[m.start()] = (m.start(), m.end(), m.group(1).strip().rstrip(":").strip(), True)
    marks = sorted(found.values())

    if not marks:
        return SectionedDocument(preamble=cleaned.strip())

    doc = SectionedDocument(preamble=cleaned[: marks[0][0]].strip())
    for i, (start, end, heading, in_text) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(cleaned)
        doc.sections.append(
            Section(
                heading=heading,
                body=cleaned[end:stop].strip(),
                start=start,
                in_text=in_text,
                heading_line=cleaned[start:end].strip(),
            )
        )
    doc.sections = _shape_ioc_sections(doc.sections)
    return doc


def _shape_ioc_sections(sections: list[Section]) -> list[Section]:
    """Give each IOC section its real extent.

    - A following "SHA-256" / "URLs" / "IP ADDRESSES" is a label inside the
      indicator list, not a new section: fold it (heading kept as a line,
      since it says what the values are) back into the IOC section.
    - A mixed-case label such as "Affected Platforms:" ends the IOC section;
      the rest becomes its own section so its text still counts for search
      and CVE extraction, but is never scanned for indicators.
    """
    out: list[Section] = []
    for section in sections:
        prev = out[-1] if out else None
        if prev is not None and prev.is_ioc and patterns.IOC_SUBHEADING.match(section.heading):
            prev.body = f"{prev.body}\n{section.heading}\n{section.body}".strip()
            continue
        out.append(section)

    shaped: list[Section] = []
    for section in out:
        end = patterns.IOC_SECTION_END.search(section.body) if section.is_ioc else None
        if end is None:
            shaped.append(section)
            continue
        shaped.append(
            Section(
                section.heading,
                section.body[: end.start()].strip(),
                section.start,
                in_text=section.in_text,
                heading_line=section.heading_line,
            )
        )
        shaped.append(
            Section(
                end.group(1).strip(),
                section.body[end.end() :].strip(),
                section.start + end.start(),
                in_text=True,
                heading_line=end.group(0).strip(),
            )
        )
    return shaped


def _is_plausible_heading(heading: str) -> bool:
    """Reject ALL-CAPS lines that are really content.

    The corpus has titles like ``MICROSOFT SHAREPOINT SERVER CRITICAL
    DESERIALIZATION REMOTE CODE EXECUTION`` on the cover page, and IOC values in
    caps. A heading is short, has few words, and is not a bare identifier.
    """
    if not (3 <= len(heading) <= 60):
        return False
    words = heading.split()
    if len(words) > 6:
        return False
    if heading.replace("-", "").replace(".", "").isdigit():
        return False
    # Hex-looking runs are hashes, not headings.
    return not (len(words) == 1 and len(heading) >= 32)
