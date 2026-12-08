"""Entity extraction.

Everything here produces *evidence*, not truth: each result carries where it
came from, so the UI can present provenance rather than assert a fact
(CLAUDE.md §2.2). Extraction is section-scoped — see D-016.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal

from ..core.models.enums import ClaimSource, IocType, TtpKind
from . import patterns
from .defang import defang, defang_url, refang
from .sections import SectionedDocument
from .version_range import ParsedRange

# ─── CVEs ────────────────────────────────────────────────────────────────────


def extract_cves(text: str) -> list[str]:
    """Return canonical, deduplicated, sorted CVE IDs.

    Tolerates unicode dashes and stray spaces, both of which appear in PDF text
    extraction (``CVE-2026-58319`` with unicode dashes, ``CVE- 2026-1234``).
    """
    found = {f"CVE-{m.group(1)}-{m.group(2)}" for m in patterns.CVE.finditer(text or "")}
    return sorted(found)


# ─── CVSS ────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class CvssFinding:
    version: str
    score: Decimal | None
    vector: str | None


def extract_cvss(text: str) -> list[CvssFinding]:
    """Extract CVSS findings, preferring the vector over any prose number.

    A vector is machine-generated; a nearby number is what a human typed.
    """
    out: list[CvssFinding] = []
    text = text or ""

    for vec_pattern, score_pattern, version in (
        (patterns.CVSS_VECTOR_V3, patterns.CVSS_SCORE_V3, "3.1"),
        (patterns.CVSS_VECTOR_V4, patterns.CVSS_SCORE_V4, "4.0"),
    ):
        vectors = [m.group(0) for m in vec_pattern.finditer(text)]
        scores = [Decimal(m.group(1)) for m in score_pattern.finditer(text)]
        scores = [s for s in scores if Decimal("0") <= s <= Decimal("10")]

        if vectors:
            out.extend(
                CvssFinding(version, scores[i] if i < len(scores) else None, v)
                for i, v in enumerate(vectors)
            )
        elif scores:
            out.extend(CvssFinding(version, s, None) for s in scores)
    return out


def highest_cvss(findings: list[CvssFinding]) -> Decimal | None:
    scores = [f.score for f in findings if f.score is not None]
    return max(scores) if scores else None


# ─── IOCs ────────────────────────────────────────────────────────────────────

#: The regulator labels every indicator's type — do not infer it. Observed
#: vocabulary across the corpus, normalised to the IocType enum.
_IOC_TYPE_MAP: dict[str, IocType] = {
    "ip address": IocType.IPV4,
    "ip addresses": IocType.IPV4,
    "ipv4": IocType.IPV4,
    "ipv6": IocType.IPV6,
    "domain": IocType.DOMAIN,
    "domains": IocType.DOMAIN,
    "url": IocType.URL,
    "urls": IocType.URL,
    "md5": IocType.MD5,
    "md-5": IocType.MD5,
    "sha1": IocType.SHA1,
    "sha-1": IocType.SHA1,
    "sha256": IocType.SHA256,
    "sha-256": IocType.SHA256,
    "email": IocType.EMAIL,
    "emails": IocType.EMAIL,
    "e-mail": IocType.EMAIL,
    "filename": IocType.FILENAME,
    "file name": IocType.FILENAME,
    "filepath": IocType.FILEPATH,
    "file path": IocType.FILEPATH,
    "mutex": IocType.MUTEX,
    "user agent": IocType.USER_AGENT,
    "user-agent": IocType.USER_AGENT,
}


@dataclass(frozen=True, slots=True)
class Ioc:
    ioc_type: IocType
    value: str
    defanged_value: str
    type_raw: str | None = None
    context: str | None = None
    extraction_source: str = "PDF_TABLE"

    def key(self) -> tuple[IocType, str]:
        return (self.ioc_type, self.value)


def normalise_ioc_type(raw: str) -> tuple[IocType, str | None]:
    """Map a regulator type label onto the enum, keeping the raw label when
    it doesn't map — dropping the row would lose an indicator."""
    key = re.sub(r"\s+", " ", raw or "").strip().lower()
    if key in _IOC_TYPE_MAP:
        return _IOC_TYPE_MAP[key], None
    if key.startswith("registry"):
        return IocType.REGISTRY_KEY, raw.strip()
    if "hash" in key:
        return IocType.SHA256, raw.strip()
    return IocType.OTHER, raw.strip() or None


def make_ioc(
    raw_value: str, raw_type: str, *, source: str, context: str | None = None
) -> Ioc | None:
    """Build an IOC, refanging the value and storing both forms."""
    ioc_type, type_raw = normalise_ioc_type(raw_type)
    value = refang((raw_value or "").strip().strip(",;"))
    if not value or len(value) > 2048:
        return None
    display = defang_url(value) if ioc_type is IocType.URL else defang(value)
    return Ioc(
        ioc_type=ioc_type,
        value=value,
        defanged_value=display,
        type_raw=type_raw,
        context=context,
        extraction_source=source,
    )


def extract_iocs_from_section(section_text: str) -> list[Ioc]:
    """Parse the ``Indicator | Type`` rows of a PDF IOC section.

    The line-oriented form is the primary path: ``extract_tables()`` returns
    padded rows with empty spacer columns, so cell indices are unreliable.
    """
    out: list[Ioc] = []
    seen: set[tuple[IocType, str]] = set()
    for m in patterns.IOC_ROW.finditer(section_text or ""):
        ioc = make_ioc(m.group("value"), m.group("type"), source="PDF_TABLE")
        if ioc and ioc.key() not in seen and not _looks_like_heading(m.group("value")):
            seen.add(ioc.key())
            out.append(ioc)
    return out


def extract_iocs_by_regex(section_text: str) -> list[Ioc]:
    """Fallback for IOC sections whose rows don't carry a type label.

    Only ever run against an IOC section — never the whole document.
    """
    refanged = refang(section_text or "")
    out: list[Ioc] = []
    seen: set[tuple[IocType, str]] = set()

    for pattern, ioc_type in (
        (patterns.SHA256, IocType.SHA256),
        (patterns.SHA1, IocType.SHA1),
        (patterns.MD5, IocType.MD5),
        (patterns.URL, IocType.URL),
        (patterns.IPV4, IocType.IPV4),
        (patterns.EMAIL, IocType.EMAIL),
        (patterns.DOMAIN, IocType.DOMAIN),
    ):
        for m in pattern.finditer(refanged):
            value = m.group(0).rstrip(".,;")
            # A domain inside an already-captured URL is not a separate IOC.
            if ioc_type is IocType.DOMAIN and any(value in v for t, v in seen if t is IocType.URL):
                continue
            key = (ioc_type, value)
            if key in seen:
                continue
            seen.add(key)
            display = defang_url(value) if ioc_type is IocType.URL else defang(value)
            out.append(
                Ioc(
                    ioc_type=ioc_type,
                    value=value,
                    defanged_value=display,
                    extraction_source="REGEX_FALLBACK",
                )
            )
    return out


# ─── IOC tables and free-form IOC sections ───────────────────────────────────
#
# Reports since 2026-08 lay their indicators out as multi-column tables
# ("# | Indicator | Type | Recommended action"), bare lists under a type label,
# or bullets — none of which IOC_ROW's "value Type" line form matches. These
# read values by their *shape* instead, and only ever from an IOC section or an
# IOC table in a document that has one (D-054).


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: "Domains" that are really file names: nenc[.]exe, dynamicCli.log, osk.exe.
_FILE_EXTENSIONS = _words(
    "exe dll sys cpp c h cs ps1 psm1 bat cmd sh bash js mjs ts vbs vba jar py rb go java "
    "php asp aspx jsp html htm xml json yaml yml txt log cfg conf ini dat tmp bin so elf "
    "apk dmg pkg deb rpm msi iso img lnk xls xlsx xlsm doc docx docm ppt pptx pdf rtf csv "
    "zip rar 7z gz tgz tar bz2 xz env key pem crt db sqlite plist"
)
#: Non-defanged domains are only accepted with one of these TLDs (the same
#: list the regex fallback always used); defanged ones are accepted with any.
_KNOWN_TLDS = _words(
    "com net org io dev app xyz top info site online ru cn uk ae gov edu beer cyou lat "
    "sbs cfd lol gg tr link shop club live icu pw su tk invalid co cc fr ai cd br de nl "
    "me us biz in pro store tech cloud vip work buzz click fun space website host"
)
#: Delegated two-letter country-code TLDs. A defanged domain needs a real TLD
#: too: "nenc2l[.]cp" is "nenc2l.cpp" wrapped across two lines, not a domain.
_CC_TLDS = _words(
    "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn "
    "bo bq br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de "
    "dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm "
    "gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo "
    "jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg "
    "mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu "
    "nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg "
    "sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt "
    "tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw"
)
_HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9]+)")
_IPV4_FULL = re.compile(rf"{patterns.IPV4.pattern}(?::\d{{1,5}})?")
_EDGE_PUNCT = "\"'\u201c\u201d\u2018\u2019()<>,;:\u2022*|"
#: Header cells that mark a table as a list of indicators.
_IOC_TABLE_HEADERS = re.compile(
    r"^(?:indicators?(?:\s*\(defanged\))?|iocs?|ioc[\u2019']s|ip\s*address(?:es)?|ipv4|"
    r"domains?|urls?|hash(?:es)?|sha-?(?:1|256)|md-?5|hostnames?|e-?mails?)$",
    re.IGNORECASE,
)
_TYPE_HEADER = re.compile(r"^(?:ioc[\u2019']?s?\s+)?(?:indicator\s+)?type$", re.IGNORECASE)


def classify_value(token: str) -> tuple[IocType, str] | None:
    """What an indicator-shaped token is, by shape alone — or None.

    Hashes by length, IPv4, URLs (after refanging ``hxxp``), emails, and
    domains. A domain must be defanged (``x[.]y``) or lowercase with a known
    TLD, and never end in a file extension: ``ASP.NET`` and ``osk.exe`` in an
    IOC section's prose are not indicators.
    """
    raw = (token or "").strip().strip(_EDGE_PUNCT).rstrip(".")
    if len(raw) < 4 or len(raw) > 2048:
        return None
    value = refang(raw).strip().rstrip(".")
    defanged = value != raw.rstrip(".")
    low = value.lower()
    if re.fullmatch(r"[a-f0-9]{64}", low):
        return IocType.SHA256, low
    if re.fullmatch(r"[a-f0-9]{40}", low):
        return IocType.SHA1, low
    if re.fullmatch(r"[a-f0-9]{32}", low):
        return IocType.MD5, low
    if _IPV4_FULL.fullmatch(value):
        return IocType.IPV4, value.split(":")[0]
    if re.match(r"(?i)https?://[^\s/]+\.[^\s]+", value):
        return IocType.URL, value
    if "@" in value and patterns.EMAIL.fullmatch(value):
        return IocType.EMAIL, value
    if _HOSTNAME.fullmatch(low):
        tld = low.rsplit(".", 1)[-1]
        if tld in _FILE_EXTENSIONS:
            return None
        real_tld = tld in _KNOWN_TLDS or tld in _CC_TLDS or len(tld) >= 3 or tld.startswith("xn--")
        if (defanged and real_tld) or (value == low and tld in _KNOWN_TLDS):
            return IocType.DOMAIN, low
    return None


def _ioc(
    ioc_type: IocType,
    value: str,
    *,
    source: str,
    type_raw: str | None = None,
    context: str | None = None,
) -> Ioc:
    display = defang_url(value) if ioc_type is IocType.URL else defang(value)
    return Ioc(
        ioc_type=ioc_type,
        value=value,
        defanged_value=display,
        type_raw=type_raw,
        context=context,
        extraction_source=source,
    )


_HEX = re.compile(r"[a-f0-9]+", re.IGNORECASE)
_LEADER = re.compile("^(?:[\u2022o\u25aa\\-\u2013*#]|\\d{1,3}[.)]?)\\s+")
#: A type label in front of the value: "SHA256 58e7…", "IP 192.163.167[.]5"
#: (the "Type | Value | Comment" layout of DOH-2026514/530).
_TYPE_LEADER = re.compile(
    r"(?i)^(?:SHA-?(?:1|256)|MD-?5|IP(?:v4)?(?:\s+Address)?|Domain|URL|Hash|E-?mail|Hostname)"
    r"(?:\s+Hash)?\s+"
)


def _rejoin_wraps(text: str) -> str:
    """Undo line wraps that split a value, and only those.

    Joined: after ``[.]``, ``.``, ``-``, ``/``, ``_`` or ``@``
    (``faiscacultural[.]org[.]`` / ``br``, ``sqlserver-`` / ``sqlite[.]com``);
    a URL running onto a line that doesn't start a new one; two hex runs that
    together make an MD5/SHA1/SHA256. Anything else stays a separate word:
    ``SignDrop;`` / ``hxxps://…`` are two URLs, ``nenc2l[.]cp`` / ``p`` isn't
    rejoined into a domain.
    """
    lines = [ln.strip() for ln in text.split("\n")]
    out = lines[0] if lines else ""
    for nxt in lines[1:]:
        if not nxt:
            continue
        last = out.split()[-1] if out.split() else ""
        first = nxt.split()[0]
        glue = (
            last.endswith(("[.]", ".", "-", "/", "_", "@", "[@]"))
            or (
                re.match(r"(?i)h(?:tt|xx)ps?", last) is not None
                and not last.endswith((";", ","))
                and not re.match(r"(?i)h(?:tt|xx)ps?", first)
            )
            or (
                _HEX.fullmatch(last) is not None
                and _HEX.fullmatch(first) is not None
                and len(last) + len(first) in (32, 40, 64)
            )
        )
        out = f"{out}{nxt}" if glue else f"{out} {nxt}"
    return out


def _leading_values(text: str) -> list[tuple[IocType, str]]:
    """Indicators in a cell or line that *starts* with one, after a bullet or
    row number. A sentence that merely mentions a domain ("Outbound HTTPS from
    servers to slack.com") or an example in prose is not an indicator list."""
    stripped = _TYPE_LEADER.sub("", _LEADER.sub("", text.strip()))
    words = [w for w in re.split(r"[\s,;]+", stripped) if w]
    if not words or classify_value(words[0]) is None:
        return []
    found = [classify_value(w) for w in words]
    return [f for f in found if f]


def _values_in_cell(cell: str) -> list[tuple[IocType, str]]:
    """Indicators in one table cell. A cell that is a single value wrapped
    mid-label (a hash over four lines, ``skyriseuniteam[.]co`` / ``m``) is
    read joined whole; otherwise see `_rejoin_wraps` / `_leading_values`."""
    whole = re.sub(r"\s*\n\s*", "", cell.strip())
    if (
        whole
        and not re.search(r"[\s;,]", whole)
        and len(re.findall(r"(?i)h(?:tt|xx)ps?", whole)) <= 1
    ):
        found = classify_value(whole)
        if found:
            return [found]
    return _leading_values(_rejoin_wraps(cell))


def _near(cells: list[str], idx: int | None, *, exclude: set[int]) -> int | None:
    """The non-empty cell at a header's index or beside it: pdfplumber often
    puts a value one spacer column away from its header (DOH-2026841)."""
    if idx is None:
        return None
    for i in (idx, idx - 1, idx + 1):
        if 0 <= i < len(cells) and cells[i] and i not in exclude:
            return i
    return None


def extract_iocs_from_tables(tables: list[list[list[str | None]]]) -> list[Ioc]:
    """Indicators from PDF tables whose header names an indicator column.

    pdfplumber pads rows with empty spacer columns and doesn't keep values
    under their header's index, so every cell of a row is read and kept only
    if it is indicator-shaped. The row's other cells become the context.
    """
    out: list[Ioc] = []
    seen: set[tuple[IocType, str]] = set()
    for table in tables:
        if not table:
            continue
        header = [_clean_cell(c) for c in table[0]]
        named = any(_IOC_TABLE_HEADERS.match(h) for h in header if h)
        type_value = any(_TYPE_HEADER.match(h) for h in header) and any(
            h.lower() == "value" for h in header
        )
        if not (named or type_value):
            continue
        type_idx = next((i for i, h in enumerate(header) if _TYPE_HEADER.match(h)), None)
        for row in table[1:]:
            cells = [(c or "").strip() for c in row]
            if [_clean_cell(c) for c in cells] == header:
                continue  # header repeated on a continuation page
            hits: list[tuple[int, IocType, str]] = []
            for i, cell in enumerate(cells):
                hits.extend((i, t, v) for t, v in _values_in_cell(cell))
            if not hits:
                continue
            hit_cells = {i for i, _, _ in hits}
            type_cell = _near(cells, type_idx, exclude=hit_cells)
            type_raw = _clean_cell(cells[type_cell]) if type_cell is not None else None
            context = " · ".join(
                _clean_cell(c)
                for i, c in enumerate(cells)
                if c and i not in hit_cells and i != type_cell and not _clean_cell(c).isdigit()
            )
            for _, ioc_type, value in hits:
                if (ioc_type, value) not in seen:
                    seen.add((ioc_type, value))
                    out.append(
                        _ioc(
                            ioc_type,
                            value,
                            source="PDF_IOC_TABLE",
                            type_raw=type_raw,
                            context=context[:500] or None,
                        )
                    )
    return out


def extract_iocs_by_shape(section_text: str) -> list[Ioc]:
    """Indicator-shaped words anywhere in an IOC section: bare lists under a
    type label, bullets, multi-column rows. Only ever run on an IOC section."""
    out: list[Ioc] = []
    seen: set[tuple[IocType, str]] = set()
    for line in (section_text or "").splitlines():
        for found in _leading_values(line):
            if found not in seen:
                seen.add(found)
                out.append(_ioc(*found, source="REGEX_FALLBACK"))
    return out


def _looks_like_heading(value: str) -> bool:
    return value.strip().lower() in {"indicator", "indicators", "value", "ioc", "type"}


# ─── TTPs ────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Ttp:
    kind: TtpKind
    value: str


def extract_ttps(text: str) -> list[Ttp]:
    out: dict[tuple[TtpKind, str], Ttp] = {}
    for m in patterns.ATTACK_TECHNIQUE.finditer(text or ""):
        t = Ttp(TtpKind.ATTACK_TECHNIQUE, m.group(0).upper())
        out[(t.kind, t.value)] = t
    for m in patterns.THREAT_ACTOR.finditer(text or ""):
        value = re.sub(r"[-\s]+", "", m.group(0)).upper()
        t = Ttp(TtpKind.THREAT_ACTOR, value)
        out[(t.kind, t.value)] = t
    return sorted(out.values(), key=lambda t: (t.kind.value, t.value))


# ─── Affected products ───────────────────────────────────────────────────────


@dataclass(slots=True)
class ProductClaim:
    product: str
    vendor: str | None = None
    version_expression: str | None = None
    fixed_version: str | None = None
    source_of_claim: ClaimSource = ClaimSource.PDF_TEXT
    parsed_range: ParsedRange | None = field(default=None)


def extract_products_from_table(rows: list[list[str | None]]) -> list[ProductClaim]:
    """Parse an affected-products table.

    ``extract_tables()`` pads rows with empty spacer columns — the corpus
    SharePoint table is 9 columns wide with only 5 real ones — so cells are
    coalesced left-to-right rather than indexed.
    """
    claims: list[ProductClaim] = []
    if not rows:
        return claims

    header = [_clean_cell(c) for c in rows[0]]
    header_text = " ".join(h.lower() for h in header if h)
    if "product" not in header_text:
        return claims

    fixed_idx = _column_index(header, ("fixed", "patch", "remediat"))
    version_idx = _column_index(header, ("affected version", "version", "build"))

    for raw in rows[1:]:
        cells = [_clean_cell(c) for c in raw]
        compact = [c for c in cells if c]
        if not compact:
            continue
        product = compact[0]
        if not product or product.lower() in {"product", "products"}:
            continue
        claims.append(
            ProductClaim(
                product=product,
                version_expression=_cell_at(cells, version_idx)
                or (compact[1] if len(compact) > 1 else None),
                fixed_version=_cell_at(cells, fixed_idx),
                source_of_claim=ClaimSource.PDF_TEXT,
            )
        )
    return claims


def extract_products_from_prose(text: str) -> list[ProductClaim]:
    """Parse prose affected-product statements.

    The corpus form is e.g. *"Check Point Security Management … versions R77.30,
    R80, R80.10, …"* — a product phrase followed by an enumeration.
    """
    claims: list[ProductClaim] = []
    for line in (text or "").splitlines():
        line = line.strip(" •-\t")
        if len(line) < 6 or len(line) > 400:
            continue
        m = patterns.VERSION_RANGE.search(line)
        if m:
            product = line[: m.start()].strip(" ,.:;")
            if product:
                claims.append(
                    ProductClaim(
                        product=product[:200],
                        version_expression=m.group(0)[:400],
                        source_of_claim=ClaimSource.PDF_TEXT,
                    )
                )
    return claims


def _clean_cell(cell: str | None) -> str:
    return re.sub(r"\s+", " ", (cell or "")).strip()


def _column_index(header: list[str], needles: tuple[str, ...]) -> int | None:
    for i, h in enumerate(header):
        low = h.lower()
        if any(n in low for n in needles):
            return i
    return None


def _cell_at(cells: list[str], idx: int | None) -> str | None:
    if idx is None or idx >= len(cells):
        return None
    return cells[idx] or None


# ─── Reference URLs ──────────────────────────────────────────────────────────


def extract_reference_urls(doc: SectionedDocument) -> list[str]:
    """URLs from the REFERENCES section only. These are citations, not IOCs."""
    section = next((s for s in doc.sections if s.is_references), None)
    if section is None:
        return []
    seen: dict[str, None] = {}
    for m in patterns.URL.finditer(refang(section.body)):
        seen.setdefault(m.group(0).rstrip(".,;)"), None)
    return list(seen)
