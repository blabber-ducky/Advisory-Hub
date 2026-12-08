"""IOC sections and tables in the layouts the regulator has used since 2026-08.

Reported: DOH-2026861 and DOH-2026841 list their indicators, yet none were
extracted. Across the test deployment, 35 of 66 advisories with an IOC
section came out empty. Three causes, each covered here:

1. Mixed-case headings ("Indicators of Compromise (IOCs):") weren't
   recognised, since section headings had to be ALL-CAPS.
2. Rows like "# | Indicator | Type | Recommended action", bare lists under a
   "SHA-256" label, and type-first "SHA256 <hash> Comment" rows don't match the
   old "value Type" line form.
3. Labels inside the list ("SHA-256", "URLs") were taken for new sections.

Values are synthetic: RFC 5737 IPs, fabricated domains. The layouts are the
real ones (D-054).
"""

from __future__ import annotations

import uuid
from email.message import EmailMessage
from pathlib import Path

import pytest

from advisory_hub.core.models.enums import AdvisoryType, IocRemediationStatus, IocType
from advisory_hub.ingest import parser as parser_mod
from advisory_hub.ingest.classify import classify
from advisory_hub.ingest.defang import refang
from advisory_hub.ingest.extractors import (
    classify_value,
    extract_iocs_by_shape,
    extract_iocs_from_tables,
)
from advisory_hub.ingest.pdf import PdfExtraction
from advisory_hub.ingest.sections import split_sections

H1 = "a" * 64
H2 = "b" * 64
MD5 = "c" * 32


def _values(iocs) -> set[tuple[IocType, str]]:
    return {(i.ioc_type, i.value) for i in iocs}


class TestHeadings:
    @pytest.mark.parametrize(
        "heading",
        [
            "Indicators of Compromise (IOCs):",
            "Indicator of Compromise (IOC’s)",
            "INDICATORS OF COMPROMISE (IOCs)",
            "INDICATORS OF COMPROMISE (IOC)",
            "Indicators of compromise",
            "Indicators of Compromise - Infrastructure:",
            "Indicators of Compromise and Detection:",
            "IOCs",
            "IOCS",
        ],
    )
    def test_recognised_in_any_case(self, heading: str) -> None:
        doc = split_sections(f"OVERVIEW\nText.\n{heading}\n198.51.100.7\nRECOMMENDATIONS\nPatch.\n")
        [ioc] = [s for s in doc.sections if s.is_ioc]
        assert "198.51.100.7" in ioc.body and "Patch" not in ioc.body

    @pytest.mark.parametrize(
        "line",
        [
            "IOC Type",  # a table header row, not a heading
            "IOC’s Type",
            "Indicators of compromise 68 (18 file hashes, 22 hostnames) - see below",
        ],
    )
    def test_table_headers_and_sentences_are_not_headings(self, line: str) -> None:
        doc = split_sections(f"OVERVIEW\nText.\n{line}\nMore text.\n")
        assert not any(s.is_ioc for s in doc.sections)

    def test_type_labels_stay_inside_the_ioc_section(self) -> None:
        """DOH-2026861: "SHA-256" and "URLs" split the list into three sections."""
        doc = split_sections(
            "TECHNICAL DETAILS\nText.\nIndicators of Compromise (IOCs):\n"
            f"File Hashes (SHA-256):\nSHA-256\n{H1}\n{H2}\n"
            "URLs:\nURLS\nhxxps[://]bad[.]example[.]invalid/a\nRECOMMENDATIONS\nPatch.\n"
        )
        [ioc] = [s for s in doc.sections if s.is_ioc]
        assert H1 in ioc.body and H2 in ioc.body and "bad[.]example" in ioc.body
        assert "RECOMMENDATIONS" in doc.headings()

    def test_mixed_case_label_ends_the_section_and_keeps_its_text(self) -> None:
        """DOH-2026802: "Affected Platforms:" follows the IOC bullets."""
        doc = split_sections(
            "OVERVIEW\nCVE-2026-00001.\nIndicators of Compromise (IOCs):\n"
            "• 198.51.100[.]7\nAffected Platforms:\n• Orchestrator 4.5 (CVE-2026-00002)\n"
            "RECOMMENDATIONS\nPatch.\n"
        )
        [ioc] = [s for s in doc.sections if s.is_ioc]
        assert "Orchestrator" not in ioc.body
        assert "CVE-2026-00002" in doc.content_text  # still searched, still scanned for CVEs

    def test_new_headings_stay_in_the_searchable_text(self) -> None:
        """Splitting on a mixed-case IOC heading must not drop it from search."""
        doc = split_sections(
            "OVERVIEW\nText.\nIndicators of Compromise (IOCs):\n• 198.51.100[.]7\n"
            "Affected Platforms:\n• Orchestrator\nRECOMMENDATIONS\nPatch.\n"
        )
        assert "Indicators of Compromise (IOCs):" in doc.content_text
        assert "Affected Platforms:" in doc.content_text
        assert "RECOMMENDATIONS" not in doc.content_text  # ALL-CAPS headings as before


class TestValueShapes:
    @pytest.mark.parametrize(
        ("token", "expected"),
        [
            (H1, (IocType.SHA256, H1)),
            ("d" * 40, (IocType.SHA1, "d" * 40)),
            (MD5.upper(), (IocType.MD5, MD5)),
            ("198.51.100[.]7", (IocType.IPV4, "198.51.100.7")),
            ("203.0.113.5:4444", (IocType.IPV4, "203.0.113.5")),
            (
                "hxxps[://]evil[.]example[.]invalid/x",
                (IocType.URL, "https://evil.example.invalid/x"),
            ),
            ("ops[@]evil[.]example[.]invalid", (IocType.EMAIL, "ops@evil.example.invalid")),
            (
                "vps[.]xs1[.]ccwu[.]cc",
                (IocType.DOMAIN, "vps.xs1.ccwu.cc"),
            ),  # defanged: any real TLD
            ("evil-host.top", (IocType.DOMAIN, "evil-host.top")),
        ],
    )
    def test_indicators(self, token: str, expected: tuple[IocType, str]) -> None:
        assert classify_value(token) == expected

    @pytest.mark.parametrize(
        "token",
        [
            "ASP.NET",  # not lowercase, not defanged
            "osk.exe",
            "nenc[.]exe",  # defanged, but a file name
            "dynamicCli.log",
            "nenc2l[.]cp",  # .cpp wrapped across a line: "cp" is no TLD
            "Idunno.AntiCsrf",
            "2.8.0",
            "CVE-2026-61500",
        ],
    )
    def test_not_indicators(self, token: str) -> None:
        assert classify_value(token) is None

    def test_refang_bracketed_separator(self) -> None:
        assert refang("hxxps[://]a[.]example[.]invalid/b") == "https://a.example.invalid/b"


class TestTables:
    def test_numbered_table_with_spacer_columns(self) -> None:
        """DOH-2026841: pdfplumber pads every row with empty columns."""
        table = [
            [
                "",
                "#",
                "",
                "",
                "Indicator (defanged)",
                "",
                "",
                "Type",
                "",
                "",
                "Recommended action",
                "",
            ],
            [
                "1",
                None,
                None,
                "c2[.]example[.]invalid",
                None,
                None,
                "Domain",
                None,
                None,
                "Block",
                None,
                None,
            ],
            [
                "2",
                None,
                None,
                "198[.]51[.]100[.]7",
                None,
                None,
                "IP Address",
                None,
                None,
                "Block",
                None,
                None,
            ],
        ]
        iocs = extract_iocs_from_tables([table])
        assert _values(iocs) == {
            (IocType.DOMAIN, "c2.example.invalid"),
            (IocType.IPV4, "198.51.100.7"),
        }
        assert iocs[0].type_raw == "Domain" and iocs[0].context == "Block"
        assert {i.extraction_source for i in iocs} == {"PDF_IOC_TABLE"}

    def test_wrapped_cells_are_rejoined(self) -> None:
        table = [
            ["Indicator", "Type", "Description"],
            [
                "aaaaaaaaaaaaaaaaa\naaaaaaaaaaaaaaaaa\naaaaaaaaaaaaaaaa\naaaaaaaaaaaaaa",
                "SHA256 Hash",
                "Payload",
            ],
            ["skyrise[.]co\nm", "Domain", "Landing page"],
            ["cultural[.]org[.]\nbr", "Domain", "Landing page"],
            [
                "hxxps://a[.]example[.]invalid/Sign\nDrop;\nhxxps://b[.]example[.]invalid/x",
                "URL",
                "Two URLs",
            ],
        ]
        assert _values(extract_iocs_from_tables([table])) == {
            (IocType.SHA256, "a" * 64),
            (IocType.DOMAIN, "skyrise.com"),
            (IocType.DOMAIN, "cultural.org.br"),
            (IocType.URL, "https://a.example.invalid/SignDrop"),
            (IocType.URL, "https://b.example.invalid/x"),
        }

    def test_type_first_value_table(self) -> None:
        """DOH-2026514/530: Type | Value | Comment."""
        table = [["Type", "Value", "Comment"], ["SHA256", H1, "APT"], ["IP", "192.0.2[.]5", "APT"]]
        assert _values(extract_iocs_from_tables([table])) == {
            (IocType.SHA256, H1),
            (IocType.IPV4, "192.0.2.5"),
        }

    def test_sentences_in_cells_and_unrelated_tables_are_ignored(self) -> None:
        behaviour = [
            ["Indicator", "Context"],
            ["Outbound HTTPS from servers to slack.com", "Possible C2"],
            ["New SSO account sps-...@vsphere.local", "Rogue account"],
        ]
        cves = [["CVE ID", "Vulnerability Type"], ["CVE-2026-00001", "198.51.100.7"]]
        assert extract_iocs_from_tables([behaviour, cves]) == []


class TestSectionText:
    def test_bullets_bare_lists_and_type_first_rows(self) -> None:
        text = (
            "The following addresses were observed.\n"
            "• 198.51.100[.]7\n"
            "SHA-256\n"
            f"{H1}\n"
            f"SHA256 {H2} Suspected operators\n"
            "1 c2[.]example[.]invalid Domain Block (DNS/Proxy)\n"
        )
        assert _values(extract_iocs_by_shape(text)) == {
            (IocType.IPV4, "198.51.100.7"),
            (IocType.SHA256, H1),
            (IocType.SHA256, H2),
            (IocType.DOMAIN, "c2.example.invalid"),
        }

    def test_prose_only_sections_yield_nothing(self) -> None:
        text = (
            "• No IOCS published\n"
            "Monitor ASP.NET servers for unexpected processes spawned by w3wp.exe.\n"
            "Review /var/log/dynamicCli.log for commands without the wrapper.\n"
            "Outbound HTTPS from servers to slack.com may indicate C2.\n"
        )
        assert extract_iocs_by_shape(text) == []


class TestParser:
    def _parse(self, monkeypatch, text: str, tables: list) -> parser_mod.ParsedAdvisory:
        from advisory_hub.core.models.enums import ExtractionMethod
        from advisory_hub.ingest.message import Attachment, ParsedMessage

        monkeypatch.setattr(
            parser_mod,
            "extract_pdf",
            lambda _data: PdfExtraction(ExtractionMethod.TEXT_LAYER, text=text, tables=tables),
        )
        message = ParsedMessage(
            raw_bytes=b"x",
            dedupe_hash=uuid.uuid4().hex,
            subject="Security Advisory :: DOH- 2026901 - Campaign",
            sender="cyber.advisory@doh.gov.ae",
            sender_email="cyber.advisory@doh.gov.ae",
            recipients=None,
            sent_at=None,
            message_id=None,
            body_text="",
            attachments=[Attachment(filename="a.pdf", data=b"%PDF-1.7")],
            fields={},
        )
        return parser_mod.parse_advisory(message)

    def test_doh_2026861_shape(self, monkeypatch) -> None:
        text = (
            "OVERVIEW\nA phishing campaign.\nIndicators of Compromise (IOCs):\n"
            "All indicators are defanged. Replace hxxps[://] with https:// first.\n"
            f"SHA-256\n{H1}\n"
            "Hostnames (FQDN):\nHostname Role\nservicepterealestate.tecalagruahou\np[.]vu Gate\n"
            "URLs:\nURL Role\nhxxps[://]bad[.]ru[.]com/a[.]html Landing\nRECOMMENDATIONS\nBlock.\n"
        )
        tables = [
            [["", "SHA-256", ""], [H1, None, None]],
            [["Hostname", "Role"], ["servicepterealestate.tecalagruahou\np[.]vu", "Gate"]],
            [["URL", "Role"], ["hxxps[://]bad[.]ru[.]com/a[.]html", "Landing"]],
        ]
        parsed = self._parse(monkeypatch, text, tables)
        assert _values(parsed.iocs) == {
            (IocType.SHA256, H1),
            (IocType.DOMAIN, "servicepterealestate.tecalagruahoup.vu"),
            (IocType.URL, "https://bad.ru.com/a.html"),
        }, "the text's truncated 'tecalagruahou' fragment must not survive"

    def test_tables_ignored_without_an_ioc_section(self, monkeypatch) -> None:
        text = "OVERVIEW\nCVE-2026-00001 in a product.\nRECOMMENDATIONS\nPatch.\n"
        tables = [[["Indicator", "Type"], ["198.51.100.7", "IP"]]]
        assert self._parse(monkeypatch, text, tables).iocs == []


class TestClassification:
    def _doc(self, ioc_body: str):
        return split_sections(
            f"OVERVIEW\nAn exploited flaw.\nIndicators of Compromise (IOCs):\n{ioc_body}\n"
            "RECOMMENDATIONS\nPatch.\n"
        )

    def test_empty_ioc_section_is_no_campaign_signal(self) -> None:
        """DOH-2026897: a CVE advisory whose IOC section lists only behaviours."""
        result = classify(
            title="Critical RCE",
            doc=self._doc("• Unusual POST requests to server endpoints."),
            cve_count=1,
            ioc_count=0,
            has_cvss_vector=True,
            regulator_type="Vulnerability",
        )
        assert not any("IOC section" in s for s in result.signals)
        assert result.type is AdvisoryType.CVE_ADVISORY

    def test_ioc_section_with_indicators_still_counts(self) -> None:
        result = classify(
            title="Campaign",
            doc=self._doc("• 198.51.100[.]7"),
            cve_count=0,
            ioc_count=1,
            has_cvss_vector=False,
            regulator_type=None,
        )
        assert any("IOC section present" in s for s in result.signals)


def _eml_with_sidecar(tmp_path: Path, rows: str) -> Path:
    msg = EmailMessage()
    msg["From"] = "DoH Cyber Advisory <cyber.advisory@doh.gov.ae>"
    msg["To"] = "soc@example.invalid"
    msg["Subject"] = "Security Advisory :: DOH- 2026902 - Campaign"
    msg["Date"] = "Thu, 23 Jul 2026 12:00:00 +0000"
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@example.invalid>"
    msg.set_content("Risk level:\n\nHigh\n")
    msg.add_attachment(
        f"Indicator,Indicator Type\n{rows}".encode(),
        maintype="text",
        subtype="csv",
        filename="iocs.csv",
    )
    path = tmp_path / "a.eml"
    path.write_bytes(msg.as_bytes())
    return path


@pytest.mark.integration
class TestReparseKeepsAnalystStatus:
    def test_remediation_status_survives_re_extraction(self, db, tmp_path: Path) -> None:
        from advisory_hub.core.models.advisory import AdvisoryIoc
        from advisory_hub.core.services.ingestion import ingest_parsed_advisory
        from advisory_hub.core.services.reparse import reparse_advisories
        from advisory_hub.core.services.sources import seed_default_sources
        from advisory_hub.core.storage.blobs import FilesystemBlobStore
        from advisory_hub.ingest.message import parse_message
        from advisory_hub.ingest.parser import parse_advisory

        seed_default_sources(db)
        blobs = FilesystemBlobStore(tmp_path / "blobs")
        path = _eml_with_sidecar(tmp_path, "198.51.100.7,IP Address\n203.0.113.9,IP Address\n")
        advisory = ingest_parsed_advisory(
            db, parse_advisory(parse_message(path), extract_pdfs=False), blobs
        ).advisory
        db.flush()

        kept = next(i for i in advisory.iocs if i.value == "198.51.100.7")
        kept.remediation_status = IocRemediationStatus.BLOCKED
        # As an older parser left it: a wrong extra value, same count.
        wrong = next(i for i in advisory.iocs if i.value == "203.0.113.9")
        wrong.value = "203.0.113.99"
        advisory.parser_version = "3"
        db.flush()

        report = reparse_advisories(db, dry_run=False, blobs=blobs)
        assert report.failed == 0 and report.changed == 1, report.lines
        db.flush()
        db.expire_all()

        rows = {
            i.value: i.remediation_status
            for i in db.query(AdvisoryIoc).filter_by(advisory_id=advisory.id)
        }
        assert rows == {"198.51.100.7": IocRemediationStatus.BLOCKED, "203.0.113.9": None}
