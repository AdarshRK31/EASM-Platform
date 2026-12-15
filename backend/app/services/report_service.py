from __future__ import annotations

from collections import Counter
from datetime import date, datetime
from html import escape
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, PageBreak,
    Table, TableStyle, HRFlowable, KeepTogether,
)
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.graphics.shapes import Drawing, String, Rect


# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------

NAVY = colors.HexColor("#10243A")
DARK_NAVY = colors.HexColor("#091827")
TEAL = colors.HexColor("#00A99D")
LIGHT_BG = colors.HexColor("#F3F6FA")
MUTED = colors.HexColor("#64748B")
WHITE = colors.white
BORDER = colors.HexColor("#DCE4EC")

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#991B1B"),
    "HIGH": colors.HexColor("#DC2626"),
    "MEDIUM": colors.HexColor("#D97706"),
    "LOW": colors.HexColor("#16A34A"),
    "NONE": colors.HexColor("#64748B"),
    "UNKNOWN": colors.HexColor("#94A3B8"),
}


# ---------------------------------------------------------------------------
# Safe data and formatting helpers
# ---------------------------------------------------------------------------

def _missing(value: Any) -> bool:
    return value is None or value == ""


def safe_text(value: Any, default: str = "Not provided") -> str:
    if _missing(value):
        value = default
    if isinstance(value, (dict, list, tuple, set)):
        value = str(value)
    return escape(str(value))


def make_paragraph(value: Any, style, default: str = "Not provided") -> Paragraph:
    return Paragraph(safe_text(value, default), style)


def as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def format_date(value: Any) -> str:
    if _missing(value):
        return "Not provided"
    if isinstance(value, datetime):
        return value.strftime("%d %B %Y %H:%M")
    if isinstance(value, date):
        return value.strftime("%d %B %Y")
    return str(value)


def first_value(mapping: dict, *keys: str, default=None):
    for key in keys:
        value = mapping.get(key)
        if not _missing(value):
            return value
    return default


def normalize_severity(value: Any) -> str:
    severity = str(value or "UNKNOWN").strip().upper()
    return severity if severity in SEVERITY_COLORS else "UNKNOWN"


def count_severities(findings: list[dict]) -> dict[str, int]:
    counts = {key: 0 for key in SEVERITY_COLORS}
    for finding in findings:
        counts[normalize_severity(
            first_value(finding, "cvss_severity", "severity")
        )] += 1
    return counts


def _index_assets(assets: list[dict]) -> tuple[dict, dict]:
    by_id, by_value = {}, {}
    for asset in assets:
        asset_id = first_value(asset, "id", "asset_id")
        if asset_id is not None:
            by_id[str(asset_id)] = asset
        value = first_value(
            asset, "value", "asset_value", "domain", "hostname",
            "ip_address", "address"
        )
        if value is not None:
            by_value[str(value).strip().lower()] = asset
    return by_id, by_value


def _asset_for_finding(finding: dict, by_id: dict, by_value: dict):
    asset_id = first_value(finding, "asset_id", "affected_asset_id")
    if asset_id is not None and str(asset_id) in by_id:
        return by_id[str(asset_id)]

    value = first_value(
        finding, "asset_value", "affected_asset", "asset",
        "target", "host", "hostname", "ip_address"
    )
    if isinstance(value, dict):
        value = first_value(value, "value", "asset_value", "hostname", "ip_address")
    if value is not None:
        return by_value.get(str(value).strip().lower())
    return None


def enrich_findings(findings: list[dict], assets: list[dict]) -> list[dict]:
    by_id, by_value = _index_assets(assets)
    enriched = []
    for original in findings:
        finding = dict(original)
        asset = _asset_for_finding(finding, by_id, by_value)
        if asset:
            finding.setdefault(
                "asset_value",
                first_value(asset, "value", "asset_value", "domain",
                            "hostname", "ip_address", "address")
            )
            finding.setdefault("product", first_value(asset, "product", "product_name"))
            finding.setdefault("version", first_value(asset, "version", "product_version"))
            finding.setdefault("port", asset.get("port"))
            finding.setdefault("service_name", asset.get("service_name"))
            finding.setdefault("asset_type", asset.get("asset_type"))
            finding.setdefault("asset_status", asset.get("status"))
            finding.setdefault("ip_address", asset.get("ip_address"))
        enriched.append(finding)
    return enriched



def enrich_remediations(
    remediations: list,
    findings: list[dict],
    prioritized: list[dict]
) -> list[dict]:
    result = []

    for original in remediations:
        if not isinstance(original, dict):
            continue

        item = dict(original)

        # Match the remediation to its vulnerability finding.
        related = None

        for finding in findings:
            same_id = (
                item.get("finding_id") is not None
                and str(item.get("finding_id")) == str(
                    first_value(finding, "finding_id", "id")
                )
            )

            same_cve = (
                item.get("cve_id") is not None
                and str(item.get("cve_id")).lower()
                == str(finding.get("cve_id", "")).lower()
            )

            if same_id or same_cve:
                related = finding
                break

        # Copy finding details where remediation data is missing.
        if related:
            for field in (
                "finding_id", "asset_value", "product", "version",
                "port", "match_confidence"
            ):
                if _missing(item.get(field)) and not _missing(related.get(field)):
                    item[field] = related[field]

        # Match the separate risk-prioritization record.
        for priority_record in prioritized:
            if not isinstance(priority_record, dict):
                continue

            same_cve = (
                item.get("cve_id") is not None
                and str(item.get("cve_id")).lower()
                == str(priority_record.get("cve_id", "")).lower()
            )

            item_asset = item.get("asset_value")
            priority_asset = priority_record.get("asset_value")

            same_asset = (
                not item_asset
                or not priority_asset
                or str(item_asset).lower() == str(priority_asset).lower()
            )

            if same_cve and same_asset:
                for field in ("priority", "risk_score"):
                    if _missing(item.get(field)) and not _missing(
                        priority_record.get(field)
                    ):
                        item[field] = priority_record[field]
                break

        result.append(item)

    return result



# ---------------------------------------------------------------------------
# Tables and charts
# ---------------------------------------------------------------------------

def make_table(rows, widths, header=True, font_size=7, repeat_rows=None):
    table = Table(
        rows,
        colWidths=widths,
        repeatRows=(1 if header else 0) if repeat_rows is None else repeat_rows,
        splitByRow=1,
        hAlign="LEFT",
    )
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
    ]
    if header:
        commands.extend([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
        ])
    else:
        commands.append(("ROWBACKGROUNDS", (0, 0), (-1, -1), [WHITE, LIGHT_BG]))
    table.setStyle(TableStyle(commands))
    return table


def key_value_table(data: dict, styles, widths=None):
    rows = [["ATTRIBUTE", "DETAIL"]]
    for key, value in data.items():
        if isinstance(value, (dict, list, tuple)):
            value = "; ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
        rows.append([
            make_paragraph(str(key).replace("_", " ").title(), styles["SmallText"]),
            make_paragraph(value, styles["SmallText"]),
        ])
    return make_table(rows, widths or [48 * mm, 112 * mm])


def create_severity_chart(findings: list[dict]):
    counts = count_severities(findings)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
    drawing = Drawing(450, 205)
    label_x, bar_x = 5, 105
    bar_width, bar_height, row_gap, top_y = 270, 15, 31, 174
    maximum = max(counts.values(), default=0)

    for index, severity in enumerate(order):
        count = counts[severity]
        y = top_y - index * row_gap
        drawing.add(String(
            label_x, y + 3, severity.title(),
            fontName="Helvetica-Bold", fontSize=8, fillColor=NAVY
        ))
        drawing.add(Rect(
            bar_x, y, bar_width, bar_height,
            fillColor=LIGHT_BG, strokeColor=None
        ))
        if count and maximum:
            drawing.add(Rect(
                bar_x, y, (count / maximum) * bar_width, bar_height,
                fillColor=SEVERITY_COLORS[severity], strokeColor=None
            ))
        drawing.add(String(
            bar_x + bar_width + 10, y + 3, str(count),
            fontName="Helvetica-Bold", fontSize=8, fillColor=NAVY
        ))
    return drawing


# ---------------------------------------------------------------------------
# Document and table of contents
# ---------------------------------------------------------------------------

class EASMReportDocument(BaseDocTemplate):
    def __init__(self, filename, **kwargs):
        super().__init__(filename, **kwargs)
        self._section_counter = 0
        frame = Frame(
            self.leftMargin, self.bottomMargin, self.width, self.height,
            id="normal", leftPadding=0, rightPadding=0,
            topPadding=0, bottomPadding=0,
        )
        self.addPageTemplates([
            PageTemplate(id="report", frames=[frame], onPage=self.draw_page)
        ])

    def beforeDocument(self):
        super().beforeDocument()
        # multiBuild performs several passes; keep bookmark IDs stable per pass.
        self._section_counter = 0

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "SectionHeading":
            self._section_counter += 1
            text = flowable.getPlainText()
            key = f"easm-section-{self._section_counter}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, 0, False)
            self.notify("TOCEntry", (0, text, self.page, key))

    def draw_page(self, canvas, doc):
        canvas.saveState()
        page_number = canvas.getPageNumber()
        if page_number > 1:
            canvas.setStrokeColor(BORDER)
            canvas.setLineWidth(0.5)
            canvas.line(17 * mm, A4[1] - 15 * mm, A4[0] - 17 * mm, A4[1] - 15 * mm)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(NAVY)
            canvas.drawString(17 * mm, A4[1] - 12 * mm, "EASM PLATFORM")
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(MUTED)
            canvas.drawRightString(
                A4[0] - 17 * mm, 10 * mm,
                f"CONFIDENTIAL | Page {page_number}"
            )
        canvas.restoreState()


# ---------------------------------------------------------------------------
# Main report generator
# ---------------------------------------------------------------------------

def generate_pdf_report(report_data: dict) -> BytesIO:
    """
    Build a PDF from supplied assessment data.

    Top-level fields supported include:
    target, report_id, report_date, client_name, assessor_name,
    reviewer_name, assessment_type, assessment_start, assessment_end,
    objectives, scope, exclusions, authorization, rules_of_engagement,
    testing_approach, executive_summary, key_observations, assets,
    domains, ip_addresses, dns_records, vulnerabilities,
    prioritized_findings, risk_summary, risk_scoring_methodology,
    remediations, evidence, verification_methodology, retesting,
    residual_risks, assessment_methodology, tools_used, limitations,
    conclusion, strategic_recommendations, references and glossary.

    Missing data is labelled as not provided. This function does not
    establish authorization, confirm exploitability, or invent evidence.
    """
    if not isinstance(report_data, dict):
        raise ValueError("report_data must be a dictionary")

    assets = report_data.get("assets") or []
    raw_findings = report_data.get("vulnerabilities") or []
    if not isinstance(assets, list) or not isinstance(raw_findings, list):
        raise ValueError("assets and vulnerabilities must be lists")
    if any(not isinstance(x, dict) for x in assets):
        raise ValueError("Every asset must be a dictionary")
    if any(not isinstance(x, dict) for x in raw_findings):
        raise ValueError("Every vulnerability must be a dictionary")

    findings = enrich_findings(raw_findings, assets)
    prioritized = as_list(report_data.get("prioritized_findings"))
    remediations = enrich_remediations(
    as_list(report_data.get("remediations")),
    findings,
    prioritized
)
    severity_counts = count_severities(findings)

    buffer = BytesIO()
    document = EASMReportDocument(
        buffer, pagesize=A4,
        rightMargin=17 * mm, leftMargin=17 * mm,
        topMargin=22 * mm, bottomMargin=20 * mm,
        title="External Attack Surface and Vulnerability Assessment Report",
        author="EASM Platform",
        subject="External Attack Surface and Vulnerability Assessment",
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="Brand", parent=styles["Heading1"], fontSize=22, leading=28,
        textColor=TEAL, alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontSize=22, leading=29,
        textColor=NAVY, alignment=TA_CENTER, spaceAfter=15,
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading", parent=styles["Heading2"], fontSize=14,
        leading=19, textColor=NAVY, spaceBefore=14, spaceAfter=8,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="SubHeading", parent=styles["Heading3"], fontSize=10,
        leading=14, textColor=TEAL, spaceBefore=8, spaceAfter=5,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="ReportBody", parent=styles["BodyText"], fontSize=8.5,
        leading=13, textColor=MUTED, spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        name="SmallText", parent=styles["BodyText"], fontSize=7,
        leading=10, textColor=MUTED,
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle", parent=styles["Heading3"], fontSize=11,
        leading=15, textColor=NAVY, spaceBefore=9, spaceAfter=5,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="CoverMetadata", parent=styles["BodyText"], fontSize=9,
        leading=14, textColor=NAVY,
    ))
    styles.add(ParagraphStyle(
        name="TOCEntryStyle", fontName="Helvetica", fontSize=8.5,
        leading=14, leftIndent=10, firstLineIndent=-10, textColor=NAVY,
    ))

    target = first_value(report_data, "target", "root_domain", "domain", default="Not provided")
    report_id = first_value(report_data, "report_id", default="Not assigned")
    report_date = format_date(report_data.get("report_date") or datetime.now())
    story = []

    def add_section(number: str, title: str):
        # The TOC title intentionally uses a different style and is not indexed.
        if title.strip().lower() == "table of contents":
            style = ParagraphStyle(
                "TOCTitle", parent=styles["SectionHeading"]
            )
        else:
            style = styles["SectionHeading"]
        story.append(Paragraph(
            f"{number}. {safe_text(title)}", style
        ))

    def add_body(value, default="No information was supplied for this section."):
        story.append(make_paragraph(value, styles["ReportBody"], default))

    def add_bullets(items):
        if not items:
            add_body(None)
            return
        for item in items:
            if isinstance(item, dict):
                item = "; ".join(f"{k}: {v}" for k, v in item.items() if v is not None)
            story.append(Paragraph(
                "&#8226; " + safe_text(item), styles["ReportBody"]
            ))

    def add_key_values(data):
        if not isinstance(data, dict) or not data:
            add_body(None)
            return
        story.append(key_value_table(data, styles))

    # 1. Cover
    story.append(Spacer(1, 34 * mm))
    story.append(Paragraph("EASM PLATFORM", styles["Brand"]))
    story.append(Spacer(1, 12 * mm))
    story.append(Paragraph(
        "EXTERNAL ATTACK SURFACE<br/>SECURITY ASSESSMENT REPORT",
        styles["ReportTitle"],
    ))
    story.append(Spacer(1, 8 * mm))
    story.append(HRFlowable(width="55%", thickness=2, color=TEAL, hAlign="CENTER"))
    story.append(Spacer(1, 17 * mm))
    cover_data = [
        ["ASSESSED TARGET", make_paragraph(target, styles["CoverMetadata"])],
        ["REPORT ID", make_paragraph(report_id, styles["CoverMetadata"])],
        ["REPORT DATE", make_paragraph(report_date, styles["CoverMetadata"])],
        ["CLIENT / ORGANIZATION", make_paragraph(report_data.get("client_name"), styles["CoverMetadata"])],
        ["ASSESSMENT TYPE", make_paragraph(
            report_data.get("assessment_type") or "External security assessment",
            styles["CoverMetadata"]
        )],
        ["ASSESSOR", make_paragraph(report_data.get("assessor_name"), styles["CoverMetadata"])],
        ["CLASSIFICATION", make_paragraph("CONFIDENTIAL", styles["CoverMetadata"])],
    ]
    cover = Table(cover_data, colWidths=[50 * mm, 110 * mm])
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
        ("TEXTCOLOR", (0, 0), (0, -1), TEAL),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, WHITE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.extend([cover, Spacer(1, 25 * mm)])
    story.append(Paragraph(
        "Prepared by EASM Platform",
        ParagraphStyle("CoverFooter", parent=styles["ReportBody"], alignment=TA_CENTER),
    ))
    story.append(PageBreak())

    # 2. Document control
    add_section("1", "Document Control")
    add_key_values({
        "Report ID": report_id,
        "Report version": report_data.get("report_version", "1.0"),
        "Report date": report_date,
        "Prepared by": report_data.get("assessor_name"),
        "Reviewed by": report_data.get("reviewer_name"),
        "Client": report_data.get("client_name"),
        "Classification": "Confidential",
    })
    story.append(Paragraph("Revision History", styles["SubHeading"]))
    revisions = as_list(report_data.get("revision_history"))
    if revisions:
        rows = [["Version", "Date", "Author", "Description"]]
        for item in revisions:
            if isinstance(item, dict):
                rows.append([
                    make_paragraph(item.get("version"), styles["SmallText"]),
                    make_paragraph(item.get("date"), styles["SmallText"]),
                    make_paragraph(item.get("author"), styles["SmallText"]),
                    make_paragraph(item.get("description"), styles["SmallText"]),
                ])
        if len(rows) > 1:
            story.append(make_table(rows, [25 * mm, 35 * mm, 40 * mm, 60 * mm]))
    else:
        add_body("No revision history was supplied.")

    # 3. TOC
    story.append(PageBreak())
    add_section("2", "Table of Contents")
    toc = TableOfContents()
    toc.levelStyles = [styles["TOCEntryStyle"]]
    toc.dotsMinLevel = 0
    story.append(toc)
    story.append(PageBreak())

    # 4. Engagement
    add_section("3", "Engagement Details")
    add_key_values({
        "Client": report_data.get("client_name"),
        "Assessor": report_data.get("assessor_name"),
        "Assessment start": format_date(report_data.get("assessment_start")),
        "Assessment end": format_date(report_data.get("assessment_end")),
        "Assessment type": report_data.get("assessment_type"),
        "Testing perspective": report_data.get("testing_approach"),
        "Target": target,
    })

    # 5. Objectives
    add_section("4", "Assessment Objectives")
    add_bullets(as_list(report_data.get("objectives")))

    # 6. Scope and authorization
    add_section("5", "Scope and Authorization")
    scope = report_data.get("scope") or {}
    if isinstance(scope, dict):
        add_key_values(scope)
    else:
        add_bullets(as_list(scope))
    story.append(Paragraph("Excluded Assets", styles["SubHeading"]))
    add_bullets(as_list(report_data.get("exclusions")))
    story.append(Paragraph("Authorization", styles["SubHeading"]))
    add_body(
        report_data.get("authorization"),
        "Authorization details were not supplied. This report does not independently establish permission to test any target.",
    )
    story.append(Paragraph("Rules of Engagement", styles["SubHeading"]))
    add_bullets(as_list(report_data.get("rules_of_engagement")))

    # 7. Executive summary
    add_section("6", "Executive Summary")
    add_body(report_data.get("executive_summary"),
             "This report summarizes the external attack surface and vulnerability assessment information supplied to the EASM Platform.")
    summary_rows = [
        ["ASSESSMENT METRIC", "RESULT"],
        ["Discovered assets", str(len(assets))],
        ["Vulnerability findings", str(len(findings))],
        ["Critical findings", str(severity_counts["CRITICAL"])],
        ["High findings", str(severity_counts["HIGH"])],
        ["Medium findings", str(severity_counts["MEDIUM"])],
        ["Low findings", str(severity_counts["LOW"])],
        ["None severity", str(severity_counts["NONE"])],
        ["Unknown severity", str(severity_counts["UNKNOWN"])],
    ]
    story.append(make_table(summary_rows, [105 * mm, 55 * mm], font_size=8))
    story.append(Paragraph("Key Observations", styles["SubHeading"]))
    add_bullets(as_list(report_data.get("key_observations")))

    # 8. Overall posture
    add_section("7", "Overall Security Posture")
    risk_summary = report_data.get("risk_summary") or {}
    if not risk_summary:
        risk_summary = {
            "Total vulnerability findings": len(findings),
            "Critical findings": severity_counts["CRITICAL"],
            "High findings": severity_counts["HIGH"],
            "Medium findings": severity_counts["MEDIUM"],
            "Low findings": severity_counts["LOW"],
            "None severity": severity_counts["NONE"],
            "Unknown severity": severity_counts["UNKNOWN"],
        }
    add_key_values(risk_summary)
    story.append(Paragraph("Vulnerability Severity Distribution", styles["SubHeading"]))
    story.append(create_severity_chart(findings))
    add_body(
        "Severity categories are derived from supplied CVSS severity values. "
        "Severity distribution alone does not establish exploitability or business risk."
    )

    # 9. Attack surface overview
    add_section("8", "External Attack Surface Overview")
    add_body(
        "This section summarizes the external assets supplied for the assessment. "
        "Only discovered and recorded assets are represented."
    )
    add_key_values({
        "Root target": target,
        "Total recorded assets": len(assets),
        "Assessment start": format_date(report_data.get("assessment_start")),
        "Assessment end": format_date(report_data.get("assessment_end")),
    })
    story.append(Paragraph("Discovered Domains and Subdomains", styles["SubHeading"]))
    add_bullets(as_list(report_data.get("domains")))
    story.append(Paragraph("IP Addresses", styles["SubHeading"]))
    ip_values = as_list(report_data.get("ip_addresses"))
    if not ip_values:
        ip_values = [
            x.get("ip_address") for x in assets
            if isinstance(x, dict) and x.get("ip_address")
        ]
    add_bullets(ip_values)

    # 10. Asset inventory
    add_section("9", "External Asset Inventory")
    asset_rows = [["Asset", "Type", "IP Address", "Port", "Service", "Product / Version", "Status"]]
    for asset in assets:
        product = first_value(asset, "product", "product_name", default="N/A")
        version = first_value(asset, "version", "product_version", default="N/A")
        asset_rows.append([
            make_paragraph(first_value(asset, "value", "asset_value", "domain", "hostname", "ip_address"), styles["SmallText"]),
            make_paragraph(asset.get("asset_type"), styles["SmallText"]),
            make_paragraph(asset.get("ip_address"), styles["SmallText"]),
            make_paragraph(asset.get("port"), styles["SmallText"]),
            make_paragraph(first_value(asset, "service_name", "protocol"), styles["SmallText"]),
            make_paragraph(f"{product} / {version}", styles["SmallText"]),
            make_paragraph(asset.get("status"), styles["SmallText"]),
        ])
    if len(asset_rows) == 1:
        asset_rows.append(["No assets recorded", "-", "-", "-", "-", "-", "-"])
    story.append(make_table(
        asset_rows,
        [40 * mm, 20 * mm, 25 * mm, 12 * mm, 22 * mm, 39 * mm, 17 * mm],
        font_size=6,
    ))

    # 11. DNS
    add_section("10", "DNS and Domain Analysis")
    dns_records = as_list(report_data.get("dns_records"))
    if dns_records:
        rows = [["DOMAIN", "RECORD TYPE", "VALUE", "SOURCE"]]
        for record in dns_records:
            if isinstance(record, dict):
                rows.append([
                    make_paragraph(record.get("domain"), styles["SmallText"]),
                    make_paragraph(record.get("record_type"), styles["SmallText"]),
                    make_paragraph(record.get("value"), styles["SmallText"]),
                    make_paragraph(record.get("source"), styles["SmallText"]),
                ])
        if len(rows) > 1:
            story.append(make_table(rows, [40 * mm, 25 * mm, 65 * mm, 30 * mm]))
        else:
            add_body("No DNS record details were supplied.")
    else:
        add_body("No DNS record details were supplied.")

    # 12. Ports and services
    add_section("11", "Port and Service Analysis")
    port_rows = [["Asset", "Port", "Protocol", "Service", "Product", "Port State"]]
    for asset in assets:
        if asset.get("port") is None:
            continue
        port_rows.append([
            make_paragraph(first_value(asset, "value", "asset_value", "hostname", "ip_address"), styles["SmallText"]),
            make_paragraph(asset.get("port"), styles["SmallText"]),
            make_paragraph(asset.get("protocol"), styles["SmallText"]),
            make_paragraph(asset.get("service_name"), styles["SmallText"]),
            make_paragraph(first_value(asset, "product", "product_name"), styles["SmallText"]),
            make_paragraph(asset.get("port_state"), styles["SmallText"]),
        ])
    if len(port_rows) == 1:
        port_rows.append(["No port records", "-", "-", "-", "-", "-"])
    story.append(make_table(port_rows, [40 * mm, 17 * mm, 22 * mm, 28 * mm, 32 * mm, 21 * mm]))

    # 13. Vulnerability results
    add_section("12", "Vulnerability Assessment Results")
    finding_rows = [["CVE ID", "Severity", "CVSS", "Confidence", "Status"]]
    for finding in findings:
        finding_rows.append([
            make_paragraph(finding.get("cve_id"), styles["SmallText"]),
            make_paragraph(normalize_severity(finding.get("cvss_severity")), styles["SmallText"]),
            make_paragraph(finding.get("cvss_score"), styles["SmallText"]),
            make_paragraph(finding.get("match_confidence"), styles["SmallText"]),
            make_paragraph(finding.get("finding_status"), styles["SmallText"]),
        ])
    if len(finding_rows) == 1:
        finding_rows.append(["No findings", "-", "-", "-", "-"])
    story.append(make_table(finding_rows, [38 * mm, 27 * mm, 20 * mm, 30 * mm, 45 * mm]))

    # 14. Detailed findings
    add_section("13", "Detailed Technical Findings")
    if not findings:
        add_body("No vulnerability findings were supplied.")
    else:
        for index, finding in enumerate(findings, start=1):
            cve_id = first_value(finding, "cve_id", default=f"Finding {index}")
            story.append(Paragraph(f"{index}. {safe_text(cve_id)}", styles["FindingTitle"]))
            detail = {
                "Finding ID": first_value(finding, "finding_id", "id", default=f"VULN-{index:03d}"),
                "CVE": cve_id,
                "CWE": finding.get("cwe"),
                "Severity": normalize_severity(finding.get("cvss_severity")),
                "CVSS score": finding.get("cvss_score"),
                "CVSS version": finding.get("cvss_version"),
                "CVSS vector": finding.get("cvss_vector"),
                "Match confidence": finding.get("match_confidence"),
                "Finding status": finding.get("finding_status"),
                "Affected asset ID": first_value(finding, "asset_id", "affected_asset_id"),
                "Affected asset": first_value(finding, "asset_value", "affected_asset"),
                "Affected product": finding.get("product"),
                "Affected version": finding.get("version"),
                "Port": finding.get("port"),
                "First detected": format_date(finding.get("first_detected")),
                "Last seen": format_date(finding.get("last_seen")),
            }
            story.append(key_value_table(detail, styles))
            for heading, field, fallback in [
                ("Description", "description", "No vulnerability description was supplied."),
                ("Technical Impact", "technical_impact", "Technical impact was not independently assessed."),
                ("Business Impact", "business_impact", "Business impact was not supplied."),
                ("Detection and Verification", "verification_details", "No additional verification evidence was supplied."),
            ]:
                story.append(Paragraph(heading, styles["SubHeading"]))
                add_body(finding.get(field), fallback)
            story.append(Paragraph("References", styles["SubHeading"]))
            add_bullets(as_list(finding.get("references")))
            story.append(Spacer(1, 4 * mm))

    # 15. Evidence
    add_section("14", "Technical Evidence and Observations")
    evidence_items = as_list(report_data.get("evidence"))
    valid_evidence = [x for x in evidence_items if isinstance(x, dict)]
    if valid_evidence:
        for index, evidence in enumerate(valid_evidence, start=1):
            story.append(Paragraph(
                f"Evidence {index}: {safe_text(evidence.get('title', 'Observation'))}",
                styles["FindingTitle"],
            ))
            add_key_values({
                "Evidence ID": evidence.get("evidence_id"),
                "Finding ID": evidence.get("finding_id"),
                "Asset": evidence.get("asset"),
                "Collection time": format_date(evidence.get("timestamp")),
                "Evidence type": evidence.get("evidence_type"),
                "Source": evidence.get("source"),
                "Integrity reference": evidence.get("integrity_reference"),
            })
            add_body(evidence.get("description"), "No evidence description supplied.")
            if evidence.get("content"):
                add_body(evidence.get("content"))
    else:
        add_body(
            "No technical evidence records were supplied. "
            "This does not establish that no security observations exist."
        )

    # 16. Verification methodology
    add_section("15", "Verification Methodology")
    add_bullets(as_list(report_data.get("verification_methodology")))

    # 17. Risk prioritization
    add_section("16", "Risk Prioritization and Scoring")
    add_body(
        "CVSS severity and the EASM Platform risk priority are separate measures. "
        "The platform risk score is a project-specific prioritization measure, "
        "not an official CVSS score."
    )
    if prioritized:
        rows = [["CVE", "Asset", "Risk Score", "Priority", "Confidence"]]
        for item in prioritized:
            if not isinstance(item, dict):
                continue
            related = None
            cve = item.get("cve_id")
            for finding in findings:
                if cve and str(finding.get("cve_id", "")).lower() == str(cve).lower():
                    related = finding
                    break
            asset_value = first_value(item, "asset_value")
            if not asset_value and related:
                asset_value = related.get("asset_value")
            rows.append([
                make_paragraph(cve, styles["SmallText"]),
                make_paragraph(asset_value, styles["SmallText"]),
                make_paragraph(item.get("risk_score"), styles["SmallText"]),
                make_paragraph(item.get("priority"), styles["SmallText"]),
                make_paragraph(first_value(item, "match_confidence", default=related.get("match_confidence") if related else None), styles["SmallText"]),
            ])
        if len(rows) > 1:
            story.append(make_table(rows, [35 * mm, 50 * mm, 25 * mm, 25 * mm, 25 * mm]))
        else:
            add_body("No prioritized finding records were supplied.")
    else:
        add_body("No prioritized finding records were supplied.")
    risk_methodology = report_data.get("risk_scoring_methodology")

    if risk_methodology:
        add_key_values(risk_methodology)

    # 18. Remediation
    add_section("17", "Remediation Recommendations and Action Plan")
    if remediations:
        for index, item in enumerate(remediations, start=1):
            story.append(Paragraph(
                f"{index}. {safe_text(first_value(item, 'cve_id', 'finding_id', default='Finding'))}",
                styles["FindingTitle"],
            ))
            add_key_values({
                "Finding ID": first_value(item, "finding_id", "vulnerability_id"),
                "Affected asset": item.get("asset_value"),
                "Priority": item.get("priority"),
                "Risk score": item.get("risk_score"),
                "Suggested owner": first_value(item, "owner", "suggested_owner"),
                "Suggested due date": format_date(item.get("due_date")),
                "Remediation status": item.get("status"),
            })
            story.append(Paragraph("Recommended Actions", styles["SubHeading"]))
            add_bullets(as_list(item.get("recommendations")))
            story.append(Paragraph("Vendor Advisory", styles["SubHeading"]))
            add_bullets(as_list(item.get("advisory_references")))
    else:
        add_body("No finding-specific remediation records were supplied.")

    # 19. Retesting
    add_section("18", "Retesting and Remediation Validation")
    retesting = as_list(report_data.get("retesting"))
    if retesting:
        rows = [["Finding", "Retest Date", "Result", "Status", "Notes"]]
        for item in retesting:
            if isinstance(item, dict):
                rows.append([
                    make_paragraph(first_value(item, "finding_id", "cve_id"), styles["SmallText"]),
                    make_paragraph(format_date(item.get("date")), styles["SmallText"]),
                    make_paragraph(item.get("result"), styles["SmallText"]),
                    make_paragraph(item.get("status"), styles["SmallText"]),
                    make_paragraph(item.get("notes"), styles["SmallText"]),
                ])
        if len(rows) > 1:
            story.append(make_table(rows, [30 * mm, 30 * mm, 30 * mm, 30 * mm, 40 * mm]))
        else:
            add_body("No retesting records were supplied.")
    else:
        add_body(
            "No retesting records were supplied. Remediation must not be "
            "considered verified without an actual retest result."
        )

    # 20. Residual risks
    add_section("19", "Residual Risks and Accepted Findings")
    residual_risks = as_list(report_data.get("residual_risks"))
    if residual_risks:
        for risk in residual_risks:
            if isinstance(risk, dict):
                add_key_values(risk)
            else:
                add_body(risk)
    else:
        add_body("No residual-risk records were supplied.")

    # 21. Methodology and tools
    add_section("20", "Assessment Methodology and Testing Activities")
    add_bullets(as_list(report_data.get("assessment_methodology")))
    story.append(Paragraph("Tools and Versions", styles["SubHeading"]))
    tools = as_list(report_data.get("tools_used"))
    if tools:
        rows = [["TOOL", "VERSION", "PURPOSE"]]
        for tool in tools:
            if isinstance(tool, dict):
                rows.append([
                    make_paragraph(first_value(tool, "name", "tool"), styles["SmallText"]),
                    make_paragraph(tool.get("version"), styles["SmallText"]),
                    make_paragraph(tool.get("purpose"), styles["SmallText"]),
                ])
            else:
                rows.append([
                    make_paragraph(tool, styles["SmallText"]),
                    make_paragraph(None, styles["SmallText"]),
                    make_paragraph(None, styles["SmallText"]),
                ])
        story.append(make_table(rows, [45 * mm, 35 * mm, 80 * mm]))
    else:
        add_body("No tool inventory was supplied.")

    # 22. Limitations
    add_section("21", "Assessment Limitations")
    limitations = as_list(report_data.get("limitations"))
    if limitations:
        add_bullets(limitations)
    else:
        add_bullets([
            "The report is limited to the assets and information supplied.",
            "Version-based CVE matching does not prove exploitability.",
            "Potential findings require suitable validation.",
            "Incomplete product identification may affect matching accuracy.",
            "The absence of a reported finding does not prove that an asset is secure.",
        ])

    # 23. Conclusion
    add_section("22", "Conclusion and Strategic Recommendations")
    add_body(
        report_data.get("conclusion"),
        "This report provides a snapshot of the supplied external attack surface assessment information. Review and validate potential findings and prioritize appropriate remediation.",
    )
    recommendations = as_list(report_data.get("strategic_recommendations"))
    if recommendations:
        add_bullets(recommendations)

    # 24. Appendices
    add_section("23", "Appendices")
    story.append(Paragraph("Additional Technical References", styles["SubHeading"]))
    add_bullets(as_list(report_data.get("references")))
    story.append(Paragraph("Glossary", styles["SubHeading"]))
    glossary = report_data.get("glossary") or {
        "CVE": "Common Vulnerabilities and Exposures.",
        "CVSS": "Common Vulnerability Scoring System.",
        "CPE": "Common Platform Enumeration.",
        "CWE": "Common Weakness Enumeration.",
        "EASM": "External Attack Surface Management.",
        "VAPT": "Vulnerability Assessment and Penetration Testing.",
    }
    add_key_values(glossary if isinstance(glossary, dict) else {})
    story.extend([
        Spacer(1, 8 * mm),
        HRFlowable(width="100%", thickness=1, color=TEAL),
        Spacer(1, 4 * mm),
        Paragraph(
            "END OF REPORT | EASM PLATFORM | CONFIDENTIAL",
            ParagraphStyle("EndReport", parent=styles["SmallText"], alignment=TA_CENTER),
        ),
    ])

    document.multiBuild(story)
    buffer.seek(0)
    return buffer
