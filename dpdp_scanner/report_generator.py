"""Compliance Report Generator producing structured JSON and executive PDF reports."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .models import ScanReport


def generate_json_report(report: ScanReport, output_path: str | Path | None = None) -> str:
    """Serialize ScanReport to formatted JSON and optionally write to disk."""
    payload = json.dumps(report.to_dict(), indent=2)
    if output_path is not None:
        Path(output_path).write_text(payload, encoding="utf-8")
    return payload


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text)), style)


def generate_pdf_report(report: ScanReport, output_path: str | Path | None = None) -> bytes:
    """Render an executive DPDP Act Compliance Audit PDF using ReportLab."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="PRIVESCAN — Intelligent Data Privacy & PII Audit Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DPDPTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "DPDPSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "DPDPH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "Cell",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=10.5,
        textColor=colors.HexColor("#1E293B"),
    )
    cell_bold = ParagraphStyle(
        "CellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )

    summary = report.summary()
    story = []

    # Header
    story.append(_p("PRIVESCAN — Intelligent Data Privacy & PII Audit Report", title_style))
    story.append(
        _p(
            f"Target: {summary['target_path']} | Scanned At: {summary['scanned_at'][:19]} UTC",
            subtitle_style,
        )
    )

    # Executive Summary Table
    risk_color = {
        "CRITICAL": "#DC2626",
        "HIGH": "#EA580C",
        "MEDIUM": "#D97706",
        "LOW": "#16A34A",
    }.get(summary["risk_level"], "#334155")

    kpi_data = [
        [
            _p("Compliance Score", cell_bold),
            _p("Risk Level", cell_bold),
            _p("Assets Scanned", cell_bold),
            _p("PII Findings", cell_bold),
            _p("Leaks / Egress", cell_bold),
        ],
        [
            _p(f"{summary['compliance_score']} / 100", cell_bold),
            Paragraph(f'<font color="{risk_color}"><b>{escape(summary["risk_level"])}</b></font>', cell_style),
            _p(
                f"{summary['files_scanned']} files, {summary['databases_scanned']} DBs, {summary['logs_scanned']} logs",
                cell_style,
            ),
            _p(str(summary["total_pii_findings"]), cell_style),
            _p(str(summary["total_leak_findings"]), cell_style),
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[30 * mm, 26 * mm, 58 * mm, 30 * mm, 32 * mm])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 8))

    # 1. PII Breakdown & Inventory
    story.append(_p("1. Detected Personal Data (PII Inventory)", h2_style))
    if report.pii_findings:
        pii_rows = [[
            _p("PII Type", cell_bold),
            _p("Source", cell_bold),
            _p("Location", cell_bold),
            _p("Preview (Masked)", cell_bold),
            _p("Validation", cell_bold),
            _p("Severity", cell_bold),
        ]]
        for f in report.pii_findings[:25]:
            pii_rows.append([
                _p(f.pii_type.value, cell_bold),
                _p(f.source_kind, cell_style),
                _p(f.location, cell_style),
                _p(f.matched_preview, cell_style),
                _p(f.validation_method, cell_style),
                _p(f.severity.value, cell_style),
            ])
        t = Table(pii_rows, colWidths=[24 * mm, 20 * mm, 52 * mm, 32 * mm, 30 * mm, 18 * mm])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#E2E8F0")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(t)
    else:
        story.append(_p("No PII detected.", cell_style))

    # 2. Sensitive Data Leaks & Risky Code Locations
    story.append(_p("2. Sensitive Data Leaks & Risky Code Locations", h2_style))
    if report.leak_findings:
        leak_rows = [[
            _p("Kind", cell_bold),
            _p("Location", cell_bold),
            _p("Sink", cell_bold),
            _p("PII Types", cell_bold),
            _p("Severity", cell_bold),
            _p("Remediation", cell_bold),
        ]]
        for lk in report.leak_findings[:20]:
            fix_text = lk.remediation + (f"\nFix Tip: {lk.fix_example}" if lk.fix_example else "")
            leak_rows.append([
                _p(lk.leak_kind, cell_style),
                _p(lk.location, cell_style),
                _p(lk.sink, cell_style),
                _p(", ".join(lk.pii_types), cell_style),
                _p(lk.severity.value, cell_bold),
                _p(fix_text, cell_style),
            ])
        lt = Table(leak_rows, colWidths=[26 * mm, 38 * mm, 26 * mm, 26 * mm, 18 * mm, 42 * mm])
        lt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#FEF2F2")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#FECACA")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#FEE2E2")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(lt)
    else:
        story.append(_p("No log or third-party leak sinks detected.", cell_style))

    # 3. Data Flow Mapping
    story.append(_p("3. Discovered Personal Data Flows", h2_style))
    if report.data_flow.paths:
        for idx, chain in enumerate(report.data_flow.paths[:10], start=1):
            story.append(_p(f"Flow {idx}: " + "  ->  ".join(chain), cell_style))
    else:
        story.append(_p("No multi-layer data flows traced.", cell_style))

    # 4. Consent & Retention Compliance Gaps
    story.append(_p("4. Consent & Data Retention Gaps (DPDP Act 2023)", h2_style))
    all_gaps = report.consent_gaps + report.retention_gaps
    if all_gaps:
        gap_rows = [[
            _p("Check", cell_bold),
            _p("Status", cell_bold),
            _p("DPDP Section", cell_bold),
            _p("Evidence", cell_bold),
            _p("Recommendation", cell_bold),
        ]]
        for g in all_gaps:
            gap_rows.append([
                _p(g.check_name, cell_bold),
                _p(g.status, cell_bold),
                _p(g.dpdp_section, cell_style),
                _p(g.evidence, cell_style),
                _p(g.recommendation, cell_style),
            ])
        gt = Table(gap_rows, colWidths=[34 * mm, 15 * mm, 34 * mm, 48 * mm, 45 * mm])
        gt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F8FAFC")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#E2E8F0")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(gt)

    # 5. Prioritized Action Plan
    story.append(_p("5. Recommended Remediation Roadmap", h2_style))
    if report.recommended_actions:
        for act in report.recommended_actions:
            story.append(
                _p(
                    f"[{act['priority']}] {act['title']} ({act['dpdp_section']}): {act['detail']}",
                    cell_style,
                )
            )
    else:
        story.append(_p("No critical remediation actions required.", cell_style))

    doc.build(story)
    pdf_bytes = buf.getvalue()
    if output_path is not None:
        Path(output_path).write_bytes(pdf_bytes)
    return pdf_bytes
