"""
PDF report generator — produces a professional, signed PDF using ReportLab.
Covers: cover page, executive summary, policy table, zone violations, exposure,
recommendations, and appendices.
"""

from datetime import datetime
from pathlib import Path
from typing import Any

from models.policy import FirewallPolicy
from models.risk import RiskFinding, RiskLevel
from analyzer.zone_analyzer import ZoneAnalysisResult, build_matrix_table
from analyzer.internet_exposure_analyzer import InternetExposureResult
from analyzer.target_analyzer import TargetAnalysis
from analyzer.traffic_flow_analyzer import TrafficFlowResult
from analyzer.duplicate_analyzer import DuplicateAnalysisResult
from config.settings import APP_NAME, APP_VERSION, DEVELOPER, REPORT_CLASSIFICATION, PDF_COLORS
from utils.logger import get_logger

logger = get_logger(__name__)

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm, cm
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, LongTable, TableStyle,
        PageBreak, HRFlowable, KeepTogether,
    )
    from reportlab.platypus.tableofcontents import TableOfContents
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


def generate_pdf_report(
    config_file: str,
    policies: list[FirewallPolicy],
    risk_findings: list[RiskFinding],
    zone_analysis: ZoneAnalysisResult,
    exposure_result: InternetExposureResult,
    output_path: Path,
    vdom: str = "root",
    target_analyses: list[TargetAnalysis] | None = None,
    traffic_result: TrafficFlowResult | None = None,
    duplicate_result: DuplicateAnalysisResult | None = None,
) -> Path:
    """Generate PDF report and write it to output_path."""
    if not HAS_REPORTLAB:
        logger.warning("pdf_reporter.reportlab_missing", extra={
            "message": "ReportLab not installed — skipping PDF generation"
        })
        return output_path

    generator = PDFReportGenerator(
        config_file=config_file,
        policies=policies,
        risk_findings=risk_findings,
        zone_analysis=zone_analysis,
        exposure_result=exposure_result,
        vdom=vdom,
        target_analyses=target_analyses or [],
        traffic_result=traffic_result,
        duplicate_result=duplicate_result,
    )
    generator.build(output_path)
    try:
        output_path.chmod(0o600)
    except OSError:
        pass

    logger.info("pdf_reporter.report_written", extra={
        "path": str(output_path),
        "size_kb": round(output_path.stat().st_size / 1024, 1),
    })
    return output_path


# A4 usable width (21cm - 2*2cm margins)
_PAGE_WIDTH_CM = 17.0


class PDFReportGenerator:
    """Encapsulates all PDF generation logic."""

    # ReportLab color objects — bright, readable text (no faint/silky)
    C_CRITICAL = colors.HexColor("#ef4444")
    C_HIGH = colors.HexColor("#f97316")
    C_MEDIUM = colors.HexColor("#eab308")
    C_LOW = colors.HexColor("#22c55e")
    C_INFO = colors.HexColor("#cbd5e1")  # Readable info text (same as C_MUTED)
    C_DARK = colors.HexColor("#0f1929")
    C_HEADER = colors.HexColor("#0ea5e9")
    C_WHITE = colors.white
    C_LIGHT_GRAY = colors.HexColor("#f1f5f9")  # Near white — readable
    C_BODY = colors.HexColor("#e2e8f0")       # Bright body text
    C_MUTED = colors.HexColor("#cbd5e1")      # Readable secondary text
    C_ALT_ROW = colors.HexColor("#162032")

    RISK_COLORS = {
        RiskLevel.CRITICAL: C_CRITICAL,
        RiskLevel.HIGH: C_HIGH,
        RiskLevel.MEDIUM: C_MEDIUM,
        RiskLevel.LOW: C_LOW,
        RiskLevel.INFO: C_INFO,
    }

    def __init__(
        self,
        config_file: str,
        policies: list[FirewallPolicy],
        risk_findings: list[RiskFinding],
        zone_analysis: ZoneAnalysisResult,
        exposure_result: InternetExposureResult,
        vdom: str = "root",
        target_analyses: list[TargetAnalysis] = (),
        traffic_result: TrafficFlowResult | None = None,
        duplicate_result: DuplicateAnalysisResult | None = None,
    ) -> None:
        self.config_file = Path(config_file).name
        self.policies = policies
        self.risk_findings = risk_findings
        self.zone_analysis = zone_analysis
        self.exposure_result = exposure_result
        self.vdom = vdom
        self.target_analyses = target_analyses
        self.traffic_result = traffic_result or TrafficFlowResult()
        self.duplicate_result = duplicate_result
        self.now = datetime.now()
        self._styles = self._build_styles()

    def build(self, output_path: Path) -> None:
        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2.5 * cm,
            bottomMargin=2.5 * cm,
            title=f"{APP_NAME} — Security Analysis Report",
            author=DEVELOPER["name"],
            subject="FortiGate Firewall Configuration Security Assessment",
        )

        story = []
        story.extend(self._build_cover_page())
        story.append(PageBreak())
        story.extend(self._build_executive_summary())
        story.append(PageBreak())
        story.extend(self._build_risk_findings_section())
        story.append(PageBreak())
        story.extend(self._build_policy_table_section())
        story.append(PageBreak())
        story.extend(self._build_zone_section())
        story.append(PageBreak())
        story.extend(self._build_zone_matrix_section())
        story.append(PageBreak())
        story.extend(self._build_exposure_section())
        story.append(PageBreak())
        story.extend(self._build_target_analysis_section())
        story.append(PageBreak())
        story.extend(self._build_duplicate_rules_section())
        story.append(PageBreak())
        story.extend(self._build_traffic_flow_section())
        story.append(PageBreak())
        story.extend(self._build_recommendations_section())  # Section 9

        doc.build(
            story,
            onFirstPage=self._first_page_template,
            onLaterPages=self._later_pages_template,
        )

    # -------------------------------------------------------------------------
    # Page templates
    # -------------------------------------------------------------------------

    def _first_page_template(self, canvas, doc):
        canvas.saveState()
        canvas.setFillColor(self.C_DARK)
        canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canvas.restoreState()

    def _later_pages_template(self, canvas, doc):
        canvas.saveState()
        # Header line
        canvas.setStrokeColor(self.C_HEADER)
        canvas.setLineWidth(1)
        canvas.line(2 * cm, A4[1] - 1.5 * cm, A4[0] - 2 * cm, A4[1] - 1.5 * cm)

        # Header text
        canvas.setFillColor(self.C_MUTED)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(2 * cm, A4[1] - 1.2 * cm, f"{APP_NAME.upper()} — Security Report")
        canvas.drawRightString(A4[0] - 2 * cm, A4[1] - 1.2 * cm, self.config_file)

        # Footer
        canvas.line(2 * cm, 1.5 * cm, A4[0] - 2 * cm, 1.5 * cm)
        canvas.drawString(2 * cm, 1.0 * cm, REPORT_CLASSIFICATION)
        canvas.drawCentredString(A4[0] / 2, 1.0 * cm, self.now.strftime("%Y-%m-%d"))
        canvas.drawRightString(A4[0] - 2 * cm, 1.0 * cm, f"Page {doc.page}")

        canvas.restoreState()

    # -------------------------------------------------------------------------
    # Cover page
    # -------------------------------------------------------------------------

    def _build_cover_page(self) -> list:
        s = self._styles
        elements = []

        elements.append(Spacer(1, 6 * cm))
        elements.append(Paragraph(
            f'<font color="#0ea5e9">■</font> <font color="#f1f5f9">{APP_NAME.upper()}</font>',
            ParagraphStyle("cover_brand", fontSize=11, fontName="Helvetica-Bold",
                           textColor=self.C_LIGHT_GRAY, leading=16)
        ))
        elements.append(Spacer(1, 0.5 * cm))
        elements.append(Paragraph(
            "FortiGate Firewall Configuration",
            ParagraphStyle("cover_h1a", fontSize=26, fontName="Helvetica-Bold",
                           textColor=self.C_LIGHT_GRAY, leading=32)
        ))
        elements.append(Paragraph(
            "Security Analysis Report",
            ParagraphStyle("cover_h1b", fontSize=26, fontName="Helvetica-Bold",
                           textColor=colors.HexColor("#0ea5e9"), leading=32)
        ))
        elements.append(Spacer(1, 1 * cm))

        # Meta box
        meta_data = [
            ["Configuration File:", self.config_file],
            ["VDOM:", self.vdom],
            ["Analysis Date:", self.now.strftime("%B %d, %Y %H:%M")],
            ["Total Policies:", str(len(self.policies))],
            ["Total Findings:", str(len(self.risk_findings))],
        ]
        meta_table = Table(meta_data, colWidths=[5 * cm, 9 * cm])
        meta_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("TEXTCOLOR", (0, 0), (0, -1), self.C_MUTED),
            ("TEXTCOLOR", (1, 0), (1, -1), self.C_BODY),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ]))
        elements.append(meta_table)

        elements.append(Spacer(1, 4 * cm))

        # Classification
        cls_table = Table([[REPORT_CLASSIFICATION]], colWidths=[14 * cm])
        cls_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#7f1d1d")),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#fca5a5")),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 11),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(cls_table)

        elements.append(Spacer(1, 1 * cm))

        # Developer
        elements.append(Paragraph(
            f'{DEVELOPER["name"]} &nbsp;|&nbsp; {DEVELOPER["email"]}',
            ParagraphStyle("dev_info", fontSize=9, fontName="Helvetica",
                           textColor=self.C_MUTED, alignment=TA_LEFT)
        ))

        return elements

    # -------------------------------------------------------------------------
    # Executive summary
    # -------------------------------------------------------------------------

    def _build_executive_summary(self) -> list:
        s = self._styles
        elements = [
            Paragraph("1. Executive Summary", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        active_policies = [p for p in self.policies if p.is_enabled]
        accept_policies = [p for p in active_policies if p.is_accept]

        findings_by_level = {level: [] for level in RiskLevel}
        for f in self.risk_findings:
            findings_by_level[f.level].append(f)

        dup = self.duplicate_result
        summary_data = [
            ["Metric", "Value", "Details"],
            ["Total Policies", str(len(self.policies)),
             f"{len(active_policies)} active, {len(self.policies) - len(active_policies)} disabled"],
            ["Accept Policies", str(len(accept_policies)), "Rules that allow traffic"],
            ["Total Findings", str(len(self.risk_findings)), "Security issues identified"],
            ["CRITICAL Findings", str(len(findings_by_level[RiskLevel.CRITICAL])),
             "Require immediate action"],
            ["HIGH Findings", str(len(findings_by_level[RiskLevel.HIGH])),
             "Address within 48 hours"],
            ["MEDIUM Findings", str(len(findings_by_level[RiskLevel.MEDIUM])),
             "Address within 1 week"],
            ["LOW Findings", str(len(findings_by_level[RiskLevel.LOW])),
             "Address in next maintenance window"],
            ["Zone Violations", str(len(self.zone_analysis.violations)),
             "Segmentation boundary breaches"],
            ["Exposed Services", str(len(self.exposure_result.exposed_services)),
             "Internet-accessible services"],
            ["Duplicate Groups", str(dup.total_groups) if dup else "0",
             f"Exact: {dup.exact_count}, Shadow: {dup.shadow_count}, Mergeable: {dup.mergeable_count}" if dup and dup.total_groups > 0 else "No duplicates"],
            ["Target IPs Analyzed", str(len(self.target_analyses)),
             "Bidirectional access analysis" if self.target_analyses else "None"],
        ]

        table = self._build_styled_table(summary_data, col_widths=[6 * cm, 3 * cm, 8 * cm])
        elements.append(table)
        elements.append(Spacer(1, 0.5 * cm))

        # Risk breakdown by level
        elements.append(Paragraph("Risk Level Breakdown", s["h2"]))
        elements.append(Spacer(1, 0.2 * cm))

        risk_data = [["Level", "Count", "Description"]]
        level_descriptions = {
            RiskLevel.CRITICAL: "Immediate exploitation risk — business-critical threat",
            RiskLevel.HIGH: "High probability of exploitation — urgent remediation required",
            RiskLevel.MEDIUM: "Significant risk — plan remediation within 1 week",
            RiskLevel.LOW: "Minor risk — address in next maintenance window",
            RiskLevel.INFO: "Informational — best practice improvement recommended",
        }
        for level in [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO]:
            count = len(findings_by_level[level])
            risk_data.append([level.value, str(count), level_descriptions[level]])

        risk_table = self._build_styled_table(risk_data, col_widths=[4 * cm, 2 * cm, 11 * cm],
                                               risk_col=0)
        elements.append(risk_table)

        return elements

    # -------------------------------------------------------------------------
    # Risk findings
    # -------------------------------------------------------------------------

    def _build_risk_findings_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("2. Risk Findings", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        critical_high_medium = [
            f for f in self.risk_findings
            if f.level in (RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM)
        ]

        if not critical_high_medium:
            elements.append(Paragraph(
                "No CRITICAL or HIGH risk findings detected.", s["body"]
            ))
            return elements

        for finding in critical_high_medium[:50]:
            c = self.RISK_COLORS.get(finding.level, self.C_INFO)
            block = [
                Table(
                    [[
                        Paragraph(f'<b>[{finding.level.value}]</b> {finding.category}',
                                  ParagraphStyle("fh", fontSize=10, fontName="Helvetica-Bold",
                                                 textColor=c, leading=14)),
                        Paragraph(f'Policy #{finding.policy_id} | Score: {finding.score:.1f}',
                                  ParagraphStyle("fmeta", fontSize=8, fontName="Helvetica",
                                                 textColor=self.C_MUTED,
                                                 alignment=TA_RIGHT, leading=12)),
                    ]],
                    colWidths=[11 * cm, 6 * cm],
                ),
                Spacer(1, 0.15 * cm),
                Paragraph(
                    f"<b>Rule:</b> {finding.rule_name or 'N/A'} &nbsp;|&nbsp; "
                    f"<b>Src:</b> {finding.source} &nbsp;→&nbsp; <b>Dst:</b> {finding.destination} "
                    f"&nbsp;|&nbsp; <b>Service:</b> {finding.service}",
                    ParagraphStyle("fmeta2", fontSize=8, fontName="Helvetica",
                                   textColor=self.C_BODY, leading=12)
                ),
                Spacer(1, 0.15 * cm),
                Paragraph(finding.description, s["body"]),
            ]

            if finding.recommendations:
                block.append(Spacer(1, 0.1 * cm))
                for rec in finding.recommendations[:3]:
                    block.append(Paragraph(
                        f"→ {rec}",
                        ParagraphStyle("rec", fontSize=8, fontName="Helvetica",
                                       textColor=self.C_HEADER, leading=12,
                                       leftIndent=0.5 * cm)
                    ))

            if finding.mitre_techniques:
                block.append(Paragraph(
                    f"MITRE ATT&CK: {', '.join(finding.mitre_techniques)}",
                    ParagraphStyle("mitre", fontSize=8, fontName="Helvetica",
                                   textColor=colors.HexColor("#818cf8"), leading=12)
                ))

            block.append(Spacer(1, 0.3 * cm))
            block.append(HRFlowable(color=colors.HexColor("#1e3a5f"), thickness=0.5, width="100%"))
            block.append(Spacer(1, 0.2 * cm))

            elements.extend(block)

        low_findings = [f for f in self.risk_findings if f.level == RiskLevel.LOW]
        if low_findings:
            elements.append(Spacer(1, 0.3 * cm))
            elements.append(Paragraph("LOW Severity Findings", self._styles["h2"]))
            elements.append(Spacer(1, 0.2 * cm))
            for finding in low_findings[:15]:
                elements.append(Paragraph(
                    f"• [{finding.level.value}] {finding.category} — Policy #{finding.policy_id}: {finding.rule_name}",
                    ParagraphStyle("low_f", fontSize=8, fontName="Helvetica",
                                   textColor=self.C_BODY, leading=12)
                ))

        if len(critical_high_medium) > 50 or len(low_findings) > 15:
            elements.append(Paragraph(
                f"... and {max(0, len(critical_high_medium) - 50) + max(0, len(low_findings) - 15)} more findings. See HTML report for full details.",
                s["muted"]
            ))

        return elements

    # -------------------------------------------------------------------------
    # Policy table
    # -------------------------------------------------------------------------

    def _build_policy_table_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("3. Firewall Policy Analysis", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
            Paragraph(
                f"Total: {len(self.policies)} policies. "
                f"Showing high/critical risk policies first.",
                s["body"]
            ),
            Spacer(1, 0.3 * cm),
        ]

        # Sort by risk score descending
        sorted_policies = sorted(self.policies, key=lambda p: p.risk_score, reverse=True)

        table_data = [["ID", "Name", "Src Zone", "Dst Zone", "Service", "Action", "Log", "Risk"]]
        for p in sorted_policies[:100]:
            table_data.append([
                str(p.policy_id),
                (p.name or "—")[:25],
                ", ".join(p.srcintf)[:15],
                ", ".join(p.dstintf)[:15],
                ", ".join(p.service)[:20],
                p.action.upper(),
                p.logtraffic.upper()[:3],
                p.risk_level,
            ])

        col_widths = [1.0*cm, 3.0*cm, 2.2*cm, 2.2*cm, 2.2*cm, 1.2*cm, 0.9*cm, 2.0*cm]
        t = LongTable(table_data, colWidths=col_widths, repeatRows=1)

        style = [
            ("BACKGROUND", (0, 0), (-1, 0), self.C_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), self.C_HEADER),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 1), (-1, -1), 7),
            ("TEXTCOLOR", (0, 1), (-1, -1), self.C_LIGHT_GRAY),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#0f1929")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#0f1929"), colors.HexColor("#162032")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#1e3a5f")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]

        # Color-code risk column
        for i, p in enumerate(sorted_policies[:100], start=1):
            c = self.RISK_COLORS.get(RiskLevel(p.risk_level), self.C_INFO)
            style.append(("TEXTCOLOR", (7, i), (7, i), c))
            style.append(("FONTNAME", (7, i), (7, i), "Helvetica-Bold"))

        t.setStyle(TableStyle(style))
        elements.append(t)

        if len(sorted_policies) > 100:
            elements.append(Spacer(1, 0.2 * cm))
            elements.append(Paragraph(
                f"... {len(sorted_policies) - 100} more policies. See HTML report for complete table.",
                s["muted"]
            ))

        return elements

    # -------------------------------------------------------------------------
    # Zone section
    # -------------------------------------------------------------------------

    def _build_zone_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("4. Zone Isolation Analysis", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        if not self.zone_analysis.violations:
            elements.append(Paragraph(
                "No zone isolation violations detected.", s["body"]
            ))
            return elements

        elements.append(Paragraph(
            f"{len(self.zone_analysis.violations)} zone isolation violation(s) detected:",
            s["body"]
        ))
        elements.append(Spacer(1, 0.3 * cm))

        v_data = [["Risk", "Source Zone", "Destination Zone", "Rules", "Description"]]
        for v in self.zone_analysis.violations:
            v_data.append([
                v.risk_level,
                v.src_zone,
                v.dst_zone,
                str(len(v.policies)),
                v.violation_description[:60],
            ])

        vt = self._build_styled_table(
            v_data,
            col_widths=[1.8*cm, 3.0*cm, 3.0*cm, 1.2*cm, 6.5*cm],
            risk_col=0
        )
        elements.append(vt)

        return elements

    # -------------------------------------------------------------------------
    # Exposure section
    # -------------------------------------------------------------------------

    def _build_exposure_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("5. Internet Exposure Analysis", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        if not self.exposure_result.exposed_services:
            elements.append(Paragraph(
                "No Internet-accessible services detected.", s["body"]
            ))
            return elements

        e_data = [["Risk", "Policy ID", "Service", "Ports", "Internal IP", "VIP"]]
        for e in self.exposure_result.exposed_services[:50]:
            e_data.append([
                e.risk_level,
                str(e.policy_id),
                e.service,
                ", ".join(e.ports[:3]),
                (e.internal_ip or "—")[:20],
                "Yes" if e.is_vip_forwarded else "No",
            ])

        et = self._build_styled_table(
            e_data,
            col_widths=[1.8*cm, 2.0*cm, 2.5*cm, 2.5*cm, 3.5*cm, 1.5*cm],
            risk_col=0
        )
        elements.append(et)

        return elements

    # -------------------------------------------------------------------------
    # Zone matrix
    # -------------------------------------------------------------------------

    def _build_zone_matrix_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("4b. Zone Traffic Matrix", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        matrix = build_matrix_table(self.zone_analysis)
        zones = matrix.get("zones", [])
        rows = matrix.get("rows", [])

        if not zones or not rows:
            elements.append(Paragraph("No zone matrix data available.", s["body"]))
            return elements

        risk_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "-": 0, "": 0}
        header = ["Src → Dst"] + zones[:8]
        m_data = [header]
        for row in rows[:8]:
            cells = [row.get("zone", "")]
            for cell in row.get("cells", [])[:8]:
                r = cell.get("risk", "") if isinstance(cell, dict) else ""
                cells.append(str(r) if r and r != "-" else "-")
            m_data.append(cells)

        n_cols = min(len(zones), 8)
        first_w = 2.2 * cm
        rest_w = ((_PAGE_WIDTH_CM - 2.2) * cm) / n_cols if n_cols else 1.5 * cm
        col_w = [first_w] + [rest_w] * n_cols
        mt = Table(m_data, colWidths=col_w, repeatRows=1)
        mt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), self.C_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), self.C_HEADER),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#0f1929"), colors.HexColor("#162032")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#1e3a5f")),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(mt)
        elements.append(Paragraph(
            "Matrix shows risk level for each source→destination zone pair. CRITICAL/HIGH = violation.",
            s["muted"]
        ))
        return elements

    # -------------------------------------------------------------------------
    # Target IP analysis
    # -------------------------------------------------------------------------

    def _build_target_analysis_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("6. Target IP Analysis", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        if not self.target_analyses:
            elements.append(Paragraph(
                "No target IPs were specified for analysis. Use --targets target.txt to enable.",
                s["body"]
            ))
            return elements

        for t in self.target_analyses:
            elements.append(Paragraph(
                f"<b>Target:</b> {t.target_ip} &nbsp;|&nbsp; "
                f"<b>Risk:</b> {t.highest_risk} &nbsp;|&nbsp; "
                f"<b>Internet Accessible:</b> {'Yes' if t.internet_accessible else 'No'} &nbsp;|&nbsp; "
                f"<b>Lateral Movement Risk:</b> {'Yes' if t.lateral_movement_risk else 'No'}",
                ParagraphStyle("target_h", fontSize=9, fontName="Helvetica-Bold",
                               textColor=self.C_HEADER, leading=14)
            ))
            elements.append(Spacer(1, 0.1 * cm))
            for line in t.risk_summary:
                elements.append(Paragraph(
                    f"• {line}",
                    ParagraphStyle("target_r", fontSize=8, fontName="Helvetica",
                                   textColor=self.C_BODY, leading=12,
                                   leftIndent=0.3 * cm)
                ))
            t_data = [["Direction", "Policy ID", "Policy Name", "Src Zone", "Dst Zone", "Service", "Log", "IPS"]]
            for e in (t.inbound + t.outbound)[:15]:
                t_data.append([
                    e.direction,
                    str(e.policy_id),
                    (e.policy_name or "—")[:20],
                    (e.src_zone or "—")[:12],
                    (e.dst_zone or "—")[:12],
                    ", ".join(e.service)[:15],
                    "Yes" if e.has_logging else "No",
                    "Yes" if e.has_ips else "No",
                ])
            if len(t_data) > 1:
                tt = self._build_styled_table(t_data, col_widths=[1.3*cm, 1.2*cm, 2.2*cm, 1.8*cm, 1.8*cm, 2.2*cm, 0.9*cm, 0.9*cm])
                elements.append(tt)
            elements.append(Spacer(1, 0.4 * cm))

        return elements

    # -------------------------------------------------------------------------
    # Duplicate / shadow / mergeable rules
    # -------------------------------------------------------------------------

    def _build_duplicate_rules_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("7. Duplicate & Shadow Rule Analysis", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        if not self.duplicate_result or self.duplicate_result.total_groups == 0:
            elements.append(Paragraph(
                "No duplicate, shadow, or mergeable rules detected.", s["body"]
            ))
            return elements

        dup = self.duplicate_result
        elements.append(Paragraph(
            f"Total: {dup.total_groups} groups | {dup.total_affected_policies} affected policies | "
            f"Exact: {dup.exact_count} | Shadow: {dup.shadow_count} | Mergeable: {dup.mergeable_count}",
            s["body"]
        ))
        elements.append(Spacer(1, 0.3 * cm))

        for g in dup.groups[:25]:
            elements.append(Paragraph(
                f"[{g.severity}] {g.duplicate_type.upper()} — {g.group_id}",
                ParagraphStyle("dup_h", fontSize=10, fontName="Helvetica-Bold",
                               textColor=self.RISK_COLORS.get(RiskLevel(g.severity), self.C_INFO),
                               leading=14)
            ))
            policy_ids = ", ".join(f"#{p.policy_id}" for p in g.policies)
            elements.append(Paragraph(
                f"Policies: {policy_ids}",
                ParagraphStyle("dup_p", fontSize=8, fontName="Helvetica",
                               textColor=self.C_BODY, leading=12)
            ))
            elements.append(Paragraph(
                g.description[:200] + ("..." if len(g.description) > 200 else ""),
                s["body"]
            ))
            elements.append(Paragraph(
                f"Recommendation: {g.recommendation[:150]}{'...' if len(g.recommendation) > 150 else ''}",
                ParagraphStyle("dup_rec", fontSize=8, fontName="Helvetica",
                               textColor=colors.HexColor("#0ea5e9"), leading=12)
            ))
            elements.append(Spacer(1, 0.2 * cm))

        if len(dup.groups) > 25:
            elements.append(Paragraph(
                f"... and {len(dup.groups) - 25} more groups. See HTML report for full details.",
                s["muted"]
            ))
        return elements

    # -------------------------------------------------------------------------
    # Traffic flow
    # -------------------------------------------------------------------------

    def _build_traffic_flow_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("8. Traffic Flow Summary", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        top_talkers = getattr(self.traffic_result, "top_talkers", [])
        zone_conn = getattr(self.traffic_result, "zone_connectivity", [])

        if not top_talkers and not zone_conn:
            elements.append(Paragraph(
                "No traffic flow data available (NetworkX may not be installed).",
                s["body"]
            ))
            return elements

        if zone_conn:
            elements.append(Paragraph("Zone Connectivity (Top Paths)", s["h2"]))
            z_data = [["Source Zone", "Destination Zone", "Policy Count"]]
            for z in zone_conn[:20]:
                z_data.append([
                    z.get("src", "—"),
                    z.get("dst", "—"),
                    str(z.get("policy_count", 0)),
                ])
            zt = self._build_styled_table(z_data, col_widths=[4*cm, 4*cm, 3*cm])
            elements.append(zt)
            elements.append(Spacer(1, 0.3 * cm))

        if top_talkers:
            elements.append(Paragraph("Top Talkers (Zone Pairs)", s["h2"]))
            t_data = [["Source", "Destination", "Weight"]]
            for tt in top_talkers[:15]:
                t_data.append([
                    tt.get("src", "—"),
                    tt.get("dst", "—"),
                    str(tt.get("weight", 0)),
                ])
            tt = self._build_styled_table(t_data, col_widths=[4*cm, 4*cm, 3*cm])
            elements.append(tt)

        return elements

    # -------------------------------------------------------------------------
    # Recommendations
    # -------------------------------------------------------------------------

    def _build_recommendations_section(self) -> list:
        s = self._styles
        elements = [
            Paragraph("9. Recommendations", s["h1"]),
            HRFlowable(color=self.C_HEADER, thickness=1, width="100%"),
            Spacer(1, 0.4 * cm),
        ]

        priority_recs = [
            {
                "title": "Immediate: Remediate CRITICAL findings",
                "steps": [
                    "Disable or restrict ANY-ANY accept policies",
                    "Block Internet access to management interfaces",
                    "Close direct Internet-to-LAN paths without VPN/MFA",
                ],
            },
            {
                "title": "Short-term: Implement UTM on Internet policies",
                "steps": [
                    "Enable IPS sensor on all Internet-facing accept policies",
                    "Enable SSL deep inspection for HTTPS traffic",
                    "Deploy Application Control for user traffic",
                ],
            },
            {
                "title": "Short-term: Fix zone isolation violations",
                "steps": [
                    "Deny all DMZ → LAN traffic by default",
                    "Create explicit minimal-scope rules for required services",
                    "Audit DMZ hosts for compromise indicators",
                ],
            },
            {
                "title": "Ongoing: Enable comprehensive logging",
                "steps": [
                    "Set logtraffic = all on all accept policies",
                    "Stream logs to SIEM in real-time",
                    "Configure alerting for critical traffic patterns",
                ],
            },
            {
                "title": "Ongoing: Quarterly firewall policy review",
                "steps": [
                    "Remove disabled and unused policies",
                    "Validate business justification for each rule",
                    "Align policies with CIS FortiGate Benchmark",
                ],
            },
        ]

        for i, rec in enumerate(priority_recs, start=1):
            elements.append(Paragraph(f"{i}. {rec['title']}", s["h2"]))
            elements.append(Spacer(1, 0.15 * cm))
            for step in rec["steps"]:
                elements.append(Paragraph(
                    f"→ {step}",
                    ParagraphStyle("rec_step", fontSize=9, fontName="Helvetica",
                                   textColor=self.C_BODY, leading=14,
                                   leftIndent=0.5 * cm, spaceBefore=2)
                ))
            elements.append(Spacer(1, 0.3 * cm))

        # References
        elements.append(Paragraph("References", s["h2"]))
        refs = [
            "FortiGate CLI Reference — FortiOS 7.4: https://docs.fortinet.com/product/fortigate/7.4",
            "NIST SP 800-41: Firewall Guidelines",
            "CIS Benchmark for FortiGate: https://www.cisecurity.org/benchmark/fortigate",
            "MITRE ATT&CK Framework: https://attack.mitre.org",
            "SANS Firewall Checklist: https://www.sans.org/score/firewallchecklist",
        ]
        for ref in refs:
            elements.append(Paragraph(
                f"• {ref}",
                ParagraphStyle("ref", fontSize=8, fontName="Helvetica",
                               textColor=self.C_MUTED, leading=13,
                               leftIndent=0.3 * cm)
            ))

        return elements

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------

    def _build_styled_table(
        self,
        data: list[list],
        col_widths: list | None = None,
        risk_col: int | None = None,
    ) -> Table:
        t = Table(data, colWidths=col_widths, repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), self.C_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), self.C_HEADER),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 9),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 1), (-1, -1), 8),
            ("TEXTCOLOR", (0, 1), (-1, -1), self.C_LIGHT_GRAY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#0f1929"), colors.HexColor("#162032")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#1e3a5f")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]

        if risk_col is not None:
            for i, row in enumerate(data[1:], start=1):
                level_str = row[risk_col]
                try:
                    level = RiskLevel(level_str)
                    c = self.RISK_COLORS.get(level, self.C_INFO)
                    style.append(("TEXTCOLOR", (risk_col, i), (risk_col, i), c))
                    style.append(("FONTNAME", (risk_col, i), (risk_col, i), "Helvetica-Bold"))
                except ValueError:
                    pass

        t.setStyle(TableStyle(style))
        return t

    def _build_styles(self) -> dict:
        base = getSampleStyleSheet()
        return {
            "h1": ParagraphStyle(
                "h1", fontSize=16, fontName="Helvetica-Bold",
                textColor=colors.HexColor("#f8fafc"), spaceBefore=12, spaceAfter=6, leading=20
            ),
            "h2": ParagraphStyle(
                "h2", fontSize=12, fontName="Helvetica-Bold",
                textColor=colors.HexColor("#0ea5e9"), spaceBefore=8, spaceAfter=4, leading=16
            ),
            "body": ParagraphStyle(
                "body", fontSize=9, fontName="Helvetica",
                textColor=self.C_BODY, leading=14, spaceAfter=4
            ),
            "muted": ParagraphStyle(
                "muted", fontSize=8, fontName="Helvetica",
                textColor=self.C_MUTED, leading=12
            ),
        }
