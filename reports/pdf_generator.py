from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                 Table, TableStyle, PageBreak, HRFlowable)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime
import os

# Color palette — professional consulting report colors
COL_CRITICAL = colors.HexColor("#C0392B")
COL_HIGH     = colors.HexColor("#E67E22")
COL_MEDIUM   = colors.HexColor("#F39C12")
COL_LOW      = colors.HexColor("#27AE60")
COL_HEADER   = colors.HexColor("#1A252F")
COL_SUBHEAD  = colors.HexColor("#2C3E50")
COL_ROW_ALT  = colors.HexColor("#F8F9FA")
COL_WHITE    = colors.white

SEVERITY_COLORS = {
    "Critical": COL_CRITICAL,
    "High":     COL_HIGH,
    "Medium":   COL_MEDIUM,
    "Low":      COL_LOW,
}


def severity_color(level):
    return SEVERITY_COLORS.get(level, colors.grey)


def generate_report(risk_register, summary=None, certIn_findings=None, target_name="Target Organization", output_path=None):
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=1.5*cm, leftMargin=1.5*cm,
        topMargin=2*cm, bottomMargin=2*cm
    )

    styles = getSampleStyleSheet()
    story = []

    # ── COVER PAGE ─────────────────────────────────────────────────────────────
    story.append(Spacer(1, 3*cm))

    title_style = ParagraphStyle("Title",
        fontSize=28, textColor=COL_HEADER,
        alignment=TA_CENTER, fontName="Helvetica-Bold", spaceAfter=10)
    sub_style = ParagraphStyle("Sub",
        fontSize=14, textColor=COL_SUBHEAD,
        alignment=TA_CENTER, fontName="Helvetica", spaceAfter=6)
    small_style = ParagraphStyle("Small",
        fontSize=11, textColor=colors.grey,
        alignment=TA_CENTER, fontName="Helvetica")

    story.append(Paragraph("AutoGRC", title_style))
    story.append(Paragraph("Automated Vulnerability &amp; Compliance Report", sub_style))
    story.append(HRFlowable(width="80%", thickness=2, color=COL_HEADER, spaceAfter=20, spaceBefore=20))

    story.append(Paragraph(f"Target: {target_name}", sub_style))
    story.append(Paragraph(f"Report Date: {datetime.now().strftime('%d %B %Y, %H:%M')}", small_style))
    story.append(Paragraph("Frameworks: OWASP Top 10 | MITRE ATT&CK | ISO 27001 | NIST CSF | IT Act 2000 | CERT-In 2022", small_style))
    story.append(Spacer(1, 2*cm))

    # Summary counts on cover
    counts = {"Critical":0, "High":0, "Medium":0, "Low":0}
    certIn_count = 0
    for r in risk_register:
        level = r.get("risk_level","Low")
        if level in counts:
            counts[level] += 1
        if r.get("certIn_required"):
            certIn_count += 1

    summary_data = [
        ["Critical", "High", "Medium", "Low", "CERT-In Required"],
        [str(counts["Critical"]), str(counts["High"]),
         str(counts["Medium"]), str(counts["Low"]), str(certIn_count)],
    ]
    summary_table = Table(summary_data, colWidths=[3*cm]*5)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0),(0,0), COL_CRITICAL),
        ("BACKGROUND", (1,0),(1,0), COL_HIGH),
        ("BACKGROUND", (2,0),(2,0), COL_MEDIUM),
        ("BACKGROUND", (3,0),(3,0), COL_LOW),
        ("BACKGROUND", (4,0),(4,0), COL_SUBHEAD),
        ("TEXTCOLOR",  (0,0),(4,0), COL_WHITE),
        ("FONTNAME",   (0,0),(4,0), "Helvetica-Bold"),
        ("FONTNAME",   (0,1),(4,1), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0),(4,0), 10),
        ("FONTSIZE",   (0,1),(4,1), 18),
        ("ALIGN",      (0,0),(-1,-1), "CENTER"),
        ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
        ("ROWBACKGROUNDS",(0,1),(4,1),[COL_ROW_ALT]),
        ("BOX",        (0,0),(-1,-1), 1, colors.white),
        ("GRID",       (0,0),(-1,-1), 0.5, colors.white),
        ("ROWHEIGHT",  (0,0),(0,0), 28),
        ("ROWHEIGHT",  (0,1),(0,1), 40),
    ]))
    story.append(summary_table)
    story.append(PageBreak())

    # ── EXECUTIVE SUMMARY ──────────────────────────────────────────────────────
    h1 = ParagraphStyle("H1", fontSize=16, fontName="Helvetica-Bold",
                         textColor=COL_HEADER, spaceBefore=16, spaceAfter=8)
    body = ParagraphStyle("Body", fontSize=9, fontName="Helvetica",
                           textColor=COL_SUBHEAD, spaceAfter=6, leading=14)

    story.append(Paragraph("Executive Summary", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=COL_HEADER, spaceAfter=12))

    total = len(risk_register)
    critical_high = counts["Critical"] + counts["High"]
    summary_text = (
        f"This report presents the results of an automated vulnerability assessment of <b>{target_name}</b>, "
        f"conducted on {datetime.now().strftime('%d %B %Y')}. "
        f"A total of <b>{total} vulnerabilities</b> were identified across all scanned systems. "
        f"Of these, <b>{critical_high} require immediate remediation</b> ({counts['Critical']} Critical, {counts['High']} High). "
        f"<b>{certIn_count} findings trigger mandatory CERT-In 2022 incident reporting obligations</b> "
        f"and must be reported to CERT-In within 6 hours of detection. "
        f"Findings are mapped to OWASP Top 10, MITRE ATT&CK, ISO 27001 Annex A, NIST CSF, "
        f"and the Indian IT Act 2000 to support regulatory compliance activities."
    )
    story.append(Paragraph(summary_text, body))
    story.append(Spacer(1, 0.5*cm))

    # CERT-In warning box if applicable
    if certIn_count > 0:
        certIn_data = [[
            Paragraph(
                f"<b>CERT-In 2022 Compliance Alert:</b> {certIn_count} finding(s) in this report "
                f"trigger mandatory reporting obligations under the CERT-In Directions 2022. "
                f"These must be reported to incidents@cert-in.org.in within 6 hours of detection. "
                f"Refer to Section 43A and Section 66 of the IT Act 2000 for liability provisions.",
                ParagraphStyle("Alert", fontSize=8, fontName="Helvetica",
                               textColor=colors.HexColor("#7B241C")))
        ]]
        certIn_box = Table(certIn_data, colWidths=[17*cm])
        certIn_box.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(-1,-1), colors.HexColor("#FADBD8")),
            ("BOX",        (0,0),(-1,-1), 1.5, COL_CRITICAL),
            ("TOPPADDING",    (0,0),(-1,-1), 10),
            ("BOTTOMPADDING", (0,0),(-1,-1), 10),
            ("LEFTPADDING",   (0,0),(-1,-1), 12),
            ("RIGHTPADDING",  (0,0),(-1,-1), 12),
        ]))
        story.append(certIn_box)
        story.append(Spacer(1, 0.5*cm))

    story.append(PageBreak())

    # ── RISK REGISTER ──────────────────────────────────────────────────────────
    story.append(Paragraph("Risk Register", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=COL_HEADER, spaceAfter=12))

    rr_headers = ["#", "Vulnerability", "Host", "CVSS", "Risk Level", "CERT-In"]
    rr_data = [rr_headers]

    small_cell = ParagraphStyle("SC", fontSize=7, fontName="Helvetica", leading=10)
    small_bold = ParagraphStyle("SB", fontSize=7, fontName="Helvetica-Bold", leading=10)

    for r in risk_register:
        level = r.get("risk_level", "Low")
        certIn_cell = "YES" if r.get("certIn_required") else "No"
        rr_data.append([
            str(r["priority"]),
            Paragraph(f"<b>{r['vuln_name']}</b>", small_bold),
            Paragraph(f"{r['host']}:{r['port']}", small_cell),
            str(r.get("cvss_score", "N/A")),
            level,
            certIn_cell,
        ])

    rr_table = Table(rr_data, colWidths=[1*cm, 6.5*cm, 4*cm, 1.5*cm, 2.2*cm, 1.8*cm])
    rr_style = [
        ("BACKGROUND", (0,0),(-1,0), COL_HEADER),
        ("TEXTCOLOR",  (0,0),(-1,0), COL_WHITE),
        ("FONTNAME",   (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0),(-1,0), 8),
        ("ALIGN",      (0,0),(-1,-1), "CENTER"),
        ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
        ("FONTSIZE",   (0,1),(-1,-1), 8),
        ("ROWHEIGHT",  (0,0),(0,0), 22),
        ("GRID",       (0,0),(-1,-1), 0.25, colors.HexColor("#CCCCCC")),
        ("TOPPADDING",    (0,1),(-1,-1), 5),
        ("BOTTOMPADDING", (0,1),(-1,-1), 5),
    ]
    # Color each row by severity
    for i, r in enumerate(risk_register, start=1):
        level = r.get("risk_level","Low")
        sc = severity_color(level)
        rr_style.append(("BACKGROUND", (4,i),(4,i), sc))
        rr_style.append(("TEXTCOLOR",  (4,i),(4,i), COL_WHITE))
        rr_style.append(("FONTNAME",   (4,i),(4,i), "Helvetica-Bold"))
        if i % 2 == 0:
            rr_style.append(("BACKGROUND", (0,i),(3,i), COL_ROW_ALT))
            rr_style.append(("BACKGROUND", (5,i),(5,i), COL_ROW_ALT))
        if r.get("certIn_required"):
            rr_style.append(("TEXTCOLOR",  (5,i),(5,i), COL_CRITICAL))
            rr_style.append(("FONTNAME",   (5,i),(5,i), "Helvetica-Bold"))

    rr_table.setStyle(TableStyle(rr_style))
    story.append(rr_table)
    story.append(PageBreak())

    # ── FRAMEWORK MAPPING TABLE ────────────────────────────────────────────────
    story.append(Paragraph("Framework Mapping", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=COL_HEADER, spaceAfter=12))

    fm_headers = ["Vulnerability", "OWASP", "MITRE ATT&CK", "ISO 27001", "NIST", "IT Act / CERT-In"]
    fm_data = [fm_headers]

    tiny = ParagraphStyle("tiny", fontSize=6.5, fontName="Helvetica", leading=9)
    for r in risk_register:
        fm_data.append([
            Paragraph(r["vuln_name"], tiny),
            Paragraph(r.get("owasp_category","N/A"), tiny),
            Paragraph(r.get("mitre_technique","N/A"), tiny),
            Paragraph(r.get("iso_control","N/A"), tiny),
            Paragraph(r.get("nist_function","N/A"), tiny),
            Paragraph(r.get("itact_section","N/A"), tiny),
        ])

    fm_table = Table(fm_data, colWidths=[3.2*cm, 3.2*cm, 3.2*cm, 3.2*cm, 1.5*cm, 3.2*cm])
    fm_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0),(-1,0), COL_SUBHEAD),
        ("TEXTCOLOR",  (0,0),(-1,0), COL_WHITE),
        ("FONTNAME",   (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0),(-1,0), 7),
        ("ALIGN",      (0,0),(-1,-1), "LEFT"),
        ("VALIGN",     (0,0),(-1,-1), "TOP"),
        ("GRID",       (0,0),(-1,-1), 0.25, colors.HexColor("#CCCCCC")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[COL_WHITE, COL_ROW_ALT]),
        ("TOPPADDING",    (0,0),(-1,-1), 5),
        ("BOTTOMPADDING", (0,0),(-1,-1), 5),
        ("LEFTPADDING",   (0,0),(-1,-1), 4),
    ]))
    story.append(fm_table)
    story.append(PageBreak())

    # ── REMEDIATION ROADMAP ────────────────────────────────────────────────────
    story.append(Paragraph("Remediation Roadmap", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=COL_HEADER, spaceAfter=12))

    for r in risk_register:
        level = r.get("risk_level","Low")
        sc = severity_color(level)

        header_data = [[
            Paragraph(f"#{r['priority']}  {r['vuln_name']}", 
                      ParagraphStyle("RH", fontSize=9, fontName="Helvetica-Bold",
                                     textColor=COL_WHITE)),
            Paragraph(level,
                      ParagraphStyle("RL", fontSize=9, fontName="Helvetica-Bold",
                                     textColor=COL_WHITE, alignment=TA_CENTER)),
        ]]
        header_table = Table(header_data, colWidths=[14*cm, 3*cm])
        header_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(-1,-1), sc),
            ("TOPPADDING",    (0,0),(-1,-1), 7),
            ("BOTTOMPADDING", (0,0),(-1,-1), 7),
            ("LEFTPADDING",   (0,0),(0,0), 10),
            ("ALIGN",      (1,0),(1,0), "CENTER"),
            ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
        ]))
        story.append(header_table)

        detail_data = [
            [Paragraph("<b>Host:</b> " + str(r["host"]) + "  |  <b>Port:</b> " + str(r["port"]) +
                       "  |  <b>CVSS:</b> " + str(r["cvss_score"]) +
                       "  |  <b>OWASP:</b> " + str(r.get("owasp_category","N/A")), body)],
            [Paragraph("<b>Description:</b> " + str(r["description"]), body)],
            [Paragraph("<b>Fix:</b> " + str(r.get("recommended_fix","N/A")), body)],
        ]
        if r.get("certIn_required"):
            detail_data.append([
                Paragraph(f"<b>CERT-In Alert:</b> {r.get('certIn_note','')}", 
                          ParagraphStyle("certIn", fontSize=8, fontName="Helvetica",
                                         textColor=COL_CRITICAL))
            ])

        detail_table = Table(detail_data, colWidths=[17*cm])
        detail_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(-1,-1), COL_ROW_ALT),
            ("TOPPADDING",    (0,0),(-1,-1), 5),
            ("BOTTOMPADDING", (0,0),(-1,-1), 5),
            ("LEFTPADDING",   (0,0),(-1,-1), 10),
            ("RIGHTPADDING",  (0,0),(-1,-1), 10),
            ("BOX",           (0,0),(-1,-1), 0.5, colors.HexColor("#CCCCCC")),
        ]))
        story.append(detail_table)
        story.append(Spacer(1, 0.3*cm))

    doc.build(story)
    print(f"PDF report saved to: {output_path}")
    return output_path