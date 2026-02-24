"""
PDF Report Generator for ScamShot Email Analysis

Generates professional PDF reports of email threat analysis results.
"""
from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from scamshot.core.schemas import AnalysisReport

logger = logging.getLogger(__name__)

# A4 page dimensions: 210mm x 297mm
# With 15mm margins on each side, usable width = 180mm
PAGE_WIDTH = 210 * mm
MARGIN = 15 * mm
USABLE_WIDTH = PAGE_WIDTH - (2 * MARGIN)  # ~180mm

# Color definitions
COLORS = {
    "primary": colors.HexColor("#4F46E5"),  # Indigo
    "danger": colors.HexColor("#DC2626"),   # Red
    "warning": colors.HexColor("#F59E0B"),  # Amber
    "success": colors.HexColor("#10B981"),  # Green
    "info": colors.HexColor("#3B82F6"),     # Blue
    "gray": colors.HexColor("#6B7280"),     # Gray
    "light_gray": colors.HexColor("#F3F4F6"),
    "dark": colors.HexColor("#1F2937"),
    "white": colors.white,
}


def _get_risk_color(score: int) -> colors.Color:
    """Get color based on risk score."""
    if score >= 70:
        return COLORS["danger"]
    elif score >= 35:
        return COLORS["warning"]
    return COLORS["success"]


def _get_severity_color(severity: str) -> colors.Color:
    """Get color based on severity level."""
    severity_colors = {
        "critical": COLORS["danger"],
        "high": COLORS["danger"],
        "medium": COLORS["warning"],
        "low": COLORS["info"],
        "info": COLORS["gray"],
    }
    return severity_colors.get(severity.lower(), COLORS["gray"])


def _truncate(text: str, max_len: int) -> str:
    """Truncate text to max length with ellipsis."""
    if not text:
        return ""
    text = str(text)
    if len(text) > max_len:
        return text[:max_len - 3] + "..."
    return text


def _wrap_text(text: str, style: ParagraphStyle) -> Paragraph:
    """Wrap text in a Paragraph for automatic word wrapping."""
    # Escape HTML special characters
    text = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return Paragraph(text, style)


def generate_pdf_report(
    report: AnalysisReport,
    email_subject: str = "Unknown",
    email_from: str = "Unknown",
    email_to: str = "Unknown",
    email_date: str = "Unknown",
    ai_explanation: Optional[dict] = None,
) -> bytes:
    """
    Generate a PDF report from an AnalysisReport.
    
    Args:
        report: The analysis report to convert to PDF
        email_subject: Email subject line
        email_from: Sender address
        email_to: Recipient address
        email_date: Email date
    
    Returns:
        PDF content as bytes
    """
    buffer = io.BytesIO()
    
    # Create the document with proper margins
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=MARGIN,
        leftMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
    )
    
    # Get base styles
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=20,
        textColor=COLORS["primary"],
        spaceAfter=10,
        alignment=TA_CENTER,
    )
    
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=12,
        textColor=COLORS["dark"],
        spaceBefore=12,
        spaceAfter=6,
    )
    
    normal_style = ParagraphStyle(
        'CustomNormal',
        parent=styles['Normal'],
        fontSize=9,
        textColor=COLORS["dark"],
        spaceAfter=3,
        wordWrap='LTR',
    )
    
    small_style = ParagraphStyle(
        'CustomSmall',
        parent=styles['Normal'],
        fontSize=8,
        textColor=COLORS["gray"],
        wordWrap='LTR',
    )
    
    cell_style = ParagraphStyle(
        'CellStyle',
        parent=styles['Normal'],
        fontSize=8,
        textColor=COLORS["dark"],
        wordWrap='LTR',
        leading=10,
    )
    
    # Build content
    content = []
    
    # === HEADER ===
    content.append(Paragraph("ScamShot Email Analysis Report", title_style))
    content.append(Paragraph(
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        ParagraphStyle('', fontSize=8, textColor=COLORS["gray"], alignment=TA_CENTER)
    ))
    content.append(Spacer(1, 10))
    
    # === THREAT SCORE BOX ===
    risk_score = getattr(report, 'risk_score', 0)
    risk_color = _get_risk_color(risk_score)
    risk_band_raw = getattr(report, 'risk_band', None)
    risk_band = str(risk_band_raw).upper() if risk_band_raw else "UNKNOWN"
    
    # Styles for the score box - with proper spacing and leading
    score_header_style = ParagraphStyle(
        'ScoreHeader', fontSize=9, textColor=COLORS["white"], alignment=TA_CENTER, leading=11
    )
    score_num_style = ParagraphStyle(
        'ScoreNum', fontSize=28, textColor=COLORS["white"], alignment=TA_CENTER, leading=30
    )
    score_label_style = ParagraphStyle(
        'ScoreLabel', fontSize=8, textColor=COLORS["white"], alignment=TA_CENTER, leading=10
    )
    score_band_style = ParagraphStyle(
        'ScoreBand', fontSize=10, textColor=COLORS["white"], alignment=TA_CENTER, leading=12
    )
    
    # Build score box with explicit row heights to prevent overlap
    score_data = [
        [Paragraph("<b>THREAT SCORE</b>", score_header_style)],
        [Paragraph(f"<b>{risk_score}</b>", score_num_style)],
        [Paragraph("out of 100", score_label_style)],
        [Paragraph(f"<b>{risk_band}</b>", score_band_style)],
    ]
    
    # Explicit row heights: header, score number, "out of 100", risk band - increased spacing
    score_table = Table(score_data, colWidths=[120], rowHeights=[18, 35, 16, 20])
    score_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), risk_color),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 12),
        ('RIGHTPADDING', (0, 0), (-1, -1), 12),
    ]))
    
    # Center the score box
    wrapper = Table([[score_table]], colWidths=[USABLE_WIDTH])
    wrapper.setStyle(TableStyle([('ALIGN', (0, 0), (-1, -1), 'CENTER')]))
    content.append(wrapper)
    content.append(Spacer(1, 15))
    
    # === EMAIL DETAILS ===
    content.append(Paragraph("Email Details", heading_style))
    
    # Use Paragraphs for word wrapping
    col1_width = 25 * mm
    col2_width = USABLE_WIDTH - col1_width - 4  # Account for padding
    
    email_data = [
        [Paragraph("<b>Subject:</b>", cell_style), _wrap_text(_truncate(email_subject, 80), cell_style)],
        [Paragraph("<b>From:</b>", cell_style), _wrap_text(_truncate(email_from, 60), cell_style)],
        [Paragraph("<b>To:</b>", cell_style), _wrap_text(_truncate(email_to, 60), cell_style)],
        [Paragraph("<b>Date:</b>", cell_style), _wrap_text(email_date, cell_style)],
    ]
    email_table = Table(email_data, colWidths=[col1_width, col2_width])
    email_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), COLORS["light_gray"]),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
        ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
    ]))
    content.append(email_table)
    content.append(Spacer(1, 10))
    
    # === AUTHENTICATION STATUS ===
    content.append(Paragraph("Authentication Status", heading_style))
    
    header_auth = getattr(report, 'header_auth', None)
    spf_status = getattr(header_auth, 'spf_observed', None) if header_auth else None
    spf_status = spf_status or "Not checked"
    dkim_present = getattr(header_auth, 'dkim_present', False) if header_auth else False
    dkim_status = "Present" if dkim_present else "Not present"
    
    sender_domain_obj = getattr(report, 'sender_domain', None)
    from_domain = getattr(sender_domain_obj, 'from_domain', None) if sender_domain_obj else None
    from_domain = from_domain or "Unknown"
    return_path = getattr(sender_domain_obj, 'return_path_domain', None) if sender_domain_obj else None
    return_path = return_path or "Unknown"
    
    auth_col1 = 30 * mm
    auth_col2 = USABLE_WIDTH - auth_col1 - 4
    
    auth_data = [
        [Paragraph("<b>SPF:</b>", cell_style), Paragraph(spf_status.upper(), cell_style)],
        [Paragraph("<b>DKIM:</b>", cell_style), Paragraph(dkim_status.upper(), cell_style)],
        [Paragraph("<b>From Domain:</b>", cell_style), _wrap_text(from_domain, cell_style)],
        [Paragraph("<b>Return-Path:</b>", cell_style), _wrap_text(return_path, cell_style)],
    ]
    
    auth_table = Table(auth_data, colWidths=[auth_col1, auth_col2])
    auth_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), COLORS["light_gray"]),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
        ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
    ]))
    content.append(auth_table)
    content.append(Spacer(1, 10))
    
    # === SECURITY INDICATORS ===
    content.append(Paragraph("Security Indicators", heading_style))
    
    if report.indicators:
        # Column widths for indicators table
        sev_col = 18 * mm
        ind_col = 60 * mm
        ev_col = USABLE_WIDTH - sev_col - ind_col - 6
        
        indicator_data = [[
            Paragraph("<b>Severity</b>", cell_style),
            Paragraph("<b>Indicator</b>", cell_style),
            Paragraph("<b>Evidence</b>", cell_style),
        ]]
        
        for ind in indicators[:12]:  # Limit to 12 indicators
            try:
                severity = getattr(ind, 'severity', None)
                severity_text = str(severity).upper() if severity else "INFO"
                title = getattr(ind, 'title', None)
                title_text = _truncate(str(title), 50) if title else "-"
                evidence = getattr(ind, 'evidence', None) or []
                evidence_text = ", ".join(str(e)[:40] for e in evidence[:2]) or "-"
            except Exception as e:
                logger.debug(f"Error processing indicator: {e}")
                severity_text = "INFO"
                title_text = "-"
                evidence_text = "-"
            
            indicator_data.append([
                Paragraph(severity_text, cell_style),
                _wrap_text(title_text, cell_style),
                _wrap_text(_truncate(evidence_text, 60), cell_style),
            ])
        
        indicator_table = Table(indicator_data, colWidths=[sev_col, ind_col, ev_col])
        
        indicator_styles = [
            ('BACKGROUND', (0, 0), (-1, 0), COLORS["primary"]),
            ('TEXTCOLOR', (0, 0), (-1, 0), COLORS["white"]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('LEFTPADDING', (0, 0), (-1, -1), 3),
            ('RIGHTPADDING', (0, 0), (-1, -1), 3),
            ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [COLORS["white"], COLORS["light_gray"]]),
        ]
        
        indicator_table.setStyle(TableStyle(indicator_styles))
        content.append(indicator_table)
    else:
        content.append(Paragraph("No security indicators detected.", normal_style))
    
    content.append(Spacer(1, 10))
    
    # === URL ANALYSIS ===
    content.append(Paragraph("URL Analysis", heading_style))
    
    if report.urls:
        url_col = USABLE_WIDTH - 50 * mm - 6
        verdict_col = 22 * mm
        flags_col = 28 * mm
        
        url_data = [[
            Paragraph("<b>URL</b>", cell_style),
            Paragraph("<b>Verdict</b>", cell_style),
            Paragraph("<b>Flags</b>", cell_style),
        ]]
        
        for url in urls[:8]:  # Limit to 8 URLs
            try:
                url_str = getattr(url, 'url', '') or ""
                reputation = getattr(url, 'reputation', None)
                verdict = getattr(reputation, 'verdict', None) if reputation else None
                verdict = str(verdict).upper() if verdict else "UNKNOWN"
                
                flags = []
                if getattr(url, 'is_obfuscated', False):
                    flags.append("OBFUSCATED")
                if getattr(url, 'link_text_mismatch', False):
                    flags.append("MISMATCH")
                if getattr(url, 'is_unknown_domain', False):
                    flags.append("UNKNOWN")
                
                url_data.append([
                    _wrap_text(_truncate(url_str, 45), cell_style),
                    Paragraph(verdict, cell_style),
                    _wrap_text(", ".join(flags) if flags else "-", cell_style),
                ])
            except Exception as e:
                logger.debug(f"Error processing URL: {e}")
                continue
        
        url_table = Table(url_data, colWidths=[url_col, verdict_col, flags_col])
        url_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS["primary"]),
            ('TEXTCOLOR', (0, 0), (-1, 0), COLORS["white"]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('LEFTPADDING', (0, 0), (-1, -1), 3),
            ('RIGHTPADDING', (0, 0), (-1, -1), 3),
            ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [COLORS["white"], COLORS["light_gray"]]),
        ]))
        content.append(url_table)
    else:
        content.append(Paragraph("No URLs found in this email.", normal_style))
    
    content.append(Spacer(1, 10))
    
    # === CONTENT ANALYSIS ===
    content.append(Paragraph("Content Analysis", heading_style))
    
    content_items = []
    
    # Use getattr to safely access optional attributes
    flags = getattr(report.content, 'flags', [])
    if flags:
        content_items.append(["Content Flags:", ", ".join(str(x)[:25] for x in flags[:4])])
    
    excerpts = getattr(report.content, 'excerpts', [])
    if excerpts and excerpts[0]:
        content_items.append(["Key Excerpt:", _truncate(excerpts[0], 70)])
    
    artifacts = getattr(report.content, 'artifacts_requested', [])
    if artifacts:
        content_items.append(["Artifacts:", ", ".join(str(a)[:20] for a in artifacts[:3])])
    
    language = getattr(report.content, 'language', 'unknown')
    if language and language != 'unknown':
        content_items.append(["Language:", language])
    
    if content_items:
        content_col1 = 30 * mm
        content_col2 = USABLE_WIDTH - content_col1 - 4
        
        content_table_data = [
            [Paragraph(f"<b>{item[0]}</b>", cell_style), _wrap_text(item[1], cell_style)]
            for item in content_items
        ]
        
        content_table = Table(content_table_data, colWidths=[content_col1, content_col2])
        content_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), COLORS["light_gray"]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('LEFTPADDING', (0, 0), (-1, -1), 4),
            ('RIGHTPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
        ]))
        content.append(content_table)
    else:
        content.append(Paragraph("No content analysis data available.", normal_style))
    
    content.append(Spacer(1, 15))
    
    # === AI THREAT SUMMARY ===
    if report.ai_explanation:
        content.append(Paragraph("AI Threat Summary", heading_style))
        
        ai_summary_style = ParagraphStyle(
            'AISummaryStyle',
            parent=normal_style,
            fontSize=9,
            textColor=COLORS["dark"],
            spaceAfter=6,
            backColor=COLORS["light_gray"],
            borderPadding=8,
        )
        
        ai_summary_box = Table(
            [[_wrap_text(report.ai_explanation, ai_summary_style)]],
            colWidths=[USABLE_WIDTH]
        )
        ai_summary_box.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), COLORS["light_gray"]),
            ('TOPPADDING', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, COLORS["info"]),
        ]))
        content.append(ai_summary_box)
        content.append(Spacer(1, 10))
    
    # === AI EXPLAINABILITY ===
    if ai_explanation and isinstance(ai_explanation, dict):
        content.append(Paragraph("AI Explainability Dashboard", heading_style))
        
        # Overall Confidence
        if 'overall_confidence' in ai_explanation:
            confidence = ai_explanation['overall_confidence']
            confidence_pct = int(confidence * 100) if isinstance(confidence, (int, float)) else 0
            content.append(Paragraph(
                f"<b>Overall Confidence:</b> {confidence_pct}%",
                normal_style
            ))
            content.append(Spacer(1, 6))
        
        # Reasoning Chain
        if 'reasoning_chain' in ai_explanation:
            reasoning = ai_explanation['reasoning_chain']
            if reasoning:
                if isinstance(reasoning, list):
                    reasoning_text = " ".join(str(r) for r in reasoning)
                else:
                    reasoning_text = str(reasoning)
                
                content.append(Paragraph("<b>Reasoning Chain:</b>", normal_style))
                reasoning_style = ParagraphStyle(
                    'ReasoningStyle',
                    parent=normal_style,
                    fontSize=8,
                    leftIndent=10,
                    spaceAfter=4,
                )
                content.append(_wrap_text(_truncate(reasoning_text, 500), reasoning_style))
                content.append(Spacer(1, 6))
        
        # Feature Importance
        if 'feature_importance' in ai_explanation and ai_explanation['feature_importance']:
            features = ai_explanation['feature_importance']
            if isinstance(features, list) and len(features) > 0:
                content.append(Paragraph("<b>Top Contributing Features:</b>", normal_style))
                
                # Limit to top 5 features
                top_features = features[:5]
                
                feat_col1 = 50 * mm
                feat_col2 = 30 * mm
                feat_col3 = USABLE_WIDTH - feat_col1 - feat_col2 - 6
                
                feat_data = [[
                    Paragraph("<b>Feature</b>", cell_style),
                    Paragraph("<b>Importance</b>", cell_style),
                    Paragraph("<b>Category</b>", cell_style),
                ]]
                
                for feat in top_features:
                    try:
                        if not isinstance(feat, dict):
                            continue
                        feat_name = str(feat.get('feature_name', feat.get('feature', 'Unknown')))[:40]
                        importance = feat.get('importance_score', 0)
                        importance_pct = f"{int(importance * 100)}%" if isinstance(importance, (int, float)) else "N/A"
                        category = str(feat.get('category', 'General'))[:20]
                        
                        feat_data.append([
                            _wrap_text(feat_name, cell_style),
                            Paragraph(importance_pct, cell_style),
                            _wrap_text(category, cell_style),
                        ])
                    except Exception as e:
                        logger.debug(f"Error processing feature: {e}")
                        continue
                
                feat_table = Table(feat_data, colWidths=[feat_col1, feat_col2, feat_col3])
                feat_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), COLORS["primary"]),
                    ('TEXTCOLOR', (0, 0), (-1, 0), COLORS["white"]),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('TOPPADDING', (0, 0), (-1, -1), 3),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
                    ('LEFTPADDING', (0, 0), (-1, -1), 3),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 3),
                    ('GRID', (0, 0), (-1, -1), 0.5, COLORS["gray"]),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [COLORS["white"], COLORS["light_gray"]]),
                ]))
                content.append(feat_table)
                content.append(Spacer(1, 6))
        
        # Confidence Interval
        if 'confidence_interval' in ai_explanation and ai_explanation['confidence_interval']:
            try:
                ci = ai_explanation['confidence_interval']
                if ci and isinstance(ci, dict):
                    lower = ci.get('lower_bound')
                    upper = ci.get('upper_bound')
                    level = ci.get('confidence_level')
                    
                    if lower is not None and upper is not None:
                        try:
                            ci_text = f"Confidence Interval: {float(lower):.2f} - {float(upper):.2f}"
                            if level is not None:
                                ci_text += f" (at {float(level):.0%} confidence level)"
                            content.append(Paragraph(f"<b>{ci_text}</b>", small_style))
                            content.append(Spacer(1, 6))
                        except (ValueError, TypeError) as e:
                            logger.debug(f"Error formatting confidence interval: {e}")
            except Exception as e:
                logger.debug(f"Error processing confidence interval: {e}")
        
        content.append(Spacer(1, 10))
    
    # === VERDICT SUMMARY ===
    verdict_color = _get_risk_color(risk_score)
    risk_band_lower = str(risk_band_raw).lower() if risk_band_raw else "unknown"
    verdict_text = {
        "high": "HIGH RISK - This email shows multiple indicators of a phishing attempt. Exercise extreme caution.",
        "medium": "SUSPICIOUS - This email contains some suspicious elements. Verify the sender before taking action.",
        "low": "LOW RISK - This email appears to be legitimate based on our analysis.",
    }.get(risk_band_lower, "Analysis complete.")
    
    content.append(Paragraph("Verdict", heading_style))
    
    verdict_style = ParagraphStyle('VerdictStyle', fontSize=9, textColor=COLORS["white"], leading=12)
    verdict_box = Table(
        [[Paragraph(verdict_text, verdict_style)]],
        colWidths=[USABLE_WIDTH]
    )
    verdict_box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), verdict_color),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
    ]))
    content.append(verdict_box)
    content.append(Spacer(1, 15))
    
    # === FOOTER ===
    content.append(Paragraph(
        "This report was generated by ScamShot Email Threat Analysis System v0.4.0",
        small_style
    ))
    content.append(Paragraph(
        "For questions or support, please contact your security team.",
        small_style
    ))
    
    # Build PDF
    doc.build(content)
    
    # Get PDF bytes
    pdf_bytes = buffer.getvalue()
    buffer.close()
    
    return pdf_bytes


# Keep for backwards compatibility but just call the full report
def generate_summary_pdf(
    report: AnalysisReport,
    email_subject: str = "Unknown",
    ai_explanation: Optional[dict] = None,
) -> bytes:
    """Generate a summary PDF (same as full report for now)."""
    return generate_pdf_report(
        report, 
        email_subject=email_subject,
        email_from="Unknown",
        email_to="Unknown",
        email_date="Unknown",
        ai_explanation=ai_explanation,
    )
