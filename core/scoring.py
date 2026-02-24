from __future__ import annotations

import logging
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

from scamshot.core.config import get_settings
from scamshot.core.feedback_store import get_feedback_store
from scamshot.core.schemas import (
    AdvancedContentSummary,
    AnalysisReport,
    AttachmentSummary,
    AuthChainSummary,
    BECAnalysisSummary,
    BehavioralAnalysisSummary,
    CampaignFingerprintSummary,
    ConfidenceScoringSummary,
    ContentSummary,
    ContextClassificationSummary,
    CryptoScamSummary,
    DomainAgeSummary,
    HeaderAnomalySummary,
    HeaderAuthSummary,
    HtmlAnalysisSummary,
    ImageAnalysisSummary,
    Indicator,
    MultiLangSummary,
    RiskBand,
    SenderDomainSummary,
    TemplateMatchingSummary,
    ThreatIntelSummary,
    UrlFinding,
    UrlReputation,
)


def _band(score: int, high_sensitivity: bool = False) -> RiskBand:
    """Determine risk band from score. High sensitivity mode uses lower thresholds."""
    if high_sensitivity:
        if score >= 50:  # Lowered from 70
            return "high"
        if score >= 25:  # Lowered from 35
            return "medium"
    else:
        if score >= 70:
            return "high"
        if score >= 35:
            return "medium"
    return "low"


def _verdict(score: int, high_sensitivity: bool = False) -> str:
    """Determine verdict from score. High sensitivity mode uses lower thresholds."""
    if high_sensitivity:
        if score >= 50:  # Lowered from 70
            return "phishing-likely"
        if score >= 25:  # Lowered from 35
            return "suspicious"
    else:
        if score >= 70:
            return "phishing-likely"
        if score >= 35:
            return "suspicious"
    return "safe"


def score_report(
    *,
    header_auth: HeaderAuthSummary,
    sender_domain: SenderDomainSummary,
    urls: List[UrlFinding],
    content: ContentSummary,
    indicators: List[Indicator],
    # Enhanced analysis parameters
    html_analysis: Optional[HtmlAnalysisSummary] = None,
    threat_intel: Optional[ThreatIntelSummary] = None,
    domain_age: Optional[DomainAgeSummary] = None,
    image_analysis: Optional[ImageAnalysisSummary] = None,
    header_anomaly: Optional[HeaderAnomalySummary] = None,
    attachments: Optional[AttachmentSummary] = None,
    advanced_content: Optional[AdvancedContentSummary] = None,
    auth_chain: Optional[AuthChainSummary] = None,
    # Standout feature parameters
    bec_analysis: Optional[BECAnalysisSummary] = None,
    crypto_analysis: Optional[CryptoScamSummary] = None,
    campaign_fingerprint: Optional[CampaignFingerprintSummary] = None,
    multilang_analysis: Optional[MultiLangSummary] = None,
    # Context-aware parameters
    context_classification: Optional[ContextClassificationSummary] = None,
    template_matching: Optional[TemplateMatchingSummary] = None,
    behavioral_analysis: Optional[BehavioralAnalysisSummary] = None,
) -> AnalysisReport:
    settings = get_settings()
    high_sensitivity = settings.high_sensitivity_mode
    score = 0
    
    # Advanced detection score contribution (added before other scoring)
    # This is calculated in pipeline and passed via indicators
    advanced_detection_score = 0
    for ind in indicators:
        # Include all advanced detection indicators
        if ind.id in [
            "advanced_homograph_attack", "advanced_typosquatting", "advanced_obfuscation", 
            "file_type_spoofing", "zero_day_pattern", "multi_signal_correlation"
        ]:
            risk_contrib = ind.data.get("risk_contribution", 0) if isinstance(ind.data, dict) else 0
            advanced_detection_score += risk_contrib
    
    if advanced_detection_score > 0:
        score += advanced_detection_score
        logger.debug(f"Advanced detection contributed {advanced_detection_score} points to risk score")

    # Header auth signals - use composite risk for stronger scoring
    if header_auth.composite_risk == "high":
        score += 30  # Increased from individual signals
        indicators.append(
            Indicator(
                id="header_auth_high_risk",
                title="Multiple authentication failures detected (misalignment + SPF fail + no DKIM)",
                severity="high",
                evidence=[
                    f"SPF: {header_auth.spf_observed}",
                    f"DKIM: {'present' if header_auth.dkim_present else 'missing'}",
                    *header_auth.alignment_notes,
                ],
            )
        )
    elif header_auth.composite_risk == "medium":
        score += 15
        indicators.append(
            Indicator(
                id="header_auth_medium_risk",
                title="Authentication anomalies detected",
                severity="medium",
                evidence=[
                    f"SPF: {header_auth.spf_observed or 'unknown'}",
                    f"DKIM: {'present' if header_auth.dkim_present else 'missing'}",
                    *header_auth.alignment_notes,
                ],
            )
        )
    
    # Individual SPF fail (if not already covered by composite)
    if header_auth.spf_observed in {"fail", "softfail"} and header_auth.composite_risk != "high":
        score += 20
        indicators.append(
            Indicator(
                id="spf_fail",
                title="SPF indicates failing (observed)",
                severity="high",
                evidence=[f"spf={header_auth.spf_observed}"],
            )
        )
    
    if header_auth.dmarc_policy and "p=reject" in header_auth.dmarc_policy.lower():
        score += 5
        indicators.append(
            Indicator(
                id="dmarc_reject_policy",
                title="DMARC policy is reject (domain expects strict auth)",
                severity="info",
                evidence=[header_auth.dmarc_policy],
            )
        )
    
    # Standalone misalignment (if not part of composite high risk)
    if header_auth.composite_risk == "low" and header_auth.alignment_notes:
        for note in header_auth.alignment_notes:
            if "does not align" in note:
                score += 10  # Reduced from 15 since it's standalone
                indicators.append(
                    Indicator(
                        id="domain_misalignment",
                        title="From/Return-Path misalignment",
                        severity="medium",
                        evidence=[note],
                    )
                )

    # Domain lookalike flags
    for f in sender_domain.lookalike_flags:
        if f.lower().startswith("allowlisted"):
            score -= 10
        elif "punycode" in f.lower():
            score += 15
        elif "differs" in f.lower():
            score += 10
        elif "lookalike" in f.lower():
            score += 15
        else:
            score += 5
        indicators.append(
            Indicator(
                id="domain_flag",
                title="Sender domain anomaly",
                severity="medium",
                evidence=[f],
            )
        )
    
    # Impersonation flags (new)
    for f in sender_domain.impersonation_flags:
        if "display name impersonation" in f.lower():
            score += 20
            indicators.append(
                Indicator(
                    id="display_name_impersonation",
                    title="Display name impersonation detected",
                    severity="high",
                    evidence=[f],
                )
            )
        elif "brand impersonation" in f.lower():
            score += 15
            indicators.append(
                Indicator(
                    id="brand_impersonation",
                    title="Potential brand impersonation",
                    severity="high",
                    evidence=[f],
                )
            )
        else:
            score += 10
            indicators.append(
                Indicator(
                    id="impersonation_flag",
                    title="Impersonation indicator",
                    severity="medium",
                    evidence=[f],
                )
            )

    # URL signals - enhanced with new analysis
    for u in urls:
        if u.reputation.provider != "none":
            u.checks_run.append(f"url_reputation:{u.reputation.provider}")
        
        url_score = 0
        url_indicators = []
        
        # Reputation-based scoring
        if u.reputation.verdict == "malicious":
            url_score += 35
            url_indicators.append("Malicious URL detected")
        elif u.reputation.verdict == "suspicious":
            url_score += 20
            url_indicators.append("Suspicious URL detected")
        
        # Enhanced URL analysis
        if u.is_obfuscated:
            url_score += 12
            url_indicators.append("Obfuscated URL (hxxp://, [.], etc.)")
        
        if u.link_text_mismatch:
            url_score += 15
            url_indicators.append("Link text doesn't match actual URL (phishing tactic)")
        
        # SECURITY: Unknown domain - HIGH SEVERITY
        unknown_domain = getattr(u, 'is_unknown_domain', False)
        if unknown_domain:
            url_score += 25  # High penalty for unknown domains
            url_indicators.append("🚨 UNKNOWN DOMAIN - No reputation data available (HIGH RISK)")
        
        # Suspicious TLD
        suspicious_tld = getattr(u, 'is_suspicious_tld', False)
        if suspicious_tld:
            url_score += 15
            url_indicators.append("Suspicious TLD detected")
        
        # Newly registered domain
        newly_registered = getattr(u, 'is_newly_registered', False)
        if newly_registered:
            url_score += 18
            url_indicators.append("Potentially newly registered domain (phishing indicator)")
        
        if u.suspicious_path:
            url_score += 10
            url_indicators.append("Suspicious URL path (login/verify/etc.)")
        
        if u.suspicious_query:
            url_score += 8
            url_indicators.append("Suspicious query parameters")
        
        if u.is_shortener:
            url_score += 5
            url_indicators.append("URL shortener (may hide destination)")
        
        score += url_score
        
        if url_indicators:
            # Determine severity: HIGH if malicious, unknown domain, or link mismatch
            severity = "high" if (
                u.reputation.verdict == "malicious" 
                or unknown_domain 
                or u.link_text_mismatch
                or newly_registered
            ) else "medium"
            
            indicators.append(
                Indicator(
                    id="url_analysis",
                    title="URL analysis findings",
                    severity=severity,
                    evidence=[u.url] + url_indicators,
                    data={
                        "provider": u.reputation.provider,
                        "domain": u.domain,
                        "checks": u.checks_run,
                        "unknown_domain": unknown_domain,
                        "suspicious_tld": suspicious_tld,
                        "newly_registered": newly_registered,
                    },
                )
            )

    # Content rules - enhanced
    if "credential_capture" in content.flags or "credential_request" in content.flags:
        score += 25
        indicators.append(
            Indicator(
                id="credential_request",
                title="Content appears to request credentials",
                severity="high",
                evidence=content.excerpts[:3],
            )
        )
    
    if "payment_request" in content.flags:
        score += 20
        indicators.append(
            Indicator(
                id="payment_request",
                title="Content appears to request payment/financial info",
                severity="high",
                evidence=content.excerpts[:3],
            )
        )
    
    # Artifacts requested (what they're asking for)
    if content.artifacts_requested:
        artifact_score = len(content.artifacts_requested) * 8
        score += artifact_score
        indicators.append(
            Indicator(
                id="artifacts_requested",
                title=f"Email requests sensitive information: {', '.join(content.artifacts_requested)}",
                severity="high" if len(content.artifacts_requested) >= 2 else "medium",
                evidence=content.excerpts[:3],
                data={"artifacts": content.artifacts_requested},
            )
        )
    
    # Urgency + Consequence combo (classic scam pattern)
    if "urgency_consequence_combo" in content.flags:
        score += 20
        indicators.append(
            Indicator(
                id="urgency_consequence_combo",
                title="Classic scam pattern: urgency + consequence + action required",
                severity="high",
                evidence=content.excerpts[:3],
            )
        )
    
    if "urgency" in content.flags:
        score += 10
        indicators.append(
            Indicator(
                id="urgency_language",
                title="Urgent/threatening language detected",
                severity="medium",
                evidence=content.excerpts[:2],
            )
        )
    
    if "threats" in content.flags:
        score += 10
        indicators.append(
            Indicator(
                id="threats",
                title="Threatening language detected",
                severity="medium",
                evidence=content.excerpts[:2],
            )
        )
    
    if "excessive_exclamation" in content.flags:
        score += 3
    if "all_caps_words" in content.flags:
        score += 3

    # === Enhanced Analysis Scoring ===
    
    # Get sender domain info early (needed for trust-based adjustments)
    from_domain = sender_domain.from_domain or ""
    from_domain_lower = from_domain.lower()
    
    # Get context adjustments (if available)
    hidden_text_adj = context_classification.hidden_text_adjustment if context_classification else 1.0
    tracking_pixel_adj = context_classification.tracking_pixel_adjustment if context_classification else 1.0
    urgency_adj = context_classification.urgency_adjustment if context_classification else 1.0
    email_context = context_classification.primary_context if context_classification else "unknown"
    
    # HTML Analysis (with context adjustments)
    # Apply additional trust-based adjustments BEFORE scoring
    is_highly_trusted_domain = any(from_domain_lower.endswith(pattern) for pattern in [
        ".ac.uk", ".edu", ".edu.au", ".edu.cn", ".ac.jp", ".ac.nz", ".edu.sg", ".edu.in",
        ".gov", ".gov.uk", ".gov.au", ".mil", ".police.uk"
    ])
    auth_is_perfect_for_trust = (
        header_auth.spf_observed and header_auth.spf_observed.lower() == "pass" and
        header_auth.dkim_present
    )
    
    # For trusted domains with perfect auth, reduce HTML analysis penalties
    trusted_domain_html_adj = 1.0
    if is_highly_trusted_domain and auth_is_perfect_for_trust:
        trusted_domain_html_adj = 0.2  # Reduce HTML penalties by 80% for trusted domains
    
    if html_analysis:
        if html_analysis.hidden_text_detected:
            # Apply context adjustment - marketing emails commonly have hidden text
            # Also apply trusted domain adjustment
            adjusted_score = int(15 * hidden_text_adj * trusted_domain_html_adj)
            score += adjusted_score
            
            # Determine severity based on context and trust adjustments
            # Trusted domains with perfect auth = info level (very common in Outlook emails)
            if is_highly_trusted_domain and auth_is_perfect_for_trust:
                severity = "info"  # Trusted domains - very common, not suspicious
            elif hidden_text_adj <= 0.3:
                severity = "low"  # Marketing emails - very common
            elif hidden_text_adj <= 0.5:
                severity = "medium"  # Transactional/Automated - may be legitimate
            elif hidden_text_adj <= 0.8:
                severity = "medium"  # Slightly suspicious
            else:
                severity = "high"  # Business/Personal - suspicious
            
            context_note = ""
            if is_highly_trusted_domain and auth_is_perfect_for_trust:
                context_note = " (common in trusted institution emails)"
            elif hidden_text_adj != 1.0:
                context_note = f" (adjusted for {email_context} context)"
            
            indicators.append(
                Indicator(
                    id="hidden_text",
                    title=f"Hidden text detected in HTML{context_note}",
                    severity=severity,
                    evidence=html_analysis.flags[:3],
                    data={
                        "context_adjustment": hidden_text_adj,
                        "trust_adjustment": trusted_domain_html_adj,
                        "original_score": 15,
                        "adjusted_score": adjusted_score
                    },
                )
            )
        if html_analysis.suspicious_scripts_detected:
            score += 18
            indicators.append(
                Indicator(
                    id="suspicious_scripts",
                    title="Suspicious scripts detected in email",
                    severity="high",
                    evidence=html_analysis.flags[:3],
                )
            )
        if html_analysis.obfuscation_detected:
            # Reduce obfuscation penalty for trusted domains (Outlook encoding is common)
            obfuscation_score = 12
            if is_highly_trusted_domain and auth_is_perfect_for_trust:
                obfuscation_score = int(obfuscation_score * 0.3)  # Reduce by 70%
            score += obfuscation_score
            indicators.append(
                Indicator(
                    id="html_obfuscation",
                    title="HTML obfuscation detected" + (" (common in Outlook emails)" if is_highly_trusted_domain and auth_is_perfect_for_trust else ""),
                    severity="info" if is_highly_trusted_domain and auth_is_perfect_for_trust else "medium",
                    evidence=html_analysis.flags[:3],
                )
            )
        # Apply trusted domain adjustment to overall HTML risk score
        html_risk_contribution = min(html_analysis.risk_score, 20)
        if is_highly_trusted_domain and auth_is_perfect_for_trust:
            html_risk_contribution = int(html_risk_contribution * trusted_domain_html_adj)
        score += html_risk_contribution
    
    # Threat Intelligence
    if threat_intel:
        if threat_intel.known_phishing_urls > 0:
            score += 35
            indicators.append(
                Indicator(
                    id="known_phishing_url",
                    title=f"🚨 {threat_intel.known_phishing_urls} known phishing URL(s) detected",
                    severity="high",
                    evidence=[f"Sources: {', '.join(threat_intel.sources[:3])}"],
                    data={"sources": threat_intel.sources},
                )
            )
        if threat_intel.known_malware_urls > 0:
            score += 40
            indicators.append(
                Indicator(
                    id="known_malware_url",
                    title=f"🚨 {threat_intel.known_malware_urls} known malware URL(s) detected",
                    severity="high",
                    evidence=[f"Sources: {', '.join(threat_intel.sources[:3])}"],
                )
            )
        if threat_intel.domain_threat_detected:
            score += 25
            indicators.append(
                Indicator(
                    id="domain_threat",
                    title="Sender domain flagged by threat intelligence",
                    severity="high",
                    evidence=threat_intel.flags[:3],
                )
            )
    
    # Domain Age Analysis
    if domain_age:
        if domain_age.is_newly_registered:
            score += 20
            indicators.append(
                Indicator(
                    id="newly_registered_domain",
                    title=f"Domain registered recently ({domain_age.age_days or 'unknown'} days old)",
                    severity="high",
                    evidence=[f"Registrar: {domain_age.registrar or 'unknown'}"],
                    data={"age_days": domain_age.age_days},
                )
            )
        elif domain_age.is_young:
            score += 10
            indicators.append(
                Indicator(
                    id="young_domain",
                    title=f"Domain is relatively new ({domain_age.age_days} days old)",
                    severity="medium",
                    evidence=[f"Registrar: {domain_age.registrar or 'unknown'}"],
                )
            )
        if domain_age.has_privacy_protection:
            score += 5
            indicators.append(
                Indicator(
                    id="privacy_protected",
                    title="Domain WHOIS is privacy protected",
                    severity="low",
                    evidence=["WHOIS data is redacted"],
                )
            )
        score += min(domain_age.risk_score, 15)
    
    # Image/QR Code Analysis
    if image_analysis:
        if image_analysis.suspicious_qr_codes > 0:
            score += 25
            indicators.append(
                Indicator(
                    id="suspicious_qr",
                    title=f"Suspicious QR code detected ({image_analysis.suspicious_qr_codes} found)",
                    severity="high",
                    evidence=image_analysis.flags[:3],
                )
            )
        elif image_analysis.qr_codes_found > 0:
            score += 10
            indicators.append(
                Indicator(
                    id="qr_code",
                    title=f"QR code found in email ({image_analysis.qr_codes_found})",
                    severity="medium",
                    evidence=["QR codes may link to phishing sites"],
                )
            )
        if image_analysis.brand_logos_detected:
            score += 8
            indicators.append(
                Indicator(
                    id="brand_logo",
                    title=f"Brand logos detected: {', '.join(image_analysis.brand_logos_detected[:3])}",
                    severity="low",
                    evidence=["Brand impersonation possible"],
                )
            )
        score += min(image_analysis.risk_score, 15)
    
    # Header Anomaly Analysis
    if header_anomaly:
        high_risk_anomalies = ['negative_transit_time', 'future_timestamp', 'multiple_from_headers']
        for flag in header_anomaly.flags:
            if any(h in flag for h in high_risk_anomalies):
                score += 15
                indicators.append(
                    Indicator(
                        id="header_anomaly_high",
                        title="Severe header anomaly detected",
                        severity="high",
                        evidence=[flag],
                    )
                )
                break
        
        if header_anomaly.routing_anomalies:
            score += 8
            indicators.append(
                Indicator(
                    id="routing_anomaly",
                    title="Email routing anomaly detected",
                    severity="medium",
                    evidence=header_anomaly.routing_anomalies[:3],
                )
            )
        
        if header_anomaly.suspicious_headers:
            score += 5
            indicators.append(
                Indicator(
                    id="suspicious_header",
                    title="Suspicious email headers detected",
                    severity="low",
                    evidence=header_anomaly.suspicious_headers[:3],
                )
            )
        
        score += min(header_anomaly.risk_score, 20)
    
    # Attachment Analysis
    if attachments:
        if attachments.executable_count > 0:
            score += 35
            indicators.append(
                Indicator(
                    id="executable_attachment",
                    title=f"🚨 Executable file(s) attached ({attachments.executable_count})",
                    severity="high",
                    evidence=attachments.flags[:3],
                )
            )
        if attachments.suspicious_count > 0 and attachments.executable_count == 0:
            score += 20
            indicators.append(
                Indicator(
                    id="suspicious_attachment",
                    title=f"Suspicious attachment(s) detected ({attachments.suspicious_count})",
                    severity="high",
                    evidence=attachments.flags[:3],
                )
            )
        if attachments.archive_count > 0:
            score += 5
            indicators.append(
                Indicator(
                    id="archive_attachment",
                    title=f"Archive file(s) attached ({attachments.archive_count})",
                    severity="low",
                    evidence=["Archives may contain malicious files"],
                )
            )
        score += min(attachments.risk_score, 25)
    
    # Advanced Content Analysis
    if advanced_content:
        if advanced_content.matched_phishing_templates:
            score += 20
            indicators.append(
                Indicator(
                    id="phishing_template",
                    title=f"Matches known phishing template: {', '.join(advanced_content.matched_phishing_templates[:2])}",
                    severity="high",
                    evidence=advanced_content.flags[:3],
                )
            )
        
        if "high_social_engineering" in advanced_content.flags:
            score += 15
            indicators.append(
                Indicator(
                    id="social_engineering",
                    title="High social engineering score",
                    severity="high",
                    evidence=[f"Tactics: {', '.join(advanced_content.social_engineering_tactics[:3])}"],
                    data={
                        "urgency": advanced_content.urgency_score,
                        "fear": advanced_content.fear_score,
                        "authority": advanced_content.authority_score,
                    },
                )
            )
        elif "moderate_social_engineering" in advanced_content.flags:
            score += 8
            indicators.append(
                Indicator(
                    id="social_engineering_moderate",
                    title="Moderate social engineering indicators",
                    severity="medium",
                    evidence=[f"Tactics: {', '.join(advanced_content.social_engineering_tactics[:3])}"],
                )
            )
        
        if advanced_content.grammar_errors > 10:
            score += 8
            indicators.append(
                Indicator(
                    id="grammar_errors",
                    title=f"Many grammar/spelling errors ({advanced_content.grammar_errors})",
                    severity="medium",
                    evidence=["Poor grammar often indicates phishing"],
                )
            )
        
        score += min(advanced_content.risk_score, 20)
    
    # Auth Chain Analysis
    if auth_chain:
        if auth_chain.auth_level == "none":
            score += 15
            indicators.append(
                Indicator(
                    id="no_authentication",
                    title="Email has no authentication (SPF/DKIM/DMARC)",
                    severity="high",
                    evidence=auth_chain.flags[:3],
                )
            )
        elif auth_chain.auth_level == "basic":
            score += 5
            indicators.append(
                Indicator(
                    id="basic_auth",
                    title="Email has only basic authentication",
                    severity="low",
                    evidence=auth_chain.flags[:3],
                )
            )
        
        if not auth_chain.message_id_valid:
            score += 8
            indicators.append(
                Indicator(
                    id="invalid_message_id",
                    title="Invalid or missing Message-ID",
                    severity="medium",
                    evidence=auth_chain.flags[:3],
                )
            )
        
        score += min(auth_chain.risk_score, 15)
    
    # === Standout Features Scoring ===
    
    # BEC (Business Email Compromise) Analysis
    if bec_analysis:
        if bec_analysis.is_bec_likely:
            bec_score = 25
            severity = "high"
            
            # Additional scoring based on BEC type
            if bec_analysis.bec_type == "ceo_fraud":
                bec_score += 15
                indicators.append(
                    Indicator(
                        id="ceo_fraud",
                        title="🚨 POTENTIAL CEO FRAUD DETECTED",
                        severity="high",
                        evidence=bec_analysis.flags[:5],
                        data={"bec_type": "ceo_fraud", "confidence": bec_analysis.confidence_score},
                    )
                )
            elif bec_analysis.bec_type == "vendor_invoice_fraud":
                bec_score += 20
                indicators.append(
                    Indicator(
                        id="vendor_fraud",
                        title="🚨 POTENTIAL VENDOR/INVOICE FRAUD DETECTED",
                        severity="high",
                        evidence=bec_analysis.flags[:5],
                        data={"bec_type": "vendor_invoice_fraud", "confidence": bec_analysis.confidence_score},
                    )
                )
            elif bec_analysis.bec_type == "gift_card_scam":
                bec_score += 20
                indicators.append(
                    Indicator(
                        id="gift_card_scam",
                        title="🚨 GIFT CARD SCAM DETECTED",
                        severity="high",
                        evidence=bec_analysis.flags[:5],
                        data={"bec_type": "gift_card_scam", "confidence": bec_analysis.confidence_score},
                    )
                )
            else:
                indicators.append(
                    Indicator(
                        id="bec_detected",
                        title="⚠️ Business Email Compromise indicators detected",
                        severity="high",
                        evidence=bec_analysis.flags[:5],
                        data={"bec_type": bec_analysis.bec_type, "confidence": bec_analysis.confidence_score},
                    )
                )
            
            # Add additional scoring for specific BEC indicators
            if bec_analysis.account_change_request:
                bec_score += 15
                indicators.append(
                    Indicator(
                        id="account_change_request",
                        title="⚠️ Bank account change request detected",
                        severity="high",
                        evidence=["Request to change payment details is a major BEC indicator"],
                    )
                )
            
            if bec_analysis.secrecy_request:
                bec_score += 10
                indicators.append(
                    Indicator(
                        id="secrecy_request",
                        title="Secrecy/confidentiality request detected",
                        severity="high",
                        evidence=["Request to keep transaction secret is a BEC red flag"],
                    )
                )
            
            if bec_analysis.wire_transfer_request:
                bec_score += 10
            
            score += bec_score
        
        elif bec_analysis.flags:
            # Some BEC indicators but not conclusive
            score += 10
            indicators.append(
                Indicator(
                    id="bec_indicators",
                    title="Some BEC-like patterns detected",
                    severity="medium",
                    evidence=bec_analysis.flags[:3],
                )
            )
    
    # Cryptocurrency Scam Analysis
    if crypto_analysis:
        if crypto_analysis.is_crypto_scam_likely:
            crypto_score = 25
            
            if crypto_analysis.wallet_phishing_detected:
                crypto_score += 20
                indicators.append(
                    Indicator(
                        id="wallet_phishing",
                        title="🚨 CRYPTOCURRENCY WALLET PHISHING DETECTED",
                        severity="high",
                        evidence=crypto_analysis.flags[:5] + ["Never share your seed phrase or private keys!"],
                        data={"scam_type": "wallet_phishing", "confidence": crypto_analysis.confidence_score},
                    )
                )
            elif crypto_analysis.giveaway_scam_detected:
                crypto_score += 15
                indicators.append(
                    Indicator(
                        id="crypto_giveaway_scam",
                        title="🚨 CRYPTO GIVEAWAY SCAM DETECTED",
                        severity="high",
                        evidence=crypto_analysis.flags[:5] + ["Legitimate companies never ask you to send crypto first"],
                        data={"scam_type": "giveaway_scam", "confidence": crypto_analysis.confidence_score},
                    )
                )
            elif crypto_analysis.investment_scam_detected:
                crypto_score += 15
                indicators.append(
                    Indicator(
                        id="crypto_investment_scam",
                        title="⚠️ Crypto investment scam indicators detected",
                        severity="high",
                        evidence=crypto_analysis.flags[:5],
                        data={"scam_type": "investment_scam", "confidence": crypto_analysis.confidence_score},
                    )
                )
            elif crypto_analysis.airdrop_scam_detected:
                crypto_score += 12
                indicators.append(
                    Indicator(
                        id="airdrop_scam",
                        title="⚠️ Fake airdrop/token scam indicators",
                        severity="high",
                        evidence=crypto_analysis.flags[:5],
                        data={"scam_type": "airdrop_scam", "confidence": crypto_analysis.confidence_score},
                    )
                )
            else:
                indicators.append(
                    Indicator(
                        id="crypto_scam",
                        title="⚠️ Cryptocurrency scam indicators detected",
                        severity="high",
                        evidence=crypto_analysis.flags[:5],
                        data={"scam_type": crypto_analysis.scam_type, "confidence": crypto_analysis.confidence_score},
                    )
                )
            
            # Add wallet addresses found
            if crypto_analysis.wallets_found:
                wallets = [f"{w.currency}: {w.address[:20]}..." for w in crypto_analysis.wallets_found[:3]]
                indicators.append(
                    Indicator(
                        id="crypto_wallets",
                        title=f"Cryptocurrency wallet addresses found ({len(crypto_analysis.wallets_found)})",
                        severity="medium",
                        evidence=wallets,
                    )
                )
                crypto_score += 5
            
            score += crypto_score
        
        elif crypto_analysis.crypto_mentioned and crypto_analysis.wallets_found:
            # Crypto mentioned with wallets but not conclusive scam
            score += 8
            indicators.append(
                Indicator(
                    id="crypto_wallets_present",
                    title="Cryptocurrency wallet addresses in email",
                    severity="medium",
                    evidence=[f"Found {len(crypto_analysis.wallets_found)} wallet address(es)"],
                )
            )
    
    # Campaign Fingerprint Analysis
    if campaign_fingerprint:
        if campaign_fingerprint.is_template_based:
            template_score = 15
            
            # Known templates are more concerning
            if campaign_fingerprint.known_campaign_match:
                template_score += 10
                indicators.append(
                    Indicator(
                        id="known_phishing_campaign",
                        title=f"⚠️ Matches known phishing campaign: {campaign_fingerprint.matched_campaign_name}",
                        severity="high",
                        evidence=[
                            f"Template type: {campaign_fingerprint.template_type}",
                            f"Campaign hash: {campaign_fingerprint.campaign_hash[:16]}...",
                        ] + campaign_fingerprint.campaign_indicators[:3],
                        data={
                            "template_type": campaign_fingerprint.template_type,
                            "campaign_hash": campaign_fingerprint.campaign_hash,
                            "confidence": campaign_fingerprint.confidence_score,
                        },
                    )
                )
            else:
                indicators.append(
                    Indicator(
                        id="template_based",
                        title=f"Email appears to use a phishing template ({campaign_fingerprint.template_type})",
                        severity="medium",
                        evidence=[
                            f"Campaign hash: {campaign_fingerprint.campaign_hash[:16]}...",
                        ] + campaign_fingerprint.flags[:3],
                    )
                )
            
            score += template_score
        
        elif campaign_fingerprint.flags:
            # Some campaign indicators
            score += 5
            indicators.append(
                Indicator(
                    id="campaign_indicators",
                    title="Campaign-style patterns detected",
                    severity="low",
                    evidence=campaign_fingerprint.flags[:3],
                )
            )
    
    # Multi-Language Analysis
    if multilang_analysis:
        if multilang_analysis.phishing_detected:
            multilang_score = 20
            
            indicators.append(
                Indicator(
                    id="multilang_phishing",
                    title=f"Phishing content detected in {multilang_analysis.primary_language.name if multilang_analysis.primary_language else 'non-English'} language",
                    severity="high",
                    evidence=multilang_analysis.flags[:5] + multilang_analysis.matched_patterns[:3],
                    data={
                        "language": multilang_analysis.primary_language.code if multilang_analysis.primary_language else "unknown",
                        "scam_type": multilang_analysis.scam_type,
                    },
                )
            )
            
            score += multilang_score
        
        if multilang_analysis.language_mismatch:
            score += 15
            indicators.append(
                Indicator(
                    id="language_mismatch",
                    title="Language mismatch: claimed sender doesn't match content language",
                    severity="high",
                    evidence=multilang_analysis.flags[:3],
                )
            )
        
        if multilang_analysis.is_mixed_language:
            score += 5
            indicators.append(
                Indicator(
                    id="mixed_language",
                    title="Multiple languages detected in email",
                    severity="low",
                    evidence=[
                        f"Primary: {multilang_analysis.primary_language.name if multilang_analysis.primary_language else 'unknown'}",
                    ] + [f"Also: {l.name}" for l in multilang_analysis.detected_languages[1:3]],
                )
            )

    # === NEW: Template Matching Scoring ===
    if template_matching and template_matching.is_known_template and template_matching.best_match:
        match = template_matching.best_match
        
        # High similarity to known phishing template is a strong indicator
        if match.similarity_score >= 0.8:
            score += 30
            indicators.append(
                Indicator(
                    id="template_match_high",
                    title=f"🚨 High match ({match.similarity_score:.0%}) to known {match.brand_impersonated} phishing template",
                    severity="high",
                    evidence=[
                        f"Template: {match.template_name}",
                        f"Brand impersonated: {match.brand_impersonated}",
                        f"Matched features: {len(match.matched_features)}",
                    ],
                    data={
                        "template_id": match.template_id,
                        "similarity": match.similarity_score,
                        "brand": match.brand_impersonated,
                    },
                )
            )
        elif match.similarity_score >= 0.6:
            score += 20
            indicators.append(
                Indicator(
                    id="template_match_medium",
                    title=f"⚠️ Moderate match ({match.similarity_score:.0%}) to {match.brand_impersonated} phishing template",
                    severity="high",
                    evidence=[
                        f"Template: {match.template_name}",
                        f"Matched features: {len(match.matched_features)}",
                    ],
                    data={
                        "template_id": match.template_id,
                        "similarity": match.similarity_score,
                    },
                )
            )
        elif match.similarity_score >= 0.4:
            score += 10
            indicators.append(
                Indicator(
                    id="template_match_low",
                    title=f"Possible match ({match.similarity_score:.0%}) to {match.brand_impersonated} phishing template",
                    severity="medium",
                    evidence=[
                        f"Template: {match.template_name}",
                    ],
                    data={"similarity": match.similarity_score},
                )
            )

    # === NEW: Context Classification Indicator ===
    if context_classification and context_classification.primary_context != "unknown":
        # Add informational indicator about context
        context_note = ""
        if context_classification.primary_context == "marketing" and context_classification.confidence > 0.6:
            context_note = " - Some indicators may be less concerning in marketing context"
        indicators.append(
            Indicator(
                id="email_context",
                title=f"Email classified as: {context_classification.primary_context} ({context_classification.confidence:.0%} confidence){context_note}",
                severity="info",
                evidence=context_classification.signals[:5],
                data={
                    "context": context_classification.primary_context,
                    "confidence": context_classification.confidence,
                    "adjustments_applied": True,
                },
            )
        )

    # === NEW: Behavioral Analysis Scoring ===
    if behavioral_analysis:
        # Score based on behavioral signals
        behavior_score_contribution = 0
        
        # High impersonation likelihood is a major red flag
        if behavioral_analysis.impersonation_likelihood >= 0.8:
            behavior_score_contribution += 25
            indicators.append(
                Indicator(
                    id="behavioral_impersonation_high",
                    title="🚨 High likelihood of impersonation attack",
                    severity="high",
                    evidence=[
                        f"Impersonation likelihood: {behavioral_analysis.impersonation_likelihood:.0%}",
                        *behavioral_analysis.flags[:3],
                    ],
                    data={"impersonation_likelihood": behavioral_analysis.impersonation_likelihood},
                )
            )
        elif behavioral_analysis.impersonation_likelihood >= 0.5:
            behavior_score_contribution += 15
            indicators.append(
                Indicator(
                    id="behavioral_impersonation_medium",
                    title="⚠️ Possible impersonation detected",
                    severity="medium",
                    evidence=[f"Impersonation likelihood: {behavioral_analysis.impersonation_likelihood:.0%}"],
                    data={"impersonation_likelihood": behavioral_analysis.impersonation_likelihood},
                )
            )
        
        # High social engineering intensity
        if behavioral_analysis.social_engineering_intensity >= 0.7:
            behavior_score_contribution += 20
            indicators.append(
                Indicator(
                    id="behavioral_social_eng_high",
                    title="🚨 Strong social engineering tactics detected",
                    severity="high",
                    evidence=[
                        f"Social engineering intensity: {behavioral_analysis.social_engineering_intensity:.0%}",
                        f"Anomalies: {behavioral_analysis.anomaly_count}",
                    ],
                    data={"intensity": behavioral_analysis.social_engineering_intensity},
                )
            )
        elif behavioral_analysis.social_engineering_intensity >= 0.4:
            behavior_score_contribution += 10
            indicators.append(
                Indicator(
                    id="behavioral_social_eng_medium",
                    title="⚠️ Social engineering tactics present",
                    severity="medium",
                    evidence=[f"Intensity: {behavioral_analysis.social_engineering_intensity:.0%}"],
                    data={"intensity": behavioral_analysis.social_engineering_intensity},
                )
            )
        
        # Multiple evasion tactics indicate sophisticated attack
        if behavioral_analysis.evasion_tactics_detected >= 3:
            behavior_score_contribution += 20
            indicators.append(
                Indicator(
                    id="behavioral_evasion_multiple",
                    title="🚨 Multiple evasion tactics detected",
                    severity="high",
                    evidence=[
                        f"Evasion tactics: {behavioral_analysis.evasion_tactics_detected}",
                        "This indicates a sophisticated attack",
                    ],
                    data={"evasion_count": behavioral_analysis.evasion_tactics_detected},
                )
            )
        elif behavioral_analysis.evasion_tactics_detected >= 1:
            behavior_score_contribution += 10
            indicators.append(
                Indicator(
                    id="behavioral_evasion_detected",
                    title="⚠️ Evasion tactic detected",
                    severity="medium",
                    evidence=[f"Evasion tactics: {behavioral_analysis.evasion_tactics_detected}"],
                    data={"evasion_count": behavioral_analysis.evasion_tactics_detected},
                )
            )
        
        # Highly targeted attacks are more dangerous
        if behavioral_analysis.targeting_specificity == "highly-targeted":
            behavior_score_contribution += 15
            indicators.append(
                Indicator(
                    id="behavioral_highly_targeted",
                    title="⚠️ Email appears highly targeted",
                    severity="high",
                    evidence=["Email contains personalized targeting indicators"],
                    data={"targeting": behavioral_analysis.targeting_specificity},
                )
            )
        elif behavioral_analysis.targeting_specificity == "semi-targeted":
            behavior_score_contribution += 5
            indicators.append(
                Indicator(
                    id="behavioral_semi_targeted",
                    title="Email contains some targeting",
                    severity="medium",
                    evidence=["Email contains some targeting indicators"],
                    data={"targeting": behavioral_analysis.targeting_specificity},
                )
            )
        
        # Apply risk multiplier from behavioral analysis
        if behavioral_analysis.risk_multiplier > 1.0:
            behavior_score_contribution = int(behavior_score_contribution * behavioral_analysis.risk_multiplier)
        
        # Add the behavioral score to the total
        score += min(behavior_score_contribution, 50)  # Cap at 50 to avoid over-scoring
        
        # Add signals as individual low-severity indicators
        for signal in behavioral_analysis.signals[:5]:  # Show top 5 signals
            if signal.severity in ["critical", "high"] and signal.confidence >= 0.7:
                indicators.append(
                    Indicator(
                        id=f"behavioral_{signal.id}",
                        title=f"🔍 {signal.name}",
                        severity="info",
                        evidence=[signal.description] + signal.evidence[:2],
                        data={"confidence": signal.confidence, "category": signal.category},
                    )
                )

    # === TRUST BONUS for authenticated emails from trusted domains ===
    # When email has GOOD authentication from a TRUSTED source, significantly reduce score
    # This prevents false positives for legitimate corporate/educational emails
    
    # Note: from_domain and from_domain_lower are already defined earlier in the function
    
    # Highly trusted domain patterns (educational, government - very strict registration)
    highly_trusted_patterns = [
        # Educational (very strictly registered - require verification)
        ".ac.uk",     # UK academic
        ".edu",       # US educational
        ".edu.au",    # Australian educational
        ".edu.cn",    # Chinese educational
        ".ac.jp",     # Japanese academic
        ".ac.nz",     # New Zealand academic
        ".edu.sg",    # Singapore educational
        ".edu.in",    # India educational
        # Government (extremely trusted - government controlled)
        ".gov",       # US government
        ".gov.uk",    # UK government
        ".gov.au",    # Australian government
        ".mil",       # Military
        ".police.uk", # UK police
    ]
    
    # Moderately trusted patterns (major corporations with strong email security)
    moderately_trusted_patterns = [
        "microsoft.com", "outlook.com", "office365.com",
        "google.com", "gmail.com",
        "apple.com", "icloud.com",
        "amazon.com",
    ]
    
    is_highly_trusted = any(from_domain_lower.endswith(pattern) for pattern in highly_trusted_patterns)
    is_moderately_trusted = any(from_domain_lower.endswith(pattern) for pattern in moderately_trusted_patterns)
    
    # Determine authentication quality (more lenient check)
    # SPF pass OR DKIM present is considered authenticated (both even better)
    auth_is_good = (
        (header_auth.spf_observed and header_auth.spf_observed.lower() == "pass") or
        header_auth.dkim_present
    )
    auth_is_perfect = (
        header_auth.spf_observed and header_auth.spf_observed.lower() == "pass" and
        header_auth.dkim_present
    )
    
    # Apply trust bonus based on domain trust level and authentication
    if is_highly_trusted and auth_is_perfect:
        # MAXIMUM trust: Educational/Government domain with perfect auth
        # These domains have strict registration and shouldn't be flagged
        # More aggressive reduction for trusted domains
        trust_bonus = min(80, int(score * 0.9))  # Reduce by up to 90%, max 80 points
        score = max(0, score - trust_bonus)
        
        # Also reduce severity of low/medium indicators for trusted domains
        # Convert low-severity indicators to info-level to reduce false positives
        for ind in indicators:
            if ind.severity in ["low", "medium"]:
                # Downgrade minor indicators that are common in legitimate emails
                indicator_title_lower = str(ind.title).lower()
                if any(pattern in indicator_title_lower for pattern in [
                    "hidden_text", "tracking", "html", "obfuscation", 
                    "excessive", "encoded", "zero_width", "html_entities"
                ]):
                    # Store original severity in data for reference
                    if "original_severity" not in ind.data:
                        ind.data["original_severity"] = ind.severity
                    ind.severity = "info"
        
        # Add a positive indicator
        indicators.append(
            Indicator(
                id="trusted_authenticated_sender",
                title="✅ Authenticated sender from trusted institution",
                severity="info",
                evidence=[
                    f"Domain: {from_domain} (educational/government)",
                    f"SPF: {header_auth.spf_observed}",
                    f"DKIM: {'present' if header_auth.dkim_present else 'not present'}",
                    "Trust bonus applied - common false positive patterns discounted",
                    f"Score reduced by {trust_bonus} points due to trusted domain authentication",
                ],
                data={"trust_level": "high", "discount_applied": trust_bonus},
            )
        )
        
    elif is_highly_trusted and auth_is_good:
        # High trust: Educational/Government with partial auth
        trust_bonus = min(60, int(score * 0.7))  # Reduce by up to 70%, max 60 points
        score = max(0, score - trust_bonus)
        
        # Add indicator about trust bonus
        indicators.append(
            Indicator(
                id="trusted_sender_partial_auth",
                title="✅ Trusted institution sender (partial authentication)",
                severity="info",
                evidence=[
                    f"Domain: {from_domain} (educational/government)",
                    f"Authentication: {'SPF pass' if header_auth.spf_observed == 'pass' else 'DKIM present'}",
                    f"Score reduced by {trust_bonus} points",
                ],
                data={"trust_level": "high", "discount_applied": trust_bonus},
            )
        )
        
    elif is_moderately_trusted and auth_is_perfect:
        # Moderate trust: Major corp with perfect auth
        trust_bonus = min(40, int(score * 0.5))  # Reduce by up to 50%, max 40 points
        score = max(0, score - trust_bonus)
        
    elif auth_is_perfect:
        # Base trust: Unknown domain but perfect auth
        trust_bonus = min(25, int(score * 0.3))  # Reduce by up to 30%, max 25 points
        score = max(0, score - trust_bonus)
    
    # === SELF-TRAINING: Apply learned patterns from user feedback ===
    try:
        feedback_store = get_feedback_store()
        
        # Check if this domain has been learned
        if from_domain:
            domain_adjustment = feedback_store.get_domain_adjustment(from_domain)
            
            if domain_adjustment < 0:
                # Trusted domain from user feedback
                adjustment = int(abs(domain_adjustment) * score * 0.5)  # Up to 50% reduction
                score = max(0, score - adjustment)
                if adjustment > 5:
                    indicators.append(Indicator(
                        title="✅ Learned trusted sender",
                        severity="info",
                        weight=0,
                        source="feedback_learning",
                        checks=["user_feedback"],
                        evidence=[
                            f"Domain '{from_domain}' marked as trusted by user feedback",
                            f"Score reduced by {adjustment} points",
                        ],
                        data={"learned_trust": True},
                    ))
            
            elif domain_adjustment > 0:
                # Known phishing domain from user feedback
                adjustment = int(domain_adjustment * 30)  # Add up to 30 points
                score = min(100, score + adjustment)
                if adjustment > 5:
                    indicators.append(Indicator(
                        title="🚨 Known phishing source",
                        severity="critical",
                        weight=adjustment,
                        source="feedback_learning",
                        checks=["user_feedback"],
                        evidence=[
                            f"Domain '{from_domain}' previously marked as phishing by user",
                            f"Score increased by {adjustment} points",
                        ],
                        data={"known_phishing": True},
                    ))
    except Exception as e:
        # Feedback store errors should not break analysis
        logging.getLogger(__name__).debug(f"Feedback store error: {e}")
    
    # High sensitivity mode multiplier (if enabled, increase score by 20%)
    if high_sensitivity:
        score = int(score * 1.2)
    
    # clamp and decide
    score = max(0, min(100, score))
    band = _band(score, high_sensitivity)
    verdict = _verdict(score, high_sensitivity)

    return AnalysisReport(
        risk_score=score,
        risk_band=band,
        verdict=verdict,  # type: ignore[arg-type]
        indicators=indicators,
        header_auth=header_auth,
        sender_domain=sender_domain,
        urls=urls,
        content=content,
    )


