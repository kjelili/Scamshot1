from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high"]
RiskBand = Literal["low", "medium", "high"]
Verdict = Literal["safe", "suspicious", "phishing-likely"]


class Indicator(BaseModel):
    id: str
    title: str
    severity: Severity
    evidence: List[str] = Field(default_factory=list)
    data: Dict[str, Any] = Field(default_factory=dict)


class HeaderAuthSummary(BaseModel):
    authentication_results: List[str] = Field(default_factory=list)
    dmarc_policy: Optional[str] = None
    dkim_present: bool = False
    spf_observed: Optional[str] = None  # e.g. pass/fail/softfail/none/neutral/permerror/temperror
    alignment_notes: List[str] = Field(default_factory=list)
    composite_risk: str = "low"  # "low" | "medium" | "high" - based on combination of signals


class SenderDomainSummary(BaseModel):
    from_domain: Optional[str] = None
    reply_to_domain: Optional[str] = None
    return_path_domain: Optional[str] = None
    lookalike_flags: List[str] = Field(default_factory=list)
    impersonation_flags: List[str] = Field(default_factory=list)


# === NEW: Enhanced Analysis Summaries ===

class HtmlAnalysisSummary(BaseModel):
    """Summary of HTML structure analysis."""
    flags: List[str] = Field(default_factory=list)
    hidden_text_detected: bool = False
    suspicious_scripts_detected: bool = False
    obfuscation_detected: bool = False
    risk_score: int = 0


class ThreatIntelSummary(BaseModel):
    """Summary of threat intelligence findings."""
    urls_checked: int = 0
    known_phishing_urls: int = 0
    known_malware_urls: int = 0
    domain_threat_detected: bool = False
    sources: List[str] = Field(default_factory=list)
    flags: List[str] = Field(default_factory=list)


class DomainAgeSummary(BaseModel):
    """Summary of domain age analysis."""
    domain: Optional[str] = None
    age_days: Optional[int] = None
    is_newly_registered: bool = False
    is_young: bool = False
    registrar: Optional[str] = None
    has_privacy_protection: bool = False
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class ImageAnalysisSummary(BaseModel):
    """Summary of image/QR code analysis."""
    total_images: int = 0
    qr_codes_found: int = 0
    suspicious_qr_codes: int = 0
    tracking_pixels: int = 0
    brand_logos_detected: List[str] = Field(default_factory=list)
    extracted_text_snippets: List[str] = Field(default_factory=list)
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class HeaderAnomalySummary(BaseModel):
    """Summary of header anomaly detection."""
    hop_count: int = 0
    routing_anomalies: List[str] = Field(default_factory=list)
    timing_anomalies: List[str] = Field(default_factory=list)
    ip_anomalies: List[str] = Field(default_factory=list)
    suspicious_headers: List[str] = Field(default_factory=list)
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class AttachmentSummary(BaseModel):
    """Summary of attachment analysis."""
    total_attachments: int = 0
    suspicious_count: int = 0
    executable_count: int = 0
    archive_count: int = 0
    attachment_types: List[str] = Field(default_factory=list)
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class AdvancedContentSummary(BaseModel):
    """Summary of advanced content analysis."""
    grammar_errors: int = 0
    matched_phishing_templates: List[str] = Field(default_factory=list)
    social_engineering_tactics: List[str] = Field(default_factory=list)
    urgency_score: int = 0  # 0-10
    fear_score: int = 0  # 0-10
    authority_score: int = 0  # 0-10
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class AuthChainSummary(BaseModel):
    """Summary of authentication chain analysis."""
    has_arc: bool = False
    arc_valid: bool = False
    has_bimi: bool = False
    bimi_vmc: bool = False
    message_id_valid: bool = False
    auth_level: str = "none"  # none, basic, standard, strong
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


# === NEW: Standout Feature Summaries ===

class BECAnalysisSummary(BaseModel):
    """Summary of Business Email Compromise detection."""
    is_bec_likely: bool = False
    bec_type: Optional[str] = None  # executive_impersonation, vendor_fraud, invoice_fraud, etc.
    confidence_score: int = 0
    executive_impersonation: bool = False
    payment_request_detected: bool = False
    wire_transfer_request: bool = False
    invoice_manipulation: bool = False
    secrecy_request: bool = False
    account_change_request: bool = False
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class CryptoWalletInfo(BaseModel):
    """Detected cryptocurrency wallet."""
    currency: str
    address: str
    is_valid_format: bool = True


class CryptoScamSummary(BaseModel):
    """Summary of cryptocurrency scam detection."""
    crypto_mentioned: bool = False
    wallets_found: List[CryptoWalletInfo] = Field(default_factory=list)
    scam_type: Optional[str] = None
    is_crypto_scam_likely: bool = False
    confidence_score: int = 0
    investment_scam_detected: bool = False
    airdrop_scam_detected: bool = False
    wallet_phishing_detected: bool = False
    giveaway_scam_detected: bool = False
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class CampaignFingerprintSummary(BaseModel):
    """Summary of campaign fingerprint analysis."""
    campaign_hash: str = ""
    is_template_based: bool = False
    template_type: Optional[str] = None
    campaign_indicators: List[str] = Field(default_factory=list)
    known_campaign_match: bool = False
    matched_campaign_name: Optional[str] = None
    confidence_score: int = 0
    flags: List[str] = Field(default_factory=list)
    risk_score: int = 0


class LanguageInfo(BaseModel):
    """Detected language information."""
    code: str
    name: str
    confidence: float = 0.0


class MultiLangSummary(BaseModel):
    """Summary of multi-language phishing detection."""
    primary_language: Optional[LanguageInfo] = None
    detected_languages: List[LanguageInfo] = Field(default_factory=list)
    is_mixed_language: bool = False
    phishing_detected: bool = False
    scam_type: Optional[str] = None
    language_mismatch: bool = False
    flags: List[str] = Field(default_factory=list)
    matched_patterns: List[str] = Field(default_factory=list)
    risk_score: int = 0


class UrlReputation(BaseModel):
    provider: str = "none"
    verdict: Literal["unknown", "safe", "suspicious", "malicious"] = "unknown"
    details: Dict[str, Any] = Field(default_factory=dict)


class UrlFinding(BaseModel):
    url: str
    domain: Optional[str] = None
    reputation: UrlReputation = Field(default_factory=UrlReputation)
    checks_run: List[str] = Field(default_factory=list)
    # Enhanced analysis fields
    is_obfuscated: bool = False
    suspicious_path: bool = False
    suspicious_query: bool = False
    is_shortener: bool = False
    link_text_mismatch: bool = False
    # Security: Unknown domain flags (HIGH SEVERITY)
    is_unknown_domain: bool = False
    is_suspicious_tld: bool = False
    is_newly_registered: bool = False


class ContentSummary(BaseModel):
    language: str = "unknown"
    flags: List[str] = Field(default_factory=list)
    excerpts: List[str] = Field(default_factory=list)
    artifacts_requested: List[str] = Field(default_factory=list)  # What the email is asking for


class ContextClassificationSummary(BaseModel):
    """Summary of email context classification."""
    primary_context: str = "unknown"  # marketing, transactional, personal, business, automated
    confidence: float = 0.0
    secondary_context: Optional[str] = None
    signals: List[str] = Field(default_factory=list)
    is_bulk_mail: bool = False
    is_newsletter: bool = False
    is_promotional: bool = False
    is_receipt: bool = False
    # Scoring adjustments
    hidden_text_adjustment: float = 1.0
    tracking_pixel_adjustment: float = 1.0
    urgency_adjustment: float = 1.0


class ConfidentIndicator(BaseModel):
    """Indicator with confidence scoring."""
    id: str
    title: str
    description: str = ""
    severity: str  # critical, high, medium, low, info
    confidence: float = 0.5  # 0.0 to 1.0
    confidence_level: str = "medium"  # very_high, high, medium, low, very_low
    base_score: int = 0
    adjusted_score: float = 0.0
    evidence: List[str] = Field(default_factory=list)
    corroborating_signals: List[str] = Field(default_factory=list)
    category: str = "general"
    false_positive_rate: float = 0.2


class ConfidenceScoringSummary(BaseModel):
    """Summary of confidence-based scoring."""
    overall_confidence: float = 0.5
    confidence_level: str = "medium"
    raw_risk_score: int = 0
    confidence_adjusted_score: float = 0.0
    high_confidence_indicators: int = 0
    medium_confidence_indicators: int = 0
    low_confidence_indicators: int = 0
    context_adjustments_applied: bool = False


class TemplateMatchInfo(BaseModel):
    """Information about a matched phishing template."""
    template_id: str
    template_name: str
    brand_impersonated: str
    similarity_score: float
    matched_features: List[str] = Field(default_factory=list)
    confidence: float = 0.0


class TemplateMatchingSummary(BaseModel):
    """Summary of template matching analysis."""
    best_match: Optional[TemplateMatchInfo] = None
    matches: List[TemplateMatchInfo] = Field(default_factory=list)
    is_known_template: bool = False
    structural_fingerprint: str = ""
    content_fingerprint: str = ""
    risk_score: int = 0


class BehavioralSignal(BaseModel):
    """A behavioral signal detected in the email."""
    id: str
    name: str
    category: str
    severity: str
    description: str
    confidence: float = 0.0
    evidence: List[str] = Field(default_factory=list)


class BehavioralAnalysisSummary(BaseModel):
    """Summary of behavioral analysis."""
    signals: List[BehavioralSignal] = Field(default_factory=list)
    behavioral_score: int = 0
    risk_multiplier: float = 1.0
    anomaly_count: int = 0
    impersonation_likelihood: float = 0.0
    social_engineering_intensity: float = 0.0
    evasion_tactics_detected: int = 0
    targeting_specificity: str = "generic"
    flags: List[str] = Field(default_factory=list)


class AnalysisMeta(BaseModel):
    analysis_version: str = "0.4.0"  # Updated version with confidence scoring
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    api_usage: Dict[str, Any] = Field(default_factory=dict)
    ai_enhanced: bool = False  # Whether AI analysis was used
    ai_model: Optional[str] = None  # AI model used if any
    enhanced_analysis_enabled: bool = False  # Whether enhanced analysis was run
    modules_run: List[str] = Field(default_factory=list)  # List of analysis modules run


class AnalysisReport(BaseModel):
    risk_score: int = 0  # 0-100
    risk_band: RiskBand = "low"
    verdict: Verdict = "safe"

    indicators: List[Indicator] = Field(default_factory=list)

    # Core analysis
    header_auth: HeaderAuthSummary = Field(default_factory=HeaderAuthSummary)
    sender_domain: SenderDomainSummary = Field(default_factory=SenderDomainSummary)
    urls: List[UrlFinding] = Field(default_factory=list)
    content: ContentSummary = Field(default_factory=ContentSummary)
    
    # Enhanced analysis (v0.2.0+)
    html_analysis: Optional[HtmlAnalysisSummary] = None
    threat_intel: Optional[ThreatIntelSummary] = None
    domain_age: Optional[DomainAgeSummary] = None
    image_analysis: Optional[ImageAnalysisSummary] = None
    header_anomaly: Optional[HeaderAnomalySummary] = None
    attachments: Optional[AttachmentSummary] = None
    advanced_content: Optional[AdvancedContentSummary] = None
    auth_chain: Optional[AuthChainSummary] = None
    
    # Standout features (v0.3.0+)
    bec_analysis: Optional[BECAnalysisSummary] = None
    crypto_analysis: Optional[CryptoScamSummary] = None
    campaign_fingerprint: Optional[CampaignFingerprintSummary] = None
    multilang_analysis: Optional[MultiLangSummary] = None
    
    # NEW: Context-aware analysis (v0.4.0+)
    context_classification: Optional[ContextClassificationSummary] = None
    confidence_scoring: Optional[ConfidenceScoringSummary] = None
    template_matching: Optional[TemplateMatchingSummary] = None
    behavioral_analysis: Optional[BehavioralAnalysisSummary] = None
    confident_indicators: List[ConfidentIndicator] = Field(default_factory=list)
    
    # AI explanation
    ai_explanation: Optional[str] = None
    
    meta: AnalysisMeta = Field(default_factory=AnalysisMeta)


