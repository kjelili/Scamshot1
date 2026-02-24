"""
Confidence-Based Scoring Module.

Provides confidence levels for each indicator rather than just binary flags.
Confidence is calculated based on:
- Signal strength (how clear is the indicator)
- Corroboration (do multiple signals agree)
- Context (does this make sense for this email type)
- Historical accuracy (how often is this indicator correct)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class ConfidenceLevel(str, Enum):
    """Confidence levels for indicators."""
    VERY_HIGH = "very_high"   # 90-100% - Almost certain
    HIGH = "high"             # 75-89% - Strong indicator
    MEDIUM = "medium"         # 50-74% - Moderate indicator
    LOW = "low"               # 25-49% - Weak indicator
    VERY_LOW = "very_low"     # 0-24% - Uncertain


@dataclass
class ConfidentIndicator:
    """An indicator with confidence scoring."""
    id: str
    title: str
    description: str
    severity: str  # critical, high, medium, low, info
    confidence: float  # 0.0 to 1.0
    confidence_level: ConfidenceLevel
    base_score: int
    adjusted_score: float  # Score after confidence adjustment
    
    # Supporting evidence
    evidence: List[str] = field(default_factory=list)
    corroborating_signals: List[str] = field(default_factory=list)
    contradicting_signals: List[str] = field(default_factory=list)
    
    # Context
    context_adjustment: float = 1.0
    context_note: Optional[str] = None
    
    # Metadata
    false_positive_rate: float = 0.1  # Historical FP rate
    category: str = "general"


@dataclass
class ConfidenceReport:
    """Aggregated confidence report for all indicators."""
    indicators: List[ConfidentIndicator] = field(default_factory=list)
    overall_confidence: float = 0.0
    confidence_level: ConfidenceLevel = ConfidenceLevel.MEDIUM
    risk_score: int = 0
    confidence_adjusted_score: float = 0.0
    
    # Summary stats
    high_confidence_count: int = 0
    medium_confidence_count: int = 0
    low_confidence_count: int = 0
    
    # Context
    email_context: str = "unknown"
    context_adjustments_applied: bool = False


def _get_confidence_level(confidence: float) -> ConfidenceLevel:
    """Convert numeric confidence to level."""
    if confidence >= 0.9:
        return ConfidenceLevel.VERY_HIGH
    elif confidence >= 0.75:
        return ConfidenceLevel.HIGH
    elif confidence >= 0.5:
        return ConfidenceLevel.MEDIUM
    elif confidence >= 0.25:
        return ConfidenceLevel.LOW
    else:
        return ConfidenceLevel.VERY_LOW


# Base confidence levels and false positive rates for each indicator type
_INDICATOR_METADATA = {
    # URL-related
    "malicious_url": {"base_confidence": 0.95, "fp_rate": 0.02, "category": "url"},
    "unknown_domain": {"base_confidence": 0.40, "fp_rate": 0.35, "category": "url"},
    "suspicious_tld": {"base_confidence": 0.55, "fp_rate": 0.25, "category": "url"},
    "newly_registered": {"base_confidence": 0.70, "fp_rate": 0.15, "category": "url"},
    "url_shortener": {"base_confidence": 0.45, "fp_rate": 0.40, "category": "url"},
    "link_mismatch": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "url"},
    "obfuscated_url": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "url"},
    "ip_in_url": {"base_confidence": 0.85, "fp_rate": 0.05, "category": "url"},
    "suspicious_path": {"base_confidence": 0.50, "fp_rate": 0.30, "category": "url"},
    
    # Sender-related
    "domain_mismatch": {"base_confidence": 0.70, "fp_rate": 0.15, "category": "sender"},
    "display_impersonation": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "sender"},
    "brand_lookalike": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "sender"},
    "free_email_brand": {"base_confidence": 0.75, "fp_rate": 0.12, "category": "sender"},
    
    # Authentication-related
    "spf_fail": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "auth"},
    "dkim_fail": {"base_confidence": 0.75, "fp_rate": 0.12, "category": "auth"},
    "dmarc_fail": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "auth"},
    "no_auth": {"base_confidence": 0.50, "fp_rate": 0.30, "category": "auth"},
    
    # Content-related
    "hidden_text": {"base_confidence": 0.45, "fp_rate": 0.40, "category": "content"},
    "urgency_language": {"base_confidence": 0.50, "fp_rate": 0.35, "category": "content"},
    "credential_request": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "content"},
    "payment_request": {"base_confidence": 0.75, "fp_rate": 0.15, "category": "content"},
    "threat_language": {"base_confidence": 0.70, "fp_rate": 0.18, "category": "content"},
    "grammar_errors": {"base_confidence": 0.40, "fp_rate": 0.45, "category": "content"},
    "phishing_template": {"base_confidence": 0.90, "fp_rate": 0.05, "category": "content"},
    
    # HTML-related
    "tracking_pixel": {"base_confidence": 0.30, "fp_rate": 0.60, "category": "html"},
    "suspicious_script": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "html"},
    "form_action": {"base_confidence": 0.70, "fp_rate": 0.15, "category": "html"},
    "homograph": {"base_confidence": 0.90, "fp_rate": 0.05, "category": "html"},
    
    # Attachment-related
    "executable_attachment": {"base_confidence": 0.95, "fp_rate": 0.02, "category": "attachment"},
    "double_extension": {"base_confidence": 0.90, "fp_rate": 0.05, "category": "attachment"},
    "macro_enabled": {"base_confidence": 0.75, "fp_rate": 0.15, "category": "attachment"},
    
    # BEC-related
    "bec_pattern": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "bec"},
    "wire_transfer": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "bec"},
    "gift_card_request": {"base_confidence": 0.90, "fp_rate": 0.05, "category": "bec"},
    "executive_impersonation": {"base_confidence": 0.75, "fp_rate": 0.12, "category": "bec"},
    
    # Crypto-related
    "crypto_wallet": {"base_confidence": 0.85, "fp_rate": 0.08, "category": "crypto"},
    "seed_phrase_request": {"base_confidence": 0.95, "fp_rate": 0.02, "category": "crypto"},
    "investment_scam": {"base_confidence": 0.80, "fp_rate": 0.10, "category": "crypto"},
}


def calculate_indicator_confidence(
    indicator_type: str,
    signal_strength: float = 1.0,
    corroborating_count: int = 0,
    contradicting_count: int = 0,
    context_multiplier: float = 1.0,
) -> Tuple[float, ConfidenceLevel]:
    """
    Calculate confidence for a specific indicator.
    
    Args:
        indicator_type: Type of indicator (from _INDICATOR_METADATA)
        signal_strength: How strong the signal is (0-1)
        corroborating_count: Number of supporting signals
        contradicting_count: Number of contradicting signals
        context_multiplier: Adjustment based on email context
        
    Returns:
        Tuple of (confidence_score, confidence_level)
    """
    metadata = _INDICATOR_METADATA.get(indicator_type, {
        "base_confidence": 0.50,
        "fp_rate": 0.30,
        "category": "general"
    })
    
    base_confidence = metadata["base_confidence"]
    
    # Adjust for signal strength
    confidence = base_confidence * signal_strength
    
    # Boost for corroborating signals (diminishing returns)
    for i in range(corroborating_count):
        confidence += (1 - confidence) * 0.1 * (0.8 ** i)
    
    # Reduce for contradicting signals
    for i in range(contradicting_count):
        confidence *= 0.85
    
    # Apply context multiplier
    confidence *= context_multiplier
    
    # Clamp to valid range
    confidence = max(0.05, min(0.99, confidence))
    
    return confidence, _get_confidence_level(confidence)


def create_confident_indicator(
    id: str,
    title: str,
    description: str,
    severity: str,
    base_score: int,
    indicator_type: str,
    evidence: List[str] = None,
    corroborating: List[str] = None,
    contradicting: List[str] = None,
    context_multiplier: float = 1.0,
    context_note: str = None,
    signal_strength: float = 1.0,
) -> ConfidentIndicator:
    """
    Create a confidence-scored indicator.
    
    Args:
        id: Unique identifier for the indicator
        title: Human-readable title
        description: Detailed description
        severity: critical/high/medium/low/info
        base_score: Base score contribution
        indicator_type: Type for confidence calculation
        evidence: List of evidence strings
        corroborating: List of corroborating signals
        contradicting: List of contradicting signals
        context_multiplier: Context-based adjustment
        context_note: Note about context adjustment
        signal_strength: How strong the signal is
        
    Returns:
        ConfidentIndicator with calculated confidence
    """
    evidence = evidence or []
    corroborating = corroborating or []
    contradicting = contradicting or []
    
    # Calculate confidence
    confidence, confidence_level = calculate_indicator_confidence(
        indicator_type=indicator_type,
        signal_strength=signal_strength,
        corroborating_count=len(corroborating),
        contradicting_count=len(contradicting),
        context_multiplier=context_multiplier,
    )
    
    # Calculate adjusted score
    adjusted_score = base_score * confidence * context_multiplier
    
    # Get metadata
    metadata = _INDICATOR_METADATA.get(indicator_type, {})
    
    return ConfidentIndicator(
        id=id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        confidence_level=confidence_level,
        base_score=base_score,
        adjusted_score=adjusted_score,
        evidence=evidence,
        corroborating_signals=corroborating,
        contradicting_signals=contradicting,
        context_adjustment=context_multiplier,
        context_note=context_note,
        false_positive_rate=metadata.get("fp_rate", 0.2),
        category=metadata.get("category", "general"),
    )


def aggregate_confidence_report(
    indicators: List[ConfidentIndicator],
    email_context: str = "unknown",
) -> ConfidenceReport:
    """
    Aggregate individual indicators into a confidence report.
    
    Args:
        indicators: List of ConfidentIndicator objects
        email_context: Context classification of the email
        
    Returns:
        ConfidenceReport with aggregated metrics
    """
    if not indicators:
        return ConfidenceReport(email_context=email_context)
    
    # Count by confidence level
    high_count = sum(1 for i in indicators if i.confidence >= 0.75)
    medium_count = sum(1 for i in indicators if 0.5 <= i.confidence < 0.75)
    low_count = sum(1 for i in indicators if i.confidence < 0.5)
    
    # Calculate overall confidence (weighted by severity)
    severity_weights = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0.5}
    weighted_sum = sum(
        i.confidence * severity_weights.get(i.severity, 1) 
        for i in indicators
    )
    weight_total = sum(
        severity_weights.get(i.severity, 1) 
        for i in indicators
    )
    overall_confidence = weighted_sum / weight_total if weight_total > 0 else 0.5
    
    # Calculate scores
    risk_score = sum(i.base_score for i in indicators)
    confidence_adjusted_score = sum(i.adjusted_score for i in indicators)
    
    return ConfidenceReport(
        indicators=indicators,
        overall_confidence=overall_confidence,
        confidence_level=_get_confidence_level(overall_confidence),
        risk_score=risk_score,
        confidence_adjusted_score=confidence_adjusted_score,
        high_confidence_count=high_count,
        medium_confidence_count=medium_count,
        low_confidence_count=low_count,
        email_context=email_context,
        context_adjustments_applied=any(i.context_adjustment != 1.0 for i in indicators),
    )


def get_confidence_explanation(confidence: float, indicator_type: str) -> str:
    """Generate human-readable confidence explanation."""
    level = _get_confidence_level(confidence)
    metadata = _INDICATOR_METADATA.get(indicator_type, {})
    fp_rate = metadata.get("fp_rate", 0.2)
    
    explanations = {
        ConfidenceLevel.VERY_HIGH: f"Very high confidence ({confidence:.0%}) - This is a strong indicator with {fp_rate:.0%} false positive rate",
        ConfidenceLevel.HIGH: f"High confidence ({confidence:.0%}) - Reliable indicator, but verify if unexpected",
        ConfidenceLevel.MEDIUM: f"Medium confidence ({confidence:.0%}) - Consider in context with other signals",
        ConfidenceLevel.LOW: f"Low confidence ({confidence:.0%}) - May be legitimate, especially in {metadata.get('category', 'certain')} contexts",
        ConfidenceLevel.VERY_LOW: f"Very low confidence ({confidence:.0%}) - Likely benign, flagged for completeness",
    }
    
    return explanations.get(level, f"Confidence: {confidence:.0%}")

