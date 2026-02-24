"""
Behavioral Analysis Module.

Analyzes email behavioral patterns holistically to detect sophisticated phishing
that might evade individual signal detection.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class BehavioralSignal:
    """A behavioral signal detected in the email."""
    id: str
    name: str
    category: str  # sender, timing, structure, interaction, targeting
    severity: str  # critical, high, medium, low
    description: str
    confidence: float  # 0.0 to 1.0
    evidence: List[str] = field(default_factory=list)


@dataclass
class BehavioralAnalysisResult:
    """Result from behavioral analysis."""
    signals: List[BehavioralSignal] = field(default_factory=list)
    behavioral_score: int = 0
    risk_multiplier: float = 1.0  # Multiplier for overall risk
    anomaly_count: int = 0
    
    # Composite assessments
    impersonation_likelihood: float = 0.0
    social_engineering_intensity: float = 0.0
    evasion_tactics_detected: int = 0
    targeting_specificity: str = "generic"  # generic, semi-targeted, highly-targeted
    
    flags: List[str] = field(default_factory=list)


# Sender behavior patterns
_IMPERSONATION_PATTERNS = {
    # Executive impersonation
    "executive": (
        r'\b(ceo|cfo|cto|coo|president|director|chairman|vp|vice\s*president|'
        r'chief\s*(executive|financial|technology|operating|marketing))\b'
    ),
    # IT/Support impersonation
    "it_support": (
        r'\b(it\s*department|helpdesk|help\s*desk|tech\s*support|technical\s*support|'
        r'system\s*admin|administrator|security\s*team)\b'
    ),
    # HR impersonation
    "hr": (
        r'\b(hr\s*department|human\s*resources|payroll|benefits|employee\s*relations)\b'
    ),
    # Legal/Finance impersonation
    "legal_finance": (
        r'\b(legal\s*department|legal\s*team|finance\s*department|accounting|'
        r'accounts\s*payable|compliance)\b'
    ),
}

# Time-based anomaly indicators
_BUSINESS_HOURS_START = 8
_BUSINESS_HOURS_END = 18

# Structural anomaly patterns
_EVASION_INDICATORS = [
    # Text splitting
    (r'[a-z]\s+[a-z]\s+[a-z]\s+[a-z]', "letter_spacing_evasion"),
    # Zero-width character insertion
    (r'[\u200b\u200c\u200d\ufeff]', "zero_width_chars"),
    # Homograph characters
    (r'[αаeоcр]', "potential_homograph"),  # Cyrillic/Greek lookalikes
    # HTML entity abuse
    (r'&#\d{2,4};', "html_entity_encoding"),
    # Base64 in URLs
    (r'data:.*base64', "base64_data_url"),
]

# Targeting indicators
_TARGETING_PATTERNS = {
    "personal_info": r'\b(dear\s+[A-Z][a-z]+|mr\.?\s+[A-Z]|mrs?\.?\s+[A-Z]|ms\.?\s+[A-Z])',
    "company_reference": r'\b(your\s+company|your\s+organization|your\s+team)\b',
    "department_reference": r'\b(your\s+department|your\s+division|your\s+unit)\b',
    "role_reference": r'\b(in\s+your\s+role|as\s+a\s+[a-z]+)\b',
}

# Reply chain manipulation
_REPLY_CHAIN_PATTERNS = [
    (r'^(re:|fwd?:|fw:)\s*\1', "duplicate_reply_prefix"),
    (r'^(re:|fwd?:|fw:)\s*re:\s*re:', "excessive_reply_chain"),
    (r'^\s*[-]+\s*original\s+message\s*[-]+', "fake_original_message"),
    (r'^\s*from:\s*[^\n]+\nsent:\s*[^\n]+\nto:\s*', "fake_email_thread"),
]


def _detect_sender_impersonation(
    from_header: str,
    display_name: str,
    subject: str,
    body: str,
) -> List[BehavioralSignal]:
    """Detect sender impersonation patterns."""
    signals = []
    
    display_lower = (display_name or "").lower()
    body_lower = body.lower()
    combined = f"{display_lower} {body_lower}"
    
    for imp_type, pattern in _IMPERSONATION_PATTERNS.items():
        if re.search(pattern, combined, re.I):
            # Check if this appears legitimate
            is_suspicious = False
            evidence = []
            
            # Executive impersonation with urgency = suspicious
            if imp_type == "executive" and re.search(r'\b(urgent|asap|immediately)\b', body_lower):
                is_suspicious = True
                evidence.append("Executive role claimed with urgent request")
            
            # IT support asking for credentials = suspicious
            if imp_type == "it_support" and re.search(r'\b(password|credentials|login)\b', body_lower):
                is_suspicious = True
                evidence.append("IT support claiming to need credentials")
            
            # HR asking for personal/financial info = suspicious
            if imp_type == "hr" and re.search(r'\b(bank|social\s*security|ssn|routing)\b', body_lower):
                is_suspicious = True
                evidence.append("HR claiming to need financial information")
            
            if is_suspicious:
                signals.append(BehavioralSignal(
                    id=f"impersonation_{imp_type}",
                    name=f"{imp_type.replace('_', ' ').title()} Impersonation",
                    category="sender",
                    severity="high",
                    description=f"Possible {imp_type.replace('_', ' ')} impersonation detected",
                    confidence=0.75,
                    evidence=evidence,
                ))
    
    # Check for display name vs email domain mismatch with brand names
    brands = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook"]
    for brand in brands:
        if brand in display_lower:
            # Extract domain from from_header
            domain_match = re.search(r'@([^\s>]+)', from_header.lower())
            if domain_match:
                domain = domain_match.group(1)
                if brand not in domain and not domain.endswith(f".{brand}.com"):
                    signals.append(BehavioralSignal(
                        id=f"brand_impersonation_{brand}",
                        name=f"{brand.title()} Brand Impersonation",
                        category="sender",
                        severity="critical",
                        description=f"Display name claims {brand.title()} but domain doesn't match",
                        confidence=0.9,
                        evidence=[f"Display: {display_name}", f"Domain: {domain}"],
                    ))
    
    return signals


def _detect_timing_anomalies(
    date_header: str,
    received_headers: List[str],
) -> List[BehavioralSignal]:
    """Detect timing-based anomalies."""
    signals = []
    
    # Parse send time
    send_time = None
    if date_header:
        try:
            from email.utils import parsedate_to_datetime
            send_time = parsedate_to_datetime(date_header)
        except Exception:
            pass
    
    if send_time:
        # Check for unusual sending hours
        hour = send_time.hour
        weekday = send_time.weekday()
        
        if hour < 5 or hour > 23:
            signals.append(BehavioralSignal(
                id="unusual_send_hour",
                name="Unusual Sending Hour",
                category="timing",
                severity="low",
                description="Email sent during unusual hours (late night/early morning)",
                confidence=0.4,
                evidence=[f"Sent at {hour:02d}:00"],
            ))
        
        if weekday >= 5:  # Weekend
            signals.append(BehavioralSignal(
                id="weekend_send",
                name="Weekend Email",
                category="timing",
                severity="low",
                description="Email sent on weekend",
                confidence=0.3,
                evidence=[f"Sent on {'Saturday' if weekday == 5 else 'Sunday'}"],
            ))
    
    # Check for time manipulation in received headers
    if received_headers:
        timestamps = []
        for header in received_headers:
            try:
                # Try to extract date from Received header
                date_match = re.search(r';\s*(.+)$', header)
                if date_match:
                    from email.utils import parsedate_to_datetime
                    ts = parsedate_to_datetime(date_match.group(1).strip())
                    timestamps.append(ts)
            except Exception:
                pass
        
        # Check for time travel (earlier timestamps later in chain)
        if len(timestamps) >= 2:
            for i in range(1, len(timestamps)):
                if timestamps[i] > timestamps[i-1]:
                    time_diff = (timestamps[i] - timestamps[i-1]).total_seconds()
                    if time_diff > 3600:  # More than 1 hour "backwards"
                        signals.append(BehavioralSignal(
                            id="header_time_anomaly",
                            name="Received Header Time Anomaly",
                            category="timing",
                            severity="high",
                            description="Received headers show impossible time sequence",
                            confidence=0.8,
                            evidence=["Timestamps appear out of order"],
                        ))
                        break
    
    return signals


def _detect_evasion_tactics(
    body_text: str,
    body_html: str,
    subject: str,
) -> List[BehavioralSignal]:
    """Detect text-based evasion tactics."""
    signals = []
    combined = f"{subject} {body_text} {body_html}"
    
    for pattern, evasion_type in _EVASION_INDICATORS:
        matches = re.findall(pattern, combined, re.I)
        if matches:
            severity = "medium"
            confidence = 0.6
            
            if evasion_type in ["zero_width_chars", "potential_homograph"]:
                severity = "high"
                confidence = 0.8
            
            signals.append(BehavioralSignal(
                id=f"evasion_{evasion_type}",
                name=f"Evasion: {evasion_type.replace('_', ' ').title()}",
                category="structure",
                severity=severity,
                description=f"Text evasion technique detected: {evasion_type.replace('_', ' ')}",
                confidence=confidence,
                evidence=[f"Found {len(matches)} instances"],
            ))
    
    # Check for invisible text padding
    if body_html:
        # Count visible vs total characters
        visible_text = re.sub(r'<[^>]+>', '', body_html)
        visible_text = re.sub(r'&\w+;', ' ', visible_text)  # Remove entities
        
        if len(body_html) > 1000 and len(visible_text.strip()) < 100:
            signals.append(BehavioralSignal(
                id="high_html_to_text_ratio",
                name="High HTML to Text Ratio",
                category="structure",
                severity="medium",
                description="Email has very high HTML content relative to visible text",
                confidence=0.65,
                evidence=[f"HTML: {len(body_html)} chars, Visible: {len(visible_text.strip())} chars"],
            ))
    
    return signals


def _detect_reply_chain_manipulation(
    subject: str,
    body_text: str,
    headers: dict,
) -> List[BehavioralSignal]:
    """Detect fake reply chain manipulation."""
    signals = []
    combined = f"{subject}\n{body_text}"
    
    for pattern, manipulation_type in _REPLY_CHAIN_PATTERNS:
        if re.search(pattern, combined, re.I | re.MULTILINE):
            signals.append(BehavioralSignal(
                id=f"reply_manipulation_{manipulation_type}",
                name=f"Reply Chain Manipulation: {manipulation_type.replace('_', ' ').title()}",
                category="structure",
                severity="high",
                description="Possible fake or manipulated reply chain",
                confidence=0.75,
                evidence=[f"Pattern: {manipulation_type}"],
            ))
    
    # Check for RE:/FWD: in subject but no In-Reply-To header
    if re.match(r'^(re|fwd?|fw):', subject, re.I):
        if not headers.get('in-reply-to') and not headers.get('references'):
            signals.append(BehavioralSignal(
                id="fake_reply_prefix",
                name="Fake Reply Prefix",
                category="structure",
                severity="medium",
                description="Subject has RE:/FWD: but no threading headers",
                confidence=0.6,
                evidence=["Subject suggests reply but no In-Reply-To header"],
            ))
    
    return signals


def _detect_targeting_specificity(body_text: str) -> Tuple[str, List[str]]:
    """Determine how targeted the email is."""
    evidence = []
    score = 0
    
    body_lower = body_text.lower()
    
    for target_type, pattern in _TARGETING_PATTERNS.items():
        if re.search(pattern, body_lower, re.I):
            score += 1
            evidence.append(f"Contains {target_type.replace('_', ' ')}")
    
    # Check for specific names (not generic)
    name_pattern = r'\b(dear|hi|hello)\s+([A-Z][a-z]+)\b'
    name_matches = re.findall(name_pattern, body_text)
    if name_matches:
        names = [m[1] for m in name_matches]
        generic_names = {"customer", "user", "sir", "madam", "member", "friend"}
        non_generic = [n for n in names if n.lower() not in generic_names]
        if non_generic:
            score += 2
            evidence.append(f"Personal name used: {', '.join(non_generic[:2])}")
    
    # Determine targeting level
    if score >= 3:
        return "highly-targeted", evidence
    elif score >= 1:
        return "semi-targeted", evidence
    else:
        return "generic", evidence


def _detect_call_to_action_pressure(body_text: str) -> List[BehavioralSignal]:
    """Detect high-pressure call-to-action patterns."""
    signals = []
    body_lower = body_text.lower()
    
    # Multiple urgency + action combinations
    urgency_words = len(re.findall(r'\b(urgent|immediate|asap|now|today|quick)\b', body_lower))
    action_words = len(re.findall(r'\b(click|verify|confirm|update|act|respond|call)\b', body_lower))
    
    if urgency_words >= 2 and action_words >= 2:
        signals.append(BehavioralSignal(
            id="high_pressure_cta",
            name="High-Pressure Call to Action",
            category="interaction",
            severity="high",
            description="Multiple urgency terms combined with action demands",
            confidence=0.8,
            evidence=[
                f"{urgency_words} urgency words",
                f"{action_words} action demands"
            ],
        ))
    
    # Countdown/deadline patterns
    deadline_pattern = r'\b(within|before|by)\s+\d+\s+(hour|day|minute)'
    if re.search(deadline_pattern, body_lower):
        signals.append(BehavioralSignal(
            id="artificial_deadline",
            name="Artificial Deadline",
            category="interaction",
            severity="medium",
            description="Specific time-limited deadline creates pressure",
            confidence=0.7,
            evidence=["Time-limited deadline mentioned"],
        ))
    
    # Consequence threats
    consequence_pattern = r'\b(will\s+be|account\s+will|access\s+will)\s+(suspend|terminat|block|lock|close|delet)'
    if re.search(consequence_pattern, body_lower):
        signals.append(BehavioralSignal(
            id="consequence_threat",
            name="Consequence Threat",
            category="interaction",
            severity="high",
            description="Threatens negative consequences for inaction",
            confidence=0.75,
            evidence=["Threatens account action for non-compliance"],
        ))
    
    return signals


def analyze_behavioral_patterns(
    from_header: str,
    display_name: str,
    subject: str,
    body_text: str,
    body_html: str,
    date_header: str,
    received_headers: List[str],
    headers: dict,
) -> BehavioralAnalysisResult:
    """
    Perform comprehensive behavioral analysis on an email.
    
    Args:
        from_header: Full From header
        display_name: Display name from From header
        subject: Email subject
        body_text: Plain text body
        body_html: HTML body
        date_header: Date header value
        received_headers: List of Received headers
        headers: All headers as dict
        
    Returns:
        BehavioralAnalysisResult with all signals and assessments
    """
    result = BehavioralAnalysisResult()
    all_signals = []
    
    # Run all detection functions
    all_signals.extend(_detect_sender_impersonation(from_header, display_name, subject, body_text))
    all_signals.extend(_detect_timing_anomalies(date_header, received_headers))
    all_signals.extend(_detect_evasion_tactics(body_text, body_html, subject))
    all_signals.extend(_detect_reply_chain_manipulation(subject, body_text, headers))
    all_signals.extend(_detect_call_to_action_pressure(body_text))
    
    result.signals = all_signals
    
    # Calculate behavioral score
    for signal in all_signals:
        if signal.severity == "critical":
            result.behavioral_score += 25
        elif signal.severity == "high":
            result.behavioral_score += 15
        elif signal.severity == "medium":
            result.behavioral_score += 8
        else:
            result.behavioral_score += 3
    
    result.behavioral_score = min(result.behavioral_score, 100)
    
    # Count anomalies
    result.anomaly_count = len(all_signals)
    
    # Calculate impersonation likelihood
    impersonation_signals = [s for s in all_signals if "impersonation" in s.id]
    if impersonation_signals:
        result.impersonation_likelihood = max(s.confidence for s in impersonation_signals)
    
    # Calculate social engineering intensity
    pressure_signals = [s for s in all_signals if s.category == "interaction"]
    if pressure_signals:
        result.social_engineering_intensity = sum(s.confidence for s in pressure_signals) / len(pressure_signals)
    
    # Count evasion tactics
    result.evasion_tactics_detected = len([s for s in all_signals if "evasion" in s.id])
    
    # Determine targeting specificity
    result.targeting_specificity, targeting_evidence = _detect_targeting_specificity(body_text)
    
    # Set flags
    if result.impersonation_likelihood > 0.7:
        result.flags.append("high_impersonation_likelihood")
    if result.social_engineering_intensity > 0.6:
        result.flags.append("high_pressure_tactics")
    if result.evasion_tactics_detected >= 2:
        result.flags.append("multiple_evasion_tactics")
    if result.targeting_specificity == "highly-targeted":
        result.flags.append("highly_targeted_attack")
    
    # Calculate risk multiplier
    if result.impersonation_likelihood > 0.8 or result.evasion_tactics_detected >= 3:
        result.risk_multiplier = 1.5
    elif result.impersonation_likelihood > 0.5 or result.evasion_tactics_detected >= 2:
        result.risk_multiplier = 1.25
    elif len(all_signals) >= 5:
        result.risk_multiplier = 1.15
    
    return result

