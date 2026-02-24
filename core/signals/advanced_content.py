"""Advanced content analysis: grammar, templates, social engineering detection."""
from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


@dataclass
class GrammarAnalysisResult:
    """Result from grammar analysis."""
    error_count: int = 0
    error_types: List[str] = field(default_factory=list)
    language_detected: str = "unknown"
    is_mixed_language: bool = False
    spelling_errors: int = 0
    flags: List[str] = field(default_factory=list)


@dataclass
class TemplateMatchResult:
    """Result from known phishing template matching."""
    matched_templates: List[str] = field(default_factory=list)
    confidence: float = 0.0
    matched_phrases: List[str] = field(default_factory=list)


@dataclass
class SocialEngineeringResult:
    """Result from social engineering detection."""
    tactics_detected: List[str] = field(default_factory=list)
    urgency_score: int = 0  # 0-10
    authority_score: int = 0  # 0-10
    fear_score: int = 0  # 0-10
    greed_score: int = 0  # 0-10
    curiosity_score: int = 0  # 0-10
    flags: List[str] = field(default_factory=list)


@dataclass
class AdvancedContentResult:
    """Combined result from advanced content analysis."""
    grammar: GrammarAnalysisResult = field(default_factory=GrammarAnalysisResult)
    template_match: TemplateMatchResult = field(default_factory=TemplateMatchResult)
    social_engineering: SocialEngineeringResult = field(default_factory=SocialEngineeringResult)
    flags: List[str] = field(default_factory=list)
    risk_score_contribution: int = 0


# Enhanced social engineering patterns (expanded)
_ENHANCED_SOCIAL_ENGINEERING_PATTERNS = {
    # Authority impersonation
    r'(?:we|our|the)\s+(?:security|fraud|compliance|legal|it)\s+(?:team|department|division)': 4,
    r'(?:this\s+is\s+)?(?:an?\s+)?(?:official|urgent|important|critical|immediate)\s+(?:notice|alert|warning|message|communication)': 4,
    r'(?:from|signed\s+by)\s+(?:the\s+)?(?:ceo|president|director|manager|executive)': 4,
    
    # Urgency and scarcity
    r'(?:act\s+)?(?:now|immediately|urgently|asap|right\s+away|within\s+\d+\s+(?:hours?|minutes?|days?))': 3,
    r'(?:limited\s+time|expires?\s+(?:soon|today|tomorrow)|only\s+\d+\s+(?:hours?|days?)\s+left)': 3,
    r'(?:final\s+)?(?:notice|warning|reminder|chance|opportunity)': 3,
    r'(?:your\s+)?(?:account|access|service)\s+(?:will\s+be|has\s+been)\s+(?:suspended|locked|closed|terminated|disabled)': 4,
    
    # Fear and consequences
    r'(?:if\s+you\s+)?(?:fail\s+to|don\'?t|do\s+not)\s+(?:respond|act|verify|update|confirm)': 3,
    r'(?:consequences|penalties|fines|legal\s+action|account\s+closure)': 3,
    r'(?:unauthorized|suspicious|fraudulent|illegal)\s+(?:activity|access|transaction|login)': 4,
    r'(?:security\s+breach|data\s+leak|compromised\s+account)': 4,
    
    # Trust and verification
    r'(?:verify|confirm|validate|authenticate)\s+(?:your\s+)?(?:account|identity|information|details|credentials)': 4,
    r'(?:click\s+(?:here|below|the\s+(?:link|button))|follow\s+this\s+link)\s+to\s+(?:verify|update|confirm|restore)': 4,
    r'(?:log\s+in|sign\s+in|access)\s+(?:to|your)\s+(?:verify|update|confirm|secure)': 3,
    
    # Reward and greed
    r'(?:congratulations|you\s+have\s+(?:won|been\s+selected|qualified)|you\s+are\s+(?:eligible|winner))': 2,
    r'(?:claim\s+your|receive\s+your|get\s+your)\s+(?:prize|reward|bonus|refund|payment)': 2,
    r'(?:free|bonus|discount|offer|promotion)\s+(?:limited\s+time|expires\s+soon)': 2,
    
    # Curiosity and information seeking
    r'(?:see\s+what|check\s+out|view\s+your|see\s+attached|open\s+this)': 1,
    r'(?:someone\s+)?(?:tried\s+to|attempted\s+to)\s+(?:access|log\s+in\s+to|hack)': 3,
}

# Common phishing phrases (weighted by suspicion level)
_PHISHING_PHRASES = {
    # Critical (4 points) - Almost certainly phishing
    r'your\s+account\s+(has\s+been|will\s+be)\s+(permanently\s+)?(suspended|locked|closed|disabled)': 4,
    r'(enter|provide|confirm)\s+your\s+(password|credentials|login)': 4,
    r'click\s+(here|below|the\s+(link|button))\s+to\s+(verify|update|confirm)\s+your\s+(account|identity)': 4,
    r'(we|your\s+bank)\s+detected\s+(suspicious|unauthorized|fraudulent)': 4,
    r'reset\s+your\s+password\s+(immediately|now|within)': 4,
    
    # High confidence (3 points)
    r'verify\s+your\s+(account|identity|information)': 3,
    r'confirm\s+your\s+(account|identity|password)': 3,
    r'suspended?\s+(account|access)': 3,
    r'unusual\s+(activity|login|sign-?in)': 3,
    r'update\s+your\s+(payment|billing|card)': 3,
    r'click\s+(here|below|the\s+link)\s+to\s+verify': 3,
    r'security\s+(alert|warning|notice)': 3,
    r'unauthorized\s+(access|transaction|activity)': 3,
    r'restore\s+(full\s+)?access': 3,
    r'limited\s+access\s+until': 3,
    
    # Medium confidence (2 points)
    r'dear\s+(valued\s+)?customer': 2,
    r'dear\s+(sir|madam|user)': 2,
    r'act\s+(now|immediately|quickly)': 2,
    r'within\s+\d+\s+(hours?|days?)': 2,
    r'failure\s+to\s+(respond|act|verify)': 2,
    r'limited\s+time\s+(offer|only)': 2,
    r'congratulations[!]?\s+you': 2,
    r'you\s+have\s+(won|been\s+selected)': 2,
    r'important\s+(notice|update|information)': 2,
    r'action\s+required': 2,
    r'final\s+(notice|warning|reminder)': 2,
    r'your\s+account\s+security': 2,
    r'protect\s+your\s+account': 2,
    
    # Lower confidence (1 point)
    r'kindly\s+': 1,
    r'do\s+the\s+needful': 1,
    r'revert\s+back': 1,
    r'your\s+earliest\s+convenience': 1,
    r'attached\s+herewith': 1,
    r'please\s+find\s+attached': 1,
    r'as\s+per\s+our': 1,
    r'humbly\s+request': 1,
}

# Social engineering tactics patterns
_URGENCY_PATTERNS = [
    r'\b(urgent|immediately|asap|right\s+now|within\s+\d+\s+hours?)\b',
    r'\b(act\s+now|don\'t\s+delay|time\s+sensitive|expires?\s+soon)\b',
    r'\b(final\s+(notice|warning|reminder))\b',
    r'\b(last\s+chance|limited\s+time)\b',
]

_AUTHORITY_PATTERNS = [
    r'\b(official\s+notice|security\s+team|fraud\s+department)\b',
    r'\b(legal\s+action|law\s+enforcement|authorities)\b',
    r'\b(management|administration|compliance)\b',
    r'\b(ceo|cfo|president|director)\b',
    r'\b(irs|fbi|police|government)\b',
]

_FEAR_PATTERNS = [
    r'\b(suspended|terminated|closed|locked)\b',
    r'\b(unauthorized|illegal|fraudulent)\b',
    r'\b(legal\s+action|prosecution|lawsuit)\b',
    r'\b(lose\s+access|permanent\s+loss)\b',
    r'\b(security\s+breach|compromised)\b',
]

_GREED_PATTERNS = [
    r'\b(congratulations|you\s+won|winner)\b',
    r'\b(prize|reward|bonus|cashback)\b',
    r'\b(free|complimentary|no\s+cost)\b',
    r'\b(exclusive\s+offer|special\s+deal)\b',
    r'\b(\$\d+[,\d]*|\d+\s*dollars?)\b',
]

_CURIOSITY_PATTERNS = [
    r'\b(see\s+attached|check\s+this\s+out|look\s+at\s+this)\b',
    r'\b(you\s+won\'t\s+believe|shocking|amazing)\b',
    r'\b(secret|confidential|private)\b',
    r'\b(click\s+to\s+(see|view|reveal))\b',
]

# Common grammar errors in phishing emails
_GRAMMAR_PATTERNS = [
    (r'\b(your\s+your|the\s+the|is\s+is|to\s+to)\b', 'word_repetition'),
    (r'\b(i\s+is|we\s+was|they\s+is|he\s+are)\b', 'subject_verb_disagreement'),
    (r'[.!?]\s*[a-z]', 'missing_capitalization'),
    (r'\s{2,}', 'multiple_spaces'),
    (r'[!]{2,}', 'excessive_exclamation'),
    (r'[?]{2,}', 'excessive_question_marks'),
    (r'\b(alot|atleast|aswell|incase)\b', 'common_misspelling'),
    (r'[,]\s*[,]', 'double_punctuation'),
    (r'\b(recieve|seperate|occured|definately)\b', 'common_misspelling'),
]

# Known phishing email templates
_PHISHING_TEMPLATES = {
    'paypal_verification': [
        'paypal', 'verify', 'account', 'unusual activity', 'confirm'
    ],
    'microsoft_security': [
        'microsoft', 'security', 'sign-in', 'password', 'verify'
    ],
    'apple_id': [
        'apple', 'id', 'locked', 'verify', 'payment'
    ],
    'bank_alert': [
        'bank', 'account', 'suspicious', 'verify', 'transaction'
    ],
    'tax_refund': [
        'irs', 'refund', 'tax', 'claim', 'verify'
    ],
    'shipping_notification': [
        'delivery', 'package', 'tracking', 'customs', 'fee'
    ],
    'lottery_scam': [
        'winner', 'lottery', 'prize', 'claim', 'million'
    ],
    'tech_support': [
        'virus', 'detected', 'call', 'support', 'infected'
    ],
    'invoice_scam': [
        'invoice', 'payment', 'overdue', 'attached', 'urgent'
    ],
    'gift_card_scam': [
        'gift card', 'purchase', 'urgent', 'boss', 'need'
    ],
}


def _count_pattern_matches(text: str, patterns: List[str]) -> int:
    """Count how many patterns match in text."""
    text_lower = text.lower()
    count = 0
    for pattern in patterns:
        if re.search(pattern, text_lower, re.I):
            count += 1
    return count


def _analyze_grammar(text: str) -> GrammarAnalysisResult:
    """Analyze text for grammar issues."""
    result = GrammarAnalysisResult()
    
    if not text or len(text) < 50:
        return result
    
    # Check for common grammar errors
    for pattern, error_type in _GRAMMAR_PATTERNS:
        matches = re.findall(pattern, text, re.I)
        if matches:
            result.error_count += len(matches)
            if error_type not in result.error_types:
                result.error_types.append(error_type)
    
    # Detect language (simple heuristic)
    ascii_ratio = sum(1 for c in text if ord(c) < 128) / max(1, len(text))
    result.language_detected = "en" if ascii_ratio > 0.9 else "mixed/other"
    
    # Check for mixed language indicators
    if ascii_ratio < 0.95 and ascii_ratio > 0.7:
        result.is_mixed_language = True
        result.flags.append("mixed_language")
    
    # Try language detection if available
    try:
        from langdetect import detect_langs
        detected = detect_langs(text[:1000])
        if len(detected) > 1 and detected[1].prob > 0.2:
            result.is_mixed_language = True
            result.flags.append("multiple_languages_detected")
    except ImportError:
        pass
    except Exception:
        pass
    
    # Set flags based on error count
    if result.error_count > 10:
        result.flags.append("many_grammar_errors")
    elif result.error_count > 5:
        result.flags.append("some_grammar_errors")
    
    return result


def _match_phishing_templates(text: str) -> TemplateMatchResult:
    """Match text against known phishing templates."""
    result = TemplateMatchResult()
    text_lower = text.lower()
    
    for template_name, keywords in _PHISHING_TEMPLATES.items():
        matched_count = sum(1 for kw in keywords if kw.lower() in text_lower)
        match_ratio = matched_count / len(keywords)
        
        if match_ratio >= 0.6:  # 60% keyword match
            result.matched_templates.append(template_name)
            result.confidence = max(result.confidence, match_ratio)
    
    # Check for phishing phrases
    total_score = 0
    for pattern, weight in _PHISHING_PHRASES.items():
        if re.search(pattern, text_lower, re.I):
            total_score += weight
            match = re.search(pattern, text_lower, re.I)
            if match:
                result.matched_phrases.append(match.group(0)[:50])
    
    # Adjust confidence based on phrase score
    if total_score > 5:
        result.confidence = max(result.confidence, 0.8)
    elif total_score > 3:
        result.confidence = max(result.confidence, 0.6)
    
    return result


def _detect_social_engineering(text: str) -> SocialEngineeringResult:
    """Detect social engineering tactics in text.
    
    Enhanced with advanced pattern matching for sophisticated social engineering attacks.
    """
    result = SocialEngineeringResult()
    
    if not text:
        return result
    
    text_lower = text.lower()
    
    # Enhanced: Check advanced social engineering patterns first
    advanced_se_score = 0
    for pattern, weight in _ENHANCED_SOCIAL_ENGINEERING_PATTERNS.items():
        if re.search(pattern, text_lower, re.I):
            advanced_se_score += weight
            # Categorize by pattern type
            if 'authority' in pattern or 'ceo' in pattern or 'executive' in pattern:
                result.authority_score = min(result.authority_score + weight, 10)
                if "authority_impersonation" not in result.tactics_detected:
                    result.tactics_detected.append("authority_impersonation")
            if 'urgent' in pattern or 'immediately' in pattern or 'act now' in pattern:
                result.urgency_score = min(result.urgency_score + weight, 10)
                if "urgency" not in result.tactics_detected:
                    result.tactics_detected.append("urgency")
            if 'fear' in pattern or 'consequences' in pattern or 'breach' in pattern:
                result.fear_score = min(result.fear_score + weight, 10)
                if "fear_tactics" not in result.tactics_detected:
                    result.tactics_detected.append("fear_tactics")
            if 'verify' in pattern or 'confirm' in pattern or 'authenticate' in pattern:
                result.authority_score = min(result.authority_score + weight, 10)
                if "verification_request" not in result.tactics_detected:
                    result.tactics_detected.append("verification_request")
            if 'congratulations' in pattern or 'won' in pattern or 'prize' in pattern:
                result.greed_score = min(result.greed_score + weight, 10)
                if "greed_appeal" not in result.tactics_detected:
                    result.tactics_detected.append("greed_appeal")
    
    # Score urgency (0-10) - enhanced with advanced patterns
    urgency_matches = _count_pattern_matches(text_lower, _URGENCY_PATTERNS)
    result.urgency_score = min(result.urgency_score + (urgency_matches * 2), 10)
    if urgency_matches > 0 and "urgency" not in result.tactics_detected:
        result.tactics_detected.append("urgency")
    
    # Score authority (0-10) - enhanced
    authority_matches = _count_pattern_matches(text_lower, _AUTHORITY_PATTERNS)
    result.authority_score = min(result.authority_score + (authority_matches * 2), 10)
    if authority_matches > 0 and "authority_impersonation" not in result.tactics_detected:
        result.tactics_detected.append("authority_impersonation")
    
    # Score fear (0-10) - enhanced
    fear_matches = _count_pattern_matches(text_lower, _FEAR_PATTERNS)
    result.fear_score = min(result.fear_score + (fear_matches * 2), 10)
    if fear_matches > 0 and "fear_tactics" not in result.tactics_detected:
        result.tactics_detected.append("fear_tactics")
    
    # Score greed (0-10)
    greed_matches = _count_pattern_matches(text_lower, _GREED_PATTERNS)
    result.greed_score = min(result.greed_score + (greed_matches * 2), 10)
    if greed_matches > 0 and "greed_appeal" not in result.tactics_detected:
        result.tactics_detected.append("greed_appeal")
    
    # Score curiosity (0-10)
    curiosity_matches = _count_pattern_matches(text_lower, _CURIOSITY_PATTERNS)
    result.curiosity_score = min(curiosity_matches * 3, 10)
    if curiosity_matches > 0:
        result.tactics_detected.append("curiosity_hook")
    
    # Flag high advanced SE score
    if advanced_se_score >= 10:
        result.flags.append("high_advanced_social_engineering")
    
    # Set flags based on combined score (including advanced patterns)
    total_score = (
        result.urgency_score + result.authority_score + 
        result.fear_score + result.greed_score + result.curiosity_score
    )
    
    if total_score > 20:
        result.flags.append("high_social_engineering")
    elif total_score > 10:
        result.flags.append("moderate_social_engineering")
    
    # Specific combination flags
    if result.urgency_score >= 5 and result.fear_score >= 5:
        result.flags.append("urgency_fear_combo")
    
    if result.authority_score >= 5 and result.urgency_score >= 5:
        result.flags.append("authority_urgency_combo")
    
    # Set flags based on combined score
    total_score = (
        result.urgency_score + result.authority_score + 
        result.fear_score + result.greed_score + result.curiosity_score
    )
    
    if total_score > 20:
        result.flags.append("high_social_engineering")
    elif total_score > 10:
        result.flags.append("moderate_social_engineering")
    
    # Specific combination flags
    if result.urgency_score >= 5 and result.fear_score >= 5:
        result.flags.append("urgency_fear_combo")
    
    if result.authority_score >= 5 and result.urgency_score >= 5:
        result.flags.append("authority_urgency_combo")
    
    return result


def analyze_advanced_content(
    text: str,
    subject: str = ""
) -> AdvancedContentResult:
    """Perform advanced content analysis.
    
    Args:
        text: Email body text
        subject: Email subject line
        
    Returns:
        AdvancedContentResult with analysis findings
    """
    result = AdvancedContentResult()
    
    # Combine subject and body for analysis
    full_text = f"{subject}\n{text}" if subject else text
    
    # Grammar analysis
    result.grammar = _analyze_grammar(full_text)
    result.flags.extend(result.grammar.flags)
    
    # Template matching
    result.template_match = _match_phishing_templates(full_text)
    if result.template_match.matched_templates:
        result.flags.append("matches_phishing_template")
        for template in result.template_match.matched_templates:
            result.flags.append(f"template_{template}")
    
    # Social engineering detection
    result.social_engineering = _detect_social_engineering(full_text)
    result.flags.extend(result.social_engineering.flags)
    
    # Calculate risk score
    risk_score = 0
    
    # Grammar errors contribute
    if result.grammar.error_count > 10:
        risk_score += 15
    elif result.grammar.error_count > 5:
        risk_score += 8
    
    # Template matches are high risk
    if result.template_match.matched_templates:
        risk_score += int(result.template_match.confidence * 25)
    
    # Social engineering tactics
    se = result.social_engineering
    if "high_social_engineering" in se.flags:
        risk_score += 20
    elif "moderate_social_engineering" in se.flags:
        risk_score += 10
    
    if "urgency_fear_combo" in se.flags:
        risk_score += 15
    
    if "authority_urgency_combo" in se.flags:
        risk_score += 12
    
    result.risk_score_contribution = min(risk_score, 50)
    
    return result


def quick_content_check(text: str) -> Dict[str, Any]:
    """Quick content check without full analysis."""
    flags = []
    
    text_lower = text.lower()
    
    # Quick phrase check
    suspicious_count = 0
    for pattern, weight in _PHISHING_PHRASES.items():
        if re.search(pattern, text_lower, re.I):
            suspicious_count += weight
    
    if suspicious_count > 5:
        flags.append("high_phishing_indicators")
    elif suspicious_count > 2:
        flags.append("some_phishing_indicators")
    
    # Quick urgency check
    urgency = _count_pattern_matches(text_lower, _URGENCY_PATTERNS)
    if urgency >= 2:
        flags.append("urgency_detected")
    
    # Quick fear check
    fear = _count_pattern_matches(text_lower, _FEAR_PATTERNS)
    if fear >= 2:
        flags.append("fear_detected")
    
    return {
        "suspicious_phrase_score": suspicious_count,
        "urgency_indicators": urgency,
        "fear_indicators": fear,
        "flags": flags
    }

