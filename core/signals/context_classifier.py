"""
Email Context Classification Module.

Classifies emails into categories to enable context-aware scoring:
- Marketing: Newsletters, promotions, announcements
- Transactional: Receipts, confirmations, notifications
- Personal: Individual to individual communication
- Business: B2B, internal communications
- Automated: System-generated, alerts, notifications
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple


class EmailContext(str, Enum):
    """Email context categories."""
    MARKETING = "marketing"
    TRANSACTIONAL = "transactional"
    PERSONAL = "personal"
    BUSINESS = "business"
    AUTOMATED = "automated"
    UNKNOWN = "unknown"


@dataclass
class ContextClassification:
    """Result of email context classification."""
    primary_context: EmailContext
    confidence: float  # 0.0 to 1.0
    secondary_context: Optional[EmailContext] = None
    signals: List[str] = field(default_factory=list)
    
    # Context-specific flags
    is_bulk_mail: bool = False
    is_newsletter: bool = False
    is_promotional: bool = False
    is_receipt: bool = False
    is_notification: bool = False
    is_alert: bool = False
    
    # Scoring adjustments based on context
    hidden_text_adjustment: float = 1.0  # Multiplier for hidden text score
    tracking_pixel_adjustment: float = 1.0
    urgency_adjustment: float = 1.0
    unknown_domain_adjustment: float = 1.0


# Marketing indicators
_MARKETING_HEADERS = [
    "list-unsubscribe", "list-id", "x-campaign", "x-mailer",
    "x-mailchimp", "x-sendgrid", "x-sg-eid", "x-mc-user",
    "x-constantcontact", "x-hubspot", "x-marketo", "feedback-id"
]

_MARKETING_PATTERNS = [
    r"unsubscribe",
    r"email\s+preferences",
    r"manage\s+subscription",
    r"view\s+(in|this\s+email\s+in)\s+browser",
    r"add\s+us\s+to\s+your\s+address\s+book",
    r"(weekly|daily|monthly)\s+(digest|newsletter|update)",
    r"special\s+offer",
    r"\d+%\s+off",
    r"limited\s+time",
    r"exclusive\s+deal",
    r"shop\s+now",
    r"buy\s+now",
    r"order\s+now",
    r"free\s+shipping",
]

# Transactional indicators
_TRANSACTIONAL_PATTERNS = [
    r"order\s+(confirmation|confirmed|#\d+)",
    r"purchase\s+receipt",
    r"payment\s+(received|confirmed|processed)",
    r"shipping\s+(confirmation|update|notification)",
    r"delivery\s+(update|notification|confirmed)",
    r"your\s+order\s+has\s+(shipped|been\s+shipped)",
    r"tracking\s+(number|information|#)",
    r"invoice\s+#?\d+",
    r"receipt\s+for\s+your\s+(purchase|payment|order)",
    r"subscription\s+(renewed|activated|confirmed)",
    r"password\s+(reset|changed|updated)",
    r"(account|login)\s+(verification|confirmed|created)",
    r"two.?factor\s+authentication",
    r"security\s+code",
    r"verification\s+code",
]

# Personal email indicators
_PERSONAL_PATTERNS = [
    r"^(hi|hey|hello|dear)\s+[a-z]+",
    r"hope\s+(you('re|r)|this\s+finds\s+you)",
    r"how\s+(are|have)\s+you\s+been",
    r"(talk|speak|catch\s+up)\s+soon",
    r"let\s+me\s+know",
    r"get\s+back\s+to\s+(me|you)",
    r"(miss|love|thinking\s+of)\s+you",
    r"(thanks|thank\s+you)\s+for\s+(your\s+time|getting\s+back)",
]

# Business email indicators
_BUSINESS_PATTERNS = [
    r"(meeting|call)\s+(scheduled|invitation|request)",
    r"(project|proposal|contract|agreement)\s+(update|review|attached)",
    r"(quarterly|annual|monthly)\s+report",
    r"(board|team|staff)\s+meeting",
    r"(deadline|due\s+date|timeline)",
    r"(budget|forecast|revenue|sales)",
    r"please\s+(review|approve|sign|confirm)",
    r"attached\s+(please\s+find|is|are)",
    r"(FYI|for\s+your\s+(information|review))",
    r"(per\s+our|as\s+discussed|following\s+up)",
    r"(RE:|FW:|Fwd:)",
]

# Automated/System email indicators
_AUTOMATED_PATTERNS = [
    r"do\s+not\s+reply",
    r"no.?reply@",
    r"automated\s+(message|notification|email)",
    r"this\s+(is\s+an?\s+)?automated",
    r"(system|server)\s+(alert|notification|message)",
    r"(backup|cron|scheduled)\s+(job|task|report)",
    r"(error|exception|failure)\s+(report|notification)",
    r"(log|audit)\s+(report|summary)",
]

# Bulk mail headers
_BULK_MAIL_HEADERS = [
    "precedence", "x-priority", "x-msmail-priority",
    "x-auto-response-suppress", "auto-submitted"
]


def _check_patterns(text: str, patterns: List[str]) -> List[str]:
    """Check text against a list of regex patterns."""
    matches = []
    text_lower = text.lower()
    for pattern in patterns:
        if re.search(pattern, text_lower, re.IGNORECASE):
            matches.append(pattern)
    return matches


def _count_header_matches(headers: dict, header_list: List[str]) -> int:
    """Count how many headers from the list are present."""
    count = 0
    for header in header_list:
        if header.lower() in headers:
            count += 1
    return count


def classify_email_context(
    subject: str,
    body_text: str,
    from_header: str,
    headers: dict,
) -> ContextClassification:
    """
    Classify email context based on content and headers.
    
    Args:
        subject: Email subject line
        body_text: Plain text body content
        from_header: From header value
        headers: Dictionary of all headers
        
    Returns:
        ContextClassification with context type and confidence
    """
    signals = []
    scores = {
        EmailContext.MARKETING: 0.0,
        EmailContext.TRANSACTIONAL: 0.0,
        EmailContext.PERSONAL: 0.0,
        EmailContext.BUSINESS: 0.0,
        EmailContext.AUTOMATED: 0.0,
    }
    
    combined_text = f"{subject} {body_text}"
    from_lower = from_header.lower()
    
    # Check marketing indicators
    marketing_headers = _count_header_matches(headers, _MARKETING_HEADERS)
    if marketing_headers > 0:
        scores[EmailContext.MARKETING] += marketing_headers * 15
        signals.append(f"marketing_headers:{marketing_headers}")
    
    marketing_matches = _check_patterns(combined_text, _MARKETING_PATTERNS)
    if marketing_matches:
        scores[EmailContext.MARKETING] += len(marketing_matches) * 10
        signals.extend([f"marketing:{m[:20]}" for m in marketing_matches[:3]])
    
    # Check transactional indicators
    transactional_matches = _check_patterns(combined_text, _TRANSACTIONAL_PATTERNS)
    if transactional_matches:
        scores[EmailContext.TRANSACTIONAL] += len(transactional_matches) * 12
        signals.extend([f"transactional:{m[:20]}" for m in transactional_matches[:3]])
    
    # Check personal indicators
    personal_matches = _check_patterns(combined_text, _PERSONAL_PATTERNS)
    if personal_matches:
        scores[EmailContext.PERSONAL] += len(personal_matches) * 10
        signals.extend([f"personal:{m[:20]}" for m in personal_matches[:3]])
    
    # Personal emails often from free email providers
    free_email_domains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com"]
    if any(domain in from_lower for domain in free_email_domains):
        scores[EmailContext.PERSONAL] += 5
        signals.append("free_email_provider")
    
    # Check business indicators
    business_matches = _check_patterns(combined_text, _BUSINESS_PATTERNS)
    if business_matches:
        scores[EmailContext.BUSINESS] += len(business_matches) * 10
        signals.extend([f"business:{m[:20]}" for m in business_matches[:3]])
    
    # Check automated indicators
    automated_matches = _check_patterns(combined_text, _AUTOMATED_PATTERNS)
    if automated_matches:
        scores[EmailContext.AUTOMATED] += len(automated_matches) * 12
        signals.extend([f"automated:{m[:20]}" for m in automated_matches[:3]])
    
    if "noreply" in from_lower or "no-reply" in from_lower:
        scores[EmailContext.AUTOMATED] += 20
        signals.append("noreply_sender")
    
    # Check bulk mail headers
    bulk_headers = _count_header_matches(headers, _BULK_MAIL_HEADERS)
    if bulk_headers > 0:
        scores[EmailContext.MARKETING] += bulk_headers * 10
        scores[EmailContext.AUTOMATED] += bulk_headers * 5
        signals.append(f"bulk_headers:{bulk_headers}")
    
    # Determine primary context
    max_score = max(scores.values())
    if max_score == 0:
        primary_context = EmailContext.UNKNOWN
        confidence = 0.5
    else:
        primary_context = max(scores, key=scores.get)
        # Normalize confidence (0-1 scale)
        confidence = min(max_score / 100, 1.0)
    
    # Determine secondary context
    sorted_contexts = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    secondary_context = None
    if len(sorted_contexts) > 1 and sorted_contexts[1][1] > 20:
        secondary_context = sorted_contexts[1][0]
    
    # Set context-specific flags
    is_bulk_mail = bulk_headers > 0 or "list-unsubscribe" in str(headers).lower()
    is_newsletter = "newsletter" in combined_text.lower() or "digest" in combined_text.lower()
    is_promotional = any(p in combined_text.lower() for p in ["% off", "special offer", "limited time", "shop now"])
    is_receipt = any(p in combined_text.lower() for p in ["receipt", "order confirmation", "payment received"])
    is_notification = "notification" in combined_text.lower() or "alert" in combined_text.lower()
    is_alert = "alert" in combined_text.lower() or "warning" in combined_text.lower()
    
    # Calculate scoring adjustments based on context
    hidden_text_adj = 1.0
    tracking_adj = 1.0
    urgency_adj = 1.0
    unknown_domain_adj = 1.0
    
    if primary_context == EmailContext.MARKETING:
        # Marketing emails commonly have hidden text, tracking pixels
        hidden_text_adj = 0.3  # Reduce hidden text penalty by 70%
        tracking_adj = 0.1    # Reduce tracking pixel penalty by 90%
        urgency_adj = 0.5     # Reduce urgency penalty by 50%
    elif primary_context == EmailContext.TRANSACTIONAL:
        # Transactional emails may have tracking but urgency is suspicious
        hidden_text_adj = 0.5
        tracking_adj = 0.3
        urgency_adj = 1.2     # Increase urgency penalty for transactional
    elif primary_context == EmailContext.AUTOMATED:
        # Automated emails commonly have tracking
        hidden_text_adj = 0.5
        tracking_adj = 0.2
    elif primary_context == EmailContext.PERSONAL:
        # Personal emails shouldn't have marketing features
        hidden_text_adj = 1.5  # Increase penalty for personal
        tracking_adj = 1.5
    elif primary_context == EmailContext.BUSINESS:
        # Business emails - standard scoring
        pass
    
    return ContextClassification(
        primary_context=primary_context,
        confidence=confidence,
        secondary_context=secondary_context,
        signals=signals,
        is_bulk_mail=is_bulk_mail,
        is_newsletter=is_newsletter,
        is_promotional=is_promotional,
        is_receipt=is_receipt,
        is_notification=is_notification,
        is_alert=is_alert,
        hidden_text_adjustment=hidden_text_adj,
        tracking_pixel_adjustment=tracking_adj,
        urgency_adjustment=urgency_adj,
        unknown_domain_adjustment=unknown_domain_adj,
    )

