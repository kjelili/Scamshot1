"""
Business Email Compromise (BEC) Detection Module.

Detects sophisticated BEC attacks including:
- Executive impersonation
- Vendor/supplier fraud
- Invoice manipulation
- Wire transfer requests
- Payment diversion
- Authority abuse patterns
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from scamshot.core.config import get_settings


@dataclass
class BECResult:
    """Results from BEC detection analysis."""
    is_bec_likely: bool = False
    bec_type: Optional[str] = None  # executive_impersonation, vendor_fraud, invoice_fraud, etc.
    confidence_score: int = 0  # 0-100
    executive_impersonation: bool = False
    payment_request_detected: bool = False
    wire_transfer_request: bool = False
    invoice_manipulation: bool = False
    vendor_impersonation: bool = False
    urgency_pressure: bool = False
    secrecy_request: bool = False
    account_change_request: bool = False
    flags: List[str] = field(default_factory=list)
    risk_score: int = 0


# Executive titles commonly impersonated
_EXECUTIVE_TITLES = {
    "ceo", "chief executive officer", "chief executive",
    "cfo", "chief financial officer", "chief finance officer",
    "cto", "chief technology officer", "chief tech officer",
    "coo", "chief operating officer", "chief operations officer",
    "ciso", "chief information security officer",
    "president", "vice president", "vp",
    "director", "managing director", "executive director",
    "chairman", "chairwoman", "chairperson",
    "owner", "founder", "co-founder",
    "partner", "managing partner", "senior partner",
    "controller", "treasurer", "comptroller",
    "general manager", "gm", "head of",
}

# Payment-related patterns
_PAYMENT_PATTERNS = [
    r"wire\s*transfer",
    r"bank\s*transfer",
    r"urgent\s*payment",
    r"immediate\s*payment",
    r"process\s*(this\s*)?(payment|transfer)",
    r"pay\s*(this\s*)?(invoice|bill)",
    r"send\s*(the\s*)?(funds|money|payment)",
    r"transfer\s*(the\s*)?(funds|money|amount)",
    r"ach\s*transfer",
    r"swift\s*transfer",
    r"remittance",
    r"(need|require)\s*payment",
    r"payment\s*(is\s*)?(due|required|needed|urgent)",
]

# Invoice/vendor fraud patterns
_INVOICE_PATTERNS = [
    r"(updated?|new|changed?|revised?)\s*(bank(ing)?|account|payment)\s*(details?|info(rmation)?)",
    r"(bank(ing)?|account|payment)\s*(details?|info(rmation)?)\s*(have\s*)?(changed?|updated?|revised?)",
    r"please\s*(use|update|note)\s*(the\s*)?(new|updated|changed)\s*(bank|account)",
    r"our\s*(bank(ing)?|account|payment)\s*(details?|info(rmation)?)\s*(has|have)\s*(changed|been\s*updated)",
    r"pay\s*to\s*(the\s*)?(following|this|new)\s*(account|bank)",
    r"attached\s*(is\s*)?(the\s*)?(updated?|new|revised?)\s*invoice",
    r"outstanding\s*(invoice|balance|payment|amount)",
    r"overdue\s*(invoice|payment|amount|balance)",
]

# Secrecy/confidentiality patterns (red flag for BEC)
_SECRECY_PATTERNS = [
    r"(keep|this\s*is)\s*(this\s*)?(confidential|private|secret|between\s*us)",
    r"(don'?t|do\s*not)\s*(tell|inform|mention|share)",
    r"(just\s*)?(between\s*)?(you\s*and\s*me|us)",
    r"(please\s*)?(don'?t|do\s*not)\s*(discuss|share|mention)",
    r"(this\s*is\s*)?(strictly\s*)?(confidential|private)",
    r"(off\s*the\s*record|quiet(ly)?)",
    r"(handle\s*this\s*)(discreetly|quietly|privately)",
    r"(reply\s*(only\s*)?to\s*(me|this\s*email))",
]

# Urgency patterns specific to BEC
_BEC_URGENCY_PATTERNS = [
    r"(need|require)\s*(this\s*)?(done|completed|processed)\s*(today|now|immediately|asap|urgently)",
    r"(must|have\s*to)\s*(be\s*)?(done|completed|processed)\s*(today|now|immediately|before)",
    r"(time\s*sensitive|urgent\s*matter|critical|extremely\s*urgent)",
    r"(i'?m|i\s*am)\s*(in\s*a\s*)?(meeting|traveling|busy|abroad|overseas)",
    r"(can'?t|cannot)\s*(call|talk|speak)\s*(right\s*now|at\s*the\s*moment)",
    r"(need|require)\s*(your\s*)?(immediate|urgent)\s*(attention|action|response)",
    r"(end\s*of\s*(the\s*)?(day|business)|eod|eob|close\s*of\s*business|cob)",
    r"(deadline\s*(is\s*)?(today|tomorrow|approaching))",
]

# Authority abuse patterns
_AUTHORITY_PATTERNS = [
    r"(this\s*is\s*)?(a\s*)?(direct\s*)?request\s*from\s*(the\s*)?(ceo|cfo|president|director|boss|management)",
    r"(i\s*am|i'?m)\s*(the\s*)?(ceo|cfo|president|owner|director)",
    r"(as\s*(the\s*)?(ceo|cfo|president|director|owner))",
    r"(on\s*behalf\s*of\s*(the\s*)?(ceo|cfo|president|director|management))",
    r"(authorized\s*by\s*(the\s*)?(ceo|cfo|president|director|board))",
    r"(executive\s*office|office\s*of\s*the\s*(ceo|president))",
    r"(i\s*personally\s*(need|require|authorize))",
]

# Gift card scam patterns (subset of BEC)
_GIFT_CARD_PATTERNS = [
    r"(buy|purchase|get)\s*(some\s*)?(gift\s*cards?|itunes\s*cards?|google\s*play\s*cards?|amazon\s*cards?)",
    r"(need|require)\s*(you\s*to\s*)?(buy|purchase|get)\s*(gift\s*cards?)",
    r"(send|email)\s*(me\s*)?(the\s*)?(gift\s*card)?\s*(codes?|numbers?|pins?)",
    r"(scratch|reveal)\s*(the\s*)?(back|codes?)",
    r"(for\s*a\s*)?(client|customer|employee)\s*(gift|surprise|reward)",
]


def _check_executive_in_header(from_header: str, display_name: str) -> bool:
    """Check if sender claims to be an executive in the From header."""
    combined = f"{from_header} {display_name}".lower()
    for title in _EXECUTIVE_TITLES:
        if title in combined:
            return True
    return False


def _count_pattern_matches(content: str, patterns: List[str]) -> int:
    """Count how many patterns match in the content."""
    count = 0
    content_lower = content.lower()
    for pattern in patterns:
        if re.search(pattern, content_lower, re.IGNORECASE):
            count += 1
    return count


def _extract_matched_patterns(content: str, patterns: List[str]) -> List[str]:
    """Extract the actual matched text for evidence."""
    matches = []
    content_lower = content.lower()
    for pattern in patterns:
        match = re.search(pattern, content_lower, re.IGNORECASE)
        if match:
            matches.append(match.group(0))
    return matches


def analyze_bec(
    from_header: str,
    display_name: str,
    subject: str,
    body: str,
    reply_to: Optional[str] = None,
) -> BECResult:
    """
    Analyze email for Business Email Compromise indicators.
    
    Args:
        from_header: Full From header value
        display_name: Extracted display name from From header
        subject: Email subject line
        body: Email body text
        reply_to: Reply-To header if present
        
    Returns:
        BECResult with detection findings
    """
    settings = get_settings()
    result = BECResult()
    
    # Combine subject and body for analysis
    full_content = f"{subject} {body}"
    
    # 1. Check for executive impersonation in From header
    if _check_executive_in_header(from_header, display_name):
        result.executive_impersonation = True
        result.flags.append(f"Executive title in sender name: '{display_name}'")
    
    # 2. Check for payment/wire transfer requests
    payment_matches = _count_pattern_matches(full_content, _PAYMENT_PATTERNS)
    if payment_matches > 0:
        result.payment_request_detected = True
        if payment_matches >= 2:
            result.wire_transfer_request = True
            result.flags.append("Multiple payment/wire transfer requests detected")
        else:
            result.flags.append("Payment request detected")
    
    # 3. Check for invoice/vendor fraud patterns
    invoice_matches = _count_pattern_matches(full_content, _INVOICE_PATTERNS)
    if invoice_matches > 0:
        result.invoice_manipulation = True
        result.flags.append("Invoice or payment detail change request detected")
    
    # 4. Check for bank account change requests
    account_change_patterns = [
        r"(change|update|new)\s*(bank|account)\s*(details?|info(rmation)?|number)",
        r"(bank|account)\s*(details?|info(rmation)?|number)\s*(change|update)",
    ]
    if _count_pattern_matches(full_content, account_change_patterns) > 0:
        result.account_change_request = True
        result.flags.append("Bank account change request detected - HIGH RISK")
    
    # 5. Check for secrecy/confidentiality requests (major red flag)
    secrecy_matches = _count_pattern_matches(full_content, _SECRECY_PATTERNS)
    if secrecy_matches > 0:
        result.secrecy_request = True
        result.flags.append("Secrecy/confidentiality request detected - BEC indicator")
    
    # 6. Check for BEC-specific urgency patterns
    urgency_matches = _count_pattern_matches(full_content, _BEC_URGENCY_PATTERNS)
    if urgency_matches > 0:
        result.urgency_pressure = True
        result.flags.append("Urgency pressure tactics detected")
    
    # 7. Check for authority abuse patterns
    authority_matches = _count_pattern_matches(full_content, _AUTHORITY_PATTERNS)
    if authority_matches > 0:
        result.flags.append("Authority/executive name-dropping detected")
    
    # 8. Check for gift card scam patterns
    gift_card_matches = _count_pattern_matches(full_content, _GIFT_CARD_PATTERNS)
    if gift_card_matches > 0:
        result.flags.append("Gift card purchase request detected - common BEC tactic")
    
    # 9. Check for reply-to mismatch (common in BEC)
    if reply_to and from_header:
        from_domain = from_header.split("@")[-1].strip(">").lower() if "@" in from_header else ""
        reply_domain = reply_to.split("@")[-1].strip(">").lower() if "@" in reply_to else ""
        if from_domain and reply_domain and from_domain != reply_domain:
            result.flags.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")
    
    # Calculate confidence score and determine BEC type
    confidence = 0
    
    if result.executive_impersonation:
        confidence += 25
    if result.payment_request_detected:
        confidence += 20
    if result.wire_transfer_request:
        confidence += 15
    if result.invoice_manipulation:
        confidence += 20
    if result.account_change_request:
        confidence += 30
    if result.secrecy_request:
        confidence += 25
    if result.urgency_pressure:
        confidence += 15
    if authority_matches > 0:
        confidence += 15
    if gift_card_matches > 0:
        confidence += 25
    
    result.confidence_score = min(confidence, 100)
    
    # Determine BEC type
    if result.confidence_score >= 40:
        result.is_bec_likely = True
        
        if gift_card_matches > 0:
            result.bec_type = "gift_card_scam"
        elif result.account_change_request or result.invoice_manipulation:
            result.bec_type = "vendor_invoice_fraud"
        elif result.executive_impersonation and (result.payment_request_detected or result.wire_transfer_request):
            result.bec_type = "ceo_fraud"
        elif result.wire_transfer_request:
            result.bec_type = "wire_transfer_fraud"
        else:
            result.bec_type = "general_bec"
    
    # Calculate risk score
    risk = 0
    if result.is_bec_likely:
        risk += 30
    if result.bec_type == "ceo_fraud":
        risk += 20
    if result.bec_type == "vendor_invoice_fraud":
        risk += 25
    if result.account_change_request:
        risk += 20
    if result.secrecy_request:
        risk += 15
    
    result.risk_score = min(risk, 100)
    
    return result

