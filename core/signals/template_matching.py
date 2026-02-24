"""
Visual Phishing Template Matching Module.

Matches email content and structure against known phishing template patterns.
Uses structural fingerprinting to identify emails that resemble known scams.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from bs4 import BeautifulSoup


@dataclass
class TemplateMatch:
    """Result of template matching."""
    template_id: str
    template_name: str
    brand_impersonated: str
    similarity_score: float  # 0.0 to 1.0
    matched_features: List[str]
    confidence: float
    description: str
    example_indicators: List[str] = field(default_factory=list)


@dataclass
class TemplateMatchResult:
    """Aggregated template matching results."""
    matches: List[TemplateMatch] = field(default_factory=list)
    best_match: Optional[TemplateMatch] = None
    structural_fingerprint: str = ""
    content_fingerprint: str = ""
    is_known_template: bool = False
    risk_score_contribution: int = 0


# Known phishing templates with their characteristics
_PHISHING_TEMPLATES = {
    # PayPal templates
    "paypal_account_limited": {
        "name": "PayPal Account Limited",
        "brand": "PayPal",
        "description": "Classic PayPal account limitation scam",
        "subject_patterns": [
            r"account.*limited",
            r"action\s+required",
            r"unusual\s+activity",
            r"verify\s+your\s+account",
            r"security\s+alert",
        ],
        "content_patterns": [
            r"account\s+(has\s+been\s+)?limited",
            r"verify\s+your\s+(identity|information)",
            r"click\s+(here|the\s+button|below)",
            r"within\s+\d+\s+(hours?|days?)",
            r"restore\s+(full\s+)?access",
        ],
        "structural_features": ["single_cta_button", "logo_header", "footer_links"],
        "example_indicators": [
            "Urgent action required language",
            "Time-limited deadline",
            "Single prominent button",
            "Asks for personal verification"
        ],
    },
    "paypal_payment_received": {
        "name": "PayPal Fake Payment",
        "brand": "PayPal",
        "description": "Fake payment notification to steal credentials",
        "subject_patterns": [
            r"payment\s+received",
            r"you('ve)?\s+(got|received)\s+\$",
            r"money\s+sent\s+to\s+you",
        ],
        "content_patterns": [
            r"you('ve)?\s+received\s+\$[\d,]+",
            r"confirm\s+(the\s+)?payment",
            r"claim\s+your\s+(money|funds)",
            r"transaction\s+id",
        ],
        "structural_features": ["payment_amount_prominent", "cta_button"],
    },
    
    # Microsoft templates
    "microsoft_password_expire": {
        "name": "Microsoft Password Expiry",
        "brand": "Microsoft",
        "description": "Fake password expiration notice",
        "subject_patterns": [
            r"password.*expir",
            r"action\s+required.*account",
            r"verify\s+your\s+microsoft",
            r"office\s*365.*security",
        ],
        "content_patterns": [
            r"password\s+(will\s+)?expir",
            r"click\s+(here\s+)?to\s+(keep|update|verify)",
            r"microsoft\s+(365|office)",
            r"within\s+\d+\s+hours?",
            r"your\s+account\s+will\s+be\s+(disabled|suspended|locked)",
        ],
        "structural_features": ["microsoft_branding", "cta_button", "expiry_warning"],
        "example_indicators": [
            "Password expiration warning",
            "Microsoft/Office 365 branding",
            "Account suspension threat",
            "Time-limited action required"
        ],
    },
    "microsoft_shared_document": {
        "name": "Microsoft Shared Document",
        "brand": "Microsoft",
        "description": "Fake OneDrive/SharePoint document share",
        "subject_patterns": [
            r"shared.*document",
            r".*shared.*with\s+you",
            r"view\s+document",
            r"onedrive.*share",
        ],
        "content_patterns": [
            r"shared\s+a\s+(document|file)",
            r"(view|open)\s+(document|file)",
            r"(onedrive|sharepoint)",
            r"click\s+to\s+(view|open|download)",
        ],
        "structural_features": ["document_icon", "preview_thumbnail", "view_button"],
    },
    
    # Apple templates
    "apple_id_locked": {
        "name": "Apple ID Locked",
        "brand": "Apple",
        "description": "Fake Apple ID suspension/lock notice",
        "subject_patterns": [
            r"apple\s*id.*locked",
            r"account.*suspended",
            r"verify\s+your\s+apple",
            r"unusual\s+(sign-?in|activity)",
        ],
        "content_patterns": [
            r"apple\s*id.*(locked|suspended|disabled)",
            r"verify\s+your\s+(identity|information)",
            r"someone\s+(tried|attempted)\s+to",
            r"update\s+(your\s+)?payment",
        ],
        "structural_features": ["apple_branding", "simple_layout", "verification_cta"],
    },
    
    # Amazon templates
    "amazon_order_problem": {
        "name": "Amazon Order Problem",
        "brand": "Amazon",
        "description": "Fake order or payment issue",
        "subject_patterns": [
            r"problem\s+with\s+(your\s+)?order",
            r"payment\s+declined",
            r"order\s+cancelled",
            r"update\s+payment",
            r"verify\s+your\s+amazon",
        ],
        "content_patterns": [
            r"problem\s+with\s+(your\s+)?(order|payment)",
            r"update\s+your\s+payment",
            r"order\s+#?\d+",
            r"within\s+\d+\s+(hours?|days?)",
            r"account\s+will\s+be\s+(suspended|closed)",
        ],
        "structural_features": ["amazon_header", "order_details", "update_button"],
    },
    
    # Netflix templates
    "netflix_payment_failed": {
        "name": "Netflix Payment Failed",
        "brand": "Netflix",
        "description": "Fake Netflix billing issue",
        "subject_patterns": [
            r"payment\s+(failed|declined)",
            r"update\s+your\s+payment",
            r"subscription.*suspend",
            r"billing\s+problem",
        ],
        "content_patterns": [
            r"payment\s+(method\s+)?(failed|declined)",
            r"update\s+your\s+(payment|billing)",
            r"membership\s+will\s+be\s+(cancelled|suspended)",
            r"within\s+\d+\s+days?",
        ],
        "structural_features": ["netflix_branding", "red_theme", "update_button"],
    },
    
    # Bank templates
    "bank_security_alert": {
        "name": "Bank Security Alert",
        "brand": "Banking",
        "description": "Generic bank security alert scam",
        "subject_patterns": [
            r"security\s+alert",
            r"unusual\s+(activity|transaction)",
            r"account.*compromised",
            r"verify\s+your\s+identity",
            r"suspicious\s+(login|activity)",
        ],
        "content_patterns": [
            r"unusual\s+(activity|transaction)",
            r"verify\s+your\s+(identity|account)",
            r"confirm\s+it\s+was\s+you",
            r"click\s+(here|below)",
            r"suspend.*(account|access)",
        ],
        "structural_features": ["security_icon", "action_required", "verify_button"],
    },
    
    # Shipping templates
    "shipping_delivery_failed": {
        "name": "Shipping Delivery Failed",
        "brand": "Shipping",
        "description": "Fake delivery failure notification",
        "subject_patterns": [
            r"delivery\s+failed",
            r"package.*delivered",
            r"shipping\s+(update|notification)",
            r"reschedule\s+delivery",
            r"track\s+your\s+package",
        ],
        "content_patterns": [
            r"delivery\s+(failed|attempted)",
            r"package\s+(could\s+not\s+be|wasn't)",
            r"reschedule\s+(your\s+)?delivery",
            r"click\s+to\s+track",
            r"pay.*delivery\s+fee",
        ],
        "structural_features": ["tracking_number", "package_icon", "reschedule_button"],
    },
    
    # Tax/IRS templates
    "tax_refund_scam": {
        "name": "Tax Refund Scam",
        "brand": "Government",
        "description": "Fake tax refund notification",
        "subject_patterns": [
            r"tax\s+refund",
            r"irs.*refund",
            r"claim\s+your\s+refund",
            r"tax\s+return.*ready",
        ],
        "content_patterns": [
            r"tax\s+refund.*\$[\d,]+",
            r"claim\s+your\s+refund",
            r"verify\s+your\s+identity",
            r"submit.*within\s+\d+\s+days?",
        ],
        "structural_features": ["government_seal", "form_fields", "submit_button"],
    },
    
    # Prize/lottery templates
    "lottery_winner": {
        "name": "Lottery Winner Scam",
        "brand": "Lottery",
        "description": "Fake lottery/prize winning notification",
        "subject_patterns": [
            r"you('ve)?\s+(won|winner)",
            r"congratulations",
            r"prize.*claim",
            r"lottery.*winner",
        ],
        "content_patterns": [
            r"won\s+\$[\d,]+",
            r"claim\s+your\s+prize",
            r"lottery\s+(winner|prize)",
            r"processing\s+fee",
            r"provide.*(bank|account)",
        ],
        "structural_features": ["celebration_graphics", "prize_amount", "claim_button"],
    },
}


def _compute_structural_fingerprint(html: str) -> str:
    """Compute a structural fingerprint of the HTML layout."""
    if not html:
        return ""
    
    try:
        soup = BeautifulSoup(html, 'lxml')
    except Exception:
        return ""
    
    features = []
    
    # Count structural elements
    features.append(f"div:{len(soup.find_all('div'))}")
    features.append(f"table:{len(soup.find_all('table'))}")
    features.append(f"img:{len(soup.find_all('img'))}")
    features.append(f"a:{len(soup.find_all('a'))}")
    features.append(f"button:{len(soup.find_all('button'))}")
    features.append(f"form:{len(soup.find_all('form'))}")
    
    # Check for common layout patterns
    if soup.find('img', {'alt': re.compile(r'logo', re.I)}):
        features.append("has_logo")
    
    if soup.find(['button', 'a'], text=re.compile(r'(click|verify|confirm|update)', re.I)):
        features.append("has_cta")
    
    if soup.find(text=re.compile(r'\$[\d,]+', re.I)):
        features.append("has_amount")
    
    # Hash the features
    feature_str = "|".join(sorted(features))
    return hashlib.md5(feature_str.encode()).hexdigest()[:16]


def _compute_content_fingerprint(text: str) -> str:
    """Compute a content fingerprint based on normalized text."""
    if not text:
        return ""
    
    # Normalize text
    normalized = text.lower()
    normalized = re.sub(r'\d+', '#', normalized)  # Replace numbers
    normalized = re.sub(r'[^\w\s]', '', normalized)  # Remove punctuation
    normalized = ' '.join(normalized.split())  # Normalize whitespace
    
    # Get word patterns
    words = normalized.split()[:50]  # First 50 words
    word_pattern = ' '.join(words)
    
    return hashlib.md5(word_pattern.encode()).hexdigest()[:16]


def _match_template(
    template: dict,
    subject: str,
    body_text: str,
    html: str,
) -> Tuple[float, List[str]]:
    """
    Calculate similarity score for a template.
    
    Returns:
        Tuple of (similarity_score, matched_features)
    """
    matched_features = []
    total_features = 0
    matched_count = 0
    
    subject_lower = subject.lower()
    body_lower = body_text.lower()
    
    # Check subject patterns
    subject_patterns = template.get("subject_patterns", [])
    total_features += len(subject_patterns)
    for pattern in subject_patterns:
        if re.search(pattern, subject_lower):
            matched_count += 1
            matched_features.append(f"subject:{pattern[:20]}")
    
    # Check content patterns
    content_patterns = template.get("content_patterns", [])
    total_features += len(content_patterns)
    for pattern in content_patterns:
        if re.search(pattern, body_lower):
            matched_count += 1
            matched_features.append(f"content:{pattern[:20]}")
    
    # Check structural features (if HTML available)
    if html:
        structural_features = template.get("structural_features", [])
        total_features += len(structural_features)
        
        try:
            soup = BeautifulSoup(html, 'lxml')
            
            for feature in structural_features:
                if feature == "single_cta_button":
                    buttons = soup.find_all(['button', 'a'], class_=re.compile(r'btn|button', re.I))
                    cta_links = soup.find_all('a', text=re.compile(r'(click|verify|confirm|update)', re.I))
                    if len(buttons) <= 2 or len(cta_links) <= 2:
                        matched_count += 1
                        matched_features.append("struct:single_cta")
                
                elif feature == "logo_header":
                    if soup.find('img', {'alt': re.compile(r'logo', re.I)}) or \
                       soup.find('img', {'src': re.compile(r'logo', re.I)}):
                        matched_count += 1
                        matched_features.append("struct:logo")
                
                elif feature == "cta_button":
                    if soup.find(['button', 'a'], text=re.compile(r'(click|verify|confirm|update|view)', re.I)):
                        matched_count += 1
                        matched_features.append("struct:cta")
                
                elif feature == "payment_amount_prominent":
                    if soup.find(text=re.compile(r'\$[\d,]+\.?\d*', re.I)):
                        matched_count += 1
                        matched_features.append("struct:amount")
                        
        except Exception:
            pass
    
    # Calculate similarity score
    similarity = matched_count / total_features if total_features > 0 else 0.0
    
    return similarity, matched_features


def match_phishing_templates(
    subject: str,
    body_text: str,
    html: str = "",
    from_header: str = "",
) -> TemplateMatchResult:
    """
    Match email against known phishing templates.
    
    Args:
        subject: Email subject
        body_text: Plain text body
        html: HTML body (optional)
        from_header: From header (optional, for brand verification)
        
    Returns:
        TemplateMatchResult with matches and scores
    """
    matches = []
    
    # Compute fingerprints
    structural_fp = _compute_structural_fingerprint(html)
    content_fp = _compute_content_fingerprint(body_text)
    
    # Try matching each template
    for template_id, template in _PHISHING_TEMPLATES.items():
        similarity, matched_features = _match_template(
            template, subject, body_text, html
        )
        
        # Only include matches above threshold
        if similarity >= 0.3:  # At least 30% match
            confidence = min(similarity * 1.2, 1.0)  # Boost confidence slightly
            
            match = TemplateMatch(
                template_id=template_id,
                template_name=template["name"],
                brand_impersonated=template["brand"],
                similarity_score=similarity,
                matched_features=matched_features,
                confidence=confidence,
                description=template.get("description", ""),
                example_indicators=template.get("example_indicators", []),
            )
            matches.append(match)
    
    # Sort by similarity score
    matches.sort(key=lambda x: x.similarity_score, reverse=True)
    
    # Get best match
    best_match = matches[0] if matches else None
    is_known = best_match is not None and best_match.similarity_score >= 0.6
    
    # Calculate risk score contribution
    risk_contribution = 0
    if best_match:
        if best_match.similarity_score >= 0.8:
            risk_contribution = 30
        elif best_match.similarity_score >= 0.6:
            risk_contribution = 20
        elif best_match.similarity_score >= 0.4:
            risk_contribution = 10
    
    return TemplateMatchResult(
        matches=matches[:5],  # Top 5 matches
        best_match=best_match,
        structural_fingerprint=structural_fp,
        content_fingerprint=content_fp,
        is_known_template=is_known,
        risk_score_contribution=risk_contribution,
    )

