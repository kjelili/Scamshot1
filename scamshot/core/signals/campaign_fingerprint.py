"""
Campaign Fingerprinting and Similar Email Detection Module.

Creates unique fingerprints for phishing campaigns to:
- Identify emails from the same campaign
- Track phishing campaign evolution
- Enable community threat sharing
- Detect template-based attacks
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse


@dataclass
class CampaignFingerprint:
    """Unique fingerprint for a phishing campaign."""
    # Primary fingerprint (stable across minor variations)
    campaign_hash: str = ""
    
    # Component hashes for partial matching
    structure_hash: str = ""  # HTML structure
    url_pattern_hash: str = ""  # URL patterns
    subject_template_hash: str = ""  # Subject line template
    content_pattern_hash: str = ""  # Content patterns
    
    # Human-readable campaign indicators
    campaign_indicators: List[str] = field(default_factory=list)
    
    # Template detection
    is_template_based: bool = False
    template_type: Optional[str] = None  # e.g., "microsoft_365", "paypal_verify", etc.
    
    # Similarity scores (if comparing to known campaigns)
    similarity_scores: Dict[str, float] = field(default_factory=dict)
    
    # Campaign metadata
    estimated_campaign_age: Optional[str] = None
    variant_indicators: List[str] = field(default_factory=list)


@dataclass
class FingerprintResult:
    """Results from campaign fingerprinting analysis."""
    fingerprint: CampaignFingerprint = field(default_factory=CampaignFingerprint)
    known_campaign_match: bool = False
    matched_campaign_name: Optional[str] = None
    confidence_score: int = 0
    flags: List[str] = field(default_factory=list)
    risk_score: int = 0


# Known phishing templates and their indicators
_KNOWN_TEMPLATES: Dict[str, Dict] = {
    "microsoft_365_signin": {
        "indicators": [
            "microsoft", "office 365", "sign in", "password expired",
            "unusual sign-in", "verify your account", "action required",
            "security alert", "account suspended"
        ],
        "url_patterns": ["login.microsoftonline", "office.com", "microsoft.com"],
        "subject_patterns": [
            r"(unusual|suspicious)\s*(sign-?in|activity)",
            r"password\s*(expir|reset|chang)",
            r"(action|immediate)\s*required",
            r"account\s*(suspen|verif|secur)",
        ]
    },
    "paypal_verify": {
        "indicators": [
            "paypal", "verify", "confirm", "limited access",
            "account restricted", "update payment", "unusual activity"
        ],
        "url_patterns": ["paypal.com", "paypal-"],
        "subject_patterns": [
            r"(account|access)\s*(limit|restrict|suspend)",
            r"(verify|confirm)\s*(your\s*)?(account|identity)",
            r"unusual\s*activity",
        ]
    },
    "amazon_order": {
        "indicators": [
            "amazon", "order", "shipment", "delivery",
            "purchase", "confirm", "cancel", "prime"
        ],
        "url_patterns": ["amazon.com", "amazon-"],
        "subject_patterns": [
            r"(your\s*)?(order|purchase)\s*(confirm|cancel|ship)",
            r"delivery\s*(update|issue|problem)",
            r"prime\s*(member|subscription)",
        ]
    },
    "bank_alert": {
        "indicators": [
            "bank", "account", "suspicious", "transaction",
            "verify", "security", "fraud", "alert"
        ],
        "url_patterns": [],  # Too many to list
        "subject_patterns": [
            r"(suspicious|unusual)\s*(transaction|activity|access)",
            r"(security|fraud)\s*alert",
            r"(verify|confirm)\s*(your\s*)?(account|transaction)",
            r"account\s*(lock|suspend|restrict)",
        ]
    },
    "delivery_notification": {
        "indicators": [
            "fedex", "ups", "dhl", "usps", "delivery", "package",
            "shipment", "tracking", "customs", "reschedule"
        ],
        "url_patterns": ["fedex", "ups", "dhl", "usps"],
        "subject_patterns": [
            r"(package|delivery|shipment)\s*(notification|update|issue)",
            r"(track|reschedule)\s*(your\s*)?(package|delivery)",
            r"customs\s*(clear|fee|hold)",
        ]
    },
    "tech_support": {
        "indicators": [
            "virus", "malware", "detected", "infected", "security",
            "microsoft support", "call", "toll-free", "expired"
        ],
        "url_patterns": [],
        "subject_patterns": [
            r"(virus|malware|threat)\s*detected",
            r"(computer|device)\s*(infected|compromised)",
            r"(call|contact)\s*(support|us|now)",
        ]
    },
    "invoice_payment": {
        "indicators": [
            "invoice", "payment", "due", "overdue", "attached",
            "pending", "wire", "transfer", "remittance"
        ],
        "url_patterns": [],
        "subject_patterns": [
            r"(invoice|payment)\s*(attached|due|overdue|pending)",
            r"(urgent|immediate)\s*payment",
            r"(wire|bank)\s*transfer",
        ]
    },
    "lottery_prize": {
        "indicators": [
            "congratulations", "winner", "lottery", "prize",
            "million", "selected", "claim", "inheritance"
        ],
        "url_patterns": [],
        "subject_patterns": [
            r"congratulations.*winner",
            r"(lottery|prize)\s*(winner|notification)",
            r"(claim|collect)\s*(your\s*)?(prize|winnings)",
            r"(million|thousand)\s*(dollar|pound|euro)",
        ]
    },
    "document_shared": {
        "indicators": [
            "document", "shared", "onedrive", "google drive",
            "dropbox", "view", "download", "file"
        ],
        "url_patterns": ["onedrive", "drive.google", "dropbox"],
        "subject_patterns": [
            r"(document|file)\s*(shared|sent)",
            r"(view|download)\s*(document|file)",
            r"shared\s*(a\s*)?(document|file|folder)",
        ]
    },
    "voicemail_notification": {
        "indicators": [
            "voicemail", "voice message", "missed call",
            "audio", "listen", "play", "recording"
        ],
        "url_patterns": [],
        "subject_patterns": [
            r"(new\s*)?voicemail",
            r"missed\s*call",
            r"voice\s*message",
        ]
    },
}


def _normalize_text(text: str) -> str:
    """Normalize text for fingerprinting."""
    # Convert to lowercase
    text = text.lower()
    # Remove extra whitespace
    text = re.sub(r'\s+', ' ', text)
    # Remove common variable elements (names, dates, numbers)
    text = re.sub(r'\b\d+\b', '[NUM]', text)
    text = re.sub(r'\$\d+\.?\d*', '[AMOUNT]', text)
    text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', '[EMAIL]', text)
    # Remove specific user names (common patterns)
    text = re.sub(r'dear\s+[a-z]+', 'dear [NAME]', text)
    text = re.sub(r'hello\s+[a-z]+', 'hello [NAME]', text)
    text = re.sub(r'hi\s+[a-z]+', 'hi [NAME]', text)
    return text.strip()


def _extract_url_patterns(urls: List[str]) -> List[str]:
    """Extract domain patterns from URLs."""
    patterns = []
    for url in urls:
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            # Extract base domain pattern
            parts = domain.split('.')
            if len(parts) >= 2:
                # Get the main domain (without subdomains)
                main_domain = '.'.join(parts[-2:])
                patterns.append(main_domain)
                # Also capture subdomains that might be part of phishing
                if len(parts) > 2:
                    patterns.append(parts[0])  # First subdomain
            # Capture path patterns
            path = parsed.path.lower()
            if path and path != '/':
                path_parts = [p for p in path.split('/') if p][:2]
                if path_parts:
                    patterns.append('/'.join(path_parts))
        except:
            continue
    return list(set(patterns))


def _hash_component(component: str) -> str:
    """Create a stable hash for a component."""
    normalized = _normalize_text(component)
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


def _match_template(subject: str, body: str, urls: List[str]) -> Optional[str]:
    """Match email against known phishing templates."""
    full_content = f"{subject} {body}".lower()
    
    best_match = None
    best_score = 0
    
    for template_name, template in _KNOWN_TEMPLATES.items():
        score = 0
        
        # Check indicators
        for indicator in template["indicators"]:
            if indicator in full_content:
                score += 1
        
        # Check subject patterns
        for pattern in template["subject_patterns"]:
            if re.search(pattern, subject.lower(), re.IGNORECASE):
                score += 3
        
        # Check URL patterns
        for url in urls:
            url_lower = url.lower()
            for url_pattern in template.get("url_patterns", []):
                if url_pattern in url_lower:
                    score += 2
        
        if score > best_score and score >= 3:  # Minimum threshold
            best_score = score
            best_match = template_name
    
    return best_match


def _calculate_structure_hash(body: str) -> str:
    """Calculate a hash based on email structure."""
    # Extract structural elements
    structure = []
    
    # Count paragraphs
    paragraphs = len(re.findall(r'\n\n|\r\n\r\n', body))
    structure.append(f"p:{paragraphs}")
    
    # Count links
    links = len(re.findall(r'https?://', body))
    structure.append(f"l:{links}")
    
    # Count sentences (approximate)
    sentences = len(re.findall(r'[.!?]', body))
    structure.append(f"s:{sentences}")
    
    # Approximate word count bucket
    words = len(body.split())
    word_bucket = words // 50  # Group by 50 words
    structure.append(f"w:{word_bucket}")
    
    # Check for common structural elements
    if re.search(r'click\s*(here|below|this|button)', body, re.IGNORECASE):
        structure.append("cta")
    if re.search(r'https?://\S+\.(jpg|png|gif|jpeg)', body, re.IGNORECASE):
        structure.append("img")
    if re.search(r'©|copyright|all rights reserved', body, re.IGNORECASE):
        structure.append("footer")
    
    return hashlib.sha256('|'.join(structure).encode()).hexdigest()[:16]


def generate_fingerprint(
    subject: str,
    body: str,
    from_header: str,
    urls: List[str],
    html_content: Optional[str] = None,
) -> FingerprintResult:
    """
    Generate a campaign fingerprint for an email.
    
    Args:
        subject: Email subject line
        body: Email body text
        from_header: From header value
        urls: List of URLs found in the email
        html_content: Optional HTML content
        
    Returns:
        FingerprintResult with fingerprint and analysis
    """
    result = FingerprintResult()
    fp = CampaignFingerprint()
    
    # Generate component hashes
    fp.subject_template_hash = _hash_component(subject)
    fp.content_pattern_hash = _hash_component(body[:500])  # First 500 chars
    fp.structure_hash = _calculate_structure_hash(body)
    
    # Generate URL pattern hash
    url_patterns = _extract_url_patterns(urls)
    if url_patterns:
        fp.url_pattern_hash = hashlib.sha256('|'.join(sorted(url_patterns)).encode()).hexdigest()[:16]
    
    # Create combined campaign hash
    combined = f"{fp.structure_hash}|{fp.subject_template_hash}|{fp.content_pattern_hash}"
    if fp.url_pattern_hash:
        combined += f"|{fp.url_pattern_hash}"
    fp.campaign_hash = hashlib.sha256(combined.encode()).hexdigest()[:32]
    
    # Match against known templates
    matched_template = _match_template(subject, body, urls)
    if matched_template:
        fp.is_template_based = True
        fp.template_type = matched_template
        result.known_campaign_match = True
        result.matched_campaign_name = matched_template
        result.flags.append(f"Matches known phishing template: {matched_template.replace('_', ' ').title()}")
        
        # Add specific indicators
        template = _KNOWN_TEMPLATES.get(matched_template, {})
        found_indicators = []
        full_content = f"{subject} {body}".lower()
        for indicator in template.get("indicators", []):
            if indicator in full_content:
                found_indicators.append(indicator)
        if found_indicators:
            fp.campaign_indicators = found_indicators[:5]  # Top 5
    
    # Detect variant indicators
    variant_markers = []
    
    # Check for random strings (often used to bypass filters)
    if re.search(r'[a-f0-9]{20,}', body):
        variant_markers.append("Contains tracking ID")
    
    # Check for encoded content
    if re.search(r'[A-Za-z0-9+/]{30,}={0,2}', body):
        variant_markers.append("Contains base64-like content")
    
    # Check for personalization tokens
    if re.search(r'\{[a-z_]+\}|\$\{[a-z_]+\}|%[A-Z_]+%', body):
        variant_markers.append("Contains template variables")
    
    fp.variant_indicators = variant_markers
    if variant_markers:
        result.flags.append(f"Campaign variant markers: {', '.join(variant_markers)}")
    
    # Calculate confidence score
    confidence = 0
    
    if fp.is_template_based:
        confidence += 40
    if fp.campaign_indicators:
        confidence += len(fp.campaign_indicators) * 5
    if fp.url_pattern_hash:
        confidence += 15
    if fp.variant_indicators:
        confidence += 10
    
    result.confidence_score = min(confidence, 100)
    
    # Calculate risk score
    risk = 0
    if fp.is_template_based:
        risk += 25
    if matched_template in ["bank_alert", "microsoft_365_signin", "paypal_verify"]:
        risk += 15  # Higher risk for financial/credential templates
    if "tracking ID" in str(variant_markers):
        risk += 5
    
    result.risk_score = min(risk, 50)  # Cap at 50 as this is supporting evidence
    
    result.fingerprint = fp
    
    return result


def compare_fingerprints(fp1: CampaignFingerprint, fp2: CampaignFingerprint) -> float:
    """
    Compare two fingerprints and return similarity score (0-1).
    
    Args:
        fp1: First fingerprint
        fp2: Second fingerprint
        
    Returns:
        Similarity score between 0 and 1
    """
    score = 0.0
    weights = {
        "campaign_hash": 0.5,
        "structure_hash": 0.2,
        "subject_template_hash": 0.15,
        "url_pattern_hash": 0.15,
    }
    
    if fp1.campaign_hash == fp2.campaign_hash:
        score += weights["campaign_hash"]
    if fp1.structure_hash == fp2.structure_hash:
        score += weights["structure_hash"]
    if fp1.subject_template_hash == fp2.subject_template_hash:
        score += weights["subject_template_hash"]
    if fp1.url_pattern_hash and fp2.url_pattern_hash and fp1.url_pattern_hash == fp2.url_pattern_hash:
        score += weights["url_pattern_hash"]
    
    return score

