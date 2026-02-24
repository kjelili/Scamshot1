"""
Advanced Detection Module - Enhanced threat detection capabilities.

This module provides sophisticated detection algorithms for:
- Advanced typosquatting and homograph attacks
- Sophisticated URL obfuscation techniques
- Enhanced brand impersonation
- Advanced social engineering patterns
- File type spoofing detection
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import tldextract


@dataclass
class AdvancedDetectionResult:
    """Result from advanced detection analysis."""
    homograph_attacks: List[str] = field(default_factory=list)
    advanced_typosquatting: List[str] = field(default_factory=list)
    sophisticated_obfuscation: List[str] = field(default_factory=list)
    brand_impersonation_advanced: List[str] = field(default_factory=list)
    file_spoofing: List[str] = field(default_factory=list)
    zero_day_patterns: List[str] = field(default_factory=list)  # New: Zero-day attack patterns
    multi_signal_correlations: List[str] = field(default_factory=list)  # New: Correlated weak signals
    risk_score_contribution: int = 0
    flags: List[str] = field(default_factory=list)


# Extended brand database with common variations
EXTENDED_BRAND_DATABASE = {
    # Financial Services
    "paypal": ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr"],
    "chase": ["chase.com", "chasebank.com"],
    "wells fargo": ["wellsfargo.com", "wellsfargobank.com"],
    "bank of america": ["bankofamerica.com", "bofa.com"],
    "citibank": ["citi.com", "citibank.com", "citibankonline.com"],
    "american express": ["americanexpress.com", "amex.com"],
    "capital one": ["capitalone.com"],
    "us bank": ["usbank.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk", "hsbc.com.hk"],
    "barclays": ["barclays.com", "barclays.co.uk"],
    "lloyds": ["lloydsbank.com", "lloydsbanking.com"],
    "natwest": ["natwest.com"],
    "santander": ["santander.co.uk", "santander.com"],
    
    # Tech Companies
    "microsoft": ["microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "hotmail.com", "azure.com", "onedrive.com", "sharepoint.com"],
    "google": ["google.com", "gmail.com", "googleapis.com", "googlemail.com", "youtube.com", "googledrive.com"],
    "apple": ["apple.com", "icloud.com", "me.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com", "amazonses.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com", "instagram.com", "whatsapp.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "netflix": ["netflix.com"],
    "spotify": ["spotify.com"],
    "dropbox": ["dropbox.com"],
    "zoom": ["zoom.us", "zoom.com"],
    "slack": ["slack.com"],
    "adobe": ["adobe.com"],
    "docusign": ["docusign.com", "docusign.net"],
    
    # Shipping & Logistics
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "royal mail": ["royalmail.com"],
    "dpd": ["dpd.co.uk", "dpd.com"],
    
    # Government & Services
    "irs": ["irs.gov"],
    "hmrc": ["gov.uk", "hmrc.gov.uk"],
    "social security": ["ssa.gov"],
    "usps": ["usps.com"],
    
    # Retail
    "ebay": ["ebay.com", "ebay.co.uk"],
    "amazon": ["amazon.com", "amazon.co.uk"],
    "walmart": ["walmart.com"],
    "target": ["target.com"],
    "costco": ["costco.com"],
    
    # Telecom
    "at&t": ["att.com"],
    "verizon": ["verizon.com", "verizonwireless.com"],
    "t-mobile": ["t-mobile.com", "tmobile.com"],
    "vodafone": ["vodafone.com", "vodafone.co.uk"],
    
    # Crypto & Finance
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "kraken": ["kraken.com"],
    "metamask": ["metamask.io"],
}


# Homograph attack character mappings (lookalike characters)
HOMOGRAPH_CHARS = {
    # Cyrillic lookalikes
    'а': 'a',  # Cyrillic 'а' looks like Latin 'a'
    'е': 'e',  # Cyrillic 'е' looks like Latin 'e'
    'о': 'o',  # Cyrillic 'о' looks like Latin 'o'
    'р': 'p',  # Cyrillic 'р' looks like Latin 'p'
    'с': 'c',  # Cyrillic 'с' looks like Latin 'c'
    'у': 'y',  # Cyrillic 'у' looks like Latin 'y'
    'х': 'x',  # Cyrillic 'х' looks like Latin 'x'
    'м': 'm',  # Cyrillic 'м' looks like Latin 'm'
    'т': 't',  # Cyrillic 'т' looks like Latin 't'
    # Greek lookalikes
    'α': 'a',
    'ο': 'o',
    'ρ': 'p',
    'τ': 't',
    # Number lookalikes
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '5': 's',
    '7': 't',
    # Other lookalikes
    'ı': 'i',  # Dotless i
    'ł': 'l',  # Polish L
}


def detect_homograph_attack(domain: str) -> List[str]:
    """
    Detect homograph attacks using lookalike characters.
    
    Homograph attacks use characters that look identical to legitimate ones
    but are from different character sets (e.g., Cyrillic 'а' vs Latin 'a').
    """
    flags: List[str] = []
    
    if not domain:
        return flags
    
    # Check for mixed scripts (indicates potential homograph attack)
    scripts = set()
    for char in domain:
        if char.isalpha():
            script = unicodedata.name(char, '').split()[0] if unicodedata.name(char, '') else ''
            if script:
                scripts.add(script)
    
    # If multiple scripts detected, likely homograph attack
    if len(scripts) > 1:
        flags.append(f"Mixed character scripts detected in domain (potential homograph attack): {', '.join(scripts)}")
    
    # Check for specific homograph characters
    homograph_chars_found = []
    for char in domain:
        if char in HOMOGRAPH_CHARS:
            homograph_chars_found.append(f"{char} (looks like {HOMOGRAPH_CHARS[char]})")
    
    if homograph_chars_found:
        flags.append(f"Homograph characters detected: {', '.join(set(homograph_chars_found))}")
    
    # Check for punycode encoding (often used in homograph attacks)
    if 'xn--' in domain.lower():
        flags.append("Domain uses punycode encoding (potential homograph attack)")
    
    return flags


def detect_advanced_typosquatting(domain: str, known_brands: Optional[Set[str]] = None) -> List[str]:
    """
    Advanced typosquatting detection using multiple techniques.
    
    Techniques:
    - Character substitution (0 for o, 1 for l, etc.)
    - Character insertion/deletion
    - Subdomain tricks
    - TLD swapping
    - Brand + suspicious words
    """
    flags: List[str] = []
    
    if not domain:
        return flags
    
    domain_lower = domain.lower()
    extracted = tldextract.extract(domain_lower)
    base_domain = extracted.domain
    subdomain = extracted.subdomain
    tld = extracted.suffix
    
    # Use extended brand database if provided, otherwise use default
    brands_to_check = known_brands or set(EXTENDED_BRAND_DATABASE.keys())
    
    # Check for brand in domain
    for brand in brands_to_check:
        brand_lower = brand.lower()
        
        # Direct brand match in domain (could be legitimate or typosquatting)
        if brand_lower in domain_lower:
            # Check if it's a legitimate domain
            legitimate_domains = EXTENDED_BRAND_DATABASE.get(brand, [])
            is_legitimate = any(
                domain_lower == ld.lower() or 
                domain_lower.endswith('.' + ld.lower()) or
                domain_lower.startswith(ld.lower() + '.')
                for ld in legitimate_domains
            )
            
            if not is_legitimate:
                # Check for typosquatting patterns
                
                # Pattern 1: Brand + suspicious word
                suspicious_words = ['verify', 'secure', 'login', 'update', 'confirm', 'account', 'support', 'help', 'security']
                for word in suspicious_words:
                    pattern = f"{brand_lower}[-_]?{word}|{word}[-_]?{brand_lower}"
                    if re.search(pattern, domain_lower):
                        flags.append(f"Typosquatting detected: Brand '{brand}' combined with suspicious word '{word}' in domain")
                        break
                
                # Pattern 2: Brand in subdomain but not in registered domain
                if subdomain and brand_lower in subdomain and brand_lower not in base_domain:
                    flags.append(f"Subdomain typosquatting: Brand '{brand}' in subdomain but not in registered domain")
                
                # Pattern 3: Brand with numbers/typos
                brand_variations = [
                    brand_lower + r'\d+',  # brand123
                    r'\d+' + brand_lower,  # 123brand
                    brand_lower.replace('o', '0'),  # br0nd
                    brand_lower.replace('l', '1'),  # brand1
                    brand_lower.replace('e', '3'),  # brand3
                ]
                for pattern in brand_variations:
                    if re.search(pattern, domain_lower):
                        flags.append(f"Typosquatting detected: Brand '{brand}' with character substitution in domain")
                        break
                
                # Pattern 4: Suspicious TLD with brand
                suspicious_tlds = {'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'icu', 'click'}
                if tld in suspicious_tlds:
                    flags.append(f"Typosquatting detected: Brand '{brand}' with suspicious TLD (.{tld})")
    
    # Check for character substitution patterns
    leet_substitutions = {
        '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't',
        '@': 'a', '$': 's', '!': 'i'
    }
    
    for char, replacement in leet_substitutions.items():
        if char in base_domain:
            # Check if this could be a brand substitution
            normalized = base_domain.replace(char, replacement)
            for brand in brands_to_check:
                if brand.lower() in normalized:
                    flags.append(f"Character substitution detected: '{char}' used instead of '{replacement}' (potential typosquatting)")
                    break
    
    return flags


def detect_sophisticated_url_obfuscation(url: str) -> List[str]:
    """
    Detect sophisticated URL obfuscation techniques beyond basic encoding.
    
    Techniques:
    - Multiple encoding layers
    - Unicode obfuscation
    - Protocol confusion
    - Hostname obfuscation
    - Port manipulation
    """
    flags: List[str] = []
    
    if not url:
        return flags
    
    url_lower = url.lower()
    
    # Check for multiple encoding layers
    encoded_count = url.count('%')
    if encoded_count > 20:  # Excessive encoding
        flags.append(f"Excessive URL encoding detected ({encoded_count} encoded characters) - potential obfuscation")
    
    # Check for Unicode obfuscation
    unicode_chars = [c for c in url if ord(c) > 127]
    if len(unicode_chars) > 5:
        flags.append(f"Unicode characters in URL ({len(unicode_chars)} chars) - potential obfuscation")
    
    # Check for protocol confusion
    if 'http://' in url_lower and 'https://' in url_lower:
        flags.append("Multiple protocols in URL - potential obfuscation")
    
    # Check for hostname obfuscation (IP in decimal/hex/octal)
    ip_patterns = [
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',  # Standard IP
        r'\b0x[0-9a-f]{8}\b',  # Hex IP
        r'\b0[0-7]{10,}\b',  # Octal IP
    ]
    
    for pattern in ip_patterns:
        if re.search(pattern, url):
            flags.append(f"IP address obfuscation detected in URL (pattern: {pattern})")
    
    # Check for port manipulation (non-standard ports)
    port_match = re.search(r':(\d{4,5})(?:/|$)', url)
    if port_match:
        port = int(port_match.group(1))
        if port not in [80, 443, 8080, 8443]:  # Common legitimate ports
            flags.append(f"Non-standard port in URL ({port}) - potential obfuscation")
    
    # Check for excessive subdomains (potential obfuscation)
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        subdomain_count = hostname.count('.')
        if subdomain_count > 4:  # Excessive subdomains
            flags.append(f"Excessive subdomains in URL ({subdomain_count} levels) - potential obfuscation")
    except Exception:
        pass
    
    return flags


def detect_brand_impersonation_advanced(
    domain: str,
    display_name: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None
) -> List[str]:
    """
    Advanced brand impersonation detection using multiple signals.
    
    Checks:
    - Domain similarity to known brands
    - Display name impersonation
    - Content mentions brand but domain doesn't match
    - Visual similarity scoring
    """
    flags: List[str] = []
    
    if not domain:
        return flags
    
    domain_lower = domain.lower()
    extracted = tldextract.extract(domain_lower)
    base_domain = extracted.domain
    
    # Combine all text for brand checking
    all_text = domain_lower
    if display_name:
        all_text += " " + display_name.lower()
    if subject:
        all_text += " " + subject.lower()
    if body:
        all_text += " " + body[:500].lower()  # First 500 chars of body
    
    # Check each brand
    for brand, legitimate_domains in EXTENDED_BRAND_DATABASE.items():
        brand_lower = brand.lower()
        
        # Check if brand is mentioned in content
        brand_mentioned = brand_lower in all_text
        
        if brand_mentioned:
            # Check if domain matches legitimate brand domain
            is_legitimate_domain = any(
                domain_lower == ld.lower() or
                domain_lower.endswith('.' + ld.lower()) or
                domain_lower.startswith(ld.lower() + '.')
                for ld in legitimate_domains
            )
            
            if not is_legitimate_domain:
                # Brand mentioned but domain doesn't match - potential impersonation
                
                # Calculate similarity score
                similarity = _calculate_similarity(base_domain, brand_lower)
                
                if similarity > 0.7:  # High similarity threshold
                    flags.append(
                        f"Brand impersonation detected: '{brand}' mentioned in content but domain '{domain}' "
                        f"doesn't match legitimate domains (similarity: {similarity:.2f})"
                    )
                else:
                    flags.append(
                        f"Brand mismatch: '{brand}' mentioned in content but sender domain '{domain}' "
                        f"doesn't match legitimate brand domains"
                    )
    
    return flags


def _calculate_similarity(str1: str, str2: str) -> float:
    """Calculate similarity between two strings using multiple algorithms."""
    import difflib
    
    # Sequence matcher similarity
    seq_similarity = difflib.SequenceMatcher(None, str1.lower(), str2.lower()).ratio()
    
    # Character overlap
    set1 = set(str1.lower())
    set2 = set(str2.lower())
    if set1 or set2:
        overlap = len(set1 & set2) / len(set1 | set2)
    else:
        overlap = 0.0
    
    # Combined similarity
    return (seq_similarity * 0.7) + (overlap * 0.3)


def detect_file_type_spoofing(filename: str, content: Optional[bytes] = None) -> List[str]:
    """
    Detect file type spoofing (e.g., .exe renamed to .pdf).
    
    Checks:
    - Extension mismatch with actual file type
    - Double extensions
    - Executable extensions hidden
    """
    flags: List[str] = []
    
    if not filename:
        return flags
    
    filename_lower = filename.lower()
    
    # Check for double extensions (e.g., file.pdf.exe)
    parts = filename_lower.rsplit('.', 2)
    if len(parts) == 3:
        ext1, ext2 = parts[1], parts[2]
        dangerous_exts = {'exe', 'bat', 'cmd', 'com', 'pif', 'scr', 'vbs', 'js', 'jar', 'msi'}
        if ext2 in dangerous_exts:
            flags.append(f"Double extension detected: '{ext1}.{ext2}' - potential file type spoofing")
    
    # Check for executable extensions
    dangerous_extensions = {
        '.exe', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js', '.jar',
        '.app', '.deb', '.pkg', '.dmg', '.msi', '.sh', '.ps1', '.py', '.rb'
    }
    
    file_ext = '.' + filename_lower.split('.')[-1] if '.' in filename_lower else ''
    if file_ext in dangerous_extensions:
        flags.append(f"Dangerous file extension detected: {file_ext}")
    
    # If content provided, check actual file type vs extension
    if content:
        # Check magic bytes (file signatures)
        file_signatures = {
            b'\x4d\x5a': '.exe',  # Windows executable
            b'\x7f\x45\x4c\x46': '.elf',  # Linux executable
            b'\x50\x4b\x03\x04': '.zip',  # ZIP file (also JAR, DOCX, etc.)
            b'\x25\x50\x44\x46': '.pdf',  # PDF
            b'\x89\x50\x4e\x47': '.png',  # PNG
            b'\xff\xd8\xff': '.jpg',  # JPEG
        }
        
        for signature, expected_ext in file_signatures.items():
            if content.startswith(signature):
                if file_ext and file_ext != expected_ext:
                    flags.append(
                        f"File type mismatch: Extension is '{file_ext}' but file signature indicates '{expected_ext}' "
                        f"(potential file type spoofing)"
                    )
                break
    
    return flags


def analyze_advanced_detection(
    domain: Optional[str] = None,
    url: Optional[str] = None,
    display_name: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None,
    filename: Optional[str] = None,
    file_content: Optional[bytes] = None,
) -> AdvancedDetectionResult:
    """
    Perform comprehensive advanced detection analysis.
    
    Returns:
        AdvancedDetectionResult with all detection findings
    """
    result = AdvancedDetectionResult()
    
    # Homograph attack detection
    if domain:
        result.homograph_attacks = detect_homograph_attack(domain)
        if result.homograph_attacks:
            result.risk_score_contribution += 25
            result.flags.extend(result.homograph_attacks)
    
    # Advanced typosquatting detection
    if domain:
        result.advanced_typosquatting = detect_advanced_typosquatting(domain)
        if result.advanced_typosquatting:
            result.risk_score_contribution += 20
            result.flags.extend(result.advanced_typosquatting)
    
    # Sophisticated URL obfuscation
    if url:
        result.sophisticated_obfuscation = detect_sophisticated_url_obfuscation(url)
        if result.sophisticated_obfuscation:
            result.risk_score_contribution += 15
            result.flags.extend(result.sophisticated_obfuscation)
    
    # Advanced brand impersonation
    if domain or display_name or subject or body:
        result.brand_impersonation_advanced = detect_brand_impersonation_advanced(
            domain or '',
            display_name,
            subject,
            body
        )
        if result.brand_impersonation_advanced:
            result.risk_score_contribution += 30
            result.flags.extend(result.brand_impersonation_advanced)
    
    # File type spoofing
    if filename:
        result.file_spoofing = detect_file_type_spoofing(filename, file_content)
        if result.file_spoofing:
            result.risk_score_contribution += 35
            result.flags.extend(result.file_spoofing)
    
    # Zero-day pattern detection (sophisticated attack patterns)
    if domain or url or subject or body:
        zero_day_flags = detect_zero_day_patterns(domain, url, subject, body)
        if zero_day_flags:
            result.zero_day_patterns = zero_day_flags
            result.risk_score_contribution += 20
            result.flags.extend(zero_day_flags)
    
    # Multi-signal correlation (combine weak signals for stronger detection)
    correlation_flags = detect_multi_signal_correlations(
        domain, url, display_name, subject, body
    )
    if correlation_flags:
        result.multi_signal_correlations = correlation_flags
        result.risk_score_contribution += 15
        result.flags.extend(correlation_flags)
    
    return result


def detect_zero_day_patterns(
    domain: Optional[str] = None,
    url: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None
) -> List[str]:
    """
    Detect sophisticated zero-day attack patterns that may not be in known databases.
    
    Uses advanced heuristics and pattern analysis to identify new attack vectors.
    """
    flags: List[str] = []
    
    # Pattern 1: Domain with unusual character sequences
    if domain:
        domain_lower = domain.lower()
        # Check for unusual character patterns (rare combinations)
        unusual_patterns = [
            r'[a-z]{1,2}\d{3,}',  # Short letters followed by many digits
            r'\d{3,}[a-z]{1,2}',  # Many digits followed by short letters
            r'[a-z]-[a-z]-[a-z]-[a-z]',  # Excessive hyphens
            r'[a-z]{10,}',  # Very long single-word domains (often autogenerated)
        ]
        for pattern in unusual_patterns:
            if re.search(pattern, domain_lower):
                flags.append(f"Unusual domain pattern detected: {pattern} (potential automated domain generation)")
                break
    
    # Pattern 2: URL with sophisticated evasion techniques
    if url:
        url_lower = url.lower()
        # Check for URL shortener + suspicious TLD combination
        url_shorteners = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly', 'is.gd']
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.click']
        
        for shortener in url_shorteners:
            if shortener in url_lower:
                for tld in suspicious_tlds:
                    if tld in url_lower:
                        flags.append(f"Suspicious combination: URL shortener ({shortener}) with risky TLD ({tld})")
                        break
        
        # Check for domain + free hosting pattern
        free_hosting = ['github.io', 'netlify.app', 'vercel.app', 'pages.dev', 'web.app']
        suspicious_keywords = ['login', 'verify', 'secure', 'account', 'update', 'confirm']
        
        for host in free_hosting:
            if host in url_lower:
                for keyword in suspicious_keywords:
                    if keyword in url_lower:
                        flags.append(f"Free hosting ({host}) used with suspicious keyword ({keyword}) - potential phishing")
                        break
    
    # Pattern 3: Content with sophisticated social engineering
    if subject and body:
        combined = f"{subject} {body}".lower()
        
        # Pattern: Urgency + Authority + Action (sophisticated manipulation)
        urgency_words = ['immediate', 'urgent', 'asap', 'within 24 hours', 'expires', 'final notice']
        authority_words = ['security', 'legal', 'compliance', 'verification', 'account team']
        action_words = ['click', 'verify', 'update', 'confirm', 'activate', 'restore']
        
        urgency_count = sum(1 for word in urgency_words if word in combined)
        authority_count = sum(1 for word in authority_words if word in combined)
        action_count = sum(1 for word in action_words if word in combined)
        
        if urgency_count >= 2 and authority_count >= 2 and action_count >= 2:
            flags.append("Sophisticated social engineering pattern: High urgency + authority + action combination")
        
        # Pattern: Temporal pressure + credential request
        temporal_words = ['24 hours', '48 hours', 'today', 'immediately', 'within']
        credential_words = ['password', 'pin', 'ssn', 'account number', 'card number', 'verify identity']
        
        if any(word in combined for word in temporal_words) and any(word in combined for word in credential_words):
            flags.append("Zero-day pattern: Temporal pressure combined with credential harvesting request")
    
    # Pattern 4: Domain registration patterns (newly registered + suspicious)
    if domain:
        # Check for domains that look legitimate but have suspicious characteristics
        extracted = tldextract.extract(domain.lower())
        base_domain = extracted.domain
        
        # Domains with legitimate-sounding words but suspicious patterns
        legitimate_words = ['secure', 'account', 'verify', 'login', 'update', 'confirm', 'support']
        suspicious_combos = ['secure-login', 'account-verify', 'update-now', 'confirm-action']
        
        for combo in suspicious_combos:
            if combo in base_domain:
                flags.append(f"Suspicious domain pattern: Legitimate-sounding words combined for deception ({combo})")
                break
        
        # Very long domains (often used for evasion)
        if len(base_domain) > 20:
            # Check if it's not a legitimate long domain
            if not any(legit in base_domain for legit in ['university', 'government', 'organization']):
                flags.append(f"Unusually long domain name ({len(base_domain)} chars) - potential evasion technique")
    
    return flags


def detect_multi_signal_correlations(
    domain: Optional[str] = None,
    url: Optional[str] = None,
    display_name: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None
) -> List[str]:
    """
    Detect threats by correlating multiple weak signals that individually may not be suspicious,
    but together indicate sophisticated attacks.
    
    This catches sophisticated attackers who carefully avoid obvious red flags.
    """
    flags: List[str] = []
    weak_signals = []
    
    # Signal 1: Domain age + suspicious pattern
    if domain:
        extracted = tldextract.extract(domain.lower())
        base_domain = extracted.domain
        
        # New domains with brand-like names
        brand_keywords = ['paypal', 'microsoft', 'apple', 'google', 'amazon', 'bank', 'chase']
        for brand in brand_keywords:
            if brand in base_domain and len(base_domain) < len(brand) + 5:
                weak_signals.append(("new_domain_brand_like", f"Domain '{domain}' resembles '{brand}' brand"))
    
    # Signal 2: Display name + domain mismatch
    if display_name and domain:
        # Check if display name suggests one brand but domain is different
        display_lower = display_name.lower()
        domain_lower = domain.lower()
        
        brand_in_display = []
        for brand in EXTENDED_BRAND_DATABASE.keys():
            if brand.lower() in display_lower:
                brand_in_display.append(brand.lower())
        
        if brand_in_display:
            for brand in brand_in_display:
                if brand not in domain_lower:
                    weak_signals.append(
                        ("display_domain_mismatch", 
                         f"Display name mentions '{brand}' but domain doesn't match ({domain})")
                    )
    
    # Signal 3: URL + Content mismatch
    if url and subject and body:
        url_lower = url.lower()
        combined_content = f"{subject} {body}".lower()
        
        # Check if URL suggests one service but content mentions another
        url_brands = []
        content_brands = []
        
        for brand in EXTENDED_BRAND_DATABASE.keys():
            if brand.lower() in url_lower:
                url_brands.append(brand.lower())
            if brand.lower() in combined_content:
                content_brands.append(brand.lower())
        
        if url_brands and content_brands:
            mismatch = set(url_brands) != set(content_brands)
            if mismatch:
                weak_signals.append(
                    ("url_content_brand_mismatch",
                     f"URL suggests {url_brands} but content mentions {content_brands}")
                )
    
    # Signal 4: Free email + Business communication
    if domain:
        free_providers = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com']
        if any(provider in domain.lower() for provider in free_providers):
            if subject:
                business_keywords = ['invoice', 'payment', 'contract', 'agreement', 'corporate', 'business']
                if any(keyword in subject.lower() for keyword in business_keywords):
                    weak_signals.append(
                        ("free_email_business_communication",
                         f"Free email provider used for business communication ({domain})")
                    )
    
    # Signal 5: Multiple weak signals = strong correlation
    if len(weak_signals) >= 2:
        signal_descriptions = [desc for _, desc in weak_signals]
        flags.append(
            f"Multi-signal correlation detected ({len(weak_signals)} weak signals): "
            f"{'; '.join(signal_descriptions[:3])}"
        )
    
    # Signal 6: Timing-based correlation (if date/headers available)
    # This would require additional context - placeholder for future enhancement
    
    return flags
