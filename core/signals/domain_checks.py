from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from typing import List, Optional

import tldextract

from scamshot.core.config import get_settings
from scamshot.core.email_parse import extract_display_name


@dataclass(frozen=True)
class DomainCheckResult:
    lookalike_flags: List[str]
    impersonation_flags: List[str]


_SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "icu",
    "cam",
    "cfd",
    "work",
    "click",
    "gq",
    "tk",
}

# Common brands frequently impersonated in phishing
_COMMON_BRANDS = {
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", "chase", "wells fargo",
    "bank of america", "citibank", "us bank", "capital one", "american express", "discover",
    "facebook", "instagram", "twitter", "linkedin", "ebay", "walmart", "target", "costco",
    "dhl", "fedex", "ups", "usps", "irs", "social security", "at&t", "verizon", "t-mobile"
}

# Free email providers
_FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com",
    "mail.com", "protonmail.com", "yandex.com", "zoho.com", "gmx.com", "live.com",
    "msn.com", "rediffmail.com", "inbox.com", "tutanota.com"
}

_COMMON_SUBS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "7": "t",
    "@": "a",
}


def normalize_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    try:
        # best-effort IDNA normalization
        d = d.encode("idna").decode("ascii")
    except Exception:
        pass
    return d


def registered_domain(domain: str) -> Optional[str]:
    d = normalize_domain(domain)
    if not d:
        return None
    ext = tldextract.extract(d)
    if not ext.suffix:
        return d
    if ext.domain:
        return f"{ext.domain}.{ext.suffix}"
    return d


def _leet_normalize(s: str) -> str:
    out = []
    for ch in s:
        out.append(_COMMON_SUBS.get(ch, ch))
    return "".join(out)


def _looks_like(a: str, b: str) -> float:
    return difflib.SequenceMatcher(a=a, b=b).ratio()


def check_display_name_impersonation(from_header: str, from_domain: Optional[str]) -> List[str]:
    """Detect display name impersonation (e.g., 'PayPal Support' <random@gmail.com>)."""
    flags: List[str] = []
    display_name = extract_display_name(from_header)
    if not display_name or not from_domain:
        return flags
    
    display_lower = display_name.lower()
    from_domain_lower = from_domain.lower()
    
    # Check if display name mentions a brand but domain doesn't match
    for brand in _COMMON_BRANDS:
        if brand in display_lower:
            # Brand mentioned in display name
            # Check if domain contains the brand (legitimate case)
            if brand not in from_domain_lower:
                # Check if it's a free email provider (highly suspicious)
                domain_base = from_domain_lower.replace("www.", "")
                if domain_base in _FREE_EMAIL_PROVIDERS:
                    flags.append(f"Display name impersonation: '{display_name}' but sender uses free email ({from_domain})")
                else:
                    flags.append(f"Display name mentions '{brand}' but domain ({from_domain}) doesn't match")
            break
    
    return flags


def is_free_email_provider(domain: Optional[str]) -> bool:
    """Check if domain is a free email provider."""
    if not domain:
        return False
    domain_clean = domain.lower().replace("www.", "")
    return domain_clean in _FREE_EMAIL_PROVIDERS


def check_brand_lookalike_advanced(from_domain: Optional[str]) -> List[str]:
    """Advanced brand lookalike detection using common brand targets."""
    flags: List[str] = []
    if not from_domain:
        return flags
    
    from_domain_lower = from_domain.lower()
    registered = registered_domain(from_domain)
    if not registered:
        return flags
    
    # Check for subdomain tricks (e.g., paypal.com.secure-login.tld)
    for brand in _COMMON_BRANDS:
        # Check if brand appears in domain but not as the registered domain
        if brand in from_domain_lower:
            # Extract the registered domain
            if brand not in registered:
                # Brand in full domain but not in registered domain = subdomain trick
                flags.append(f"Potential brand impersonation: '{brand}' in domain but not in registered domain ({registered})")
    
    return flags


def check_domain_typosquat(
    from_domain: Optional[str],
    reply_to_domain: Optional[str],
    return_path_domain: Optional[str],
    from_header: Optional[str] = None,
) -> DomainCheckResult:
    settings = get_settings()
    flags: List[str] = []
    impersonation_flags: List[str] = []

    fd = registered_domain(from_domain or "") if from_domain else None
    rd = registered_domain(reply_to_domain or "") if reply_to_domain else None
    rpd = registered_domain(return_path_domain or "") if return_path_domain else None

    allow = {normalize_domain(d) for d in settings.allowlist_domains_list if d.strip()}

    for d in [fd, rd, rpd]:
        if d and d in allow:
            flags.append(f"Allowlisted domain observed: {d}")

    # mismatch flags
    if fd and rd and fd != rd:
        flags.append("From domain differs from Reply-To domain.")
    if fd and rpd and fd != rpd:
        flags.append("From domain differs from Return-Path domain.")

    # suspicious tld on from domain
    if fd:
        tld = fd.split(".")[-1]
        if tld in _SUSPICIOUS_TLDS:
            flags.append(f"Suspicious TLD on From domain: .{tld}")

    # lookalike heuristic: if reply-to/return-path is very similar to from domain, could be spoofing
    def compare(label: str, other: Optional[str]) -> None:
        if not (fd and other) or fd == other:
            return
        a = _leet_normalize(fd)
        b = _leet_normalize(other)
        sim = _looks_like(a, b)
        if sim >= 0.86:
            flags.append(f"Possible lookalike domain between From and {label} (similarity {sim:.2f}).")

    compare("Reply-To", rd)
    compare("Return-Path", rpd)

    # obvious punycode
    if from_domain and "xn--" in normalize_domain(from_domain):
        flags.append("From domain uses punycode (potential homograph).")

    # excessive hyphens/digits in registered domain label
    if fd:
        label = fd.split(".")[0]
        if re.search(r"\d{3,}", label):
            flags.append("From domain contains unusually many digits.")
    if label.count("-") >= 2:
        flags.append("From domain contains multiple hyphens.")

    # Display name impersonation
    if from_header:
        impersonation_flags.extend(check_display_name_impersonation(from_header, from_domain))
    
    # Advanced brand lookalike
    impersonation_flags.extend(check_brand_lookalike_advanced(from_domain))
    
    # Enhanced: Advanced detection for homograph attacks and sophisticated typosquatting
    try:
        from scamshot.core.signals.advanced_detection import detect_homograph_attack, detect_advanced_typosquatting
        
        if from_domain:
            # Homograph attack detection
            homograph_flags = detect_homograph_attack(from_domain)
            if homograph_flags:
                flags.extend(homograph_flags)
            
            # Advanced typosquatting detection
            typosquatting_flags = detect_advanced_typosquatting(from_domain)
            if typosquatting_flags:
                impersonation_flags.extend(typosquatting_flags)
    except Exception as e:
        # If advanced detection fails, continue with basic detection
        import logging
        logging.getLogger(__name__).debug(f"Advanced detection failed: {e}")
    
    # Free email + business brand mismatch
    if from_domain and is_free_email_provider(from_domain):
        # Check if content/subject suggests business communication
        # This will be checked in content rules, but we can flag the domain mismatch here
        pass  # Will be handled in content analysis

    return DomainCheckResult(lookalike_flags=flags, impersonation_flags=impersonation_flags)


