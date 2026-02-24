"""Domain age and WHOIS analysis for detecting suspicious domains."""
from __future__ import annotations

import logging
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from dateutil import parser as date_parser

logger = logging.getLogger(__name__)


@dataclass
class DomainAgeResult:
    """Result from domain age analysis."""
    domain: str
    creation_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    updated_date: Optional[datetime] = None
    age_days: Optional[int] = None
    registrar: Optional[str] = None
    name_servers: List[str] = field(default_factory=list)
    country: Optional[str] = None
    
    # Risk indicators
    is_newly_registered: bool = False  # < 30 days
    is_young: bool = False  # < 180 days
    is_expiring_soon: bool = False  # < 30 days to expiration
    has_privacy_protection: bool = False
    
    # Risk score contribution
    risk_score_contribution: int = 0
    flags: List[str] = field(default_factory=list)


# WHOIS parsing patterns
_DATE_PATTERNS = [
    r'creation[_\s]?date:\s*(.+)',
    r'created[_\s]?date:\s*(.+)',
    r'created:\s*(.+)',
    r'creation:\s*(.+)',
    r'registration[_\s]?date:\s*(.+)',
    r'registered:\s*(.+)',
]

_EXPIRY_PATTERNS = [
    r'expir[ation]*[_\s]?date:\s*(.+)',
    r'expires:\s*(.+)',
    r'expiry:\s*(.+)',
    r'paid-till:\s*(.+)',
]

_REGISTRAR_PATTERNS = [
    r'registrar:\s*(.+)',
    r'registrar[_\s]?name:\s*(.+)',
    r'sponsoring[_\s]?registrar:\s*(.+)',
]

# Suspicious registrars (commonly used for phishing)
_SUSPICIOUS_REGISTRARS = {
    'namecheap',
    'dynadot',
    'epik',
    'njalla',
    'hostinger',
    'freenom',  # Free domains
    'dot tk',
}

# Privacy protection indicators
_PRIVACY_INDICATORS = [
    'privacy',
    'redacted',
    'whoisguard',
    'domains by proxy',
    'contact privacy',
    'withheld',
    'data protected',
    'not disclosed',
]


def _parse_date(date_str: str) -> Optional[datetime]:
    """Parse date string with multiple formats."""
    if not date_str:
        return None
    
    try:
        return date_parser.parse(date_str, fuzzy=True)
    except Exception:
        pass
    
    # Try common formats
    formats = [
        '%Y-%m-%d',
        '%Y-%m-%dT%H:%M:%SZ',
        '%Y-%m-%d %H:%M:%S',
        '%d-%b-%Y',
        '%d.%m.%Y',
    ]
    
    for fmt in formats:
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except ValueError:
            continue
    
    return None


def _extract_from_whois(whois_text: str, patterns: List[str]) -> Optional[str]:
    """Extract value from WHOIS text using patterns."""
    whois_lower = whois_text.lower()
    
    for pattern in patterns:
        match = re.search(pattern, whois_lower, re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1).strip()
    
    return None


async def analyze_domain_age(domain: str) -> DomainAgeResult:
    """Analyze domain age and registration info using WHOIS.
    
    Args:
        domain: Domain name to analyze
        
    Returns:
        DomainAgeResult with age info and risk indicators
    """
    result = DomainAgeResult(domain=domain)
    
    if not domain:
        return result
    
    try:
        import whois
        import asyncio
        import socket
        from concurrent.futures import ThreadPoolExecutor
        
        # Run WHOIS lookup in a thread with timeout (3 seconds max - reduced for better UX)
        def do_whois():
            # Set socket timeout to prevent hanging
            old_timeout = socket.getdefaulttimeout()
            try:
                socket.setdefaulttimeout(3.0)
                return whois.whois(domain)
            finally:
                socket.setdefaulttimeout(old_timeout)
        
        # Use get_running_loop() for Python 3.10+ compatibility
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Fallback to heuristic analysis if no event loop
            logger.debug(f"No event loop for WHOIS lookup on {domain}")
            heuristic_result = _analyze_domain_heuristic(domain)
            heuristic_result.flags.append("no_event_loop")
            return heuristic_result
        
        with ThreadPoolExecutor(max_workers=1) as executor:
            try:
                w = await asyncio.wait_for(
                    loop.run_in_executor(executor, do_whois),
                    timeout=4.0  # 4 second async timeout (slightly longer than socket timeout)
                )
            except asyncio.TimeoutError:
                logger.debug(f"WHOIS lookup timed out for {domain}")
                heuristic_result = _analyze_domain_heuristic(domain)
                heuristic_result.flags.append("whois_timeout")
                return heuristic_result
            except (socket.timeout, socket.error, OSError) as e:
                logger.debug(f"WHOIS socket error for {domain}: {e}")
                heuristic_result = _analyze_domain_heuristic(domain)
                heuristic_result.flags.append("whois_socket_error")
                return heuristic_result
        
        # Extract creation date
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            if isinstance(creation, str):
                creation = _parse_date(creation)
            result.creation_date = creation
        
        # Extract expiration date
        expiration = w.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0]
        if expiration:
            if isinstance(expiration, str):
                expiration = _parse_date(expiration)
            result.expiration_date = expiration
        
        # Extract registrar
        if w.registrar:
            result.registrar = w.registrar
        
        # Extract name servers
        if w.name_servers:
            if isinstance(w.name_servers, list):
                result.name_servers = [str(ns).lower() for ns in w.name_servers]
            else:
                result.name_servers = [str(w.name_servers).lower()]
        
        # Extract country
        if hasattr(w, 'country') and w.country:
            result.country = str(w.country)
        
        # Check for privacy protection
        raw_text = str(w)
        for indicator in _PRIVACY_INDICATORS:
            if indicator in raw_text.lower():
                result.has_privacy_protection = True
                break
        
    except ImportError:
        logger.warning("python-whois not installed, using heuristic analysis")
        return _analyze_domain_heuristic(domain)
    except (socket.timeout, socket.error, OSError) as e:
        logger.debug(f"WHOIS socket error for {domain}: {e}")
        heuristic_result = _analyze_domain_heuristic(domain)
        heuristic_result.flags.append("whois_socket_error")
        return heuristic_result
    except Exception as e:
        logger.debug(f"WHOIS lookup failed for {domain}: {e}")
        heuristic_result = _analyze_domain_heuristic(domain)
        heuristic_result.flags.append("whois_failed")
        return heuristic_result
    
    # Calculate age
    if result.creation_date:
        # Handle both timezone-aware and timezone-naive datetimes
        now = datetime.now(timezone.utc)
        creation = result.creation_date
        
        # If creation_date is timezone-naive, assume UTC
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        
        age = now - creation
        result.age_days = age.days
        
        # Check if newly registered (< 30 days)
        if age.days < 30:
            result.is_newly_registered = True
            result.flags.append("newly_registered_domain")
        
        # Check if young (< 180 days)
        elif age.days < 180:
            result.is_young = True
            result.flags.append("young_domain")
    
    # Check expiration
    if result.expiration_date:
        # Handle timezone-aware/naive expiration dates
        expiration = result.expiration_date
        if expiration.tzinfo is None:
            expiration = expiration.replace(tzinfo=timezone.utc)
        days_to_expiry = (expiration - datetime.now(timezone.utc)).days
        if days_to_expiry < 30:
            result.is_expiring_soon = True
            result.flags.append("expiring_soon")
    
    # Check registrar
    if result.registrar:
        registrar_lower = result.registrar.lower()
        for suspicious in _SUSPICIOUS_REGISTRARS:
            if suspicious in registrar_lower:
                result.flags.append(f"suspicious_registrar_{suspicious.replace(' ', '_')}")
                break
    
    # Privacy protection is suspicious for legitimate businesses
    if result.has_privacy_protection:
        result.flags.append("privacy_protected_whois")
    
    # Calculate risk score
    result.risk_score_contribution = _calculate_domain_risk(result)
    
    return result


def _analyze_domain_heuristic(domain: str) -> DomainAgeResult:
    """Analyze domain using heuristics when WHOIS is unavailable."""
    result = DomainAgeResult(domain=domain)
    
    # Analyze domain structure
    parts = domain.lower().split('.')
    if len(parts) < 2:
        result.flags.append("whois_unavailable")
        return result
    
    tld = parts[-1]
    sld = parts[-2] if len(parts) >= 2 else ""
    domain_lower = domain.lower()
    
    # Mark that we're using heuristics
    result.flags.append("heuristic_analysis")
    
    # Well-known established domains - give them high trust
    major_providers = {
        'gmail.com': 7300, 'google.com': 9400, 'yahoo.com': 10500, 
        'hotmail.com': 9800, 'outlook.com': 4300, 'microsoft.com': 11000,
        'apple.com': 11500, 'icloud.com': 4700, 'aol.com': 10800,
        'protonmail.com': 3500, 'zoho.com': 7600, 'mail.com': 9100,
        'gmx.com': 9000, 'yandex.com': 8700, 'live.com': 6900,
        'msn.com': 10200, 'facebook.com': 7600, 'linkedin.com': 7900,
        'twitter.com': 6600, 'amazon.com': 10500, 'paypal.com': 9100,
    }
    
    if domain_lower in major_providers:
        result.age_days = major_providers[domain_lower]
        result.flags.append("major_provider")
        return result
    
    # Trusted ccTLDs (countries with strict domain registration)
    trusted_cctlds = {
        'uk', 'de', 'fr', 'es', 'it', 'nl', 'be', 'at', 'ch', 'au', 'nz', 'ca',
        'jp', 'kr', 'sg', 'hk', 'sa', 'ae', 'qa', 'se', 'no', 'dk', 'fi',
        'br', 'mx', 'ar', 'za', 'in', 'ie', 'pt', 'pl', 'cz',
    }
    
    # Check if it's a gov/edu domain (highly trusted)
    gov_patterns = ['gov.', 'gob.', 'gouv.', 'govt.', 'edu.', 'ac.', 'mil.']
    is_gov_edu = any(pattern in domain.lower() for pattern in gov_patterns)
    
    if is_gov_edu:
        result.flags.append("government_or_education")
        # Don't assume anything negative about gov/edu domains
        result.age_days = None  # Unknown but trusted
    elif tld in trusted_cctlds:
        result.flags.append("trusted_cctld")
        # Give benefit of doubt to trusted ccTLDs
        result.age_days = None  # Unknown but likely established
    
    # Free TLDs are suspicious
    free_tlds = {'tk', 'ml', 'ga', 'cf', 'gq'}
    if tld in free_tlds:
        result.flags.append("free_tld")
        result.is_newly_registered = True  # Assume new
    
    # New gTLDs are often younger
    new_gtlds = {'xyz', 'top', 'club', 'online', 'site', 'website', 'space', 
                 'tech', 'store', 'shop', 'fun', 'live', 'world', 'cloud'}
    if tld in new_gtlds:
        result.flags.append("new_gtld")
        result.is_young = True  # Assume young
    
    # Domain with many numbers is suspicious
    digit_count = sum(1 for c in sld if c.isdigit())
    if digit_count >= 3:
        result.flags.append("high_digit_count")
    
    # Domain with many hyphens is suspicious
    hyphen_count = sld.count('-')
    if hyphen_count >= 2:
        result.flags.append("many_hyphens")
    
    # Very long domain names are suspicious
    if len(sld) > 20:
        result.flags.append("very_long_domain")
    
    # Calculate risk score
    result.risk_score_contribution = _calculate_domain_risk(result)
    
    return result


def _calculate_domain_risk(result: DomainAgeResult) -> int:
    """Calculate risk score contribution from domain analysis."""
    score = 0
    
    # Age-based scoring
    if result.is_newly_registered:
        score += 25  # Very suspicious
    elif result.is_young:
        score += 15
    
    if result.is_expiring_soon:
        score += 10
    
    if result.has_privacy_protection:
        score += 8
    
    # Flag-based scoring
    high_risk_flags = ['free_tld', 'suspicious_registrar']
    for flag in result.flags:
        for high in high_risk_flags:
            if high in flag:
                score += 15
                break
        else:
            if flag in ['high_digit_count', 'many_hyphens', 'very_long_domain']:
                score += 10
            elif flag in ['new_gtld']:
                score += 5
    
    return min(score, 50)  # Cap at 50


async def batch_analyze_domains(domains: List[str]) -> Dict[str, DomainAgeResult]:
    """Analyze multiple domains for age and risk."""
    import asyncio
    
    results = {}
    unique_domains = list(set(d for d in domains if d))
    
    # Analyze domains (sequentially to avoid rate limiting)
    for domain in unique_domains[:10]:  # Limit to 10 domains
        try:
            results[domain] = await analyze_domain_age(domain)
        except Exception as e:
            logger.debug(f"Failed to analyze domain {domain}: {e}")
            results[domain] = DomainAgeResult(domain=domain)
    
    return results


# Quick domain age indicators without WHOIS
def quick_domain_risk_check(domain: str) -> Dict[str, Any]:
    """Quick domain risk check without WHOIS lookup."""
    if not domain:
        return {"risk_level": "unknown", "flags": []}
    
    flags = []
    risk_score = 0
    domain_lower = domain.lower()
    parts = domain_lower.split('.')
    
    if len(parts) < 2:
        return {"risk_level": "unknown", "flags": []}
    
    tld = parts[-1]
    sld = parts[-2]
    
    # Free/suspicious TLDs
    if tld in {'tk', 'ml', 'ga', 'cf', 'gq'}:
        flags.append("free_domain_tld")
        risk_score += 30
    elif tld in {'xyz', 'top', 'click', 'download', 'stream', 'online', 'site'}:
        flags.append("suspicious_tld")
        risk_score += 15
    
    # Domain name analysis
    if len(sld) > 20:
        flags.append("very_long_domain")
        risk_score += 10
    
    digit_ratio = sum(1 for c in sld if c.isdigit()) / max(len(sld), 1)
    if digit_ratio > 0.3:
        flags.append("high_digit_ratio")
        risk_score += 12
    
    if sld.count('-') >= 2:
        flags.append("many_hyphens")
        risk_score += 10
    
    # Check for brand impersonation in subdomain
    if len(parts) > 2:
        subdomain = '.'.join(parts[:-2])
        brands = ['paypal', 'microsoft', 'apple', 'google', 'amazon', 'netflix']
        for brand in brands:
            if brand in subdomain:
                flags.append(f"brand_in_subdomain_{brand}")
                risk_score += 20
                break
    
    # Determine risk level
    if risk_score >= 30:
        risk_level = "high"
    elif risk_score >= 15:
        risk_level = "medium"
    else:
        risk_level = "low"
    
    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "flags": flags,
        "domain": domain
    }

