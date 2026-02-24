"""Extended email authentication chain analysis: ARC, BIMI, Message-ID validation."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class ARCResult:
    """Result from ARC (Authenticated Received Chain) analysis."""
    is_present: bool = False
    arc_seal_valid: bool = False
    arc_message_signature_valid: bool = False
    arc_results_valid: bool = False
    chain_length: int = 0
    flags: List[str] = field(default_factory=list)


@dataclass
class BIMIResult:
    """Result from BIMI (Brand Indicators for Message Identification) analysis."""
    is_present: bool = False
    logo_url: Optional[str] = None
    has_vmc: bool = False  # Verified Mark Certificate
    flags: List[str] = field(default_factory=list)


@dataclass
class MessageIDResult:
    """Result from Message-ID validation."""
    message_id: Optional[str] = None
    is_valid_format: bool = False
    domain: Optional[str] = None
    matches_sender_domain: bool = False
    is_random_looking: bool = False
    flags: List[str] = field(default_factory=list)


@dataclass
class AuthChainResult:
    """Combined authentication chain analysis result."""
    arc: ARCResult = field(default_factory=ARCResult)
    bimi: BIMIResult = field(default_factory=BIMIResult)
    message_id: MessageIDResult = field(default_factory=MessageIDResult)
    
    # Standard authentication
    spf_pass: bool = False
    dkim_pass: bool = False
    dmarc_pass: bool = False
    
    # Composite assessment
    auth_level: str = "none"  # none, basic, standard, strong
    flags: List[str] = field(default_factory=list)
    risk_score_contribution: int = 0


def _parse_arc_headers(headers: Dict[str, List[str]]) -> ARCResult:
    """Parse and validate ARC headers."""
    result = ARCResult()
    
    arc_seal = headers.get('arc-seal', [])
    arc_message_signature = headers.get('arc-message-signature', [])
    arc_authentication_results = headers.get('arc-authentication-results', [])
    
    if arc_seal or arc_message_signature or arc_authentication_results:
        result.is_present = True
        result.chain_length = len(arc_seal)
    
    # Check ARC-Seal validity (simplified check)
    for seal in arc_seal:
        seal_lower = seal.lower()
        if 'cv=pass' in seal_lower:
            result.arc_seal_valid = True
        elif 'cv=fail' in seal_lower:
            result.flags.append("arc_seal_failed")
    
    # Check ARC-Message-Signature
    for sig in arc_message_signature:
        # Just check presence and basic structure
        if 'b=' in sig and 'd=' in sig:
            result.arc_message_signature_valid = True
    
    # Check ARC-Authentication-Results
    for auth_result in arc_authentication_results:
        auth_lower = auth_result.lower()
        if any(x in auth_lower for x in ['spf=pass', 'dkim=pass', 'dmarc=pass']):
            result.arc_results_valid = True
    
    # Set flags
    if result.is_present and not result.arc_seal_valid:
        result.flags.append("arc_present_but_invalid")
    
    if result.chain_length > 5:
        result.flags.append("long_arc_chain")
    
    return result


def _parse_bimi_headers(headers: Dict[str, List[str]]) -> BIMIResult:
    """Parse BIMI headers."""
    result = BIMIResult()
    
    # Look for BIMI-Location header
    bimi_location = headers.get('bimi-location', [])
    bimi_selector = headers.get('bimi-selector', [])
    
    if bimi_location:
        result.is_present = True
        
        # Extract logo URL
        for loc in bimi_location:
            url_match = re.search(r'l=([^;]+)', loc, re.I)
            if url_match:
                result.logo_url = url_match.group(1).strip()
        
        # Check for VMC (Verified Mark Certificate)
        for loc in bimi_location:
            if 'a=' in loc.lower():
                result.has_vmc = True
                result.flags.append("bimi_vmc_present")
    
    return result


def _validate_message_id(
    headers: Dict[str, List[str]], 
    sender_domain: Optional[str] = None
) -> MessageIDResult:
    """Validate Message-ID header."""
    result = MessageIDResult()
    
    message_ids = headers.get('message-id', [])
    if not message_ids:
        result.flags.append("missing_message_id")
        return result
    
    # Get first Message-ID
    msg_id = message_ids[0].strip()
    result.message_id = msg_id
    
    # Remove angle brackets
    msg_id_clean = msg_id.strip('<>')
    
    # Validate format: local-part@domain
    if '@' not in msg_id_clean:
        result.flags.append("invalid_message_id_format")
        return result
    
    parts = msg_id_clean.split('@')
    if len(parts) != 2:
        result.flags.append("malformed_message_id")
        return result
    
    local_part, domain = parts
    result.domain = domain.lower()
    result.is_valid_format = True
    
    # Check if domain matches sender
    if sender_domain:
        sender_domain_lower = sender_domain.lower()
        if result.domain == sender_domain_lower:
            result.matches_sender_domain = True
        elif sender_domain_lower.endswith(f'.{result.domain}'):
            result.matches_sender_domain = True
        elif result.domain.endswith(f'.{sender_domain_lower}'):
            result.matches_sender_domain = True
        else:
            result.flags.append("message_id_domain_mismatch")
    
    # Check if Message-ID looks random/suspicious
    # Very short local parts are suspicious
    if len(local_part) < 5:
        result.flags.append("short_message_id")
        result.is_random_looking = True
    
    # All numeric local parts can be suspicious
    if local_part.isdigit():
        result.flags.append("numeric_message_id")
    
    # Check for suspicious patterns
    suspicious_patterns = [
        r'^[a-f0-9]{32}$',  # Pure hex
        r'^\d{13}$',  # Timestamp only
        r'^auto-',
        r'^bulk-',
    ]
    
    for pattern in suspicious_patterns:
        if re.match(pattern, local_part, re.I):
            result.flags.append("suspicious_message_id_pattern")
            result.is_random_looking = True
            break
    
    return result


def _determine_auth_level(
    spf_pass: bool,
    dkim_pass: bool,
    dmarc_pass: bool,
    arc: ARCResult,
    bimi: BIMIResult
) -> str:
    """Determine overall authentication level."""
    
    # Strong: All checks pass including BIMI with VMC
    if spf_pass and dkim_pass and dmarc_pass and bimi.has_vmc:
        return "strong"
    
    # Standard: SPF, DKIM, and DMARC all pass
    if spf_pass and dkim_pass and dmarc_pass:
        return "standard"
    
    # Basic: At least SPF or DKIM passes
    if spf_pass or dkim_pass:
        return "basic"
    
    # ARC can provide some level of trust
    if arc.is_present and arc.arc_seal_valid:
        return "basic"
    
    return "none"


def analyze_auth_chain(
    headers: Dict[str, List[str]],
    sender_domain: Optional[str] = None
) -> AuthChainResult:
    """Analyze complete authentication chain.
    
    Args:
        headers: Dictionary of email headers
        sender_domain: Sender's domain for validation
        
    Returns:
        AuthChainResult with analysis findings
    """
    result = AuthChainResult()
    
    # Parse ARC
    result.arc = _parse_arc_headers(headers)
    result.flags.extend(result.arc.flags)
    
    # Parse BIMI
    result.bimi = _parse_bimi_headers(headers)
    result.flags.extend(result.bimi.flags)
    
    # Validate Message-ID
    result.message_id = _validate_message_id(headers, sender_domain)
    result.flags.extend(result.message_id.flags)
    
    # Parse standard authentication results
    auth_results = headers.get('authentication-results', [])
    for auth in auth_results:
        auth_lower = auth.lower()
        
        if 'spf=pass' in auth_lower:
            result.spf_pass = True
        if 'dkim=pass' in auth_lower:
            result.dkim_pass = True
        if 'dmarc=pass' in auth_lower:
            result.dmarc_pass = True
    
    # Also check individual headers
    spf_received = headers.get('received-spf', [])
    for spf in spf_received:
        if spf.lower().startswith('pass'):
            result.spf_pass = True
    
    dkim_sig = headers.get('dkim-signature', [])
    if dkim_sig:
        # DKIM signature present (validation requires more complex processing)
        # We'll be conservative and just note it's present
        pass
    
    # Determine authentication level
    result.auth_level = _determine_auth_level(
        result.spf_pass,
        result.dkim_pass,
        result.dmarc_pass,
        result.arc,
        result.bimi
    )
    
    # Set additional flags based on auth level
    if result.auth_level == "none":
        result.flags.append("no_authentication")
    elif result.auth_level == "basic":
        result.flags.append("basic_authentication_only")
    elif result.auth_level == "strong":
        result.flags.append("strong_authentication")
    
    # Calculate risk score
    risk_score = 0
    
    if result.auth_level == "none":
        risk_score += 25
    elif result.auth_level == "basic":
        risk_score += 10
    
    if "missing_message_id" in result.flags:
        risk_score += 15
    elif "message_id_domain_mismatch" in result.flags:
        risk_score += 10
    elif "invalid_message_id_format" in result.flags:
        risk_score += 12
    
    if "arc_present_but_invalid" in result.flags:
        risk_score += 10
    
    result.risk_score_contribution = min(risk_score, 40)
    
    return result


def quick_auth_check(headers: Dict[str, List[str]]) -> Dict[str, Any]:
    """Quick authentication check."""
    auth_results = headers.get('authentication-results', [''])
    auth_str = ' '.join(auth_results).lower()
    
    return {
        "spf_pass": 'spf=pass' in auth_str,
        "dkim_pass": 'dkim=pass' in auth_str,
        "dmarc_pass": 'dmarc=pass' in auth_str,
        "has_arc": bool(headers.get('arc-seal')),
        "has_bimi": bool(headers.get('bimi-location')),
        "has_message_id": bool(headers.get('message-id')),
    }

