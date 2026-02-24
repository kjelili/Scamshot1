"""Email header anomaly detection for routing, timing, and IP analysis."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from dateutil import parser as date_parser


@dataclass
class ReceivedHop:
    """Parsed information from a Received header."""
    raw: str
    from_host: Optional[str] = None
    by_host: Optional[str] = None
    ip_address: Optional[str] = None
    timestamp: Optional[datetime] = None
    protocol: Optional[str] = None  # SMTP, ESMTP, etc.


@dataclass
class HeaderAnomalyResult:
    """Result from header anomaly analysis."""
    flags: List[str] = field(default_factory=list)
    routing_anomalies: List[str] = field(default_factory=list)
    timing_anomalies: List[str] = field(default_factory=list)
    ip_anomalies: List[str] = field(default_factory=list)
    suspicious_headers: List[str] = field(default_factory=list)
    hop_count: int = 0
    total_transit_time: Optional[timedelta] = None
    risk_score_contribution: int = 0


# Known webmail and legitimate mail providers
_KNOWN_PROVIDERS = {
    'google.com', 'gmail.com', 'outlook.com', 'hotmail.com', 'microsoft.com',
    'yahoo.com', 'aol.com', 'icloud.com', 'apple.com', 'protonmail.com',
    'zoho.com', 'mail.com', 'fastmail.com', 'tutanota.com',
    'mailchimp.com', 'sendgrid.net', 'amazonses.com', 'mailgun.org',
}

# Suspicious X-Mailer patterns
_SUSPICIOUS_MAILERS = [
    r'mass\s*mail',
    r'bulk\s*mail',
    r'marketing',
    r'campaign',
    r'php\s*mail',
    r'swiftmailer',
    r'phpmailer',
    r'leaf\s*php',
]

# IP address pattern
_IP_PATTERN = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
)

# Private IP ranges
_PRIVATE_IP_RANGES = [
    ('10.0.0.0', '10.255.255.255'),
    ('172.16.0.0', '172.31.255.255'),
    ('192.168.0.0', '192.168.255.255'),
    ('127.0.0.0', '127.255.255.255'),
]


def _ip_to_int(ip: str) -> int:
    """Convert IP address to integer for comparison."""
    parts = ip.split('.')
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def _is_private_ip(ip: str) -> bool:
    """Check if IP is in private range."""
    try:
        ip_int = _ip_to_int(ip)
        for start, end in _PRIVATE_IP_RANGES:
            if _ip_to_int(start) <= ip_int <= _ip_to_int(end):
                return True
    except Exception:
        pass
    return False


def _parse_received_header(header: str) -> ReceivedHop:
    """Parse a Received header into structured data."""
    hop = ReceivedHop(raw=header)
    
    # Extract "from" host
    from_match = re.search(r'from\s+([^\s\(\)]+)', header, re.I)
    if from_match:
        hop.from_host = from_match.group(1).lower().strip('[]')
    
    # Extract "by" host
    by_match = re.search(r'by\s+([^\s\(\)]+)', header, re.I)
    if by_match:
        hop.by_host = by_match.group(1).lower().strip('[]')
    
    # Extract IP address
    ip_match = _IP_PATTERN.search(header)
    if ip_match:
        hop.ip_address = ip_match.group(0)
    
    # Extract timestamp (usually at the end after semicolon)
    date_match = re.search(r';\s*(.+)$', header)
    if date_match:
        try:
            hop.timestamp = date_parser.parse(date_match.group(1), fuzzy=True)
        except Exception:
            pass
    
    # Extract protocol
    protocol_match = re.search(r'with\s+(E?SMTP[AS]?)', header, re.I)
    if protocol_match:
        hop.protocol = protocol_match.group(1).upper()
    
    return hop


def _analyze_routing(hops: List[ReceivedHop]) -> List[str]:
    """Analyze routing path for anomalies."""
    anomalies = []
    
    if len(hops) > 10:
        anomalies.append(f"excessive_hops_{len(hops)}")
    
    # Check for unusual routing
    seen_domains = set()
    for hop in hops:
        if hop.from_host:
            # Extract domain from hostname
            parts = hop.from_host.split('.')
            if len(parts) >= 2:
                domain = '.'.join(parts[-2:])
                seen_domains.add(domain)
    
    # If routed through many different domains, suspicious
    if len(seen_domains) > 5:
        anomalies.append("many_routing_domains")
    
    # Check for loopbacks
    for hop in hops:
        if hop.from_host and hop.by_host:
            if hop.from_host == hop.by_host:
                anomalies.append("routing_loopback")
                break
    
    return anomalies


def _analyze_timing(hops: List[ReceivedHop]) -> Tuple[List[str], Optional[timedelta]]:
    """Analyze timing between hops."""
    anomalies = []
    total_time = None
    
    # Sort hops by timestamp (oldest first)
    timed_hops = [h for h in hops if h.timestamp]
    if len(timed_hops) < 2:
        return anomalies, total_time
    
    timed_hops.sort(key=lambda x: x.timestamp)
    
    # Calculate total transit time
    total_time = timed_hops[-1].timestamp - timed_hops[0].timestamp
    
    # Check for anomalies
    if total_time.total_seconds() < 0:
        anomalies.append("negative_transit_time")
    
    if total_time.days > 7:
        anomalies.append("very_long_transit_time")
    
    # Check for large gaps between hops
    for i in range(1, len(timed_hops)):
        gap = timed_hops[i].timestamp - timed_hops[i-1].timestamp
        if gap.total_seconds() > 86400:  # > 1 day
            anomalies.append("large_hop_time_gap")
            break
    
    # Check for future timestamps
    now = datetime.now()
    for hop in timed_hops:
        if hop.timestamp > now + timedelta(hours=24):
            anomalies.append("future_timestamp")
            break
    
    return anomalies, total_time


def _analyze_ip_addresses(hops: List[ReceivedHop]) -> List[str]:
    """Analyze IP addresses in routing."""
    anomalies = []
    ips = [h.ip_address for h in hops if h.ip_address]
    
    if not ips:
        anomalies.append("no_ip_in_headers")
        return anomalies
    
    # Check for all private IPs (suspicious for external email)
    all_private = all(_is_private_ip(ip) for ip in ips)
    if all_private and len(ips) > 2:
        anomalies.append("all_private_ips")
    
    # Check for suspicious IP patterns
    for ip in ips:
        if ip.startswith('0.') or ip == '255.255.255.255':
            anomalies.append("invalid_ip_address")
            break
    
    return anomalies


def _analyze_suspicious_headers(headers: Dict[str, List[str]]) -> List[str]:
    """Check for suspicious or anomalous headers."""
    suspicious = []
    
    # Check X-Mailer
    x_mailer = headers.get('x-mailer', [])
    for mailer in x_mailer:
        mailer_lower = mailer.lower()
        for pattern in _SUSPICIOUS_MAILERS:
            if re.search(pattern, mailer_lower):
                suspicious.append(f"suspicious_mailer_{pattern.replace(r'\\s*', '_')}")
                break
    
    # Check X-Priority (urgency manipulation)
    x_priority = headers.get('x-priority', [])
    for priority in x_priority:
        if priority.strip() in ['1', '2']:  # High priority
            suspicious.append("high_priority_header")
    
    # Check for missing Message-ID
    if not headers.get('message-id'):
        suspicious.append("missing_message_id")
    else:
        # Check Message-ID format
        msg_id = headers.get('message-id', [''])[0]
        if '@' not in msg_id:
            suspicious.append("malformed_message_id")
    
    # Check for suspicious List-* headers without unsubscribe
    has_list_headers = any(k.startswith('list-') for k in headers.keys())
    has_unsubscribe = 'list-unsubscribe' in headers
    if has_list_headers and not has_unsubscribe:
        suspicious.append("list_headers_without_unsubscribe")
    
    # Check for X-Originating-IP
    x_originating = headers.get('x-originating-ip', [])
    for ip_header in x_originating:
        ip_match = _IP_PATTERN.search(ip_header)
        if ip_match:
            ip = ip_match.group(0)
            if not _is_private_ip(ip):
                suspicious.append("exposed_originating_ip")
    
    # Check MIME-Version
    if not headers.get('mime-version'):
        suspicious.append("missing_mime_version")
    
    # Check for duplicate From headers (spoofing indicator)
    from_headers = headers.get('from', [])
    if len(from_headers) > 1:
        suspicious.append("multiple_from_headers")
    
    # Check Content-Type for unusual charsets
    content_type = headers.get('content-type', [''])[0].lower()
    if 'charset=' in content_type:
        unusual_charsets = ['koi8-r', 'gb2312', 'big5', 'iso-2022-jp']
        for charset in unusual_charsets:
            if charset in content_type:
                suspicious.append(f"unusual_charset_{charset}")
                break
    
    return suspicious


def _check_header_consistency(headers: Dict[str, List[str]]) -> List[str]:
    """Check for header inconsistencies."""
    anomalies = []
    
    # Check Date header
    date_header = headers.get('date', [''])[0]
    if date_header:
        try:
            email_date = date_parser.parse(date_header, fuzzy=True)
            now = datetime.now()
            
            # Future date
            if email_date > now + timedelta(days=1):
                anomalies.append("future_date_header")
            
            # Very old date
            if email_date < now - timedelta(days=365):
                anomalies.append("very_old_date_header")
                
        except Exception:
            anomalies.append("malformed_date_header")
    else:
        anomalies.append("missing_date_header")
    
    # Check From/Reply-To consistency
    from_header = headers.get('from', [''])[0]
    reply_to = headers.get('reply-to', [''])[0]
    
    if from_header and reply_to:
        # Extract domains
        from_domain = re.search(r'@([^\s>]+)', from_header)
        reply_domain = re.search(r'@([^\s>]+)', reply_to)
        
        if from_domain and reply_domain:
            if from_domain.group(1).lower() != reply_domain.group(1).lower():
                anomalies.append("from_reply_to_mismatch")
    
    return anomalies


def analyze_email_headers(
    headers: Dict[str, List[str]],
    received_headers: List[str]
) -> HeaderAnomalyResult:
    """Analyze email headers for anomalies.
    
    Args:
        headers: Dictionary of header name to values
        received_headers: List of Received headers (in order)
        
    Returns:
        HeaderAnomalyResult with detected anomalies
    """
    result = HeaderAnomalyResult()
    
    # Parse Received headers
    hops = [_parse_received_header(h) for h in received_headers]
    result.hop_count = len(hops)
    
    # Analyze routing
    routing_anomalies = _analyze_routing(hops)
    result.routing_anomalies.extend(routing_anomalies)
    result.flags.extend(routing_anomalies)
    
    # Analyze timing
    timing_anomalies, total_time = _analyze_timing(hops)
    result.timing_anomalies.extend(timing_anomalies)
    result.flags.extend(timing_anomalies)
    result.total_transit_time = total_time
    
    # Analyze IPs
    ip_anomalies = _analyze_ip_addresses(hops)
    result.ip_anomalies.extend(ip_anomalies)
    result.flags.extend(ip_anomalies)
    
    # Check suspicious headers
    suspicious = _analyze_suspicious_headers(headers)
    result.suspicious_headers.extend(suspicious)
    result.flags.extend(suspicious)
    
    # Check consistency
    consistency = _check_header_consistency(headers)
    result.flags.extend(consistency)
    
    # Calculate risk score
    risk_score = 0
    
    # High severity anomalies (+15 each)
    high_severity = [
        'negative_transit_time', 'future_timestamp', 'multiple_from_headers',
        'invalid_ip_address', 'future_date_header', 'malformed_message_id'
    ]
    for flag in result.flags:
        if any(h in flag for h in high_severity):
            risk_score += 15
    
    # Medium severity (+10 each)
    medium_severity = [
        'excessive_hops', 'routing_loopback', 'very_long_transit_time',
        'all_private_ips', 'from_reply_to_mismatch', 'suspicious_mailer'
    ]
    for flag in result.flags:
        if any(m in flag for m in medium_severity):
            risk_score += 10
    
    # Low severity (+5 each)
    low_severity = [
        'missing_message_id', 'missing_mime_version', 'missing_date_header',
        'high_priority_header', 'large_hop_time_gap', 'no_ip_in_headers'
    ]
    for flag in result.flags:
        if any(l in flag for l in low_severity):
            risk_score += 5
    
    result.risk_score_contribution = min(risk_score, 40)  # Cap at 40
    
    return result


def quick_header_check(headers: Dict[str, List[str]]) -> Dict[str, Any]:
    """Quick header check without deep analysis."""
    flags = []
    
    # Check essential headers
    if not headers.get('from'):
        flags.append("missing_from")
    
    if not headers.get('date'):
        flags.append("missing_date")
    
    if not headers.get('message-id'):
        flags.append("missing_message_id")
    
    # Check received headers count
    received = headers.get('received', [])
    if len(received) > 10:
        flags.append("many_hops")
    elif len(received) == 0:
        flags.append("no_received_headers")
    
    # Check for high priority
    priority = headers.get('x-priority', [''])[0]
    if priority in ['1', '2']:
        flags.append("high_priority")
    
    return {
        "hop_count": len(received),
        "has_auth_results": 'authentication-results' in headers,
        "has_dkim": 'dkim-signature' in headers,
        "flags": flags
    }

