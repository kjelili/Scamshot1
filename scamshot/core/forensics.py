"""
Email Forensics Mode Module.

Deep-dive investigation tools for security analysts:
- Header analysis tool
- Email reconstruction
- Attachment extraction
- Link analysis
- Metadata extraction
"""
from __future__ import annotations

import base64
import email
import email.utils
from dataclasses import dataclass, field
from datetime import datetime
from email.header import decode_header
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs
import re


@dataclass
class HeaderField:
    """A parsed email header field."""
    name: str
    value: str
    decoded_value: str
    charset: Optional[str] = None
    suspicious: bool = False
    notes: List[str] = field(default_factory=list)


@dataclass
class EmailStructure:
    """Email MIME structure."""
    content_type: str
    content_disposition: Optional[str] = None
    filename: Optional[str] = None
    size: int = 0
    parts: List['EmailStructure'] = field(default_factory=list)
    is_attachment: bool = False


@dataclass
class LinkChain:
    """A chain of redirects for a URL."""
    original_url: str
    redirects: List[Tuple[str, int]] = field(default_factory=list)  # (URL, status_code)
    final_url: Optional[str] = None
    suspicious: bool = False
    notes: List[str] = field(default_factory=list)


@dataclass
class EmailMetadata:
    """Extracted email metadata."""
    message_id: Optional[str] = None
    date: Optional[str] = None
    received_headers: List[Dict[str, Any]] = field(default_factory=list)
    return_path: Optional[str] = None
    reply_to: Optional[str] = None
    x_headers: Dict[str, str] = field(default_factory=dict)
    custom_headers: Dict[str, str] = field(default_factory=dict)
    mime_version: Optional[str] = None
    content_type: Optional[str] = None
    encoding: Optional[str] = None


@dataclass
class ForensicsReport:
    """Complete forensics analysis report."""
    headers: List[HeaderField] = field(default_factory=list)
    structure: Optional[EmailStructure] = None
    metadata: Optional[EmailMetadata] = None
    link_chains: List[LinkChain] = field(default_factory=list)
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    suspicious_findings: List[str] = field(default_factory=list)


class ForensicsAnalyzer:
    """Forensics analysis engine."""
    
    def analyze_email(self, eml_content: bytes) -> ForensicsReport:
        """
        Perform comprehensive forensics analysis.
        
        Args:
            eml_content: Raw email content (RFC822 format)
            
        Returns:
            ForensicsReport with all findings
        """
        report = ForensicsReport()
        
        try:
            msg = email.message_from_bytes(eml_content)
            
            # Parse headers
            report.headers = self._parse_headers(msg)
            
            # Extract metadata
            report.metadata = self._extract_metadata(msg)
            
            # Analyze structure
            report.structure = self._analyze_structure(msg)
            
            # Extract attachments
            report.attachments = self._extract_attachments(msg)
            
            # Find suspicious findings
            report.suspicious_findings = self._find_suspicious_patterns(msg, report)
            
        except Exception as e:
            report.suspicious_findings.append(f"Error parsing email: {str(e)}")
        
        return report
    
    def _parse_headers(self, msg: email.message.Message) -> List[HeaderField]:
        """Parse and decode all email headers."""
        headers = []
        
        for name, value in msg.items():
            if value:
                # Decode header
                decoded_parts = decode_header(value)
                decoded_value = ""
                charset = None
                
                for part, encoding in decoded_parts:
                    if isinstance(part, bytes):
                        try:
                            decoded_value += part.decode(encoding or 'utf-8', errors='replace')
                            if encoding:
                                charset = encoding
                        except:
                            decoded_value += part.decode('utf-8', errors='replace')
                    else:
                        decoded_value += str(part)
                
                # Check for suspicious patterns
                suspicious = False
                notes = []
                
                if name.lower() == 'from' and '@' in decoded_value:
                    # Check for display name spoofing
                    if '<' in decoded_value and '>' in decoded_value:
                        display_name = decoded_value.split('<')[0].strip()
                        email_addr = decoded_value.split('<')[1].split('>')[0]
                        if display_name and email_addr:
                            domain = email_addr.split('@')[1] if '@' in email_addr else ""
                            # Check for brand names in display name
                            brands = ['paypal', 'microsoft', 'amazon', 'apple', 'google', 'netflix']
                            if any(brand in display_name.lower() for brand in brands):
                                if domain and not any(brand in domain.lower() for brand in brands):
                                    suspicious = True
                                    notes.append("Possible display name spoofing")
                
                if name.lower() == 'received':
                    # Check for routing anomalies
                    if decoded_value.count('from') > 3:
                        suspicious = True
                        notes.append("Multiple hops detected")
                
                headers.append(HeaderField(
                    name=name,
                    value=value,
                    decoded_value=decoded_value,
                    charset=charset,
                    suspicious=suspicious,
                    notes=notes,
                ))
        
        return headers
    
    def _extract_metadata(self, msg: email.message.Message) -> EmailMetadata:
        """Extract email metadata."""
        metadata = EmailMetadata()
        
        metadata.message_id = msg.get('Message-ID', '').strip('<>')
        metadata.date = msg.get('Date')
        metadata.return_path = msg.get('Return-Path', '').strip('<>')
        metadata.reply_to = msg.get('Reply-To')
        metadata.mime_version = msg.get('MIME-Version')
        metadata.content_type = msg.get('Content-Type', '').split(';')[0]
        metadata.encoding = msg.get('Content-Transfer-Encoding')
        
        # Parse Received headers
        received_headers = msg.get_all('Received', [])
        for received in received_headers:
            # Parse received header (simplified)
            parts = received.split(';')
            received_data = {
                "raw": received,
                "from": parts[0] if len(parts) > 0 else "",
                "by": parts[1] if len(parts) > 1 else "",
                "timestamp": parts[-1] if len(parts) > 1 else "",
            }
            metadata.received_headers.append(received_data)
        
        # Extract X- headers
        for name, value in msg.items():
            if name.lower().startswith('x-'):
                metadata.x_headers[name] = value
        
        # Extract custom headers
        standard_headers = {'From', 'To', 'Subject', 'Date', 'Message-ID', 'Received',
                           'Return-Path', 'Reply-To', 'MIME-Version', 'Content-Type',
                           'Content-Transfer-Encoding', 'DKIM-Signature', 'ARC-',
                           'Authentication-Results', 'SPF'}
        
        for name, value in msg.items():
            if name not in standard_headers and not name.lower().startswith('x-'):
                metadata.custom_headers[name] = value
        
        return metadata
    
    def _analyze_structure(self, msg: email.message.Message) -> EmailStructure:
        """Analyze email MIME structure."""
        content_type = msg.get_content_type()
        content_disposition = msg.get('Content-Disposition', '')
        filename = msg.get_filename()
        
        structure = EmailStructure(
            content_type=content_type,
            content_disposition=content_disposition,
            filename=filename,
            size=len(msg.as_bytes()) if hasattr(msg, 'as_bytes') else 0,
            is_attachment=bool(filename or 'attachment' in content_disposition.lower()),
        )
        
        # Recursively analyze multipart messages
        if msg.is_multipart():
            for part in msg.walk():
                if part != msg:  # Skip root
                    part_structure = EmailStructure(
                        content_type=part.get_content_type(),
                        content_disposition=part.get('Content-Disposition', ''),
                        filename=part.get_filename(),
                        size=len(part.as_bytes()) if hasattr(part, 'as_bytes') else 0,
                        is_attachment=bool(part.get_filename() or 'attachment' in part.get('Content-Disposition', '').lower()),
                    )
                    structure.parts.append(part_structure)
                    structure.size += part_structure.size
        
        return structure
    
    def _extract_attachments(self, msg: email.message.Message) -> List[Dict[str, Any]]:
        """Extract attachment information."""
        attachments = []
        
        for part in msg.walk():
            filename = part.get_filename()
            if filename:
                content_type = part.get_content_type()
                content_disposition = part.get('Content-Disposition', '')
                
                # Get attachment data
                payload = part.get_payload(decode=True)
                size = len(payload) if payload else 0
                
                # Detect file type
                file_ext = filename.split('.')[-1].lower() if '.' in filename else ""
                
                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "size": size,
                    "extension": file_ext,
                    "is_executable": file_ext in ['exe', 'bat', 'cmd', 'com', 'pif', 'scr', 'vbs', 'js'],
                    "is_archive": file_ext in ['zip', 'rar', '7z', 'tar', 'gz'],
                    "is_document": file_ext in ['doc', 'docx', 'pdf', 'xls', 'xlsx', 'ppt', 'pptx'],
                })
        
        return attachments
    
    def _find_suspicious_patterns(self, msg: email.message.Message, report: ForensicsReport) -> List[str]:
        """Find suspicious patterns in email."""
        findings = []
        
        # Check headers
        for header in report.headers:
            if header.suspicious:
                findings.extend(header.notes)
        
        # Check for suspicious Received headers
        if len(report.metadata.received_headers) > 5:
            findings.append("Excessive number of Received headers (possible routing manipulation)")
        
        # Check for missing standard headers
        if not report.metadata.message_id:
            findings.append("Missing Message-ID header")
        
        if not report.metadata.date:
            findings.append("Missing Date header")
        
        # Check for suspicious X- headers
        suspicious_x_headers = ['x-priority', 'x-ms-has-attach', 'x-original-authentication-results']
        for x_header in suspicious_x_headers:
            if x_header in report.metadata.x_headers:
                findings.append(f"Suspicious X-header present: {x_header}")
        
        return findings
    
    def analyze_link_chain(self, url: str, max_redirects: int = 5) -> LinkChain:
        """
        Analyze redirect chain for a URL (safe, no actual following).
        
        Args:
            url: URL to analyze
            max_redirects: Maximum redirects to track
            
        Returns:
            LinkChain with analysis
        """
        chain = LinkChain(original_url=url)
        
        # In production, this would use a sandboxed browser
        # For now, we analyze the URL structure
        
        parsed = urlparse(url)
        
        # Check for suspicious patterns
        suspicious = False
        notes = []
        
        # Check for IP address instead of domain
        if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', parsed.netloc):
            suspicious = True
            notes.append("URL uses IP address instead of domain")
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
        if any(parsed.netloc.endswith(tld) for tld in suspicious_tlds):
            suspicious = True
            notes.append("Suspicious TLD detected")
        
        # Check for URL shorteners
        shortener_domains = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly']
        if any(domain in parsed.netloc.lower() for domain in shortener_domains):
            suspicious = True
            notes.append("URL shortener detected - actual destination unknown")
        
        chain.suspicious = suspicious
        chain.notes = notes
        chain.final_url = url  # Would be resolved in production
        
        return chain
    
    def export_forensics_report(self, report: ForensicsReport, format: str = "json") -> str:
        """Export forensics report in specified format."""
        if format == "json":
            data = {
                "headers": [
                    {
                        "name": h.name,
                        "value": h.value,
                        "decoded_value": h.decoded_value,
                        "suspicious": h.suspicious,
                        "notes": h.notes,
                    }
                    for h in report.headers
                ],
                "metadata": {
                    "message_id": report.metadata.message_id if report.metadata else None,
                    "date": report.metadata.date if report.metadata else None,
                    "received_count": len(report.metadata.received_headers) if report.metadata else 0,
                },
                "attachments": report.attachments,
                "suspicious_findings": report.suspicious_findings,
            }
            return json.dumps(data, indent=2)
        
        return ""


def analyze_email_forensics(eml_content: bytes) -> ForensicsReport:
    """
    Perform forensics analysis on email.
    
    Args:
        eml_content: Raw email content (RFC822 format)
        
    Returns:
        ForensicsReport with all findings
    """
    analyzer = ForensicsAnalyzer()
    return analyzer.analyze_email(eml_content)
