from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import parse_qs, urlparse, unquote

import httpx
from bs4 import BeautifulSoup

from scamshot.core.config import get_settings


@dataclass(frozen=True)
class UrlReputationResult:
    provider: str
    verdict: str  # unknown|safe|suspicious|malicious
    details: dict


@dataclass(frozen=True)
class UrlAnalysis:
    url: str
    domain: Optional[str]
    link_text: Optional[str]  # Text shown in HTML link
    is_obfuscated: bool
    suspicious_path: bool
    suspicious_query: bool
    is_shortener: bool
    reputation: UrlReputationResult


# Common URL shorteners
_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "short.link", "rebrand.ly", "cutt.ly", "shorturl.at", "v.gd", "mcaf.ee"
}

# Well-known legitimate domains that should NEVER be flagged as unknown/suspicious
# These are major tech companies, cloud providers, banks, and trusted organizations
_KNOWN_LEGITIMATE_DOMAINS = {
    # Microsoft
    "microsoft.com", "azure.com", "azure.microsoft.com", "office.com", "office365.com",
    "live.com", "outlook.com", "hotmail.com", "msn.com", "bing.com", "windows.com",
    "xbox.com", "github.com", "linkedin.com", "skype.com", "visualstudio.com",
    "microsoftonline.com", "sharepoint.com", "onedrive.com", "teams.microsoft.com",
    # Google
    "google.com", "gmail.com", "youtube.com", "googleapis.com", "gstatic.com",
    "google.co.uk", "google.de", "google.fr", "google.es", "google.it",
    "google.ca", "google.com.au", "google.co.jp", "google.co.in", "google.com.br",
    "googlemail.com", "googledrive.com", "googleusercontent.com", "chromium.org",
    # Amazon
    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it",
    "amazon.ca", "amazon.com.au", "amazon.co.jp", "amazon.in", "amazon.com.br",
    "aws.amazon.com", "amazonaws.com", "cloudfront.net", "prime.amazon.com",
    # Apple
    "apple.com", "icloud.com", "me.com", "mac.com", "itunes.apple.com",
    # Meta/Facebook
    "facebook.com", "fb.com", "instagram.com", "whatsapp.com", "messenger.com",
    "meta.com", "oculus.com",
    # Other major tech
    "twitter.com", "x.com", "tiktok.com", "snapchat.com", "discord.com",
    "slack.com", "zoom.us", "zoom.com", "dropbox.com", "salesforce.com",
    "oracle.com", "ibm.com", "adobe.com", "intel.com", "nvidia.com",
    "cisco.com", "dell.com", "hp.com", "samsung.com", "sony.com",
    "paypal.com", "stripe.com", "square.com", "shopify.com",
    # Email providers
    "yahoo.com", "aol.com", "protonmail.com", "proton.me", "tutanota.com",
    "mail.com", "zoho.com", "fastmail.com", "icloud.com",
    # Major banks (US)
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com",
    "usbank.com", "pnc.com", "tdbank.com", "schwab.com", "fidelity.com",
    # Major banks (UK)
    "barclays.co.uk", "hsbc.co.uk", "lloydsbank.com", "natwest.com",
    "santander.co.uk", "halifax.co.uk", "rbs.co.uk",
    # Major banks (EU)
    "deutschebank.de", "bnpparibas.com", "ing.com", "credit-suisse.com",
    # Cloud/hosting providers
    "cloudflare.com", "digitalocean.com", "heroku.com", "netlify.com",
    "vercel.com", "render.com", "fly.io", "railway.app",
    # Social & professional
    "reddit.com", "quora.com", "medium.com", "substack.com",
    "pinterest.com", "tumblr.com", "twitch.tv", "spotify.com",
    # News & media
    "nytimes.com", "washingtonpost.com", "bbc.com", "bbc.co.uk",
    "cnn.com", "reuters.com", "bloomberg.com", "wsj.com",
    # Government
    "gov.uk", "usa.gov", "irs.gov", "ssa.gov",
    # Education
    "edu", "ac.uk", "edu.au", "mit.edu", "stanford.edu", "harvard.edu",
    # Security
    "virustotal.com", "haveibeenpwned.com", "1password.com", "lastpass.com",
    # Saudi Arabia official domains
    "nusuk.sa", "hajj.nusuk.sa", "gov.sa", "sa",  # Saudi gov
    # Other Middle East government domains
    "gov.ae", "gov.qa", "gov.bh", "gov.kw", "gov.om",
}

# Country-code TLDs that typically indicate legitimate government/official domains
# These should be given benefit of the doubt if SPF/DKIM pass
_TRUSTED_CCTLD_PATTERNS = {
    # Government second-level domains across countries
    "gov.", "gob.", "gouv.", "govt.",  # Government patterns
    "edu.", "ac.",  # Educational patterns
    "mil.",  # Military
    "org.",  # Organizations (in ccTLDs)
}

# Trusted country-code TLDs (stable countries with strict registration)
_TRUSTED_CCTLDS = {
    # Major Western nations
    "uk", "de", "fr", "es", "it", "nl", "be", "at", "ch", "au", "nz", "ca",
    "jp", "kr", "sg", "hk", "tw",
    # Nordic
    "se", "no", "dk", "fi", "is",
    # Middle East (with strict domain registration)
    "sa", "ae", "qa", "bh", "kw", "om", "jo", "il",
    # Others
    "br", "mx", "ar", "cl", "co", "pe", "za", "in", "my", "th", "ph", "vn",
    # European
    "ie", "pt", "gr", "pl", "cz", "hu", "ro", "bg", "hr", "si", "sk",
}

# Suspicious path patterns (login/verify/password related)
_SUSPICIOUS_PATHS = re.compile(
    r"(?i)(login|signin|verify|confirm|update|secure|account|password|reset|unlock|validate|authenticate)",
    re.IGNORECASE
)

# Suspicious query parameters
_SUSPICIOUS_QUERY_PARAMS = {"token", "key", "code", "verify", "confirm", "redirect", "return", "next"}

# Obfuscation patterns
_OBFUSCATION_PATTERNS = [
    re.compile(r"hxxp[s]?://", re.I),  # hxxp:// or hxxps://
    re.compile(r"https?://[^\s]*\[\.\]", re.I),  # example[.]com
    re.compile(r"https?://[^\s]*\(\.\)", re.I),  # example(.)com
    re.compile(r"https?://[^\s]*\{\.\}", re.I),  # example{.}com
    re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", re.I),  # IP address
    re.compile(r"https?://[^\s]*@[^\s]*", re.I),  # @ in URL (credential masking)
    re.compile(r"https?://[^\s]*%[0-9a-f]{2}", re.I),  # URL encoding
]

# Advanced obfuscation detection patterns
_ADVANCED_OBFUSCATION = {
    'ip_address': re.compile(r"^https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),
    'ip_decimal': re.compile(r"^https?://\d{10,}"),  # Decimal IP (e.g., http://2130706433)
    'ip_hex': re.compile(r"^https?://0x[a-f0-9]+", re.I),  # Hex IP
    'ip_octal': re.compile(r"^https?://0[0-7]+\."),  # Octal IP segments
    'at_sign': re.compile(r"^https?://[^/]*@"),  # @ sign to mask domain
    'port_obfuscation': re.compile(r"^https?://[^/]+:\d{4,5}"),  # Non-standard port
    'double_slash': re.compile(r"^https?://[^/]+//"),  # Double slash in path
    'unicode_domain': re.compile(r"[\u0080-\uffff]"),  # Unicode in domain
    'punycode': re.compile(r"xn--"),  # Punycode
    'data_uri': re.compile(r"^data:", re.I),  # Data URI
    'javascript_uri': re.compile(r"^javascript:", re.I),  # JavaScript URI
    'excessive_dots': re.compile(r"\.{2,}"),  # Multiple consecutive dots
    'mixed_case_abuse': re.compile(r"[A-Z][a-z][A-Z][a-z]"),  # Alternating case
}

# Cloud storage services commonly abused to host phishing pages
# These are legitimate domains, but attackers abuse them because they're trusted
_CLOUD_STORAGE_DOMAINS = {
    # Google Cloud Storage
    "storage.googleapis.com",
    "storage.cloud.google.com",
    "firebasestorage.googleapis.com",
    # AWS S3
    "s3.amazonaws.com",
    "s3-us-east-1.amazonaws.com",
    "s3-us-west-1.amazonaws.com",
    "s3-us-west-2.amazonaws.com",
    "s3-eu-west-1.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "s3.us-west-1.amazonaws.com",
    "s3.us-west-2.amazonaws.com",
    "s3.eu-west-1.amazonaws.com",
    # Azure Blob Storage
    "blob.core.windows.net",
    # Cloudflare
    "pages.dev",
    "workers.dev",
    # Firebase Hosting
    "web.app",
    "firebaseapp.com",
    # Other common hosting used for phishing
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "glitch.me",
    "github.io",
    "gitlab.io",
    "bitbucket.io",
}

# Email tracking/redirect services - legitimate but can redirect to phishing
# These URLs wrap the actual destination and should be treated with caution
_EMAIL_TRACKING_DOMAINS = {
    # Microsoft Safelinks & Email Tracking
    "safelinks.protection.outlook.com",
    "emails.microsoft.com",
    "email.microsoftemail.com",
    "click.email.microsoftonline.com",
    # Google
    "google.com/url",  # Google redirect
    # Mailchimp
    "mailchi.mp",
    "list-manage.com",
    "maillist-manage.com",
    # SendGrid
    "sendgrid.net",
    "u.sendgrid.net",
    # Constant Contact
    "rs6.net",
    "constantcontact.com",
    # HubSpot
    "hubspotlinks.com",
    "hs-email.com",
    # Salesforce/Pardot
    "pardot.com",
    "go.pardot.com",
    # General email tracking
    "click.",
    "track.",
    "trk.",
    "links.",
    "email.",
}

# Brand names that phishers commonly impersonate
_IMPERSONATED_BRANDS = {
    "microsoft", "office365", "office", "outlook", "azure", "onedrive", "sharepoint",
    "google", "gmail", "drive", "docs",
    "apple", "icloud", "itunes",
    "amazon", "aws", "prime",
    "paypal", "venmo", "zelle",
    "netflix", "spotify", "disney",
    "facebook", "instagram", "whatsapp", "meta",
    "twitter", "linkedin", "tiktok",
    "bank", "chase", "wellsfargo", "citibank", "hsbc", "barclays",
    "usps", "ups", "fedex", "dhl",
    "irs", "hmrc", "gov",
    "dropbox", "box", "wetransfer",
    "zoom", "webex", "teams",
    "docusign", "adobe", "pdf",
    "coinbase", "binance", "crypto", "wallet", "bitcoin", "ethereum",
    "rightmove", "rightmoves", "zillow", "redfin",  # Real estate sites
    "login", "signin", "verify", "secure", "account", "update", "confirm",
}

_URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>()\"']+")
# Also catch obfuscated patterns
_OBFUSCATED_URL_RE = re.compile(
    r"(?i)(?:hxxp[s]?://|https?://[^\s]*[\[\(\{]\.[\]\)\}])[^\s<>()\"']+",
    re.I
)


def decode_safelinks_url(safelinks_url: str) -> Optional[str]:
    """
    Decode Microsoft Safe Links URL to extract the underlying destination URL.
    
    Safe Links URLs have the format:
    https://eur02.safelinks.protection.outlook.com/?url=<encoded_url>&data=...&sdata=...&reserved=...
    
    The actual destination URL is in the 'url' parameter (URL-encoded).
    
    Args:
        safelinks_url: The Safe Links URL to decode
        
    Returns:
        The underlying destination URL, or None if decoding fails
    """
    try:
        parsed = urlparse(safelinks_url)
        
        # Check if this is actually a Safe Links URL
        if 'safelinks.protection.outlook.com' not in parsed.netloc.lower():
            return None
        
        # Parse query parameters
        query_params = parse_qs(parsed.query)
        
        # Extract the 'url' parameter (this contains the actual destination)
        if 'url' in query_params:
            encoded_url = query_params['url'][0]
            # URL-decode the parameter value
            decoded_url = unquote(encoded_url)
            return decoded_url
        
        # Alternative: Sometimes the URL is in the path or query string directly
        # Try to extract from query string if 'url=' is present
        if 'url=' in parsed.query:
            # Find url= parameter and extract value
            url_match = re.search(r'url=([^&]+)', parsed.query)
            if url_match:
                encoded_url = url_match.group(1)
                decoded_url = unquote(encoded_url)
                return decoded_url
        
        return None
        
    except Exception:
        # If decoding fails, return None (will analyze the Safe Links URL itself)
        return None


def _is_email_tracking_redirect(url: str, domain: Optional[str]) -> Tuple[bool, List[str]]:
    """Detect if URL is an email tracking/redirect URL that could lead to phishing.
    
    These are legitimate email infrastructure URLs, but phishers exploit them because:
    1. They're from trusted domains (Microsoft, Google, etc.)
    2. They can redirect anywhere
    3. The actual destination is obfuscated in encoded parameters
    
    Returns (is_tracking_redirect, list_of_reasons).
    """
    if not domain:
        return False, []
    
    reasons = []
    is_suspicious = False
    domain_lower = domain.lower()
    url_lower = url.lower()
    
    # Check if it's an email tracking domain
    is_tracking_domain = False
    matched_tracker = None
    
    for tracker in _EMAIL_TRACKING_DOMAINS:
        if tracker in domain_lower or tracker in url_lower:
            is_tracking_domain = True
            matched_tracker = tracker
            break
    
    if not is_tracking_domain:
        return False, []
    
    try:
        parsed = urlparse(url)
        path = parsed.path
        query = parsed.query
        full_url_part = path + "?" + query if query else path
        
        # Check for redirect parameters (the actual destination)
        redirect_indicators = ['url=', 'redirect=', 'destination=', 'target=', 'link=', 'goto=', 'return=']
        has_redirect = any(ind in url_lower for ind in redirect_indicators)
        
        if has_redirect:
            is_suspicious = True
            reasons.append(f"Email tracking URL with redirect parameter - actual destination may be malicious")
        
        # Check for very long encoded content (Base64 or URL-encoded destination)
        # This is a strong indicator that the URL wraps another destination
        encoded_segments = re.findall(r'[A-Za-z0-9_-]{50,}', full_url_part)
        if encoded_segments:
            longest = max(len(s) for s in encoded_segments)
            if longest > 100:
                is_suspicious = True
                reasons.append(f"Long encoded content ({longest} chars) in tracking URL - destination is obfuscated")
            elif longest > 50:
                is_suspicious = True
                reasons.append(f"Encoded content in tracking URL - may hide malicious destination")
        
        # Check for URL-encoded content that might be a hidden URL
        if '%2F' in url or '%3A' in url:  # Encoded / or :
            # Likely contains an encoded URL
            is_suspicious = True
            reasons.append("URL contains encoded URL characters - may redirect to phishing site")
        
        # Microsoft emails.microsoft.com specific checks
        if 'emails.microsoft.com' in domain_lower:
            # These URLs always have very long encoded paths
            if len(path) > 50:
                is_suspicious = True
                reasons.append("Microsoft email tracking URL - verify this email is legitimate")
        
        # Safelinks specific checks
        # Note: Safe Links itself is legitimate Microsoft security - we should extract and analyze the underlying URL
        if 'safelinks.protection.outlook.com' in domain_lower:
            # Don't mark safelinks wrapper itself as suspicious - it's a legitimate security tool
            # The underlying URL will be extracted and analyzed separately
            reasons.append("Microsoft Safe Links wrapper detected - underlying URL will be analyzed")
            # Note: We don't set is_suspicious=True here because the wrapper itself is safe
        
        # If it's a tracking domain with ANY long path, flag it
        if len(full_url_part) > 100 and is_tracking_domain:
            is_suspicious = True
            if not reasons:
                reasons.append(f"Email tracking URL from {matched_tracker} - verify legitimacy of the email")
        
    except Exception:
        pass
    
    return is_suspicious, reasons


def _is_cloud_storage_abuse(url: str, domain: Optional[str]) -> Tuple[bool, List[str]]:
    """Detect if a legitimate cloud storage service is being abused for phishing.
    
    Returns (is_abuse, list_of_reasons).
    """
    if not domain:
        return False, []
    
    reasons = []
    is_abuse = False
    domain_lower = domain.lower()
    
    # Check if it's a cloud storage domain
    is_cloud_storage = False
    for cloud_domain in _CLOUD_STORAGE_DOMAINS:
        if domain_lower == cloud_domain or domain_lower.endswith("." + cloud_domain):
            is_cloud_storage = True
            break
    
    if not is_cloud_storage:
        return False, []
    
    try:
        parsed = urlparse(url)
        path = parsed.path.lower()
        fragment = parsed.fragment.lower() if parsed.fragment else ""
        query = parsed.query.lower() if parsed.query else ""
        full_path = path + fragment + query
        
        # Check for brand impersonation in path
        for brand in _IMPERSONATED_BRANDS:
            if brand in path:
                is_abuse = True
                reasons.append(f"Cloud storage hosting content mentioning '{brand}' - possible brand impersonation")
                break
        
        # Check for suspicious file types (HTML pages on cloud storage are suspicious)
        if any(ext in path for ext in ['.html', '.htm', '.php', '.asp', '.aspx']):
            is_abuse = True
            reasons.append("Cloud storage hosting web pages (commonly abused for phishing)")
        
        # Check for long random hash/fragment (tracking parameter)
        if len(fragment) > 30:
            # Check if fragment looks random (mix of letters/numbers with no clear pattern)
            alphanumeric_ratio = sum(1 for c in fragment if c.isalnum()) / len(fragment) if fragment else 0
            if alphanumeric_ratio > 0.8 and len(set(fragment)) > 15:
                is_abuse = True
                reasons.append(f"Long random tracking hash ({len(fragment)} chars) - used to track phishing victims")
        
        # Check for encoded/obfuscated content in path
        if '%' in path and len(re.findall(r'%[0-9A-Fa-f]{2}', path)) >= 5:
            is_abuse = True
            reasons.append("Heavy URL encoding in cloud storage path - possible evasion")
        
        # Very long query string can indicate tracking
        if len(query) > 100:
            is_abuse = True
            reasons.append("Long query string on cloud storage URL - likely tracking parameter")
        
        # Random-looking bucket/path names
        path_parts = [p for p in path.split('/') if p]
        for part in path_parts:
            # Skip common file extensions
            if '.' in part:
                name = part.rsplit('.', 1)[0]
            else:
                name = part
            # Check if name looks random (high entropy)
            if len(name) > 10:
                unique_chars = len(set(name.lower()))
                if unique_chars > 8 and any(c.isdigit() for c in name) and any(c.isalpha() for c in name):
                    # Looks like random string with mixed chars
                    is_abuse = True
                    reasons.append(f"Random-looking path component '{name[:20]}...' - possible phishing campaign")
                    break
        
    except Exception:
        pass
    
    return is_abuse, reasons


def _deobfuscate_url(url: str) -> str:
    """Normalize obfuscated URLs to standard format."""
    # Replace hxxp:// with http://
    url = re.sub(r"^hxxps?://", lambda m: m.group(0).replace("hxxp", "http"), url, flags=re.I)
    # Replace [.] (.) {.} with . (but preserve the rest of the URL)
    url = re.sub(r"[\[\(\{]\.[\]\)\}]", ".", url)
    # Remove zero-width characters
    url = re.sub(r"[\u200b-\u200f\ufeff]", "", url)
    return url


def _was_obfuscated(original: str) -> bool:
    """Check if URL was originally obfuscated before deobfuscation."""
    return any(pat.search(original) for pat in _OBFUSCATION_PATTERNS)


def _is_malformed_mailto(url: str) -> bool:
    """Check if URL is a malformed mailto: link (common in Outlook emails)."""
    url_lower = url.lower()
    # Patterns that indicate a mangled mailto: link
    # Check even if it starts with http/https (common in malformed links)
    malformed_patterns = [
        "mail%20to:",   # mailto: with space encoding
        "mail%20to%3a", # mailto: with space and colon encoding
        "mailto%3a",    # mailto: with colon encoding
        "mail to:",     # mailto: with space (unencoded)
        "mail%20to%20", # mailto: with multiple spaces
    ]
    # Also check if it's an HTTP URL that contains mailto pattern (malformed)
    if url_lower.startswith(('http://', 'https://')):
        # Check if it contains mailto pattern - this is a malformed mailto link
        if any(pattern in url_lower for pattern in malformed_patterns):
            return True
        # Check for pattern: https://mail%20to:email@domain (your specific case)
        if re.search(r'https?://mail[%20\s]+to[%3a:]*\s*[%20]*@', url_lower):
            return True
    else:
        # Standard mailto: check
        return any(pattern in url_lower for pattern in malformed_patterns)
    return False


def extract_urls(text: str, html: str = "") -> List[str]:
    """Extract URLs from text and HTML, including obfuscated ones.
    
    Also decodes Microsoft Safe Links URLs to extract the underlying destination URL.
    """
    urls: List[str] = []
    seen_raw = set()  # Track original text to avoid duplicates
    
    if text:
        # Standard URLs
        for url in _URL_RE.findall(text):
            url_clean = url.strip().strip(").,;")
            
            # Check if this is a Safe Links URL - decode it to get the underlying URL
            if 'safelinks.protection.outlook.com' in url_clean.lower():
                underlying_url = decode_safelinks_url(url_clean)
                if underlying_url:
                    # Add both the Safe Links URL (for reference) and the underlying URL (for analysis)
                    if url_clean not in seen_raw:
                        urls.append(url_clean)  # Keep Safe Links URL for context
                        seen_raw.add(url_clean)
                    if underlying_url not in seen_raw:
                        urls.append(underlying_url)  # Add underlying URL for threat analysis
                        seen_raw.add(underlying_url)
                    continue
            
            if url_clean and url_clean not in seen_raw:
                urls.append(url_clean)
                seen_raw.add(url_clean)
        
        # Obfuscated URLs - need to handle patterns like example[.]com/test
        # First, find all obfuscated patterns in the text
        for match in _OBFUSCATED_URL_RE.finditer(text):
            original = match.group(0)
            deobfuscated = _deobfuscate_url(original)
            deobfuscated_clean = deobfuscated.strip().strip(").,;")
            if deobfuscated_clean and deobfuscated_clean not in seen_raw:
                urls.append(deobfuscated_clean)
                seen_raw.add(deobfuscated_clean)
        
        # Also handle standalone patterns like "example[.]com/path" (without http://)
        standalone_obf = re.findall(r"[a-z0-9.-]+\[\.\][a-z0-9.-]+(?:\.[a-z]{2,})?(?:/[^\s<>()\"']*)?", text, re.I)
        for pattern in standalone_obf:
            deobfuscated = _deobfuscate_url("https://" + pattern)
            deobfuscated_clean = deobfuscated.strip().strip(").,;")
            if deobfuscated_clean and deobfuscated_clean not in seen_raw:
                urls.append(deobfuscated_clean)
                seen_raw.add(deobfuscated_clean)
    
    if html:
        try:
            soup = BeautifulSoup(html, "lxml")
            for a in soup.find_all("a"):
                href = a.get("href")
                if isinstance(href, str):
                    # Normalize obfuscated URLs
                    if any(pat.search(href) for pat in _OBFUSCATION_PATTERNS):
                        href = _deobfuscate_url(href)
                    if href.startswith(("http://", "https://")):
                        href_clean = href.strip().strip(").,;")
                        if href_clean and href_clean not in seen_raw:
                            urls.append(href_clean)
                            seen_raw.add(href_clean)
        except Exception:
            pass
    
    return urls


def extract_urls_with_analysis(text: str, html: str = "") -> List[Tuple[str, Optional[str], bool]]:
    """Extract URLs with their link text and obfuscation flag. Returns list of (url, link_text, was_obfuscated)."""
    results: List[Tuple[str, Optional[str], bool]] = []
    seen_urls = set()
    
    # Extract from plain text
    if text:
        for match in _URL_RE.finditer(text):
            url = match.group(0)
            original_url = url
            url = _deobfuscate_url(url.strip().strip(").,;"))
            
            # Check if this is a Safe Links URL - decode it to get the underlying URL
            if 'safelinks.protection.outlook.com' in url.lower():
                underlying_url = decode_safelinks_url(url)
                if underlying_url:
                    # Add both the Safe Links URL (for reference) and the underlying URL (for analysis)
                    if url not in seen_urls:
                        results.append((url, None, False))  # Safe Links wrapper itself
                        seen_urls.add(url)
                    if underlying_url not in seen_urls:
                        results.append((underlying_url, None, False))  # Underlying URL for analysis
                        seen_urls.add(underlying_url)
                    continue
            
            was_obf = _was_obfuscated(original_url)
            if url and url not in seen_urls:
                results.append((url, None, was_obf))
                seen_urls.add(url)
        
        # Obfuscated URLs
        for match in _OBFUSCATED_URL_RE.finditer(text):
            original = match.group(0)
            url = _deobfuscate_url(original.strip().strip(").,;"))
            if url and url not in seen_urls:
                results.append((url, None, True))
                seen_urls.add(url)
    
    # Extract from HTML with link text
    if html:
        try:
            soup = BeautifulSoup(html, "lxml")
            for a in soup.find_all("a"):
                href = a.get("href")
                if isinstance(href, str):
                    # Check if this is a Safe Links URL - decode it to get the underlying URL
                    if 'safelinks.protection.outlook.com' in href.lower():
                        underlying_url = decode_safelinks_url(href)
                        if underlying_url:
                            # Add both the Safe Links URL (for reference) and the underlying URL (for analysis)
                            href_clean = href.strip().strip(").,;")
                            link_text = a.get_text(strip=True)
                            if href_clean not in seen_urls:
                                results.append((href_clean, link_text if link_text else None, False))  # Safe Links wrapper itself
                                seen_urls.add(href_clean)
                            if underlying_url not in seen_urls:
                                results.append((underlying_url, link_text if link_text else None, False))  # Underlying URL for analysis
                                seen_urls.add(underlying_url)
                            continue
                    
                    original_href = href
                    if any(pat.search(href) for pat in _OBFUSCATION_PATTERNS):
                        href = _deobfuscate_url(href)
                    if href.startswith(("http://", "https://")):
                        href = href.strip().strip(").,;")
                        link_text = a.get_text(strip=True)
                        was_obf = _was_obfuscated(original_href)
                        if href and href not in seen_urls:
                            results.append((href, link_text if link_text else None, was_obf))
                            seen_urls.add(href)
        except Exception:
            pass
    
    return results


def url_domain(url: str) -> Optional[str]:
    try:
        p = urlparse(url)
        return (p.hostname or "").lower() or None
    except Exception:
        return None


def is_url_shortener(domain: Optional[str]) -> bool:
    """Check if domain is a known URL shortener."""
    if not domain:
        return False
    # Remove www. prefix for comparison
    domain_clean = domain.replace("www.", "")
    return domain_clean in _URL_SHORTENERS


def has_suspicious_path(url: str) -> bool:
    """Check if URL path contains suspicious patterns (login, verify, etc.)."""
    try:
        p = urlparse(url)
        path = p.path.lower()
        return bool(_SUSPICIOUS_PATHS.search(path))
    except Exception:
        return False


def has_suspicious_query(url: str) -> bool:
    """Check if URL has suspicious query parameters."""
    try:
        p = urlparse(url)
        query_params = set(parse_qs(p.query).keys())
        return bool(query_params & _SUSPICIOUS_QUERY_PARAMS)
    except Exception:
        return False


def is_obfuscated_url(url: str) -> bool:
    """Check if URL contains obfuscation patterns.
    
    Note: Microsoft Safe Links wrappers are NOT considered obfuscated - they're legitimate security tools.
    """
    # Microsoft Safe Links wrappers are not obfuscated - they're legitimate security tools
    if 'safelinks.protection.outlook.com' in url.lower():
        return False
    
    return any(pat.search(url) for pat in _OBFUSCATION_PATTERNS)


def _is_known_legitimate_domain(domain: str) -> bool:
    """Check if domain belongs to a known legitimate organization."""
    if not domain:
        return False
    
    domain_lower = domain.lower().strip()
    
    # Direct match
    if domain_lower in _KNOWN_LEGITIMATE_DOMAINS:
        return True
    
    # Check if it's a subdomain of a known domain
    # e.g., "emails.microsoft.com" should match "microsoft.com"
    for known_domain in _KNOWN_LEGITIMATE_DOMAINS:
        if domain_lower.endswith("." + known_domain):
            return True
        # Also check base domain match (e.g., azure.microsoft.com → microsoft.com)
        if "." in domain_lower:
            parts = domain_lower.split(".")
            # Check various combinations like "microsoft.com", "azure.microsoft.com"
            for i in range(len(parts)):
                potential_domain = ".".join(parts[i:])
                if potential_domain in _KNOWN_LEGITIMATE_DOMAINS:
                    return True
    
    return False


def _is_trusted_cctld_domain(domain: str) -> bool:
    """Check if domain uses a trusted country-code TLD pattern.
    
    This gives benefit of the doubt to:
    - Government domains (gov.xx, gob.xx, etc.)
    - Educational domains (edu.xx, ac.xx)
    - Domains from countries with strict registration requirements
    """
    if not domain:
        return False
    
    domain_lower = domain.lower()
    parts = domain_lower.split('.')
    
    if len(parts) < 2:
        return False
    
    tld = parts[-1]
    
    # Check if it's a trusted ccTLD
    if tld in _TRUSTED_CCTLDS:
        # If it's a gov/edu subdomain, definitely trust it
        for pattern in _TRUSTED_CCTLD_PATTERNS:
            if pattern in domain_lower:
                return True
        
        # For trusted ccTLDs, if domain looks legitimate (no suspicious patterns)
        # give it benefit of the doubt
        sld = parts[-2] if len(parts) >= 2 else ""
        
        # Check for suspicious patterns that would override trust
        suspicious_patterns = [
            len(sld) > 25,  # Very long SLD
            sum(1 for c in sld if c.isdigit()) >= 4,  # Many digits
            sld.count('-') >= 3,  # Many hyphens
        ]
        
        if not any(suspicious_patterns):
            return True
    
    return False


def is_unknown_domain(domain: Optional[str], reputation: UrlReputationResult) -> bool:
    """Check if domain is unknown (no reputation data available).
    
    Note: Known legitimate domains and trusted ccTLD domains are NEVER flagged as unknown,
    even when no external reputation API is configured.
    """
    if not domain:
        return False
    
    # NEVER flag known legitimate domains as unknown
    if _is_known_legitimate_domain(domain):
        return False
    
    # Give benefit of the doubt to trusted ccTLD domains
    # (e.g., .sa, .ae government domains)
    if _is_trusted_cctld_domain(domain):
        return False
    
    # Domain is unknown if:
    # 1. Reputation provider is "none" (no check performed)
    # 2. Reputation verdict is "unknown" (checked but no data)
    # AND it's not a known/trusted domain (checked above)
    if reputation.provider == "none" or reputation.verdict == "unknown":
        return True
    
    return False


def is_suspicious_tld(domain: Optional[str]) -> bool:
    """Check if domain uses suspicious TLD.
    
    Note: Known legitimate domains and trusted ccTLDs are NEVER flagged,
    even if they use a TLD that's commonly abused.
    """
    if not domain:
        return False
    
    # Never flag known legitimate domains
    if _is_known_legitimate_domain(domain):
        return False
    
    # Never flag trusted ccTLD domains
    if _is_trusted_cctld_domain(domain):
        return False
    
    # TLDs commonly abused by phishers
    # Note: .app and .dev are Google-owned and require HTTPS, so they're less risky
    # but still included as they're used by some phishing sites
    suspicious_tlds = {
        # Free/cheap TLDs heavily abused by phishers
        "tk", "ml", "ga", "cf", "gq",  # Freenom (free TLDs)
        # Generic TLDs commonly used for phishing
        "xyz", "top", "click", "download", "stream", 
        "online", "site", "website", "space", "tech",
        "store", "shop", "fun", "live", "life", "world",
        "cloud", "buzz", "work", "link", "info", "icu",
        "vip", "win", "bid", "loan", "racing", "date",
        "review", "accountant", "cricket", "science", "party",
    }
    
    tld = domain.split(".")[-1].lower() if "." in domain else ""
    return tld in suspicious_tlds


def is_newly_registered_domain(domain: Optional[str]) -> bool:
    """Heuristic to detect potentially newly registered domains.
    
    This is a simple heuristic based on domain characteristics.
    For production, consider integrating with WHOIS APIs.
    
    Note: Known legitimate domains are NEVER flagged.
    """
    if not domain:
        return False
    
    # Never flag known legitimate domains
    if _is_known_legitimate_domain(domain):
        return False
    
    # Domains with many numbers or hyphens are often newly registered
    # for phishing (e.g., paypal-verify-12345.com)
    domain_parts = domain.split(".")
    if len(domain_parts) > 0:
        main_part = domain_parts[0]
        # High number of digits or hyphens suggests new registration
        digit_count = sum(1 for c in main_part if c.isdigit())
        hyphen_count = main_part.count("-")
        
        if digit_count >= 3 or hyphen_count >= 2:
            return True
    
    return False


def detect_link_text_mismatch(url: str, link_text: Optional[str], from_domain: Optional[str] = None) -> bool:
    """Detect if link text suggests a different domain than the actual URL (common phishing tactic)."""
    if not link_text:
        return False
    
    url_dom = url_domain(url)
    if not url_dom:
        return False
    
    # Extract domain from link text (simple heuristic)
    link_text_lower = link_text.lower()
    
    # Common brand names that might appear in link text
    common_brands = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "bank", "chase", "wells fargo"]
    
    # If link text mentions a brand but URL domain doesn't match
    for brand in common_brands:
        if brand in link_text_lower:
            # Check if URL domain doesn't contain the brand
            if brand not in url_dom:
                # Also check if from_domain was mentioned but URL is different
                if from_domain and brand in from_domain.lower() and url_dom != from_domain.lower():
                    return True
                # If brand in text but not in URL domain, it's suspicious
                if brand not in url_dom:
                    return True
    
    # If link text looks like a domain but doesn't match URL domain
    domain_in_text = re.search(r"([a-z0-9-]+\.(?:com|org|net|io|co|uk))", link_text_lower)
    if domain_in_text:
        text_domain = domain_in_text.group(1)
        if text_domain != url_dom:
            return True
    
    return False


async def safe_browsing_check(urls: List[str]) -> List[UrlReputationResult]:
    settings = get_settings()
    if not settings.safe_browsing_api_key:
        return [UrlReputationResult(provider="none", verdict="unknown", details={}) for _ in urls]

    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {
        "client": {"clientId": settings.safe_browsing_client_id, "clientVersion": settings.safe_browsing_client_version},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    params = {"key": settings.safe_browsing_api_key}

    async with httpx.AsyncClient(timeout=10) as client:
        try:
            resp = await client.post(endpoint, params=params, json=payload)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            # If the call fails, don't break analysis; just mark unknown with error detail.
            return [
                UrlReputationResult(provider="google_safe_browsing", verdict="unknown", details={"error": str(e)})
                for _ in urls
            ]

    matches = data.get("matches", []) if isinstance(data, dict) else []
    bad = {m.get("threat", {}).get("url") for m in matches if isinstance(m, dict)}

    results: List[UrlReputationResult] = []
    for u in urls:
        if u in bad:
            results.append(UrlReputationResult(provider="google_safe_browsing", verdict="malicious", details={"matches": matches}))
        else:
            results.append(UrlReputationResult(provider="google_safe_browsing", verdict="safe", details={}))
    return results


@dataclass
class DeepUrlAnalysis:
    """Comprehensive URL analysis result."""
    url: str
    domain: Optional[str]
    is_safe: bool
    risk_score: float  # 0.0 to 1.0
    flags: List[str]
    obfuscation_techniques: List[str]
    suspicion_reasons: List[str]
    
    @property
    def risk_level(self) -> str:
        if self.risk_score >= 0.7:
            return "high"
        elif self.risk_score >= 0.4:
            return "medium"
        return "low"


def analyze_url_deeply(url: str, link_text: Optional[str] = None) -> DeepUrlAnalysis:
    """Perform deep analysis on a single URL to detect all forms of obfuscation and suspicious patterns.
    
    Enhanced with advanced detection capabilities for sophisticated obfuscation techniques.
    """
    flags = []
    obfuscation_techniques = []
    suspicion_reasons = []
    risk_score = 0.0
    
    # Enhanced: Advanced URL obfuscation detection
    try:
        from scamshot.core.signals.advanced_detection import detect_sophisticated_url_obfuscation
        
        sophisticated_obfuscation = detect_sophisticated_url_obfuscation(url)
        if sophisticated_obfuscation:
            flags.extend(["advanced_obfuscation"] * min(len(sophisticated_obfuscation), 3))  # Add flag up to 3 times
            suspicion_reasons.extend(sophisticated_obfuscation[:5])  # Top 5 reasons
            risk_score += min(0.3, len(sophisticated_obfuscation) * 0.05)  # Add up to 0.3 to risk score
    except Exception:
        pass  # If advanced detection fails, continue with basic detection
    
    # Get domain
    domain = url_domain(url)
    
    # Check if this is a malformed mailto: link (common in Outlook emails)
    # These should not be treated as suspicious HTTP URLs
    if _is_malformed_mailto(url):
        # Return as safe - this is just a broken email link, not a threat
        return DeepUrlAnalysis(
            url=url,
            domain=domain,
            is_safe=True,
            risk_score=0.0,
            flags=["malformed_mailto"],
            obfuscation_techniques=[],
            suspicion_reasons=["Malformed mailto: link (common in Outlook emails) - not a threat"],
        )
    
    # Check if this is a Microsoft Safe Links wrapper URL
    # Safe Links itself is legitimate - mark as safe, but note it's a wrapper
    if 'safelinks.protection.outlook.com' in url.lower():
        # Try to decode to get underlying URL for context
        underlying_url = decode_safelinks_url(url)
        underlying_note = f" (underlying URL: {underlying_url[:100]}...)" if underlying_url else ""
        
        return DeepUrlAnalysis(
            url=url,
            domain=domain,
            is_safe=True,  # Safe Links wrapper itself is safe
            risk_score=0.0,  # No risk from the wrapper itself
            flags=["microsoft_safelinks_wrapper"],
            obfuscation_techniques=[],
            suspicion_reasons=[f"Microsoft Safe Links wrapper (legitimate security tool){underlying_note}"],
        )
    
    # Check if known legitimate domain
    is_known_legit = _is_known_legitimate_domain(domain) if domain else False
    
    # === Obfuscation Detection ===
    
    # 1. IP address URL
    if _ADVANCED_OBFUSCATION['ip_address'].search(url):
        obfuscation_techniques.append("ip_address_url")
        risk_score += 0.3
        suspicion_reasons.append("URL uses IP address instead of domain name")
    
    # 2. Decimal/Hex/Octal IP
    if _ADVANCED_OBFUSCATION['ip_decimal'].search(url):
        obfuscation_techniques.append("decimal_ip")
        risk_score += 0.35
        suspicion_reasons.append("URL uses decimal IP representation")
    if _ADVANCED_OBFUSCATION['ip_hex'].search(url):
        obfuscation_techniques.append("hex_ip")
        risk_score += 0.35
        suspicion_reasons.append("URL uses hexadecimal IP representation")
    if _ADVANCED_OBFUSCATION['ip_octal'].search(url):
        obfuscation_techniques.append("octal_ip")
        risk_score += 0.35
        suspicion_reasons.append("URL uses octal IP representation")
    
    # 3. @ sign in URL (credential masking)
    if _ADVANCED_OBFUSCATION['at_sign'].search(url):
        obfuscation_techniques.append("at_sign_masking")
        risk_score += 0.4
        suspicion_reasons.append("URL contains @ sign which can hide the real destination")
    
    # 4. Non-standard port
    if _ADVANCED_OBFUSCATION['port_obfuscation'].search(url):
        flags.append("non_standard_port")
        risk_score += 0.15
        suspicion_reasons.append("URL uses non-standard port")
    
    # 5. Double slash in path
    if _ADVANCED_OBFUSCATION['double_slash'].search(url):
        obfuscation_techniques.append("double_slash")
        risk_score += 0.1
        suspicion_reasons.append("URL contains double slash which may indicate path manipulation")
    
    # 6. Punycode
    if _ADVANCED_OBFUSCATION['punycode'].search(url):
        obfuscation_techniques.append("punycode")
        risk_score += 0.2
        suspicion_reasons.append("URL contains punycode (internationalized domain)")
    
    # 7. Data URI / JavaScript URI
    if _ADVANCED_OBFUSCATION['data_uri'].search(url):
        obfuscation_techniques.append("data_uri")
        risk_score += 0.5
        suspicion_reasons.append("URL is a data: URI - very suspicious in email links")
    if _ADVANCED_OBFUSCATION['javascript_uri'].search(url):
        obfuscation_techniques.append("javascript_uri")
        risk_score += 0.5
        suspicion_reasons.append("URL is a javascript: URI - potential XSS")
    
    # 8. URL encoding in domain
    if domain and '%' in domain:
        obfuscation_techniques.append("encoded_domain")
        risk_score += 0.25
        suspicion_reasons.append("Domain contains URL-encoded characters")
    
    # 9. Excessive URL encoding in path/query
    encoding_count = len(re.findall(r'%[0-9A-Fa-f]{2}', url))
    if encoding_count >= 10:
        obfuscation_techniques.append("heavy_url_encoding")
        risk_score += 0.2
        suspicion_reasons.append(f"URL has excessive encoding ({encoding_count} encoded chars)")
    
    # 10. Unicode in URL
    if _ADVANCED_OBFUSCATION['unicode_domain'].search(url):
        obfuscation_techniques.append("unicode_chars")
        risk_score += 0.2
        suspicion_reasons.append("URL contains Unicode characters")
    
    # 11. Very long URL
    if len(url) > 500:
        flags.append("extremely_long_url")
        risk_score += 0.15
        suspicion_reasons.append("URL is extremely long (over 500 chars)")
    elif len(url) > 200:
        flags.append("very_long_url")
        risk_score += 0.1
        suspicion_reasons.append("URL is unusually long (over 200 chars)")
    
    # 12. Base64-like patterns
    base64_pattern = re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', url)
    if base64_pattern:
        obfuscation_techniques.append("base64_content")
        risk_score += 0.2
        suspicion_reasons.append("URL contains Base64-like encoded content")
    
    # === Path Analysis ===
    
    if has_suspicious_path(url):
        flags.append("suspicious_path")
        risk_score += 0.15
        suspicion_reasons.append("URL path contains suspicious keywords (login/verify/password)")
    
    if has_suspicious_query(url):
        flags.append("suspicious_query")
        risk_score += 0.1
        suspicion_reasons.append("URL has suspicious query parameters")
    
    # Check for redirect parameters
    redirect_params = re.findall(r'(redirect|return|next|goto|url|target|link)=', url.lower())
    if redirect_params:
        flags.append("redirect_params")
        risk_score += 0.15
        suspicion_reasons.append("URL contains redirect parameters that could lead elsewhere")
    
    # Multiple redirect chains
    if len(redirect_params) >= 2:
        flags.append("redirect_chain")
        risk_score += 0.15
        suspicion_reasons.append("URL contains multiple redirect parameters (possible chain)")
    
    # === Domain Analysis ===
    
    if domain:
        # URL shortener
        if is_url_shortener(domain):
            flags.append("url_shortener")
            risk_score += 0.15
            suspicion_reasons.append("URL uses a known shortener service")
        
        # Suspicious TLD (only if not known legitimate)
        if not is_known_legit and is_suspicious_tld(domain):
            flags.append("suspicious_tld")
            risk_score += 0.2
            suspicion_reasons.append("Domain uses a TLD commonly abused by phishers")
        
        # Newly registered heuristic (only if not known legitimate)
        if not is_known_legit and is_newly_registered_domain(domain):
            flags.append("newly_registered_heuristic")
            risk_score += 0.2
            suspicion_reasons.append("Domain shows signs of being newly registered")
        
        # Excessive subdomains
        subdomain_count = domain.count('.')
        if subdomain_count >= 4:
            flags.append("excessive_subdomains")
            risk_score += 0.15
            suspicion_reasons.append(f"Domain has many subdomains ({subdomain_count} dots)")
        
        # Long domain name
        if len(domain) > 50:
            flags.append("long_domain")
            risk_score += 0.1
            suspicion_reasons.append("Domain name is unusually long")
    
    # === Link Text Analysis ===
    
    if link_text:
        if detect_link_text_mismatch(url, link_text):
            flags.append("link_text_mismatch")
            risk_score += 0.3
            suspicion_reasons.append("Link text suggests a different destination than the actual URL")
        
        # Check if link text is a URL itself but different
        if re.match(r'^https?://', link_text):
            link_text_domain = url_domain(link_text)
            if link_text_domain and link_text_domain != domain:
                flags.append("hidden_url_mismatch")
                risk_score += 0.35
                suspicion_reasons.append(f"Displayed URL ({link_text_domain}) differs from actual ({domain})")
    
    # === Cloud Storage Abuse Detection ===
    # This is critical: attackers abuse legitimate cloud storage to host phishing
    # Must check BEFORE applying "known legitimate domain" discount
    
    cloud_storage_abuse, abuse_reasons = _is_cloud_storage_abuse(url, domain)
    if cloud_storage_abuse:
        flags.append("cloud_storage_abuse")
        risk_score += 0.5  # High penalty for cloud storage abuse
        suspicion_reasons.extend(abuse_reasons)
        # Mark as NOT known legitimate when abused
        is_known_legit = False
    
    # === Email Tracking/Redirect URL Detection ===
    # Legitimate email infrastructure that can redirect to phishing
    email_tracking, tracking_reasons = _is_email_tracking_redirect(url, domain)
    if email_tracking:
        flags.append("email_tracking_redirect")
        risk_score += 0.35  # Moderate-high penalty for tracking URLs
        suspicion_reasons.extend(tracking_reasons)
        # Mark as NOT known legitimate when it's a tracking redirect
        is_known_legit = False
    
    # === Final Assessment ===
    
    # Known legitimate domains get significant risk reduction
    # BUT NOT if cloud storage abuse was detected
    if is_known_legit and not cloud_storage_abuse:
        risk_score = max(0.0, risk_score * 0.2)  # Reduce to 20% of calculated risk
        flags = [f for f in flags if f not in ['suspicious_tld', 'newly_registered_heuristic', 'long_domain']]
    
    # Cap risk score at 1.0
    risk_score = min(1.0, risk_score)
    
    # Determine if safe
    # Cloud storage abuse and email tracking redirects are NEVER safe
    is_safe = risk_score < 0.3 and len(obfuscation_techniques) == 0 and not cloud_storage_abuse and not email_tracking
    
    return DeepUrlAnalysis(
        url=url,
        domain=domain,
        is_safe=is_safe,
        risk_score=risk_score,
        flags=flags,
        obfuscation_techniques=obfuscation_techniques,
        suspicion_reasons=suspicion_reasons,
    )


def batch_analyze_urls(urls: List[Tuple[str, Optional[str]]]) -> List[DeepUrlAnalysis]:
    """Analyze multiple URLs with their link texts."""
    return [analyze_url_deeply(url, link_text) for url, link_text in urls]


