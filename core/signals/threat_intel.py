"""Threat intelligence feeds integration for URL and domain checking."""
from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set

import httpx

from scamshot.core.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntelResult:
    """Result from threat intelligence lookup."""
    url: str
    is_known_phishing: bool = False
    is_known_malware: bool = False
    sources: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0  # 0-1


@dataclass
class DomainThreatResult:
    """Result from domain threat intelligence."""
    domain: str
    is_malicious: bool = False
    threat_types: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    abuse_reports: int = 0
    first_seen: Optional[datetime] = None
    confidence: float = 0.0


# Simple in-memory cache for threat intel results
_url_cache: Dict[str, ThreatIntelResult] = {}
_domain_cache: Dict[str, DomainThreatResult] = {}
_cache_expiry = timedelta(hours=1)
_cache_timestamps: Dict[str, datetime] = {}


def _is_cache_valid(key: str) -> bool:
    """Check if cache entry is still valid."""
    if key not in _cache_timestamps:
        return False
    return datetime.now() - _cache_timestamps[key] < _cache_expiry


def _hash_url(url: str) -> str:
    """Hash URL for cache key."""
    return hashlib.sha256(url.encode()).hexdigest()[:16]


class ThreatIntelligence:
    """Threat intelligence aggregator from multiple sources."""
    
    def __init__(self):
        self.settings = get_settings()
        self._client: Optional[httpx.AsyncClient] = None
    
    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=10.0)
        return self._client
    
    async def close(self):
        """Close HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
    
    async def check_url(self, url: str) -> ThreatIntelResult:
        """Check URL against threat intelligence feeds."""
        cache_key = _hash_url(url)
        
        # Check cache
        if cache_key in _url_cache and _is_cache_valid(cache_key):
            return _url_cache[cache_key]
        
        result = ThreatIntelResult(url=url)
        
        # Run checks in parallel
        checks = await asyncio.gather(
            self._check_urlhaus(url),  # Free, no key
            self._check_phishtank_api(url),  # Free, no key - Direct API
            self._check_phishtank_heuristic(url),  # Free, no key - Fallback
            self._check_openphish_heuristic(url),  # Free, no key
            self._check_virustotal(url),  # Requires key
            self._check_urlscan(url),  # Requires key
            self._check_ipqualityscore(url),  # Requires key
            return_exceptions=True
        )
        
        # Aggregate results
        for check in checks:
            if isinstance(check, Exception):
                logger.debug(f"Threat intel check failed: {check}")
                continue
            if isinstance(check, dict):
                if check.get('is_phishing'):
                    result.is_known_phishing = True
                    result.sources.append(check.get('source', 'unknown'))
                if check.get('is_malware'):
                    result.is_known_malware = True
                    result.sources.append(check.get('source', 'unknown'))
                if check.get('details'):
                    result.details.update(check['details'])
        
        # Calculate confidence
        if result.sources:
            result.confidence = min(0.9, len(result.sources) * 0.3)
        
        # Cache result
        _url_cache[cache_key] = result
        _cache_timestamps[cache_key] = datetime.now()
        
        return result
    
    async def check_domain(self, domain: str) -> DomainThreatResult:
        """Check domain against threat intelligence."""
        cache_key = domain.lower()
        
        if cache_key in _domain_cache and _is_cache_valid(cache_key):
            return _domain_cache[cache_key]
        
        result = DomainThreatResult(domain=domain)
        
        # Run domain checks
        checks = await asyncio.gather(
            self._check_urlhaus_domain(domain),
            self._check_domain_heuristics(domain),
            self._check_abuseipdb_domain(domain),
            self._check_ip_geolocation(domain),  # IP geolocation for domain IP
            self._check_shodan(domain),  # Shodan (if key configured)
            return_exceptions=True
        )
        
        for check in checks:
            if isinstance(check, Exception):
                continue
            if isinstance(check, dict):
                if check.get('is_malicious'):
                    result.is_malicious = True
                    result.sources.append(check.get('source', 'unknown'))
                if check.get('threat_types'):
                    result.threat_types.extend(check['threat_types'])
                if check.get('abuse_reports'):
                    result.abuse_reports += check['abuse_reports']
        
        if result.sources:
            result.confidence = min(0.9, len(result.sources) * 0.3)
        
        _domain_cache[cache_key] = result
        _cache_timestamps[cache_key] = datetime.now()
        
        return result
    
    async def _check_urlhaus(self, url: str) -> Dict[str, Any]:
        """Check URL against URLhaus (abuse.ch)."""
        try:
            client = await self._get_client()
            
            # URLhaus API endpoint
            response = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                headers={"Accept": "application/json"}
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("query_status") == "ok":
                    return {
                        "is_malware": True,
                        "source": "urlhaus",
                        "details": {
                            "urlhaus_reference": data.get("urlhaus_reference"),
                            "threat": data.get("threat"),
                            "date_added": data.get("date_added"),
                            "tags": data.get("tags", [])
                        }
                    }
        except Exception as e:
            logger.debug(f"URLhaus check failed: {e}")
        
        return {}
    
    async def _check_urlhaus_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain against URLhaus."""
        try:
            client = await self._get_client()
            
            response = await client.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": domain},
                headers={"Accept": "application/json"}
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("query_status") == "ok":
                    url_count = data.get("url_count", 0)
                    return {
                        "is_malicious": url_count > 0,
                        "source": "urlhaus",
                        "abuse_reports": url_count,
                        "threat_types": ["malware_hosting"] if url_count > 0 else []
                    }
        except Exception as e:
            logger.debug(f"URLhaus domain check failed: {e}")
        
        return {}
    
    async def _check_phishtank_api(self, url: str) -> Dict[str, Any]:
        """Check URL against PhishTank API (direct API call, no key required)."""
        try:
            client = await self._get_client()
            
            # PhishTank API - Check URL
            response = await client.post(
                "http://checkurl.phishtank.com/checkurl/",
                data={
                    "url": url,
                    "format": "json"
                },
                headers={"User-Agent": "ScamShot/1.0"},
                timeout=5.0
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("results", {}).get("in_database"):
                    return {
                        "is_phishing": True,
                        "source": "phishtank_api",
                        "details": {
                            "verified": data.get("results", {}).get("verified", False),
                            "verified_at": data.get("results", {}).get("verified_at"),
                        }
                    }
        except Exception as e:
            logger.debug(f"PhishTank API check failed: {e}")
        
        return {}
    
    async def _check_phishtank_heuristic(self, url: str) -> Dict[str, Any]:
        """Heuristic PhishTank check (without API key uses basic patterns)."""
        import re
        url_lower = url.lower()
        
        # Common phishing URL patterns - expanded and more specific
        phishing_patterns = [
            # Brand + action patterns (must be specific to avoid FPs)
            (r'paypal[^a-z]*verify', "paypal_verify", 0.8),
            (r'paypal[^a-z]*secure[^a-z]*login', "paypal_login", 0.85),
            (r'microsoft[^a-z]*365[^a-z]*login', "microsoft_365", 0.8),
            (r'microsoft[^a-z]*account[^a-z]*verify', "microsoft_verify", 0.8),
            (r'apple[^a-z]*id[^a-z]*verify', "apple_id", 0.8),
            (r'netflix[^a-z]*update[^a-z]*payment', "netflix_payment", 0.85),
            (r'amazon[^a-z]*prime[^a-z]*verify', "amazon_prime", 0.8),
            (r'facebook[^a-z]*security[^a-z]*check', "facebook_security", 0.75),
            (r'instagram[^a-z]*verify[^a-z]*account', "instagram_verify", 0.75),
            (r'whatsapp[^a-z]*verify', "whatsapp_verify", 0.8),
            (r'telegram[^a-z]*verify', "telegram_verify", 0.75),
            
            # Banking patterns
            (r'bank[^a-z]*secure[^a-z]*login', "bank_login", 0.75),
            (r'bank[^a-z]*verify[^a-z]*account', "bank_verify", 0.8),
            (r'bank[^a-z]*update[^a-z]*info', "bank_update", 0.75),
            
            # Generic credential harvesting
            (r'account[^a-z]*suspend[^a-z]*verify', "account_suspend", 0.85),
            (r'verify[^a-z]*identity[^a-z]*now', "urgent_verify", 0.8),
            (r'confirm[^a-z]*payment[^a-z]*details', "payment_confirm", 0.8),
            (r'update[^a-z]*billing[^a-z]*info', "billing_update", 0.75),
            (r'secure[^a-z]*login[^a-z]*required', "forced_login", 0.75),
            
            # Crypto scams
            (r'bitcoin[^a-z]*wallet[^a-z]*verify', "crypto_verify", 0.85),
            (r'crypto[^a-z]*exchange[^a-z]*login', "crypto_login", 0.8),
            (r'binance[^a-z]*verify[^a-z]*account', "binance_scam", 0.85),
            (r'coinbase[^a-z]*security[^a-z]*alert', "coinbase_scam", 0.85),
            
            # Delivery/shipping scams
            (r'dhl[^a-z]*package[^a-z]*delivery', "dhl_scam", 0.7),
            (r'fedex[^a-z]*delivery[^a-z]*confirm', "fedex_scam", 0.7),
            (r'usps[^a-z]*tracking[^a-z]*update', "usps_scam", 0.75),
            (r'ups[^a-z]*delivery[^a-z]*failed', "ups_scam", 0.75),
        ]
        
        matched_patterns = []
        max_confidence = 0.0
        
        for pattern, pattern_name, confidence in phishing_patterns:
            if re.search(pattern, url_lower):
                matched_patterns.append(pattern_name)
                max_confidence = max(max_confidence, confidence)
        
        if matched_patterns:
            return {
                "is_phishing": True,
                "source": "phishing_pattern_match",
                "details": {
                    "matched_patterns": matched_patterns,
                    "confidence": max_confidence
                }
            }
        
        return {}
    
    async def _check_openphish_heuristic(self, url: str) -> Dict[str, Any]:
        """Heuristic check based on OpenPhish patterns."""
        import re
        url_lower = url.lower()
        
        # Known phishing indicators in URLs (weighted by suspiciousness)
        indicators = {
            # High weight (very suspicious)
            'signin': 2, 'log-in': 2, 'webscr': 3, 
            'secure-': 2, '-secure': 2, 'verify-': 2,
            'account-verify': 3, 'update-billing': 3, 'confirm-identity': 3,
            
            # Medium weight
            'account-': 1, 'update-': 1, 'confirm-': 1,
            '.php?': 1, 'redirect=': 2, 'return=': 1, 'next=': 1,
            'token=': 1, 'session=': 1, 'auth=': 1,
            
            # Suspicious path patterns
            '/login/': 1, '/signin/': 1, '/account/': 1,
            '/verify/': 2, '/secure/': 1, '/update/': 1,
            '/password/': 2, '/reset/': 1, '/recover/': 1,
            
            # Suspicious file names
            'index.php': 1, 'login.php': 2, 'verify.php': 2,
            'account.php': 1, 'secure.php': 2, 'confirm.php': 2,
            'update.php': 1, 'submit.php': 1,
            
            # Obfuscation indicators
            '%2f': 1, '%3a': 1, '%3d': 1,  # URL encoded
            '@': 2,  # @ in URL (domain masking)
            '..': 1,  # Path traversal attempt
        }
        
        # Calculate weighted score
        weighted_score = 0
        matched_indicators = []
        
        for indicator, weight in indicators.items():
            if indicator in url_lower:
                weighted_score += weight
                matched_indicators.append(indicator)
        
        # Check for suspicious URL structure
        # Multiple subdomains
        domain_match = re.search(r'https?://([^/]+)', url_lower)
        if domain_match:
            domain = domain_match.group(1)
            subdomain_count = domain.count('.')
            if subdomain_count >= 4:
                weighted_score += 2
                matched_indicators.append(f"excessive_subdomains({subdomain_count})")
        
        # IP address in URL
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url_lower):
            weighted_score += 3
            matched_indicators.append("ip_address_url")
        
        # Very long URL (often used in phishing)
        if len(url) > 200:
            weighted_score += 1
            matched_indicators.append("very_long_url")
        
        # Base64-like patterns in URL
        if re.search(r'[A-Za-z0-9+/]{30,}={0,2}', url):
            weighted_score += 1
            matched_indicators.append("base64_like_content")
        
        # Determine if phishing based on weighted score
        if weighted_score >= 5:
            confidence = min(0.95, 0.5 + (weighted_score * 0.05))
            return {
                "is_phishing": True,
                "source": "openphish_heuristic",
                "details": {
                    "indicator_count": len(matched_indicators),
                    "weighted_score": weighted_score,
                    "matched_indicators": matched_indicators[:10],
                    "confidence": confidence
                }
            }
        
        return {}
    
    async def _check_ip_geolocation(self, domain: str) -> Dict[str, Any]:
        """Check IP geolocation for domain (helps identify suspicious locations)."""
        try:
            # Resolve domain to IP
            import socket
            try:
                ip_address = socket.gethostbyname(domain)
            except socket.gaierror:
                return {}  # Domain doesn't resolve
            
            client = await self._get_client()
            
            # Try IPWhois first (10K/month, no key)
            try:
                response = await client.get(
                    f"https://ipwhois.app/json/{ip_address}",
                    timeout=5.0
                )
                if response.status_code == 200:
                    data = response.json()
                    if not data.get("success", True):  # API returns success: false on error
                        raise Exception("IPWhois API error")
                    
                    # Check for suspicious indicators
                    country = data.get("country", "")
                    isp = data.get("isp", "").lower()
                    connection_type = data.get("type", "").lower()
                    
                    suspicious_indicators = []
                    
                    # Suspicious countries (high cybercrime rates)
                    high_risk_countries = ["cn", "ru", "ua", "in", "pk", "ng", "vn", "id"]
                    if country.lower() in high_risk_countries:
                        suspicious_indicators.append(f"high_risk_country_{country}")
                    
                    # Suspicious ISP patterns
                    suspicious_isp_keywords = ["hosting", "vps", "vpn", "proxy", "datacenter"]
                    if any(keyword in isp for keyword in suspicious_isp_keywords):
                        suspicious_indicators.append("suspicious_isp")
                    
                    # VPN/Proxy detection
                    if connection_type in ["hosting", "datacenter"]:
                        suspicious_indicators.append("datacenter_ip")
                    
                    if suspicious_indicators:
                        return {
                            "is_malicious": False,  # Not necessarily malicious, just suspicious
                            "source": "ipwhois",
                            "threat_types": suspicious_indicators,
                            "details": {
                                "country": country,
                                "isp": data.get("isp"),
                                "city": data.get("city"),
                                "region": data.get("region"),
                                "connection_type": connection_type,
                                "ip_address": ip_address,
                            }
                        }
            except Exception as e:
                logger.debug(f"IPWhois check failed: {e}, trying IPAPI.co")
                
                # Fallback to IPAPI.co (1K/day, no key)
                try:
                    response = await client.get(
                        f"https://ipapi.co/{ip_address}/json/",
                        timeout=5.0
                    )
                    if response.status_code == 200:
                        data = response.json()
                        if "error" in data:
                            return {}
                        
                        # Check for proxy/VPN
                        is_proxy = data.get("proxy", False)
                        is_vpn = data.get("vpn", False)
                        connection_type = data.get("connection_type", "")
                        
                        suspicious_indicators = []
                        if is_proxy:
                            suspicious_indicators.append("proxy_detected")
                        if is_vpn:
                            suspicious_indicators.append("vpn_detected")
                        if connection_type == "hosting":
                            suspicious_indicators.append("hosting_ip")
                        
                        if suspicious_indicators:
                            return {
                                "is_malicious": False,
                                "source": "ipapi",
                                "threat_types": suspicious_indicators,
                                "details": {
                                    "country": data.get("country_name"),
                                    "isp": data.get("org"),
                                    "city": data.get("city"),
                                    "proxy": is_proxy,
                                    "vpn": is_vpn,
                                    "connection_type": connection_type,
                                    "ip_address": ip_address,
                                }
                            }
                except Exception as e2:
                    logger.debug(f"IPAPI.co check failed: {e2}")
        
        except Exception as e:
            logger.debug(f"IP geolocation check failed: {e}")
        
        return {}
    
    async def _check_domain_heuristics(self, domain: str) -> Dict[str, Any]:
        """Check domain using heuristics."""
        import re
        threat_types = []
        confidence = 0.0
        
        domain_lower = domain.lower()
        
        # Brand impersonation patterns - expanded with common variations
        brand_domains = {
            'paypal': ['paypal.com'],
            'microsoft': ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'],
            'apple': ['apple.com', 'icloud.com'],
            'google': ['google.com', 'gmail.com', 'googleapis.com'],
            'amazon': ['amazon.com', 'aws.amazon.com', 'amazonses.com'],
            'netflix': ['netflix.com'],
            'facebook': ['facebook.com', 'fb.com', 'meta.com'],
            'instagram': ['instagram.com'],
            'twitter': ['twitter.com', 'x.com'],
            'linkedin': ['linkedin.com'],
            'dropbox': ['dropbox.com'],
            'spotify': ['spotify.com'],
            'zoom': ['zoom.us'],
            'slack': ['slack.com'],
            'adobe': ['adobe.com'],
            'docusign': ['docusign.com', 'docusign.net'],
            'chase': ['chase.com'],
            'wellsfargo': ['wellsfargo.com'],
            'bankofamerica': ['bankofamerica.com', 'bofa.com'],
            'citibank': ['citi.com', 'citibank.com'],
        }
        
        for brand, legit_domains in brand_domains.items():
            if brand in domain_lower:
                # Check if it's actually a legitimate domain
                is_legitimate = any(domain_lower == ld or domain_lower.endswith('.' + ld) for ld in legit_domains)
                if not is_legitimate:
                    threat_types.append(f"brand_impersonation_{brand}")
                    confidence = max(confidence, 0.7)
        
        # Suspicious subdomain patterns
        suspicious_subs = [
            'secure', 'login', 'verify', 'account', 'update', 'signin',
            'auth', 'authenticate', 'confirm', 'validate', 'security',
            'webmail', 'mail', 'portal', 'customer', 'support',
            'billing', 'payment', 'invoice', 'order', 'shipping',
        ]
        
        # Check subdomains
        parts = domain_lower.split('.')
        for sub in suspicious_subs:
            if sub in parts[:-2]:  # Exclude TLD and main domain
                threat_types.append(f"suspicious_subdomain_{sub}")
                confidence = max(confidence, 0.5)
        
        # Check for number substitution (l33t speak)
        number_subs = [
            (r'paypa[l1]', 'paypal'), (r'micros[o0]ft', 'microsoft'),
            (r'g[o0]{2}g[l1]e', 'google'), (r'amaz[o0]n', 'amazon'),
            (r'app[l1]e', 'apple'), (r'netf[l1i]x', 'netflix'),
        ]
        for pattern, brand in number_subs:
            if re.search(pattern, domain_lower) and brand not in domain_lower:
                threat_types.append(f"leet_speak_{brand}")
                confidence = max(confidence, 0.85)
        
        # Check for excessive hyphens (typosquatting indicator)
        hyphen_count = domain_lower.count('-')
        if hyphen_count >= 3:
            threat_types.append("excessive_hyphens")
            confidence = max(confidence, 0.4)
        
        # Check for very long subdomain (often used to hide real domain)
        if len(parts[0]) > 30 and len(parts) > 2:
            threat_types.append("very_long_subdomain")
            confidence = max(confidence, 0.5)
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', 
                          '.club', '.work', '.click', '.link', '.win', '.bid',
                          '.loan', '.date', '.download', '.racing', '.party']
        if any(domain_lower.endswith(tld) for tld in suspicious_tlds):
            threat_types.append("suspicious_tld")
            confidence = max(confidence, 0.4)
        
        # Check for punycode (internationalized domain)
        if 'xn--' in domain_lower:
            threat_types.append("punycode_domain")
            confidence = max(confidence, 0.5)  # Not always malicious, but worth flagging
        
        # Check for numeric patterns that could be obfuscation
        numeric_patterns = re.findall(r'\d+', domain_lower)
        if len(numeric_patterns) >= 3 or any(len(n) >= 4 for n in numeric_patterns):
            threat_types.append("numeric_obfuscation")
            confidence = max(confidence, 0.4)
        
        if threat_types:
            return {
                "is_malicious": True,
                "source": "domain_heuristics",
                "threat_types": threat_types,
                "confidence": confidence
            }
        
        return {}
    
    async def _check_virustotal(self, url: str) -> Dict[str, Any]:
        """Check URL against VirusTotal API."""
        if not self.settings.virustotal_api_key:
            return {}
        
        try:
            client = await self._get_client()
            
            # VirusTotal v3 API - Use URL hash to get report
            import hashlib
            import base64
            
            # Create URL hash (VirusTotal uses base64url-encoded SHA256)
            url_hash = base64.urlsafe_b64encode(
                hashlib.sha256(url.encode()).digest()
            ).decode().strip("=")
            
            # Try to get existing URL report
            url_report = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_hash}",
                headers={
                    "x-apikey": self.settings.virustotal_api_key,
                    "Accept": "application/json"
                }
            )
            
            if url_report.status_code == 200:
                url_data = url_report.json()
                attributes = url_data.get("data", {}).get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                
                malicious_count = stats.get("malicious", 0)
                suspicious_count = stats.get("suspicious", 0)
                
                if malicious_count > 0 or suspicious_count > 0:
                    return {
                        "is_phishing": malicious_count > 0,
                        "is_malware": malicious_count > 0,
                        "source": "virustotal",
                        "details": {
                            "malicious_vendors": malicious_count,
                            "suspicious_vendors": suspicious_count,
                            "total_vendors": stats.get("harmless", 0) + stats.get("undetected", 0) + malicious_count + suspicious_count,
                            "scan_date": attributes.get("last_analysis_date"),
                        }
                    }
            elif url_report.status_code == 404:
                # URL not in database - submit for analysis
                submit_response = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    data={"url": url},
                    headers={
                        "x-apikey": self.settings.virustotal_api_key,
                        "Accept": "application/json"
                    }
                )
                
                if submit_response.status_code in [200, 201]:
                    # URL submitted - will be analyzed asynchronously
                    # For now, return empty (URL is unknown, not necessarily safe)
                    logger.debug(f"VirusTotal: URL submitted for analysis: {url}")
                    pass
        except Exception as e:
            logger.debug(f"VirusTotal check failed: {e}")
        
        return {}
    
    async def _check_urlscan(self, url: str) -> Dict[str, Any]:
        """Check URL using URLScan.io API (requires free API key).
        
        Note: URLScan.io scans are asynchronous. This method:
        1. First checks if URL was previously scanned (search API)
        2. If not found, submits URL for scanning (non-blocking)
        """
        if not self.settings.urlscan_api_key:
            return {}
        
        try:
            client = await self._get_client()
            
            # First, try to search for existing scan results
            # URLScan.io search API allows checking if URL was previously scanned
            try:
                search_response = await client.get(
                    "https://urlscan.io/api/v1/search/",
                    params={
                        "q": f"page.url:{url}",
                        "size": 1
                    },
                    headers={"API-Key": self.settings.urlscan_api_key},
                    timeout=5.0
                )
                
                if search_response.status_code == 200:
                    search_data = search_response.json()
                    results = search_data.get("results", [])
                    
                    if results:
                        # Found existing scan - check verdict
                        latest_result = results[0]
                        verdict = latest_result.get("verdicts", {})
                        overall = verdict.get("overall", {})
                        
                        if overall.get("malicious") or overall.get("suspicious"):
                            return {
                                "is_phishing": overall.get("malicious", False),
                                "is_malware": overall.get("malicious", False),
                                "source": "urlscan",
                                "details": {
                                    "scan_id": latest_result.get("_id"),
                                    "scan_date": latest_result.get("task", {}).get("time"),
                                    "verdict": "malicious" if overall.get("malicious") else "suspicious",
                                    "urlscan_url": f"https://urlscan.io/result/{latest_result.get('_id')}"
                                }
                            }
            except Exception as search_error:
                logger.debug(f"URLScan.io search failed: {search_error}")
            
            # If no existing scan found, submit URL for scanning (non-blocking)
            # This will scan the URL asynchronously - results available later
            try:
                submit_response = await client.post(
                    "https://urlscan.io/api/v1/scan/",
                    json={
                        "url": url,
                        "public": "on"  # Make scan public (optional)
                    },
                    headers={
                        "API-Key": self.settings.urlscan_api_key,
                        "Content-Type": "application/json"
                    },
                    timeout=5.0
                )
                
                if submit_response.status_code in [200, 201]:
                    submit_data = submit_response.json()
                    scan_id = submit_data.get("uuid")
                    if scan_id:
                        logger.debug(f"URLScan.io: URL submitted for scanning: {url} (scan_id: {scan_id})")
                        # URL is being scanned - return empty for now
                        # Results will be available later via the scan_id
            except Exception as submit_error:
                logger.debug(f"URLScan.io submit failed: {submit_error}")
                
        except Exception as e:
            logger.debug(f"URLScan.io check failed: {e}")
        
        return {}
    
    async def _check_ipqualityscore(self, url: str) -> Dict[str, Any]:
        """Check URL using IPQualityScore API (requires free API key)."""
        if not self.settings.ipqualityscore_api_key:
            return {}
        
        try:
            client = await self._get_client()
            
            response = await client.get(
                "https://ipqualityscore.com/api/json/url",
                params={
                    "key": self.settings.ipqualityscore_api_key,
                    "url": url,
                    "strictness": 1,  # 0-2, 1 is balanced
                },
                timeout=5.0
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("success", False):
                    unsafe = data.get("unsafe", False)
                    suspicious = data.get("suspicious", False)
                    malware = data.get("malware", False)
                    phishing = data.get("phishing", False)
                    fraud_score = data.get("fraud_score", 0)
                    
                    if unsafe or suspicious or malware or phishing or fraud_score >= 75:
                        return {
                            "is_phishing": phishing or (fraud_score >= 75),
                            "is_malware": malware,
                            "source": "ipqualityscore",
                            "details": {
                                "unsafe": unsafe,
                                "suspicious": suspicious,
                                "malware": malware,
                                "phishing": phishing,
                                "fraud_score": fraud_score,
                                "domain_age": data.get("domain_age", {}).get("human"),
                            }
                        }
        except Exception as e:
            logger.debug(f"IPQualityScore check failed: {e}")
        
        return {}
    
    async def _check_shodan(self, domain: str) -> Dict[str, Any]:
        """Check domain/IP using Shodan API (requires free API key)."""
        if not self.settings.shodan_api_key:
            return {}
        
        try:
            # Resolve domain to IP
            import socket
            try:
                ip_address = socket.gethostbyname(domain)
            except socket.gaierror:
                return {}
            
            client = await self._get_client()
            
            response = await client.get(
                f"https://api.shodan.io/shodan/host/{ip_address}",
                params={"key": self.settings.shodan_api_key},
                timeout=5.0
            )
            
            if response.status_code == 200:
                data = response.json()
                
                # Check for suspicious indicators
                suspicious_indicators = []
                
                # Check for open ports (many open ports = suspicious)
                open_ports = len(data.get("ports", []))
                if open_ports > 10:
                    suspicious_indicators.append("many_open_ports")
                
                # Check for known vulnerabilities
                vulns = data.get("vulns", [])
                if vulns:
                    suspicious_indicators.append("known_vulnerabilities")
                
                # Check tags (Shodan tags suspicious hosts)
                tags = data.get("tags", [])
                if "malware" in tags or "hacked" in tags:
                    suspicious_indicators.append("shodan_tagged_malicious")
                
                if suspicious_indicators:
                    return {
                        "is_malicious": "malware" in tags or "hacked" in tags,
                        "source": "shodan",
                        "threat_types": suspicious_indicators,
                        "details": {
                            "open_ports": open_ports,
                            "vulnerabilities": len(vulns),
                            "tags": tags,
                            "ip_address": ip_address,
                        }
                    }
        except Exception as e:
            logger.debug(f"Shodan check failed: {e}")
        
        return {}
    
    async def _check_abuseipdb_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain IP against AbuseIPDB API."""
        if not self.settings.abuseipdb_api_key:
            return {}
        
        try:
            # First, resolve domain to IP
            import socket
            try:
                ip_address = socket.gethostbyname(domain)
            except socket.gaierror:
                return {}  # Domain doesn't resolve
            
            client = await self._get_client()
            
            # AbuseIPDB API v2 - Check IP
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={
                    "ipAddress": ip_address,
                    "maxAgeInDays": 90,
                    "verbose": ""
                },
                headers={
                    "Key": self.settings.abuseipdb_api_key,
                    "Accept": "application/json"
                }
            )
            
            if response.status_code == 200:
                data = response.json()
                abuse_confidence = data.get("data", {}).get("abuseConfidencePercentage", 0)
                usage_type = data.get("data", {}).get("usageType", "")
                isp = data.get("data", {}).get("isp", "")
                
                # Flag if abuse confidence is high
                if abuse_confidence >= 75:
                    return {
                        "is_malicious": True,
                        "source": "abuseipdb",
                        "threat_types": ["abusive_ip"],
                        "abuse_reports": data.get("data", {}).get("totalReports", 0),
                        "details": {
                            "abuse_confidence": abuse_confidence,
                            "usage_type": usage_type,
                            "isp": isp,
                            "ip_address": ip_address,
                        }
                    }
                elif abuse_confidence >= 25:
                    # Medium confidence - still worth noting
                    return {
                        "is_malicious": False,
                        "source": "abuseipdb",
                        "threat_types": ["suspicious_ip"],
                        "abuse_reports": data.get("data", {}).get("totalReports", 0),
                        "details": {
                            "abuse_confidence": abuse_confidence,
                            "usage_type": usage_type,
                        }
                    }
        except Exception as e:
            logger.debug(f"AbuseIPDB check failed: {e}")
        
        return {}


async def check_urls_threat_intel(urls: List[str]) -> List[ThreatIntelResult]:
    """Check multiple URLs against threat intelligence."""
    if not urls:
        return []
    
    ti = ThreatIntelligence()
    try:
        results = await asyncio.gather(*[ti.check_url(url) for url in urls])
        return list(results)
    finally:
        await ti.close()


async def check_domain_threat_intel(domain: str) -> DomainThreatResult:
    """Check a domain against threat intelligence."""
    ti = ThreatIntelligence()
    try:
        return await ti.check_domain(domain)
    finally:
        await ti.close()


# Known malicious domain patterns (hardcoded for offline detection)
# These patterns MUST NOT match legitimate domains
KNOWN_MALICIOUS_PATTERNS = {
    # PayPal typosquatting
    r'^paypa[l1]\d+\.',  # paypal1., paypa11., etc.
    r'^paypal\d+\.',  # paypal1., paypal123.
    r'^paypai\.',  # Common typo (i for l)
    r'^paypal-[a-z]+\.(com|net|org|tk|ml)$',  # paypal-verify.com, etc.
    r'^[a-z]+-paypal\.(com|net|org)$',  # verify-paypal.com
    r'^paypa1\.',  # 1 for l
    r'^pаypal\.',  # Cyrillic 'а' for 'a'
    
    # Microsoft typosquatting
    r'^micr0soft\.',  # 0 for o
    r'^micosoft\.',  # Missing r
    r'^microsft\.',  # Missing o
    r'^microsoft-[a-z]+\.(com|net|tk)$',
    r'^[a-z]+-microsoft\.',
    r'^office-?365-?[a-z]+\.',
    
    # Google typosquatting
    r'^g00gle\.',  # 0's for o's
    r'^go0gle\.',  # Single 0 for o
    r'^gooogle\.',  # Extra o
    r'^googIe\.',  # Capital I for l
    r'^goog1e\.',  # 1 for l
    
    # Amazon typosquatting
    r'^amaz0n\.',  # 0 for o
    r'^amazom\.',  # m for n
    r'^amazonn\.',  # Extra n
    r'^amazon-[a-z]+\.(tk|ml|ga)$',
    
    # Apple typosquatting
    r'^app1e\.',  # 1 for l
    r'^appIe\.',  # Capital I for l
    r'^apple-[a-z]+\.(tk|ml|ga)$',
    r'^icloud-[a-z]+\.',
    
    # Netflix typosquatting
    r'^netfl1x\.',  # 1 for i
    r'^netfllx\.',  # Double l
    r'^netflix-[a-z]+\.(tk|ml)$',
    
    # Bank impersonation patterns
    r'^[a-z]*bank[a-z]*-secure\.',
    r'^secure-[a-z]*bank\.',
    r'^[a-z]*bank-verify\.',
    
    # Generic phishing patterns
    r'^verify-[a-z]+\.',
    r'^secure-login-[a-z]+\.',
    r'^account-[a-z]+-verify\.',
    r'^update-[a-z]+-account\.',
    
    # Suspicious TLDs (commonly abused)
    r'^[^.]+\.(tk|ml|ga|cf|gq)$',
}

# Extended phishing URL patterns
PHISHING_URL_PATTERNS = [
    # Login/credential harvesting
    r'/secure/login',
    r'/verify/account',
    r'/update/billing',
    r'/confirm/identity',
    r'/validate/user',
    r'/auth/signin',
    r'/webapps/signin',
    
    # Fake portals
    r'/customer/portal',
    r'/account/security',
    r'/user/verify',
    r'/member/update',
    
    # Document/file phishing
    r'/shared/document',
    r'/view/attachment',
    r'/download/invoice',
    
    # Payment phishing
    r'/payment/update',
    r'/billing/confirm',
    r'/card/verify',
]

# Suspicious query parameters
PHISHING_QUERY_PARAMS = [
    'token=',
    'session=',
    'auth=',
    'verify=',
    'confirm=',
    'redirect=',
    'return_url=',
    'next=',
    'target=',
]


def check_known_malicious_patterns(domain: str) -> bool:
    """Quick check against known malicious patterns (no network required)."""
    import re
    domain_lower = domain.lower()
    
    for pattern in KNOWN_MALICIOUS_PATTERNS:
        if re.match(pattern, domain_lower):
            return True
    
    return False


def calculate_url_suspicion_score(url: str) -> float:
    """Calculate a suspicion score for a URL (0.0 to 1.0)."""
    import re
    url_lower = url.lower()
    score = 0.0
    
    # Check for phishing URL patterns
    for pattern in PHISHING_URL_PATTERNS:
        if re.search(pattern, url_lower):
            score += 0.15
    
    # Check for suspicious query parameters
    for param in PHISHING_QUERY_PARAMS:
        if param in url_lower:
            score += 0.05
    
    # Check URL structure
    # IP address in URL
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url_lower):
        score += 0.3
    
    # @ in URL
    if '@' in url_lower and '://' in url_lower:
        score += 0.25
    
    # Very long URL
    if len(url) > 200:
        score += 0.1
    if len(url) > 500:
        score += 0.15
    
    # Multiple redirects in query string
    redirect_count = url_lower.count('redirect=') + url_lower.count('url=') + url_lower.count('goto=')
    if redirect_count >= 2:
        score += 0.2
    
    # Base64 encoded content
    if re.search(r'[A-Za-z0-9+/]{50,}={0,2}', url):
        score += 0.15
    
    # Excessive URL encoding
    encoding_count = len(re.findall(r'%[0-9A-Fa-f]{2}', url))
    if encoding_count >= 10:
        score += 0.15
    
    # Suspicious file extensions
    suspicious_extensions = ['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar']
    for ext in suspicious_extensions:
        if ext in url_lower:
            score += 0.2
            break
    
    return min(1.0, score)


@dataclass
class EmailReputationResult:
    """Result from email sender reputation check."""
    sender_email: str
    sender_domain: str
    reputation_score: float = 0.5  # 0 = bad, 1 = good
    is_suspicious: bool = False
    is_free_email: bool = False
    is_disposable: bool = False
    is_recently_registered: bool = False
    threat_indicators: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


# Free email providers (not inherently suspicious, but context matters)
FREE_EMAIL_PROVIDERS = {
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com',
    'mail.com', 'protonmail.com', 'icloud.com', 'live.com', 'msn.com',
    'zoho.com', 'yandex.com', 'gmx.com', 'mail.ru', 'tutanota.com',
}

# Known disposable email domains
DISPOSABLE_EMAIL_PATTERNS = [
    r'.*tempmail.*', r'.*throwaway.*', r'.*guerrilla.*', r'.*mailinator.*',
    r'.*10minutemail.*', r'.*yopmail.*', r'.*disposable.*', r'.*temp-mail.*',
    r'.*fakemailgenerator.*', r'.*getnada.*', r'.*tempail.*', r'.*maildrop.*',
]


def check_email_reputation(sender_email: str) -> EmailReputationResult:
    """Check sender email reputation using heuristics."""
    import re
    
    result = EmailReputationResult(
        sender_email=sender_email,
        sender_domain=""
    )
    
    # Extract domain
    match = re.search(r'@([^\s>]+)', sender_email.lower())
    if not match:
        result.is_suspicious = True
        result.threat_indicators.append("invalid_email_format")
        result.reputation_score = 0.1
        return result
    
    domain = match.group(1)
    result.sender_domain = domain
    
    # Start with neutral score
    score = 0.5
    
    # Check if free email provider
    if domain in FREE_EMAIL_PROVIDERS:
        result.is_free_email = True
        result.details['email_type'] = 'free_provider'
        # Not inherently suspicious, slight adjustment
        score -= 0.05
    
    # Check for disposable email
    for pattern in DISPOSABLE_EMAIL_PATTERNS:
        if re.match(pattern, domain):
            result.is_disposable = True
            result.threat_indicators.append("disposable_email_domain")
            score -= 0.4
            break
    
    # Check for known malicious patterns
    if check_known_malicious_patterns(domain):
        result.is_suspicious = True
        result.threat_indicators.append("known_malicious_pattern")
        score -= 0.5
    
    # Check domain structure
    parts = domain.split('.')
    
    # Very long domain name (suspicious)
    if len(domain) > 50:
        result.threat_indicators.append("very_long_domain")
        score -= 0.1
    
    # Multiple subdomains
    if len(parts) >= 4:
        result.threat_indicators.append("excessive_subdomains")
        score -= 0.1
    
    # Numeric domain
    if re.match(r'^\d+\.', domain):
        result.threat_indicators.append("numeric_subdomain")
        score -= 0.15
    
    # Random-looking domain (high entropy)
    main_part = parts[0] if len(parts) > 1 else domain
    if len(main_part) > 10:
        # Check for consonant clusters (random strings)
        consonant_clusters = re.findall(r'[bcdfghjklmnpqrstvwxyz]{5,}', main_part)
        if consonant_clusters:
            result.threat_indicators.append("random_looking_domain")
            score -= 0.2
    
    # Check for typosquatting indicators
    typo_brands = ['paypal', 'microsoft', 'google', 'amazon', 'apple', 'facebook']
    for brand in typo_brands:
        if brand in domain and not domain.endswith(f'.{brand}.com'):
            # This might be typosquatting
            result.threat_indicators.append(f"possible_{brand}_typosquatting")
            score -= 0.3
    
    # Final score
    result.reputation_score = max(0.0, min(1.0, score))
    result.is_suspicious = result.reputation_score < 0.3 or len(result.threat_indicators) >= 2
    
    return result

