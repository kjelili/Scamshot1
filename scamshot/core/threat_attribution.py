"""
Threat Attribution & APT Tracking Module.

Tracks and attributes threats to known APT groups and campaigns:
- APT group identification
- Campaign tracking
- TTP (Tactics, Techniques, Procedures) mapping
- Attribution confidence scoring
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import hashlib
import json
import logging

logger = logging.getLogger(__name__)


class APTGroup(str, Enum):
    """Known APT groups."""
    UNKNOWN = "unknown"
    LAZARUS = "lazarus"
    APT28 = "apt28"
    APT29 = "apt29"
    APT1 = "apt1"
    FIN7 = "fin7"
    TA505 = "ta505"
    EMOTET = "emotet"
    TRICKBOT = "trickbot"
    RYUK = "ryuk"
    CONTI = "conti"


class TTPCategory(str, Enum):
    """MITRE ATT&CK TTP categories."""
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    COMMAND_AND_CONTROL = "command_and_control"
    IMPACT = "impact"


@dataclass
class TTP:
    """Tactics, Techniques, and Procedures."""
    technique_id: str  # MITRE ATT&CK ID
    technique_name: str
    category: TTPCategory
    description: str
    confidence: float  # 0.0 to 1.0


@dataclass
class APTAttribution:
    """APT group attribution."""
    apt_group: APTGroup
    confidence: float  # 0.0 to 1.0
    indicators: List[str] = field(default_factory=list)
    ttps: List[TTP] = field(default_factory=list)
    campaign_id: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    notes: List[str] = field(default_factory=list)


@dataclass
class Campaign:
    """Threat campaign tracking."""
    campaign_id: str
    campaign_name: str
    apt_group: Optional[APTGroup] = None
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    email_count: int = 0
    affected_domains: Set[str] = field(default_factory=set)
    ttps: List[TTP] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class ThreatAttributionEngine:
    """Engine for attributing threats to APT groups."""
    
    def __init__(self):
        self.campaigns: Dict[str, Campaign] = {}
        self.apt_signatures = self._load_apt_signatures()
    
    def _load_apt_signatures(self) -> Dict[APTGroup, Dict[str, Any]]:
        """Load APT group signatures and TTPs."""
        return {
            APTGroup.LAZARUS: {
                "indicators": ["crypto", "bitcoin", "wallet", "investment"],
                "ttps": [
                    TTP("T1566.001", "Phishing: Spearphishing Attachment", TTPCategory.INITIAL_ACCESS, "Uses malicious attachments", 0.8),
                    TTP("T1071.001", "Application Layer Protocol: Web Protocols", TTPCategory.COMMAND_AND_CONTROL, "C2 over HTTP/HTTPS", 0.7),
                ],
                "campaigns": ["crypto_scam", "financial_theft"],
            },
            APTGroup.APT28: {
                "indicators": ["government", "military", "diplomatic"],
                "ttps": [
                    TTP("T1566.002", "Phishing: Spearphishing Link", TTPCategory.INITIAL_ACCESS, "Uses malicious links", 0.9),
                ],
                "campaigns": ["espionage"],
            },
            APTGroup.FIN7: {
                "indicators": ["payment", "invoice", "wire_transfer", "payment_request"],
                "ttps": [
                    TTP("T1566.001", "Phishing: Spearphishing Attachment", TTPCategory.INITIAL_ACCESS, "Uses malicious documents", 0.8),
                ],
                "campaigns": ["bec", "financial_fraud"],
            },
            APTGroup.TA505: {
                "indicators": ["macro", "document", "invoice", "payment"],
                "ttps": [
                    TTP("T1204.002", "User Execution: Malicious File", TTPCategory.EXECUTION, "Uses malicious documents", 0.9),
                ],
                "campaigns": ["malware_distribution", "bec"],
            },
        }
    
    def attribute_threat(
        self,
        indicators: List[str],
        urls: List[str],
        content_flags: List[str],
        campaign_fingerprint: Optional[str] = None,
    ) -> APTAttribution:
        """
        Attribute a threat to an APT group.
        
        Args:
            indicators: List of threat indicators
            urls: List of URLs found
            content_flags: List of content analysis flags
            campaign_fingerprint: Optional campaign fingerprint
            
        Returns:
            APTAttribution with best match
        """
        all_indicators = indicators + content_flags
        all_text = " ".join(all_indicators + urls).lower()
        
        best_match = APTGroup.UNKNOWN
        best_confidence = 0.0
        matched_indicators = []
        matched_ttps = []
        
        # Check each APT group
        for apt_group, signature in self.apt_signatures.items():
            confidence = 0.0
            group_indicators = []
            group_ttps = []
            
            # Check indicator matches
            for indicator in signature["indicators"]:
                if indicator.lower() in all_text:
                    confidence += 0.2
                    group_indicators.append(indicator)
            
            # Check TTP matches
            for ttp in signature["ttps"]:
                # Simple matching based on indicators
                if any(ind.lower() in all_text for ind in signature["indicators"]):
                    confidence += 0.15
                    group_ttps.append(ttp)
            
            # Normalize confidence
            confidence = min(1.0, confidence)
            
            if confidence > best_confidence:
                best_confidence = confidence
                best_match = apt_group
                matched_indicators = group_indicators
                matched_ttps = group_ttps
        
        # Generate campaign ID if fingerprint provided
        campaign_id = None
        if campaign_fingerprint:
            campaign_id = hashlib.md5(campaign_fingerprint.encode()).hexdigest()[:16]
        
        return APTAttribution(
            apt_group=best_match,
            confidence=best_confidence,
            indicators=matched_indicators,
            ttps=matched_ttps,
            campaign_id=campaign_id,
            notes=[f"Matched {len(matched_indicators)} indicators", f"Identified {len(matched_ttps)} TTPs"],
        )
    
    def track_campaign(
        self,
        campaign_id: str,
        campaign_name: str,
        apt_group: Optional[APTGroup] = None,
        domains: Optional[List[str]] = None,
        ttps: Optional[List[TTP]] = None,
        indicators: Optional[List[str]] = None,
    ) -> Campaign:
        """Track or update a campaign."""
        now = datetime.now(timezone.utc).isoformat()
        
        if campaign_id in self.campaigns:
            campaign = self.campaigns[campaign_id]
            campaign.last_seen = now
            campaign.email_count += 1
            if domains:
                campaign.affected_domains.update(domains)
            if ttps:
                campaign.ttps.extend(ttps)
            if indicators:
                campaign.indicators.extend(indicators)
        else:
            campaign = Campaign(
                campaign_id=campaign_id,
                campaign_name=campaign_name,
                apt_group=apt_group,
                first_seen=now,
                last_seen=now,
                email_count=1,
                affected_domains=set(domains or []),
                ttps=ttps or [],
                indicators=indicators or [],
            )
            self.campaigns[campaign_id] = campaign
        
        return campaign
    
    def get_campaign(self, campaign_id: str) -> Optional[Campaign]:
        """Get campaign by ID."""
        return self.campaigns.get(campaign_id)
    
    def list_campaigns(self, apt_group: Optional[APTGroup] = None) -> List[Campaign]:
        """List all campaigns, optionally filtered by APT group."""
        campaigns = list(self.campaigns.values())
        if apt_group:
            campaigns = [c for c in campaigns if c.apt_group == apt_group]
        return sorted(campaigns, key=lambda c: c.last_seen, reverse=True)


# Global attribution engine
_attribution_engine: Optional[ThreatAttributionEngine] = None


def get_attribution_engine() -> ThreatAttributionEngine:
    """Get or create the global attribution engine."""
    global _attribution_engine
    if _attribution_engine is None:
        _attribution_engine = ThreatAttributionEngine()
    return _attribution_engine


def attribute_threat(
    indicators: List[str],
    urls: List[str],
    content_flags: List[str],
    campaign_fingerprint: Optional[str] = None,
) -> APTAttribution:
    """Attribute a threat to an APT group."""
    engine = get_attribution_engine()
    return engine.attribute_threat(indicators, urls, content_flags, campaign_fingerprint)
