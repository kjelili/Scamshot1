"""
Community Threat Intelligence Network Module.

Enables privacy-preserving threat sharing:
- Anonymous threat pattern sharing
- Reputation-based trust scoring
- Real-time threat feeds
- Privacy-preserving hashing
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import logging

logger = logging.getLogger(__name__)


class ThreatPatternType(str, Enum):
    """Types of threat patterns."""
    URL_PATTERN = "url_pattern"
    DOMAIN_PATTERN = "domain_pattern"
    SENDER_PATTERN = "sender_pattern"
    CONTENT_PATTERN = "content_pattern"
    CAMPAIGN_SIGNATURE = "campaign_signature"


class ReputationLevel(str, Enum):
    """Reputation levels for shared intelligence."""
    TRUSTED = "trusted"  # High reputation, verified
    VERIFIED = "verified"  # Medium reputation
    UNVERIFIED = "unverified"  # Low reputation, new
    SUSPICIOUS = "suspicious"  # Negative reputation


@dataclass
class ThreatPattern:
    """A threat pattern that can be shared."""
    pattern_hash: str  # SHA-256 hash of normalized pattern
    pattern_type: ThreatPatternType
    normalized_pattern: str  # Normalized version (no PII)
    first_seen: str
    last_seen: str
    report_count: int = 1
    reputation_score: float = 0.5  # 0.0 to 1.0
    source_organizations: Set[str] = field(default_factory=set)  # Anonymous org IDs
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatIntelligence:
    """Threat intelligence from community."""
    pattern_hash: str
    pattern_type: ThreatPatternType
    threat_level: str  # "high", "medium", "low"
    confidence: float  # 0.0 to 1.0
    report_count: int
    first_seen: str
    last_seen: str
    reputation: ReputationLevel
    matched_pattern: Optional[str] = None  # What matched in the email


class CommunityIntelNetwork:
    """
    Community threat intelligence network.
    
    In production, this would connect to a distributed network.
    For now, it uses local storage with privacy-preserving hashing.
    """
    
    def __init__(self, storage_path: Optional[str] = None):
        self.storage_path = storage_path or "data/community_intel.json"
        self._patterns: Dict[str, ThreatPattern] = {}
        self._load_patterns()
    
    def _load_patterns(self) -> None:
        """Load patterns from storage."""
        try:
            import os
            if os.path.exists(self.storage_path):
                with open(self.storage_path, 'r') as f:
                    data = json.load(f)
                    for hash_val, pattern_data in data.items():
                        pattern_data['source_organizations'] = set(pattern_data.get('source_organizations', []))
                        # Convert pattern_type string back to enum if needed
                        if 'pattern_type' in pattern_data and isinstance(pattern_data['pattern_type'], str):
                            try:
                                pattern_data['pattern_type'] = ThreatPatternType(pattern_data['pattern_type'])
                            except (ValueError, KeyError):
                                logger.warning(f"Invalid pattern_type '{pattern_data.get('pattern_type')}', skipping pattern {hash_val[:8]}")
                                continue
                        self._patterns[hash_val] = ThreatPattern(**pattern_data)
        except Exception as e:
            logger.warning(f"Could not load community intel: {e}")
    
    def _save_patterns(self) -> None:
        """Save patterns to storage."""
        try:
            import os
            os.makedirs(os.path.dirname(self.storage_path) if os.path.dirname(self.storage_path) else ".", exist_ok=True)
            data = {}
            for hash_val, pattern in self._patterns.items():
                pattern_dict = pattern.__dict__.copy()
                pattern_dict['source_organizations'] = list(pattern_dict['source_organizations'])
                # Convert enum to string for JSON serialization
                if 'pattern_type' in pattern_dict and hasattr(pattern_dict['pattern_type'], 'value'):
                    pattern_dict['pattern_type'] = pattern_dict['pattern_type'].value
                data[hash_val] = pattern_dict
            with open(self.storage_path, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.warning(f"Could not save community intel: {e}")
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL for hashing (remove PII, preserve pattern)."""
        from urllib.parse import urlparse, parse_qs, urlencode
        
        try:
            parsed = urlparse(url)
            # Remove query parameters that might contain PII
            query_params = parse_qs(parsed.query)
            # Keep only structural parameters
            safe_params = {k: "REDACTED" for k in query_params.keys()}
            
            normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if safe_params:
                normalized += "?" + urlencode(safe_params)
            
            return normalized.lower()
        except:
            return url.lower()
    
    def _normalize_domain(self, domain: str) -> str:
        """Normalize domain for hashing."""
        return domain.lower().strip()
    
    def _normalize_content_pattern(self, content: str) -> str:
        """Normalize content pattern (remove PII, keep structure)."""
        # Remove email addresses
        import re
        content = re.sub(r'\b[\w.-]+@[\w.-]+\.\w+\b', 'EMAIL_REDACTED', content)
        # Remove phone numbers
        content = re.sub(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', 'PHONE_REDACTED', content)
        # Remove URLs (already handled separately)
        content = re.sub(r'https?://[^\s]+', 'URL_REDACTED', content)
        # Normalize whitespace
        content = ' '.join(content.split())
        return content.lower()[:500]  # Limit length
    
    def _hash_pattern(self, pattern: str, pattern_type: ThreatPatternType) -> str:
        """Generate privacy-preserving hash of pattern."""
        normalized = pattern
        if pattern_type == ThreatPatternType.URL_PATTERN:
            normalized = self._normalize_url(pattern)
        elif pattern_type == ThreatPatternType.DOMAIN_PATTERN:
            normalized = self._normalize_domain(pattern)
        elif pattern_type == ThreatPatternType.CONTENT_PATTERN:
            normalized = self._normalize_content_pattern(pattern)
        
        return hashlib.sha256(normalized.encode()).hexdigest()
    
    def share_threat_pattern(
        self,
        pattern: str,
        pattern_type: ThreatPatternType,
        organization_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Share a threat pattern with the community.
        
        Args:
            pattern: The pattern to share (URL, domain, content, etc.)
            pattern_type: Type of pattern
            organization_id: Optional anonymous organization ID
            metadata: Optional metadata about the threat
            
        Returns:
            Pattern hash (for reference)
        """
        pattern_hash = self._hash_pattern(pattern, pattern_type)
        now = datetime.now(timezone.utc).isoformat()
        
        if pattern_hash in self._patterns:
            # Update existing pattern
            existing = self._patterns[pattern_hash]
            existing.last_seen = now
            existing.report_count += 1
            if organization_id:
                existing.source_organizations.add(organization_id)
            if metadata:
                existing.metadata.update(metadata)
        else:
            # Create new pattern
            normalized = pattern
            if pattern_type == ThreatPatternType.URL_PATTERN:
                normalized = self._normalize_url(pattern)
            elif pattern_type == ThreatPatternType.DOMAIN_PATTERN:
                normalized = self._normalize_domain(pattern)
            elif pattern_type == ThreatPatternType.CONTENT_PATTERN:
                normalized = self._normalize_content_pattern(pattern)
            
            self._patterns[pattern_hash] = ThreatPattern(
                pattern_hash=pattern_hash,
                pattern_type=pattern_type,
                normalized_pattern=normalized,
                first_seen=now,
                last_seen=now,
                report_count=1,
                reputation_score=0.5,  # Start at neutral
                source_organizations={organization_id} if organization_id else set(),
                metadata=metadata or {},
            )
        
        # Update reputation based on report count
        self._update_reputation(pattern_hash)
        self._save_patterns()
        
        return pattern_hash
    
    def _update_reputation(self, pattern_hash: str) -> None:
        """Update reputation score based on report count and sources."""
        pattern = self._patterns[pattern_hash]
        
        # Reputation increases with more reports (up to a point)
        report_bonus = min(0.3, pattern.report_count * 0.05)
        
        # Reputation increases with more source organizations
        org_bonus = min(0.2, len(pattern.source_organizations) * 0.05)
        
        pattern.reputation_score = min(1.0, 0.5 + report_bonus + org_bonus)
    
    def check_threat_pattern(
        self,
        pattern: str,
        pattern_type: ThreatPatternType,
    ) -> Optional[ThreatIntelligence]:
        """
        Check if a pattern matches known threats in the community.
        
        Args:
            pattern: Pattern to check
            pattern_type: Type of pattern
            
        Returns:
            ThreatIntelligence if match found, None otherwise
        """
        pattern_hash = self._hash_pattern(pattern, pattern_type)
        
        if pattern_hash in self._patterns:
            threat_pattern = self._patterns[pattern_hash]
            
            # Determine threat level based on reputation and report count
            if threat_pattern.reputation_score >= 0.8 and threat_pattern.report_count >= 5:
                threat_level = "high"
                confidence = 0.9
            elif threat_pattern.reputation_score >= 0.6 and threat_pattern.report_count >= 3:
                threat_level = "medium"
                confidence = 0.7
            else:
                threat_level = "low"
                confidence = 0.5
            
            # Determine reputation level
            if threat_pattern.reputation_score >= 0.8:
                reputation = ReputationLevel.TRUSTED
            elif threat_pattern.reputation_score >= 0.6:
                reputation = ReputationLevel.VERIFIED
            elif threat_pattern.reputation_score >= 0.4:
                reputation = ReputationLevel.UNVERIFIED
            else:
                reputation = ReputationLevel.SUSPICIOUS
            
            return ThreatIntelligence(
                pattern_hash=pattern_hash,
                pattern_type=pattern_type,
                threat_level=threat_level,
                confidence=confidence,
                report_count=threat_pattern.report_count,
                first_seen=threat_pattern.first_seen,
                last_seen=threat_pattern.last_seen,
                reputation=reputation,
                matched_pattern=threat_pattern.normalized_pattern,
            )
        
        return None
    
    def get_threat_feed(self, limit: int = 50) -> List[ThreatPattern]:
        """Get recent threat patterns from the community."""
        patterns = list(self._patterns.values())
        # Sort by last_seen, most recent first
        patterns.sort(key=lambda p: p.last_seen, reverse=True)
        return patterns[:limit]
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about the community network."""
        total_patterns = len(self._patterns)
        total_reports = sum(p.report_count for p in self._patterns.values())
        unique_orgs = set()
        for pattern in self._patterns.values():
            unique_orgs.update(pattern.source_organizations)
        
        return {
            "total_patterns": total_patterns,
            "total_reports": total_reports,
            "unique_organizations": len(unique_orgs),
            "patterns_by_type": {
                pattern_type.value: sum(1 for p in self._patterns.values() if p.pattern_type == pattern_type)
                for pattern_type in ThreatPatternType
            },
        }


# Global community intel network instance
_community_intel: Optional[CommunityIntelNetwork] = None


def get_community_intel() -> CommunityIntelNetwork:
    """Get or create the global community intel network instance."""
    global _community_intel
    if _community_intel is None:
        _community_intel = CommunityIntelNetwork()
    return _community_intel
