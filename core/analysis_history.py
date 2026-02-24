"""
Analysis History Management for ScamShot

Stores and retrieves past email analysis results for review and comparison.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Dict, Any

logger = logging.getLogger(__name__)

# Default storage path
DEFAULT_HISTORY_PATH = Path("data/analysis_history.json")


@dataclass
class HistoryEntry:
    """A single analysis history entry."""
    id: str  # Hash of email content
    timestamp: str
    email_subject: str
    email_from: str
    email_to: str
    risk_score: int
    risk_band: str
    verdict: str
    indicator_count: int
    url_count: int
    has_attachments: bool
    auth_status: str  # "pass", "fail", "partial"
    key_indicators: List[str] = field(default_factory=list)
    username: Optional[str] = None  # Username who created this analysis
    
    # Quick summary fields
    domain_age_days: Optional[int] = None
    is_trusted_sender: bool = False
    has_malicious_urls: bool = False
    has_suspicious_attachments: bool = False


class AnalysisHistory:
    """Manages analysis history storage and retrieval."""
    
    MAX_ENTRIES = 100  # Keep last 100 analyses
    
    def __init__(self, storage_path: Optional[Path] = None):
        self.storage_path = storage_path or DEFAULT_HISTORY_PATH
        self.entries: List[HistoryEntry] = []
        self._load()
    
    def _load(self):
        """Load history from disk."""
        try:
            if self.storage_path.exists():
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    entries_data = data.get("entries", [])
                    self.entries = []
                    for entry in entries_data:
                        # Handle old entries without username field
                        if "username" not in entry:
                            entry["username"] = None
                        self.entries.append(HistoryEntry(**entry))
                logger.debug(f"Loaded {len(self.entries)} history entries")
        except Exception as e:
            logger.warning(f"Failed to load history: {e}")
            self.entries = []
    
    def _save(self):
        """Persist history to disk."""
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(
                    {"entries": [asdict(e) for e in self.entries]},
                    f,
                    indent=2,
                    default=str
                )
        except Exception as e:
            logger.error(f"Failed to save history: {e}")
    
    def _generate_id(self, email_content: str) -> str:
        """Generate unique ID for an email."""
        return hashlib.sha256(email_content.encode()).hexdigest()[:16]
    
    def add_entry(
        self,
        email_content: str,
        email_subject: str,
        email_from: str,
        email_to: str,
        risk_score: int,
        risk_band: str,
        verdict: str,
        indicator_count: int,
        url_count: int,
        has_attachments: bool,
        auth_status: str,
        key_indicators: List[str] = None,
        domain_age_days: Optional[int] = None,
        is_trusted_sender: bool = False,
        has_malicious_urls: bool = False,
        has_suspicious_attachments: bool = False,
        username: Optional[str] = None,
    ) -> HistoryEntry:
        """Add a new analysis to history."""
        entry_id = self._generate_id(email_content)
        
        # Check if already exists (don't duplicate)
        existing = self.get_entry(entry_id)
        if existing:
            return existing
        
        entry = HistoryEntry(
            id=entry_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            email_subject=email_subject[:100] if email_subject else "Unknown",
            email_from=email_from[:100] if email_from else "Unknown",
            email_to=email_to[:100] if email_to else "Unknown",
            risk_score=risk_score,
            risk_band=risk_band,
            verdict=verdict,
            indicator_count=indicator_count,
            url_count=url_count,
            has_attachments=has_attachments,
            auth_status=auth_status,
            key_indicators=key_indicators or [],
            domain_age_days=domain_age_days,
            is_trusted_sender=is_trusted_sender,
            has_malicious_urls=has_malicious_urls,
            has_suspicious_attachments=has_suspicious_attachments,
            username=username,
        )
        
        # Add to front (newest first)
        self.entries.insert(0, entry)
        
        # Trim to max entries
        if len(self.entries) > self.MAX_ENTRIES:
            self.entries = self.entries[:self.MAX_ENTRIES]
        
        self._save()
        return entry
    
    def get_entry(self, entry_id: str) -> Optional[HistoryEntry]:
        """Get a specific entry by ID."""
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        return None
    
    def get_recent(self, count: int = 10, username: Optional[str] = None, is_admin: bool = False) -> List[HistoryEntry]:
        """Get most recent entries, filtered by user if not admin."""
        entries = self.entries[:count]
        if is_admin:
            return entries
        if username:
            return [e for e in entries if e.username == username]
        return []
    
    def search(self, query: str, username: Optional[str] = None, is_admin: bool = False) -> List[HistoryEntry]:
        """Search history by subject, from, or to, filtered by user if not admin."""
        query_lower = query.lower()
        results = []
        for entry in self.entries:
            # Filter by user if not admin
            if not is_admin and username and entry.username != username:
                continue
            if (query_lower in entry.email_subject.lower() or
                query_lower in entry.email_from.lower() or
                query_lower in entry.email_to.lower()):
                results.append(entry)
        return results
    
    def get_entries_by_user(self, username: str) -> List[HistoryEntry]:
        """Get all entries for a specific user."""
        return [e for e in self.entries if e.username == username]
    
    def get_stats(self) -> Dict[str, Any]:
        """Get aggregate statistics."""
        if not self.entries:
            return {
                "total_analyzed": 0,
                "safe_count": 0,
                "suspicious_count": 0,
                "high_risk_count": 0,
                "avg_score": 0,
            }
        
        safe_count = sum(1 for e in self.entries if e.risk_score < 35)
        suspicious_count = sum(1 for e in self.entries if 35 <= e.risk_score < 70)
        high_risk_count = sum(1 for e in self.entries if e.risk_score >= 70)
        avg_score = sum(e.risk_score for e in self.entries) / len(self.entries)
        
        return {
            "total_analyzed": len(self.entries),
            "safe_count": safe_count,
            "suspicious_count": suspicious_count,
            "high_risk_count": high_risk_count,
            "avg_score": round(avg_score, 1),
        }
    
    def clear(self):
        """Clear all history."""
        self.entries = []
        self._save()


# Singleton instance
_history_instance: Optional[AnalysisHistory] = None


def get_analysis_history() -> AnalysisHistory:
    """Get the global analysis history instance."""
    global _history_instance
    if _history_instance is None:
        _history_instance = AnalysisHistory()
    return _history_instance

