"""
Self-Training Feedback Storage System

Stores user feedback on email analysis to improve future detection.
Learns from:
- False positives (legitimate emails marked as phishing)
- False negatives (phishing emails marked as safe)
- User corrections and annotations
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Literal

logger = logging.getLogger(__name__)

# Default storage path
DEFAULT_FEEDBACK_PATH = Path("data/feedback")


@dataclass
class FeedbackEntry:
    """Single feedback entry from user."""
    email_hash: str  # SHA256 hash of email content
    user_verdict: Literal["safe", "phishing", "suspicious"]
    original_score: int
    original_verdict: str
    sender_domain: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    notes: str = ""
    indicators_confirmed: List[str] = field(default_factory=list)
    indicators_rejected: List[str] = field(default_factory=list)


@dataclass
class LearnedPattern:
    """Pattern learned from user feedback."""
    pattern_type: Literal["trusted_domain", "blocked_domain", "safe_sender", "phishing_pattern"]
    value: str
    confidence: float  # 0.0 to 1.0
    occurrences: int = 1
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    

class FeedbackStore:
    """
    Persistent storage for user feedback and learned patterns.
    
    This enables the app to:
    1. Learn from user corrections
    2. Reduce false positives for trusted senders
    3. Improve detection of missed phishing attempts
    """
    
    def __init__(self, storage_path: Optional[Path] = None):
        self.storage_path = storage_path or DEFAULT_FEEDBACK_PATH
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.feedback_file = self.storage_path / "feedback_history.json"
        self.patterns_file = self.storage_path / "learned_patterns.json"
        self.stats_file = self.storage_path / "training_stats.json"
        
        # Load existing data
        self.feedback_history: List[FeedbackEntry] = self._load_feedback()
        self.learned_patterns: Dict[str, LearnedPattern] = self._load_patterns()
        self.stats = self._load_stats()
    
    def _load_feedback(self) -> List[FeedbackEntry]:
        """Load feedback history from file."""
        if self.feedback_file.exists():
            try:
                with open(self.feedback_file, "r") as f:
                    data = json.load(f)
                return [FeedbackEntry(**entry) for entry in data]
            except Exception as e:
                logger.warning(f"Error loading feedback history: {e}")
        return []
    
    def _load_patterns(self) -> Dict[str, LearnedPattern]:
        """Load learned patterns from file."""
        if self.patterns_file.exists():
            try:
                with open(self.patterns_file, "r") as f:
                    data = json.load(f)
                return {k: LearnedPattern(**v) for k, v in data.items()}
            except Exception as e:
                logger.warning(f"Error loading learned patterns: {e}")
        return {}
    
    def _load_stats(self) -> Dict:
        """Load training statistics."""
        if self.stats_file.exists():
            try:
                with open(self.stats_file, "r") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"Error loading stats: {e}")
        return {
            "total_feedback": 0,
            "false_positives_corrected": 0,
            "false_negatives_corrected": 0,
            "trusted_domains_learned": 0,
            "phishing_patterns_learned": 0,
            "last_training_update": None,
        }
    
    def _save_feedback(self):
        """Save feedback history to file."""
        try:
            with open(self.feedback_file, "w") as f:
                json.dump([asdict(entry) for entry in self.feedback_history], f, indent=2)
        except Exception as e:
            logger.error(f"Error saving feedback: {e}")
    
    def _save_patterns(self):
        """Save learned patterns to file."""
        try:
            with open(self.patterns_file, "w") as f:
                json.dump({k: asdict(v) for k, v in self.learned_patterns.items()}, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving patterns: {e}")
    
    def _save_stats(self):
        """Save training statistics."""
        try:
            with open(self.stats_file, "w") as f:
                json.dump(self.stats, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving stats: {e}")
    
    @staticmethod
    def hash_email(content: str) -> str:
        """Generate hash of email content for deduplication."""
        return hashlib.sha256(content.encode()).hexdigest()[:16]
    
    def add_feedback(
        self,
        email_content: str,
        user_verdict: Literal["safe", "phishing", "suspicious"],
        original_score: int,
        original_verdict: str,
        sender_domain: str,
        notes: str = "",
        indicators_confirmed: Optional[List[str]] = None,
        indicators_rejected: Optional[List[str]] = None,
    ) -> FeedbackEntry:
        """
        Add user feedback for an email analysis.
        
        Args:
            email_content: Raw email content
            user_verdict: User's assessment ("safe", "phishing", "suspicious")
            original_score: Original threat score from analysis
            original_verdict: Original verdict from analysis
            sender_domain: Domain of the sender
            notes: Optional user notes
            indicators_confirmed: Indicators user agrees with
            indicators_rejected: Indicators user disagrees with
        
        Returns:
            The created FeedbackEntry
        """
        email_hash = self.hash_email(email_content)
        
        entry = FeedbackEntry(
            email_hash=email_hash,
            user_verdict=user_verdict,
            original_score=original_score,
            original_verdict=original_verdict,
            sender_domain=sender_domain,
            notes=notes,
            indicators_confirmed=indicators_confirmed or [],
            indicators_rejected=indicators_rejected or [],
        )
        
        self.feedback_history.append(entry)
        self._save_feedback()
        
        # Update statistics
        self.stats["total_feedback"] += 1
        
        # Learn from the feedback
        self._learn_from_feedback(entry)
        
        return entry
    
    def _learn_from_feedback(self, entry: FeedbackEntry):
        """Update learned patterns based on feedback."""
        domain = entry.sender_domain.lower()
        
        # False positive: High score but user says it's safe
        if entry.user_verdict == "safe" and entry.original_score >= 50:
            self.stats["false_positives_corrected"] += 1
            
            # Learn to trust this domain
            pattern_key = f"trusted_domain:{domain}"
            if pattern_key in self.learned_patterns:
                pattern = self.learned_patterns[pattern_key]
                pattern.occurrences += 1
                pattern.confidence = min(1.0, pattern.confidence + 0.1)
                pattern.last_seen = datetime.now(timezone.utc).isoformat()
            else:
                self.learned_patterns[pattern_key] = LearnedPattern(
                    pattern_type="trusted_domain",
                    value=domain,
                    confidence=0.5,
                    occurrences=1,
                )
                self.stats["trusted_domains_learned"] += 1
        
        # False negative: Low score but user says it's phishing
        elif entry.user_verdict == "phishing" and entry.original_score < 50:
            self.stats["false_negatives_corrected"] += 1
            
            # Learn to distrust this domain
            pattern_key = f"blocked_domain:{domain}"
            if pattern_key in self.learned_patterns:
                pattern = self.learned_patterns[pattern_key]
                pattern.occurrences += 1
                pattern.confidence = min(1.0, pattern.confidence + 0.15)
                pattern.last_seen = datetime.now(timezone.utc).isoformat()
            else:
                self.learned_patterns[pattern_key] = LearnedPattern(
                    pattern_type="blocked_domain",
                    value=domain,
                    confidence=0.6,
                    occurrences=1,
                )
                self.stats["phishing_patterns_learned"] += 1
        
        self.stats["last_training_update"] = datetime.now(timezone.utc).isoformat()
        self._save_patterns()
        self._save_stats()
    
    def get_domain_adjustment(self, domain: str) -> float:
        """
        Get score adjustment for a domain based on learned patterns.
        
        Returns:
            Score adjustment (-1.0 to 1.0):
            - Negative = reduce score (trusted)
            - Positive = increase score (suspicious)
            - Zero = no adjustment
        """
        domain_lower = domain.lower()
        
        # Check for trusted domain pattern
        trusted_key = f"trusted_domain:{domain_lower}"
        if trusted_key in self.learned_patterns:
            pattern = self.learned_patterns[trusted_key]
            # More occurrences = stronger trust
            return -pattern.confidence * min(1.0, pattern.occurrences / 5)
        
        # Check for blocked domain pattern
        blocked_key = f"blocked_domain:{domain_lower}"
        if blocked_key in self.learned_patterns:
            pattern = self.learned_patterns[blocked_key]
            return pattern.confidence * min(1.0, pattern.occurrences / 3)
        
        return 0.0
    
    def is_trusted_sender(self, domain: str) -> bool:
        """Check if a sender domain has been marked as trusted."""
        trusted_key = f"trusted_domain:{domain.lower()}"
        if trusted_key in self.learned_patterns:
            pattern = self.learned_patterns[trusted_key]
            return pattern.confidence >= 0.7 and pattern.occurrences >= 2
        return False
    
    def is_known_phishing_domain(self, domain: str) -> bool:
        """Check if a sender domain has been marked as phishing source."""
        blocked_key = f"blocked_domain:{domain.lower()}"
        if blocked_key in self.learned_patterns:
            pattern = self.learned_patterns[blocked_key]
            return pattern.confidence >= 0.6 and pattern.occurrences >= 1
        return False
    
    def get_training_stats(self) -> Dict:
        """Get current training statistics."""
        return {
            **self.stats,
            "total_patterns_learned": len(self.learned_patterns),
            "trusted_domains": [
                p.value for k, p in self.learned_patterns.items()
                if p.pattern_type == "trusted_domain" and p.confidence >= 0.5
            ],
            "blocked_domains": [
                p.value for k, p in self.learned_patterns.items()
                if p.pattern_type == "blocked_domain" and p.confidence >= 0.5
            ],
        }
    
    def get_recent_feedback(self, limit: int = 10) -> List[FeedbackEntry]:
        """Get most recent feedback entries."""
        return sorted(
            self.feedback_history,
            key=lambda x: x.timestamp,
            reverse=True
        )[:limit]
    
    def export_training_data(self) -> Dict:
        """Export all training data for backup or sharing."""
        return {
            "feedback_history": [asdict(e) for e in self.feedback_history],
            "learned_patterns": {k: asdict(v) for k, v in self.learned_patterns.items()},
            "stats": self.stats,
            "export_timestamp": datetime.now(timezone.utc).isoformat(),
        }
    
    def import_training_data(self, data: Dict):
        """Import training data from backup."""
        if "feedback_history" in data:
            for entry in data["feedback_history"]:
                self.feedback_history.append(FeedbackEntry(**entry))
        
        if "learned_patterns" in data:
            for key, pattern in data["learned_patterns"].items():
                if key not in self.learned_patterns:
                    self.learned_patterns[key] = LearnedPattern(**pattern)
        
        self._save_feedback()
        self._save_patterns()


# Global instance
_feedback_store: Optional[FeedbackStore] = None


def get_feedback_store() -> FeedbackStore:
    """Get the global feedback store instance."""
    global _feedback_store
    if _feedback_store is None:
        _feedback_store = FeedbackStore()
    return _feedback_store

