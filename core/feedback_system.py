"""
User Feedback System Module.

Allows users to report false positives/negatives and helps improve detection.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional


class FeedbackType(str, Enum):
    """Types of user feedback."""
    FALSE_POSITIVE = "false_positive"  # Flagged as phishing but was legitimate
    FALSE_NEGATIVE = "false_negative"  # Marked safe but was actually phishing
    ACCURATE = "accurate"              # Analysis was correct
    PARTIAL = "partial"                # Some findings were correct, some wrong
    UNCLEAR = "unclear"                # User unsure about the result


class FeedbackCategory(str, Enum):
    """Categories of feedback for improvement tracking."""
    SENDER = "sender"
    URL = "url"
    CONTENT = "content"
    AUTHENTICATION = "authentication"
    ATTACHMENT = "attachment"
    OVERALL = "overall"


@dataclass
class FeedbackItem:
    """Individual feedback item."""
    id: str
    feedback_type: FeedbackType
    category: FeedbackCategory
    indicator_id: Optional[str] = None  # Which specific indicator was wrong
    comment: str = ""
    original_verdict: str = ""          # What the system said
    user_verdict: str = ""              # What the user thinks it should be
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class AnalysisFeedback:
    """Complete feedback for an analysis."""
    feedback_id: str
    analysis_id: str                    # Hash of the analyzed email
    email_fingerprint: str              # For deduplication
    feedback_type: FeedbackType
    items: List[FeedbackItem] = field(default_factory=list)
    overall_comment: str = ""
    original_risk_score: int = 0
    original_verdict: str = ""
    user_suggested_verdict: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    # For analytics
    email_category: str = ""            # Marketing, transactional, etc.
    indicators_flagged: List[str] = field(default_factory=list)
    indicators_disputed: List[str] = field(default_factory=list)


@dataclass
class FeedbackStats:
    """Statistics about feedback."""
    total_feedback: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    accurate: int = 0
    
    # By category
    category_stats: Dict[str, Dict[str, int]] = field(default_factory=dict)
    
    # Indicators with most disputes
    most_disputed_indicators: List[str] = field(default_factory=list)
    
    # Accuracy rate
    accuracy_rate: float = 0.0


# In-memory feedback storage (in production, use a database)
_feedback_store: List[AnalysisFeedback] = []
_indicator_disputes: Dict[str, int] = {}


def create_feedback(
    analysis_id: str,
    feedback_type: FeedbackType,
    original_risk_score: int,
    original_verdict: str,
    items: List[Dict] = None,
    overall_comment: str = "",
    user_suggested_verdict: str = "",
    email_category: str = "",
    indicators_flagged: List[str] = None,
) -> AnalysisFeedback:
    """
    Create a new feedback entry.
    
    Args:
        analysis_id: ID or hash of the analysis
        feedback_type: Type of feedback
        original_risk_score: Score from the analysis
        original_verdict: Verdict from the analysis
        items: List of specific feedback items
        overall_comment: User's overall comment
        user_suggested_verdict: What user thinks verdict should be
        email_category: Category of the email
        indicators_flagged: Which indicators were flagged
        
    Returns:
        AnalysisFeedback object
    """
    items = items or []
    indicators_flagged = indicators_flagged or []
    
    feedback_id = hashlib.md5(
        f"{analysis_id}_{datetime.now(timezone.utc).isoformat()}".encode()
    ).hexdigest()[:16]
    
    # Create feedback items
    feedback_items = []
    indicators_disputed = []
    
    for item_data in items:
        item = FeedbackItem(
            id=hashlib.md5(f"{feedback_id}_{item_data.get('indicator_id', '')}".encode()).hexdigest()[:12],
            feedback_type=FeedbackType(item_data.get("type", "partial")),
            category=FeedbackCategory(item_data.get("category", "overall")),
            indicator_id=item_data.get("indicator_id"),
            comment=item_data.get("comment", ""),
            original_verdict=item_data.get("original_verdict", ""),
            user_verdict=item_data.get("user_verdict", ""),
        )
        feedback_items.append(item)
        
        if item.indicator_id:
            indicators_disputed.append(item.indicator_id)
            # Track disputed indicators
            _indicator_disputes[item.indicator_id] = _indicator_disputes.get(item.indicator_id, 0) + 1
    
    feedback = AnalysisFeedback(
        feedback_id=feedback_id,
        analysis_id=analysis_id,
        email_fingerprint=analysis_id[:16],  # Simple fingerprint
        feedback_type=feedback_type,
        items=feedback_items,
        overall_comment=overall_comment,
        original_risk_score=original_risk_score,
        original_verdict=original_verdict,
        user_suggested_verdict=user_suggested_verdict,
        email_category=email_category,
        indicators_flagged=indicators_flagged,
        indicators_disputed=indicators_disputed,
    )
    
    # Store feedback
    _feedback_store.append(feedback)
    
    return feedback


def get_feedback_stats() -> FeedbackStats:
    """Get statistics about all feedback."""
    total = len(_feedback_store)
    
    if total == 0:
        return FeedbackStats()
    
    false_positives = sum(1 for f in _feedback_store if f.feedback_type == FeedbackType.FALSE_POSITIVE)
    false_negatives = sum(1 for f in _feedback_store if f.feedback_type == FeedbackType.FALSE_NEGATIVE)
    accurate = sum(1 for f in _feedback_store if f.feedback_type == FeedbackType.ACCURATE)
    
    # Category stats
    category_stats = {}
    for category in FeedbackCategory:
        category_stats[category.value] = {
            "total": 0,
            "false_positive": 0,
            "false_negative": 0,
        }
    
    for feedback in _feedback_store:
        for item in feedback.items:
            cat = item.category.value
            category_stats[cat]["total"] += 1
            if item.feedback_type == FeedbackType.FALSE_POSITIVE:
                category_stats[cat]["false_positive"] += 1
            elif item.feedback_type == FeedbackType.FALSE_NEGATIVE:
                category_stats[cat]["false_negative"] += 1
    
    # Most disputed indicators
    sorted_disputes = sorted(_indicator_disputes.items(), key=lambda x: x[1], reverse=True)
    most_disputed = [ind for ind, count in sorted_disputes[:10]]
    
    # Accuracy rate
    accuracy_rate = accurate / total if total > 0 else 0.0
    
    return FeedbackStats(
        total_feedback=total,
        false_positives=false_positives,
        false_negatives=false_negatives,
        accurate=accurate,
        category_stats=category_stats,
        most_disputed_indicators=most_disputed,
        accuracy_rate=accuracy_rate,
    )


def get_indicator_accuracy(indicator_id: str) -> Dict:
    """Get accuracy stats for a specific indicator."""
    disputes = _indicator_disputes.get(indicator_id, 0)
    
    # Count how many times this indicator was flagged
    total_flagged = sum(
        1 for f in _feedback_store 
        if indicator_id in f.indicators_flagged
    )
    
    if total_flagged == 0:
        return {"indicator_id": indicator_id, "accuracy": 1.0, "disputes": 0, "total": 0}
    
    accuracy = 1 - (disputes / total_flagged) if total_flagged > 0 else 1.0
    
    return {
        "indicator_id": indicator_id,
        "accuracy": accuracy,
        "disputes": disputes,
        "total": total_flagged,
        "dispute_rate": disputes / total_flagged if total_flagged > 0 else 0.0,
    }


def should_adjust_indicator_weight(indicator_id: str, threshold: float = 0.3) -> bool:
    """
    Check if an indicator should have its weight adjusted based on feedback.
    
    Args:
        indicator_id: The indicator to check
        threshold: Dispute rate threshold (default 30%)
        
    Returns:
        True if indicator has high dispute rate and should be adjusted
    """
    stats = get_indicator_accuracy(indicator_id)
    return stats.get("dispute_rate", 0) > threshold and stats.get("total", 0) >= 5


def get_suggested_weights() -> Dict[str, float]:
    """
    Get suggested weight adjustments based on feedback.
    
    Returns:
        Dict mapping indicator_id to suggested weight multiplier
    """
    suggestions = {}
    
    for indicator_id in _indicator_disputes:
        stats = get_indicator_accuracy(indicator_id)
        
        if stats.get("total", 0) >= 5:  # Minimum sample size
            dispute_rate = stats.get("dispute_rate", 0)
            
            if dispute_rate > 0.5:  # More than 50% disputes
                suggestions[indicator_id] = 0.3  # Reduce weight significantly
            elif dispute_rate > 0.3:  # 30-50% disputes
                suggestions[indicator_id] = 0.6  # Reduce weight moderately
            elif dispute_rate > 0.15:  # 15-30% disputes
                suggestions[indicator_id] = 0.8  # Slight reduction
    
    return suggestions


def clear_feedback():
    """Clear all feedback (for testing)."""
    global _feedback_store, _indicator_disputes
    _feedback_store = []
    _indicator_disputes = {}

