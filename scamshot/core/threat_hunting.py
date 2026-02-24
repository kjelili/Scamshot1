"""
Threat Hunting Mode Module.

Advanced threat hunting capabilities:
- Query builder for threat hunting
- IOC (Indicators of Compromise) search
- Timeline analysis
- Pattern matching across historical data
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import re


class QueryOperator(str, Enum):
    """Query operators."""
    EQUALS = "equals"
    CONTAINS = "contains"
    STARTS_WITH = "starts_with"
    ENDS_WITH = "ends_with"
    REGEX = "regex"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    IN = "in"
    NOT_IN = "not_in"


class QueryField(str, Enum):
    """Fields that can be queried."""
    SENDER_DOMAIN = "sender_domain"
    SENDER_EMAIL = "sender_email"
    SUBJECT = "subject"
    RISK_SCORE = "risk_score"
    VERDICT = "verdict"
    INDICATOR = "indicator"
    URL = "url"
    URL_DOMAIN = "url_domain"
    CAMPAIGN_ID = "campaign_id"
    APT_GROUP = "apt_group"
    DATE = "date"


@dataclass
class QueryCondition:
    """A condition in a threat hunting query."""
    field: QueryField
    operator: QueryOperator
    value: Any
    case_sensitive: bool = False


@dataclass
class ThreatHuntQuery:
    """A threat hunting query."""
    query_id: str
    name: str
    description: str
    conditions: List[QueryCondition] = field(default_factory=list)
    time_range_days: int = 30
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class HuntResult:
    """Result from a threat hunt."""
    query_id: str
    query_name: str
    matches: List[Dict[str, Any]] = field(default_factory=list)
    total_matches: int = 0
    execution_time_ms: int = 0
    executed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ThreatHuntingEngine:
    """Engine for threat hunting queries."""
    
    def __init__(self):
        self.queries: Dict[str, ThreatHuntQuery] = {}
        self.history: List[Dict[str, Any]] = []  # In production, use database
    
    def create_query(
        self,
        query_id: str,
        name: str,
        description: str,
        conditions: List[QueryCondition],
        time_range_days: int = 30,
    ) -> ThreatHuntQuery:
        """Create a new threat hunting query."""
        query = ThreatHuntQuery(
            query_id=query_id,
            name=name,
            description=description,
            conditions=conditions,
            time_range_days=time_range_days,
        )
        self.queries[query_id] = query
        return query
    
    def execute_query(self, query: ThreatHuntQuery) -> HuntResult:
        """
        Execute a threat hunting query.
        
        In production, this would query a database.
        For now, it searches the in-memory history.
        """
        import time
        start_time = time.time()
        
        matches = []
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=query.time_range_days)
        
        for entry in self.history:
            # Check time range
            entry_date = datetime.fromisoformat(entry.get("timestamp", datetime.now(timezone.utc).isoformat()).replace("Z", "+00:00"))
            if entry_date < cutoff_date:
                continue
            
            # Evaluate all conditions (AND logic)
            match = True
            for condition in query.conditions:
                if not self._evaluate_condition(condition, entry):
                    match = False
                    break
            
            if match:
                matches.append(entry)
        
        execution_time = int((time.time() - start_time) * 1000)
        
        return HuntResult(
            query_id=query.query_id,
            query_name=query.name,
            matches=matches,
            total_matches=len(matches),
            execution_time_ms=execution_time,
        )
    
    def _evaluate_condition(self, condition: QueryCondition, entry: Dict[str, Any]) -> bool:
        """Evaluate a single condition against an entry."""
        field_value = entry.get(condition.field.value)
        
        if field_value is None:
            return condition.operator in [QueryOperator.NOT_IN]
        
        if condition.operator == QueryOperator.NOT_IN:
            return False
        
        # Convert to string for comparison (except numeric)
        if condition.operator in [QueryOperator.GREATER_THAN, QueryOperator.LESS_THAN]:
            try:
                field_num = float(field_value) if field_value else 0
                value_num = float(condition.value)
                if condition.operator == QueryOperator.GREATER_THAN:
                    return field_num > value_num
                else:
                    return field_num < value_num
            except (ValueError, TypeError):
                return False
        
        # String comparisons
        field_str = str(field_value)
        value_str = str(condition.value)
        
        if not condition.case_sensitive:
            field_str = field_str.lower()
            value_str = value_str.lower()
        
        if condition.operator == QueryOperator.CONTAINS:
            return value_str in field_str
        elif condition.operator == QueryOperator.EQUALS:
            return field_str == value_str
        elif condition.operator == QueryOperator.STARTS_WITH:
            return field_str.startswith(value_str)
        elif condition.operator == QueryOperator.ENDS_WITH:
            return field_str.endswith(value_str)
        elif condition.operator == QueryOperator.REGEX:
            try:
                flags = 0 if condition.case_sensitive else re.IGNORECASE
                return bool(re.search(value_str, field_str, flags))
            except re.error:
                return False
        elif condition.operator == QueryOperator.IN:
            value_list = condition.value if isinstance(condition.value, list) else [condition.value]
            return field_str in [str(v).lower() if not condition.case_sensitive else str(v) for v in value_list]
        elif condition.operator == QueryOperator.NOT_IN:
            value_list = condition.value if isinstance(condition.value, list) else [condition.value]
            return field_str not in [str(v).lower() if not condition.case_sensitive else str(v) for v in value_list]
        
        return False
    
    def search_iocs(self, iocs: List[str], time_range_days: int = 30) -> List[Dict[str, Any]]:
        """
        Search for IOCs (Indicators of Compromise).
        
        Args:
            iocs: List of IOCs (URLs, domains, IPs, hashes)
            time_range_days: Time range to search
            
        Returns:
            List of matching entries
        """
        matches = []
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_range_days)
        
        for entry in self.history:
            entry_date = datetime.fromisoformat(entry.get("timestamp", datetime.now(timezone.utc).isoformat()).replace("Z", "+00:00"))
            if entry_date < cutoff_date:
                continue
            
            # Check all fields for IOC matches
            entry_text = " ".join(str(v) for v in entry.values()).lower()
            
            for ioc in iocs:
                if ioc.lower() in entry_text:
                    matches.append(entry)
                    break
        
        return matches
    
    def get_query_templates(self) -> List[Dict[str, Any]]:
        """Get pre-built query templates."""
        return [
            {
                "template_id": "high_risk_recent",
                "name": "High Risk Emails (Last 7 Days)",
                "description": "Find all high-risk emails from the last 7 days",
                "conditions": [
                    {
                        "field": "risk_score",
                        "operator": "greater_than",
                        "value": 70,
                    }
                ],
                "time_range_days": 7,
            },
            {
                "template_id": "suspicious_domain",
                "name": "Suspicious Domain Pattern",
                "description": "Find emails from domains matching suspicious patterns",
                "conditions": [
                    {
                        "field": "sender_domain",
                        "operator": "regex",
                        "value": r".*[0-9]{4,}.*",
                    }
                ],
                "time_range_days": 30,
            },
            {
                "template_id": "bec_campaign",
                "name": "BEC Campaign Detection",
                "description": "Find potential BEC attacks",
                "conditions": [
                    {
                        "field": "indicator",
                        "operator": "contains",
                        "value": "bec",
                    }
                ],
                "time_range_days": 30,
            },
        ]


# Global hunting engine
_hunting_engine: Optional[ThreatHuntingEngine] = None


def get_hunting_engine() -> ThreatHuntingEngine:
    """Get or create the global threat hunting engine."""
    global _hunting_engine
    if _hunting_engine is None:
        _hunting_engine = ThreatHuntingEngine()
    return _hunting_engine
