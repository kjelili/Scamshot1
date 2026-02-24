"""
Visual Detection Rule Builder Module.

Enables no-code rule creation:
- Visual rule editor
- Rule templates library
- Rule testing sandbox
- Rule versioning
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union
import re


class RuleCondition(str, Enum):
    """Types of rule conditions."""
    CONTAINS = "contains"
    EQUALS = "equals"
    STARTS_WITH = "starts_with"
    ENDS_WITH = "ends_with"
    REGEX = "regex"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"


class RuleField(str, Enum):
    """Fields that can be checked in rules."""
    SENDER_DOMAIN = "sender_domain"
    SENDER_EMAIL = "sender_email"
    SUBJECT = "subject"
    BODY = "body"
    URL = "url"
    URL_DOMAIN = "url_domain"
    ATTACHMENT_TYPE = "attachment_type"
    RISK_SCORE = "risk_score"
    INDICATOR_COUNT = "indicator_count"
    SPF_RESULT = "spf_result"
    DKIM_PRESENT = "dkim_present"


class RuleAction(str, Enum):
    """Actions to take when rule matches."""
    FLAG_HIGH_RISK = "flag_high_risk"
    FLAG_MEDIUM_RISK = "flag_low_risk"
    ADD_INDICATOR = "add_indicator"
    QUARANTINE = "quarantine"
    BLOCK = "block"
    NOTIFY = "notify"
    CUSTOM = "custom"


@dataclass
class RuleConditionNode:
    """A condition in a rule."""
    field: RuleField
    condition: RuleCondition
    value: Union[str, int, float]
    case_sensitive: bool = False


@dataclass
class RuleActionNode:
    """An action to take when rule matches."""
    action_type: RuleAction
    parameters: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionRule:
    """A detection rule."""
    rule_id: str
    name: str
    description: str
    enabled: bool = True
    priority: int = 5  # 1-10, higher = checked first
    conditions: List[RuleConditionNode] = field(default_factory=list)
    actions: List[RuleActionNode] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version: int = 1
    match_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


class RuleEngine:
    """Engine for evaluating detection rules."""
    
    def __init__(self):
        self.rules: Dict[str, DetectionRule] = {}
        self._load_default_rules()
    
    def _load_default_rules(self) -> None:
        """Load default rule templates."""
        # High-risk domain rule
        self.rules["high_risk_domain"] = DetectionRule(
            rule_id="high_risk_domain",
            name="High-Risk Domain Detection",
            description="Flag emails from newly registered or suspicious domains",
            priority=8,
            conditions=[
                RuleConditionNode(
                    field=RuleField.SENDER_DOMAIN,
                    condition=RuleCondition.EXISTS,
                    value="",
                ),
            ],
            actions=[
                RuleActionNode(
                    action_type=RuleAction.ADD_INDICATOR,
                    parameters={"indicator": "suspicious_domain", "severity": "high"},
                ),
            ],
        )
    
    def add_rule(self, rule: DetectionRule) -> None:
        """Add a rule to the engine."""
        rule.updated_at = datetime.now(timezone.utc).isoformat()
        self.rules[rule.rule_id] = rule
    
    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule from the engine."""
        if rule_id in self.rules:
            del self.rules[rule_id]
            return True
        return False
    
    def evaluate_rule(self, rule: DetectionRule, email_data: Dict[str, Any]) -> bool:
        """
        Evaluate if a rule matches email data.
        
        Args:
            rule: Rule to evaluate
            email_data: Email data dictionary
            
        Returns:
            True if rule matches, False otherwise
        """
        if not rule.enabled:
            return False
        
        # All conditions must match (AND logic)
        for condition in rule.conditions:
            if not self._evaluate_condition(condition, email_data):
                return False
        
        return True
    
    def _evaluate_condition(self, condition: RuleConditionNode, email_data: Dict[str, Any]) -> bool:
        """Evaluate a single condition."""
        field_value = email_data.get(condition.field.value)
        
        if field_value is None:
            return condition.condition in [RuleCondition.NOT_EXISTS]
        
        if condition.condition == RuleCondition.NOT_EXISTS:
            return False
        
        # Convert to string for comparison (except numeric comparisons)
        if condition.condition in [RuleCondition.GREATER_THAN, RuleCondition.LESS_THAN]:
            try:
                field_num = float(field_value) if field_value else 0
                value_num = float(condition.value)
                if condition.condition == RuleCondition.GREATER_THAN:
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
        
        if condition.condition == RuleCondition.CONTAINS:
            return value_str in field_str
        elif condition.condition == RuleCondition.EQUALS:
            return field_str == value_str
        elif condition.condition == RuleCondition.STARTS_WITH:
            return field_str.startswith(value_str)
        elif condition.condition == RuleCondition.ENDS_WITH:
            return field_str.endswith(value_str)
        elif condition.condition == RuleCondition.REGEX:
            try:
                flags = 0 if condition.case_sensitive else re.IGNORECASE
                return bool(re.search(value_str, field_str, flags))
            except re.error:
                return False
        elif condition.condition == RuleCondition.EXISTS:
            return True
        
        return False
    
    def apply_rule_actions(self, rule: DetectionRule, email_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Apply rule actions and return results."""
        results = []
        
        for action in rule.actions:
            result = {
                "action_type": action.action_type.value,
                "parameters": action.parameters,
            }
            results.append(result)
        
        rule.match_count += 1
        return results
    
    def evaluate_all_rules(self, email_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate all enabled rules against email data.
        
        Returns:
            List of rule matches with their actions
        """
        matches = []
        
        # Sort by priority (higher first)
        sorted_rules = sorted(
            self.rules.values(),
            key=lambda r: r.priority,
            reverse=True
        )
        
        for rule in sorted_rules:
            if self.evaluate_rule(rule, email_data):
                actions = self.apply_rule_actions(rule, email_data)
                matches.append({
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "actions": actions,
                })
        
        return matches
    
    def export_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        """Export a rule as JSON."""
        if rule_id not in self.rules:
            return None
        
        rule = self.rules[rule_id]
        return {
            "rule_id": rule.rule_id,
            "name": rule.name,
            "description": rule.description,
            "enabled": rule.enabled,
            "priority": rule.priority,
            "conditions": [
                {
                    "field": c.field.value,
                    "condition": c.condition.value,
                    "value": c.value,
                    "case_sensitive": c.case_sensitive,
                }
                for c in rule.conditions
            ],
            "actions": [
                {
                    "action_type": a.action_type.value,
                    "parameters": a.parameters,
                }
                for a in rule.actions
            ],
            "version": rule.version,
        }
    
    def import_rule(self, rule_data: Dict[str, Any]) -> DetectionRule:
        """Import a rule from JSON."""
        rule = DetectionRule(
            rule_id=rule_data["rule_id"],
            name=rule_data["name"],
            description=rule_data.get("description", ""),
            enabled=rule_data.get("enabled", True),
            priority=rule_data.get("priority", 5),
            conditions=[
                RuleConditionNode(
                    field=RuleField(cond["field"]),
                    condition=RuleCondition(cond["condition"]),
                    value=cond["value"],
                    case_sensitive=cond.get("case_sensitive", False),
                )
                for cond in rule_data.get("conditions", [])
            ],
            actions=[
                RuleActionNode(
                    action_type=RuleAction(action["action_type"]),
                    parameters=action.get("parameters", {}),
                )
                for action in rule_data.get("actions", [])
            ],
            version=rule_data.get("version", 1),
        )
        
        self.add_rule(rule)
        return rule
    
    def get_rule_templates(self) -> List[Dict[str, Any]]:
        """Get pre-built rule templates."""
        return [
            {
                "template_id": "suspicious_domain",
                "name": "Suspicious Domain Detection",
                "description": "Flag emails from domains containing suspicious keywords",
                "conditions": [
                    {
                        "field": "sender_domain",
                        "condition": "contains",
                        "value": "suspicious-keyword",
                    }
                ],
                "actions": [
                    {
                        "action_type": "add_indicator",
                        "parameters": {"indicator": "suspicious_domain", "severity": "medium"},
                    }
                ],
            },
            {
                "template_id": "high_risk_score",
                "name": "High Risk Score Alert",
                "description": "Alert when risk score exceeds threshold",
                "conditions": [
                    {
                        "field": "risk_score",
                        "condition": "greater_than",
                        "value": 70,
                    }
                ],
                "actions": [
                    {
                        "action_type": "flag_high_risk",
                        "parameters": {},
                    },
                    {
                        "action_type": "notify",
                        "parameters": {"recipient": "security-team"},
                    },
                ],
            },
            {
                "template_id": "executable_attachment",
                "name": "Executable Attachment Block",
                "description": "Block emails with executable attachments",
                "conditions": [
                    {
                        "field": "attachment_type",
                        "condition": "contains",
                        "value": ".exe",
                    }
                ],
                "actions": [
                    {
                        "action_type": "quarantine",
                        "parameters": {},
                    },
                ],
            },
        ]


# Global rule engine instance
_rule_engine: Optional[RuleEngine] = None


def get_rule_engine() -> RuleEngine:
    """Get or create the global rule engine instance."""
    global _rule_engine
    if _rule_engine is None:
        _rule_engine = RuleEngine()
    return _rule_engine
