"""
Automated Remediation Suggestions Module for ScamShot.

Provides actionable remediation steps:
- Playbook recommendations
- Quarantine actions
- User notification templates
- Incident response workflows
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from scamshot.core.schemas import AnalysisReport


class ThreatType(str, Enum):
    """Types of threats detected."""
    PHISHING = "phishing"
    BEC = "bec"
    CRYPTO_SCAM = "crypto_scam"
    MALWARE = "malware"
    SPOOFING = "spoofing"
    SOCIAL_ENGINEERING = "social_engineering"
    UNKNOWN = "unknown"


class ActionType(str, Enum):
    """Types of remediation actions."""
    QUARANTINE = "quarantine"
    DELETE = "delete"
    BLOCK_SENDER = "block_sender"
    BLOCK_DOMAIN = "block_domain"
    NOTIFY_USER = "notify_user"
    NOTIFY_ADMIN = "notify_admin"
    REPORT_TO_ABUSE = "report_to_abuse"
    FORWARD_TO_SOC = "forward_to_soc"
    CREATE_INCIDENT = "create_incident"
    UPDATE_RULES = "update_rules"


class SeverityLevel(str, Enum):
    """Severity levels for remediation."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class RemediationAction:
    """A single remediation action."""
    action_type: ActionType
    title: str
    description: str
    severity: SeverityLevel
    priority: int  # 1-10, higher = more urgent
    automated: bool = False  # Can this be automated?
    requires_approval: bool = False
    estimated_time: str = "5 minutes"  # Estimated time to complete
    prerequisites: List[str] = field(default_factory=list)
    steps: List[str] = field(default_factory=list)
    integration_required: Optional[str] = None  # e.g., "office365", "gmail"


@dataclass
class RemediationPlaybook:
    """A complete remediation playbook for a threat."""
    threat_type: ThreatType
    threat_name: str
    description: str
    actions: List[RemediationAction] = field(default_factory=list)
    estimated_total_time: str = "15 minutes"
    success_criteria: List[str] = field(default_factory=list)


@dataclass
class UserNotificationTemplate:
    """Template for notifying users about threats."""
    threat_type: ThreatType
    subject: str
    body: str
    urgency_level: str  # "immediate", "high", "medium", "low"
    include_education: bool = True


class RemediationEngine:
    """Engine for generating remediation suggestions."""
    
    def __init__(self):
        self.playbooks = self._initialize_playbooks()
        self.notification_templates = self._initialize_notification_templates()
    
    def generate_remediation_plan(self, report: AnalysisReport) -> RemediationPlaybook:
        """
        Generate remediation plan for an analysis report.
        
        Args:
            report: AnalysisReport to generate plan for
            
        Returns:
            RemediationPlaybook with recommended actions
        """
        # Determine threat type
        threat_type = self._identify_threat_type(report)
        threat_name = self._get_threat_name(report, threat_type)
        
        # Get base playbook
        base_playbook = self.playbooks.get(threat_type, self.playbooks[ThreatType.UNKNOWN])
        playbook = RemediationPlaybook(
            threat_type=threat_type,
            threat_name=threat_name,
            description=base_playbook.description,
            actions=base_playbook.actions.copy(),
            estimated_total_time=base_playbook.estimated_total_time,
            success_criteria=base_playbook.success_criteria.copy(),
        )
        
        # Customize based on report
        playbook = self._customize_playbook(playbook, report)
        
        return playbook
    
    def _identify_threat_type(self, report: AnalysisReport) -> ThreatType:
        """Identify the primary threat type from the report."""
        # Check for BEC
        bec_analysis = getattr(report, 'bec_analysis', None)
        if bec_analysis and getattr(bec_analysis, 'is_bec_likely', False):
            return ThreatType.BEC
        
        # Check for crypto scam
        crypto_analysis = getattr(report, 'crypto_analysis', None)
        if crypto_analysis and getattr(crypto_analysis, 'is_crypto_scam_likely', False):
            return ThreatType.CRYPTO_SCAM
        
        # Check for malware
        threat_intel = getattr(report, 'threat_intel', None)
        if threat_intel and getattr(threat_intel, 'known_malware_urls', 0) > 0:
            return ThreatType.MALWARE
        
        # Check for spoofing
        sender_domain = getattr(report.sender_domain, 'impersonation_flags', [])
        if sender_domain:
            return ThreatType.SPOOFING
        
        # Check for social engineering
        advanced_content = getattr(report, 'advanced_content', None)
        if advanced_content:
            se_score = (
                getattr(advanced_content, 'urgency_score', 0) +
                getattr(advanced_content, 'fear_score', 0) +
                getattr(advanced_content, 'authority_score', 0)
            )
            if se_score > 15:
                return ThreatType.SOCIAL_ENGINEERING
        
        # Default to phishing
        if report.risk_score >= 50:
            return ThreatType.PHISHING
        
        return ThreatType.UNKNOWN
    
    def _get_threat_name(self, report: AnalysisReport, threat_type: ThreatType) -> str:
        """Get human-readable threat name."""
        if threat_type == ThreatType.BEC:
            bec_analysis = getattr(report, 'bec_analysis', None)
            if bec_analysis:
                bec_type = getattr(bec_analysis, 'bec_type', 'General BEC')
                return f"Business Email Compromise - {bec_type.replace('_', ' ').title()}"
            return "Business Email Compromise"
        
        elif threat_type == ThreatType.CRYPTO_SCAM:
            crypto_analysis = getattr(report, 'crypto_analysis', None)
            if crypto_analysis:
                scam_type = getattr(crypto_analysis, 'scam_type', 'Unknown')
                return f"Cryptocurrency Scam - {scam_type.replace('_', ' ').title()}"
            return "Cryptocurrency Scam"
        
        elif threat_type == ThreatType.MALWARE:
            return "Malware Distribution"
        
        elif threat_type == ThreatType.SPOOFING:
            return "Email Spoofing/Impersonation"
        
        elif threat_type == ThreatType.SOCIAL_ENGINEERING:
            return "Social Engineering Attack"
        
        elif threat_type == ThreatType.PHISHING:
            return "Phishing Attack"
        
        return "Suspicious Email"
    
    def _customize_playbook(self, playbook: RemediationPlaybook, report: AnalysisReport) -> RemediationPlaybook:
        """Customize playbook based on specific report details."""
        # Adjust severity based on risk score
        if report.risk_score >= 80:
            severity = SeverityLevel.CRITICAL
        elif report.risk_score >= 50:
            severity = SeverityLevel.HIGH
        elif report.risk_score >= 30:
            severity = SeverityLevel.MEDIUM
        else:
            severity = SeverityLevel.LOW
        
        # Update action severities
        for action in playbook.actions:
            if report.risk_score >= 70:
                action.severity = SeverityLevel.CRITICAL
                action.priority = 10
            elif report.risk_score >= 50:
                action.severity = SeverityLevel.HIGH
                action.priority = 8
        
        # Add specific actions based on indicators
        if any("url" in ind.id.lower() for ind in report.indicators if ind.id):
            playbook.actions.append(
                RemediationAction(
                    action_type=ActionType.BLOCK_DOMAIN,
                    title="Block Malicious Domains",
                    description="Block domains found in malicious URLs",
                    severity=severity,
                    priority=7,
                    automated=True,
                    steps=[
                        "Extract domains from flagged URLs",
                        "Add domains to block list",
                        "Verify block list update",
                    ],
                )
            )
        
        return playbook
    
    def _initialize_playbooks(self) -> Dict[ThreatType, RemediationPlaybook]:
        """Initialize default playbooks."""
        playbooks = {}
        
        # Phishing Playbook
        playbooks[ThreatType.PHISHING] = RemediationPlaybook(
            threat_type=ThreatType.PHISHING,
            threat_name="Phishing Attack",
            description="Standard response to phishing email detection",
            actions=[
                RemediationAction(
                    action_type=ActionType.QUARANTINE,
                    title="Quarantine Email",
                    description="Move email to quarantine for review",
                    severity=SeverityLevel.HIGH,
                    priority=9,
                    automated=True,
                    steps=[
                        "Identify email in mail system",
                        "Move to quarantine folder",
                        "Log quarantine action",
                    ],
                    integration_required="email_system",
                ),
                RemediationAction(
                    action_type=ActionType.NOTIFY_USER,
                    title="Notify Affected User",
                    description="Send notification to user about phishing attempt",
                    severity=SeverityLevel.MEDIUM,
                    priority=6,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.BLOCK_SENDER,
                    title="Block Sender",
                    description="Add sender to block list",
                    severity=SeverityLevel.MEDIUM,
                    priority=5,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.REPORT_TO_ABUSE,
                    title="Report to Abuse Desk",
                    description="Report malicious domains to abuse contacts",
                    severity=SeverityLevel.LOW,
                    priority=4,
                    automated=False,
                    steps=[
                        "Identify abuse contact for domain",
                        "Prepare abuse report",
                        "Submit report",
                    ],
                ),
            ],
            estimated_total_time="20 minutes",
            success_criteria=[
                "Email quarantined",
                "User notified",
                "Sender blocked",
            ],
        )
        
        # BEC Playbook
        playbooks[ThreatType.BEC] = RemediationPlaybook(
            threat_type=ThreatType.BEC,
            threat_name="Business Email Compromise",
            description="Response to BEC attack detection",
            actions=[
                RemediationAction(
                    action_type=ActionType.QUARANTINE,
                    title="Immediately Quarantine Email",
                    description="Urgent quarantine of BEC email",
                    severity=SeverityLevel.CRITICAL,
                    priority=10,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.NOTIFY_ADMIN,
                    title="Alert Security Team",
                    description="Immediate notification to security team",
                    severity=SeverityLevel.CRITICAL,
                    priority=10,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.CREATE_INCIDENT,
                    title="Create Security Incident",
                    description="Create incident ticket for tracking",
                    severity=SeverityLevel.HIGH,
                    priority=9,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.BLOCK_SENDER,
                    title="Block Impersonated Sender",
                    description="Block the spoofed sender address",
                    severity=SeverityLevel.HIGH,
                    priority=8,
                    automated=True,
                ),
            ],
            estimated_total_time="15 minutes",
            success_criteria=[
                "Email quarantined",
                "Security team notified",
                "Incident created",
            ],
        )
        
        # Crypto Scam Playbook
        playbooks[ThreatType.CRYPTO_SCAM] = RemediationPlaybook(
            threat_type=ThreatType.CRYPTO_SCAM,
            threat_name="Cryptocurrency Scam",
            description="Response to cryptocurrency scam detection",
            actions=[
                RemediationAction(
                    action_type=ActionType.QUARANTINE,
                    title="Quarantine Scam Email",
                    description="Remove scam email from inbox",
                    severity=SeverityLevel.HIGH,
                    priority=8,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.NOTIFY_USER,
                    title="Educate User",
                    description="Send educational notification about crypto scams",
                    severity=SeverityLevel.MEDIUM,
                    priority=6,
                    automated=True,
                ),
                RemediationAction(
                    action_type=ActionType.BLOCK_DOMAIN,
                    title="Block Scam Domains",
                    description="Block domains used in scam",
                    severity=SeverityLevel.MEDIUM,
                    priority=5,
                    automated=True,
                ),
            ],
            estimated_total_time="15 minutes",
            success_criteria=[
                "Email quarantined",
                "User educated",
            ],
        )
        
        # Default/Unknown Playbook
        playbooks[ThreatType.UNKNOWN] = RemediationPlaybook(
            threat_type=ThreatType.UNKNOWN,
            threat_name="Suspicious Email",
            description="General response to suspicious email",
            actions=[
                RemediationAction(
                    action_type=ActionType.NOTIFY_USER,
                    title="Notify User",
                    description="Alert user to review email carefully",
                    severity=SeverityLevel.LOW,
                    priority=5,
                    automated=True,
                ),
            ],
            estimated_total_time="5 minutes",
            success_criteria=[
                "User notified",
            ],
        )
        
        return playbooks
    
    def _initialize_notification_templates(self) -> Dict[ThreatType, UserNotificationTemplate]:
        """Initialize user notification templates."""
        return {
            ThreatType.PHISHING: UserNotificationTemplate(
                threat_type=ThreatType.PHISHING,
                subject="⚠️ Phishing Email Detected",
                body="""A phishing email has been detected and quarantined.

The email attempted to trick you into revealing sensitive information or clicking malicious links.

What to do:
- Do NOT click any links in the email
- Do NOT reply to the email
- If you already clicked a link, change your passwords immediately
- Report any suspicious activity to IT Security

Stay safe!""",
                urgency_level="high",
                include_education=True,
            ),
            ThreatType.BEC: UserNotificationTemplate(
                threat_type=ThreatType.BEC,
                subject="🚨 URGENT: Business Email Compromise Detected",
                body="""A Business Email Compromise (BEC) attack has been detected.

This email appeared to be from a trusted source but was actually a scam attempting to trick you into:
- Making unauthorized payments
- Sharing sensitive information
- Changing account details

The email has been quarantined. If you received any requests for payment or account changes, DO NOT comply.

Contact IT Security immediately if you have any concerns.""",
                urgency_level="immediate",
                include_education=True,
            ),
            ThreatType.CRYPTO_SCAM: UserNotificationTemplate(
                threat_type=ThreatType.CRYPTO_SCAM,
                subject="💰 Cryptocurrency Scam Detected",
                body="""A cryptocurrency scam email has been detected and quarantined.

Remember:
- Never send cryptocurrency to receive more
- Legitimate companies never ask for seed phrases
- Be wary of "giveaway" scams
- Always verify through official channels

The email has been removed from your inbox.""",
                urgency_level="medium",
                include_education=True,
            ),
        }
    
    def get_notification_template(self, threat_type: ThreatType) -> Optional[UserNotificationTemplate]:
        """Get notification template for threat type."""
        return self.notification_templates.get(threat_type)


def generate_remediation_plan(report: AnalysisReport) -> RemediationPlaybook:
    """
    Generate remediation plan for an analysis report.
    
    Args:
        report: AnalysisReport to generate plan for
        
    Returns:
        RemediationPlaybook with recommended actions
    """
    engine = RemediationEngine()
    return engine.generate_remediation_plan(report)
