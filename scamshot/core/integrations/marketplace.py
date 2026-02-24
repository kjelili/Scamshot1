"""
Integration Marketplace Module.

Pre-built connectors for popular tools:
- One-click integrations
- Integration health monitoring
- Custom integration builder
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)


class IntegrationCategory(str, Enum):
    """Categories of integrations."""
    COMMUNICATION = "communication"  # Slack, Teams, etc.
    TICKETING = "ticketing"  # Jira, ServiceNow, etc.
    SIEM = "siem"  # Splunk, Elastic, Sentinel, etc.
    EMAIL_SYSTEM = "email_system"  # Office 365, Gmail, etc.
    THREAT_INTEL = "threat_intel"  # VirusTotal, AbuseIPDB, etc.
    NOTIFICATION = "notification"  # PagerDuty, etc.


class IntegrationStatus(str, Enum):
    """Status of an integration."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"
    CONFIGURING = "configuring"


@dataclass
class IntegrationConfig:
    """Configuration for an integration."""
    integration_id: str
    name: str
    category: IntegrationCategory
    enabled: bool = False
    config: Dict[str, Any] = field(default_factory=dict)
    status: IntegrationStatus = IntegrationStatus.INACTIVE
    last_test: Optional[str] = None
    error_message: Optional[str] = None


@dataclass
class IntegrationTemplate:
    """Template for an integration."""
    integration_id: str
    name: str
    description: str
    category: IntegrationCategory
    icon: str = "🔌"
    required_fields: List[str] = field(default_factory=list)
    optional_fields: List[str] = field(default_factory=list)
    documentation_url: Optional[str] = None
    setup_instructions: List[str] = field(default_factory=list)


class IntegrationMarketplace:
    """Marketplace for integrations."""
    
    def __init__(self):
        self.integrations: Dict[str, IntegrationConfig] = {}
        self.templates = self._initialize_templates()
    
    def _initialize_templates(self) -> Dict[str, IntegrationTemplate]:
        """Initialize integration templates."""
        templates = {}
        
        # Slack Integration
        templates["slack"] = IntegrationTemplate(
            integration_id="slack",
            name="Slack",
            description="Send alerts to Slack channels",
            category=IntegrationCategory.COMMUNICATION,
            icon="💬",
            required_fields=["webhook_url"],
            optional_fields=["channel", "username", "icon_emoji"],
            setup_instructions=[
                "1. Create a Slack webhook in your workspace",
                "2. Copy the webhook URL",
                "3. Paste it in the configuration",
                "4. Test the integration",
            ],
        )
        
        # Microsoft Teams Integration
        templates["teams"] = IntegrationTemplate(
            integration_id="teams",
            name="Microsoft Teams",
            description="Send alerts to Teams channels",
            category=IntegrationCategory.COMMUNICATION,
            icon="👥",
            required_fields=["webhook_url"],
            optional_fields=["title", "theme_color"],
            setup_instructions=[
                "1. Create an Incoming Webhook in Teams",
                "2. Copy the webhook URL",
                "3. Configure in ScamShot",
            ],
        )
        
        # Jira Integration
        templates["jira"] = IntegrationTemplate(
            integration_id="jira",
            name="Jira",
            description="Create Jira tickets for high-risk emails",
            category=IntegrationCategory.TICKETING,
            icon="🎫",
            required_fields=["server_url", "username", "api_token", "project_key"],
            optional_fields=["issue_type", "priority_field"],
            setup_instructions=[
                "1. Generate an API token in Jira",
                "2. Enter your Jira server URL",
                "3. Provide username and API token",
                "4. Select project and issue type",
            ],
        )
        
        # ServiceNow Integration
        templates["servicenow"] = IntegrationTemplate(
            integration_id="servicenow",
            name="ServiceNow",
            description="Create incidents in ServiceNow",
            category=IntegrationCategory.TICKETING,
            icon="🔧",
            required_fields=["instance_url", "username", "password"],
            optional_fields=["table_name", "assignment_group"],
            setup_instructions=[
                "1. Create a ServiceNow user with API access",
                "2. Enter instance URL (e.g., https://yourinstance.service-now.com)",
                "3. Provide credentials",
            ],
        )
        
        # Splunk Integration
        templates["splunk"] = IntegrationTemplate(
            integration_id="splunk",
            name="Splunk",
            description="Send events to Splunk HEC",
            category=IntegrationCategory.SIEM,
            icon="📊",
            required_fields=["hec_url", "hec_token"],
            optional_fields=["index", "sourcetype"],
            setup_instructions=[
                "1. Enable HTTP Event Collector in Splunk",
                "2. Create a new HEC token",
                "3. Copy the HEC URL and token",
            ],
        )
        
        # Elastic Integration
        templates["elastic"] = IntegrationTemplate(
            integration_id="elastic",
            name="Elasticsearch",
            description="Index events in Elasticsearch",
            category=IntegrationCategory.SIEM,
            icon="🔍",
            required_fields=["elastic_url", "api_key"],
            optional_fields=["index_name", "pipeline"],
            setup_instructions=[
                "1. Create an API key in Elasticsearch",
                "2. Enter Elasticsearch URL",
                "3. Provide API key",
            ],
        )
        
        # Microsoft Sentinel Integration
        templates["sentinel"] = IntegrationTemplate(
            integration_id="sentinel",
            name="Microsoft Sentinel",
            description="Send alerts to Azure Sentinel",
            category=IntegrationCategory.SIEM,
            icon="☁️",
            required_fields=["workspace_id", "shared_key"],
            optional_fields=["log_type"],
            setup_instructions=[
                "1. Get workspace ID and shared key from Sentinel",
                "2. Configure in ScamShot",
            ],
        )
        
        # Office 365 Integration
        templates["office365"] = IntegrationTemplate(
            integration_id="office365",
            name="Microsoft Office 365",
            description="Quarantine emails in Office 365",
            category=IntegrationCategory.EMAIL_SYSTEM,
            icon="📧",
            required_fields=["tenant_id", "client_id", "client_secret"],
            optional_fields=["mailbox"],
            setup_instructions=[
                "1. Register an app in Azure AD",
                "2. Grant Mail.ReadWrite permissions",
                "3. Get tenant ID, client ID, and secret",
            ],
        )
        
        # Gmail Integration
        templates["gmail"] = IntegrationTemplate(
            integration_id="gmail",
            name="Google Gmail",
            description="Quarantine emails in Gmail",
            category=IntegrationCategory.EMAIL_SYSTEM,
            icon="📬",
            required_fields=["credentials_json"],
            optional_fields=["user_email"],
            setup_instructions=[
                "1. Create a service account in Google Cloud",
                "2. Enable Gmail API",
                "3. Download credentials JSON",
            ],
        )
        
        # VirusTotal Integration
        templates["virustotal"] = IntegrationTemplate(
            integration_id="virustotal",
            name="VirusTotal",
            description="Check URLs and hashes with VirusTotal",
            category=IntegrationCategory.THREAT_INTEL,
            icon="🦠",
            required_fields=["api_key"],
            optional_fields=[],
            setup_instructions=[
                "1. Get API key from VirusTotal",
                "2. Enter in configuration",
            ],
        )
        
        # AbuseIPDB Integration
        templates["abuseipdb"] = IntegrationTemplate(
            integration_id="abuseipdb",
            name="AbuseIPDB",
            description="Check IP addresses with AbuseIPDB",
            category=IntegrationCategory.THREAT_INTEL,
            icon="🚫",
            required_fields=["api_key"],
            optional_fields=[],
            setup_instructions=[
                "1. Get API key from AbuseIPDB",
                "2. Configure in ScamShot",
            ],
        )
        
        # PagerDuty Integration
        templates["pagerduty"] = IntegrationTemplate(
            integration_id="pagerduty",
            name="PagerDuty",
            description="Create PagerDuty incidents",
            category=IntegrationCategory.NOTIFICATION,
            icon="📞",
            required_fields=["integration_key"],
            optional_fields=["severity"],
            setup_instructions=[
                "1. Create a PagerDuty integration",
                "2. Copy integration key",
            ],
        )
        
        return templates
    
    def get_available_integrations(self, category: Optional[IntegrationCategory] = None) -> List[IntegrationTemplate]:
        """Get available integration templates."""
        templates = list(self.templates.values())
        if category:
            templates = [t for t in templates if t.category == category]
        return templates
    
    def get_integration_template(self, integration_id: str) -> Optional[IntegrationTemplate]:
        """Get a specific integration template."""
        return self.templates.get(integration_id)
    
    def configure_integration(self, integration_id: str, config: Dict[str, Any]) -> IntegrationConfig:
        """Configure an integration."""
        template = self.templates.get(integration_id)
        if not template:
            raise ValueError(f"Unknown integration: {integration_id}")
        
        # Validate required fields
        for field in template.required_fields:
            if field not in config:
                raise ValueError(f"Missing required field: {field}")
        
        integration = IntegrationConfig(
            integration_id=integration_id,
            name=template.name,
            category=template.category,
            enabled=True,
            config=config,
            status=IntegrationStatus.CONFIGURING,
        )
        
        self.integrations[integration_id] = integration
        return integration
    
    def test_integration(self, integration_id: str) -> Tuple[bool, Optional[str]]:
        """
        Test an integration.
        
        Returns:
            (success, error_message)
        """
        if integration_id not in self.integrations:
            return False, "Integration not configured"
        
        integration = self.integrations[integration_id]
        template = self.templates.get(integration_id)
        
        if not template:
            return False, "Template not found"
        
        # Update last test time
        integration.last_test = datetime.now(timezone.utc).isoformat()
        
        # Basic validation (in production, would actually test the connection)
        try:
            # Check if required fields are present
            for field in template.required_fields:
                if field not in integration.config:
                    integration.status = IntegrationStatus.ERROR
                    integration.error_message = f"Missing required field: {field}"
                    return False, integration.error_message
            
            # Mark as active if validation passes
            integration.status = IntegrationStatus.ACTIVE
            integration.error_message = None
            return True, None
            
        except Exception as e:
            integration.status = IntegrationStatus.ERROR
            integration.error_message = str(e)
            return False, str(e)
    
    def get_integration_status(self, integration_id: str) -> Optional[IntegrationConfig]:
        """Get status of an integration."""
        return self.integrations.get(integration_id)
    
    def list_configured_integrations(self) -> List[IntegrationConfig]:
        """List all configured integrations."""
        return list(self.integrations.values())
    
    def disable_integration(self, integration_id: str) -> bool:
        """Disable an integration."""
        if integration_id in self.integrations:
            self.integrations[integration_id].enabled = False
            self.integrations[integration_id].status = IntegrationStatus.INACTIVE
            return True
        return False
    
    def enable_integration(self, integration_id: str) -> bool:
        """Enable an integration."""
        if integration_id in self.integrations:
            self.integrations[integration_id].enabled = True
            # Test before enabling
            success, _ = self.test_integration(integration_id)
            if success:
                return True
        return False


# Global marketplace instance
_marketplace: Optional[IntegrationMarketplace] = None


def get_integration_marketplace() -> IntegrationMarketplace:
    """Get or create the global integration marketplace instance."""
    global _marketplace
    if _marketplace is None:
        _marketplace = IntegrationMarketplace()
    return _marketplace
