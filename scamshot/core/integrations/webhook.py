"""
Webhook and SIEM Integration Module.

Enables integration with:
- Custom webhooks
- SIEM platforms (Splunk, Elastic, Sentinel)
- Slack/Teams notifications
- Email alerts
- Ticketing systems
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union

import httpx

logger = logging.getLogger(__name__)


class WebhookFormat(str, Enum):
    """Supported webhook payload formats."""
    JSON = "json"
    SPLUNK_HEC = "splunk_hec"
    ELASTIC_ECS = "elastic_ecs"
    SENTINEL_CEF = "sentinel_cef"
    SLACK = "slack"
    TEAMS = "teams"
    PAGERDUTY = "pagerduty"
    CUSTOM = "custom"


class AlertSeverity(str, Enum):
    """Alert severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class WebhookConfig:
    """Configuration for a webhook endpoint."""
    url: str
    format: WebhookFormat = WebhookFormat.JSON
    secret: Optional[str] = None  # For HMAC signature
    headers: Dict[str, str] = field(default_factory=dict)
    min_severity: AlertSeverity = AlertSeverity.MEDIUM
    enabled: bool = True
    timeout: int = 30
    retry_count: int = 3
    retry_delay: float = 1.0


@dataclass
class AlertPayload:
    """Standard alert payload structure."""
    alert_id: str
    timestamp: str
    severity: AlertSeverity
    title: str
    description: str
    source_email: Optional[str] = None
    sender: Optional[str] = None
    subject: Optional[str] = None
    risk_score: int = 0
    risk_band: str = "low"
    verdict: str = "safe"
    indicators: List[Dict[str, Any]] = field(default_factory=list)
    urls_found: List[str] = field(default_factory=list)
    campaign_fingerprint: Optional[str] = None
    additional_data: Dict[str, Any] = field(default_factory=dict)


class WebhookClient:
    """Client for sending webhook notifications."""
    
    def __init__(self, config: WebhookConfig):
        self.config = config
        self._client: Optional[httpx.AsyncClient] = None
    
    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.config.timeout)
        return self._client
    
    async def close(self):
        """Close the HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
    
    def _sign_payload(self, payload: str) -> str:
        """Create HMAC signature for payload."""
        if not self.config.secret:
            return ""
        signature = hmac.new(
            self.config.secret.encode(),
            payload.encode(),
            hashlib.sha256
        ).hexdigest()
        return f"sha256={signature}"
    
    def _format_json(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert as standard JSON."""
        return {
            "alert_id": alert.alert_id,
            "timestamp": alert.timestamp,
            "severity": alert.severity.value,
            "title": alert.title,
            "description": alert.description,
            "source": "ScamShot",
            "email": {
                "sender": alert.sender,
                "subject": alert.subject,
            },
            "analysis": {
                "risk_score": alert.risk_score,
                "risk_band": alert.risk_band,
                "verdict": alert.verdict,
            },
            "indicators": alert.indicators,
            "urls": alert.urls_found,
            "campaign_fingerprint": alert.campaign_fingerprint,
            "additional_data": alert.additional_data,
        }
    
    def _format_splunk_hec(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert for Splunk HTTP Event Collector."""
        return {
            "time": datetime.fromisoformat(alert.timestamp.replace('Z', '+00:00')).timestamp(),
            "source": "scamshot",
            "sourcetype": "scamshot:alert",
            "host": "scamshot",
            "event": {
                "alert_id": alert.alert_id,
                "severity": alert.severity.value,
                "title": alert.title,
                "description": alert.description,
                "email_sender": alert.sender,
                "email_subject": alert.subject,
                "risk_score": alert.risk_score,
                "risk_band": alert.risk_band,
                "verdict": alert.verdict,
                "indicator_count": len(alert.indicators),
                "url_count": len(alert.urls_found),
                "campaign_fingerprint": alert.campaign_fingerprint,
                "indicators": alert.indicators,
                "urls": alert.urls_found,
            }
        }
    
    def _format_elastic_ecs(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert for Elastic Common Schema (ECS)."""
        return {
            "@timestamp": alert.timestamp,
            "event": {
                "kind": "alert",
                "category": ["email", "threat"],
                "type": ["indicator"],
                "severity": _severity_to_number(alert.severity),
                "risk_score": alert.risk_score,
            },
            "message": alert.description,
            "threat": {
                "indicator": {
                    "type": "email-addr",
                    "description": alert.title,
                },
                "tactic": {
                    "name": "Phishing" if alert.risk_band in ["high", "medium"] else "Unknown"
                }
            },
            "email": {
                "from": {"address": alert.sender},
                "subject": alert.subject,
            },
            "scamshot": {
                "alert_id": alert.alert_id,
                "verdict": alert.verdict,
                "risk_band": alert.risk_band,
                "indicators": alert.indicators,
                "urls": alert.urls_found,
                "campaign_fingerprint": alert.campaign_fingerprint,
            },
            "labels": alert.additional_data,
        }
    
    def _format_sentinel_cef(self, alert: AlertPayload) -> str:
        """Format alert as CEF (Common Event Format) for Microsoft Sentinel."""
        severity_map = {
            AlertSeverity.CRITICAL: 10,
            AlertSeverity.HIGH: 8,
            AlertSeverity.MEDIUM: 5,
            AlertSeverity.LOW: 3,
            AlertSeverity.INFO: 1,
        }
        severity_num = severity_map.get(alert.severity, 5)
        
        # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        cef = f"CEF:0|ScamShot|EmailAnalyzer|1.0|{alert.alert_id}|{alert.title}|{severity_num}|"
        
        # Add extension fields
        extensions = [
            f"src={alert.sender}" if alert.sender else "",
            f"msg={alert.description[:200]}",
            f"cs1={alert.risk_band}",
            f"cs1Label=RiskBand",
            f"cs2={alert.verdict}",
            f"cs2Label=Verdict",
            f"cn1={alert.risk_score}",
            f"cn1Label=RiskScore",
            f"cnt={len(alert.indicators)}",
        ]
        cef += " ".join([e for e in extensions if e])
        
        return cef
    
    def _format_slack(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert as Slack Block Kit message."""
        severity_emoji = {
            AlertSeverity.CRITICAL: "🚨",
            AlertSeverity.HIGH: "⚠️",
            AlertSeverity.MEDIUM: "⚡",
            AlertSeverity.LOW: "ℹ️",
            AlertSeverity.INFO: "📋",
        }
        emoji = severity_emoji.get(alert.severity, "📧")
        
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} ScamShot Alert: {alert.title}",
                    "emoji": True
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Severity:*\n{alert.severity.value.upper()}"},
                    {"type": "mrkdwn", "text": f"*Risk Score:*\n{alert.risk_score}/100"},
                    {"type": "mrkdwn", "text": f"*Verdict:*\n{alert.verdict.upper()}"},
                    {"type": "mrkdwn", "text": f"*Risk Band:*\n{alert.risk_band.upper()}"},
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Description:*\n{alert.description}"
                }
            },
        ]
        
        if alert.sender or alert.subject:
            blocks.append({
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Sender:*\n{alert.sender or 'N/A'}"},
                    {"type": "mrkdwn", "text": f"*Subject:*\n{alert.subject or 'N/A'}"},
                ]
            })
        
        if alert.indicators:
            indicator_text = "\n".join([f"• {i.get('description', i.get('type', 'Unknown'))}" for i in alert.indicators[:5]])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Top Indicators:*\n{indicator_text}"
                }
            })
        
        blocks.append({
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"Alert ID: `{alert.alert_id}` | {alert.timestamp}"}
            ]
        })
        
        return {"blocks": blocks}
    
    def _format_teams(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert as Microsoft Teams Adaptive Card."""
        severity_color = {
            AlertSeverity.CRITICAL: "attention",
            AlertSeverity.HIGH: "warning", 
            AlertSeverity.MEDIUM: "warning",
            AlertSeverity.LOW: "good",
            AlertSeverity.INFO: "default",
        }
        
        return {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Large",
                            "weight": "Bolder",
                            "text": f"🔒 ScamShot Alert: {alert.title}",
                            "wrap": True
                        },
                        {
                            "type": "ColumnSet",
                            "columns": [
                                {
                                    "type": "Column",
                                    "width": "stretch",
                                    "items": [
                                        {"type": "TextBlock", "text": "Severity", "weight": "Bolder"},
                                        {"type": "TextBlock", "text": alert.severity.value.upper(), "color": severity_color.get(alert.severity, "default")}
                                    ]
                                },
                                {
                                    "type": "Column",
                                    "width": "stretch", 
                                    "items": [
                                        {"type": "TextBlock", "text": "Risk Score", "weight": "Bolder"},
                                        {"type": "TextBlock", "text": f"{alert.risk_score}/100"}
                                    ]
                                },
                                {
                                    "type": "Column",
                                    "width": "stretch",
                                    "items": [
                                        {"type": "TextBlock", "text": "Verdict", "weight": "Bolder"},
                                        {"type": "TextBlock", "text": alert.verdict.upper()}
                                    ]
                                }
                            ]
                        },
                        {
                            "type": "TextBlock",
                            "text": alert.description,
                            "wrap": True
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Sender", "value": alert.sender or "N/A"},
                                {"title": "Subject", "value": alert.subject or "N/A"},
                                {"title": "Alert ID", "value": alert.alert_id},
                            ]
                        }
                    ]
                }
            }]
        }
    
    def _format_pagerduty(self, alert: AlertPayload) -> Dict[str, Any]:
        """Format alert for PagerDuty Events API v2."""
        severity_map = {
            AlertSeverity.CRITICAL: "critical",
            AlertSeverity.HIGH: "error",
            AlertSeverity.MEDIUM: "warning",
            AlertSeverity.LOW: "info",
            AlertSeverity.INFO: "info",
        }
        
        return {
            "routing_key": self.config.headers.get("routing_key", ""),
            "event_action": "trigger",
            "dedup_key": alert.alert_id,
            "payload": {
                "summary": f"ScamShot: {alert.title}",
                "source": "ScamShot Email Analyzer",
                "severity": severity_map.get(alert.severity, "warning"),
                "timestamp": alert.timestamp,
                "custom_details": {
                    "description": alert.description,
                    "sender": alert.sender,
                    "subject": alert.subject,
                    "risk_score": alert.risk_score,
                    "risk_band": alert.risk_band,
                    "verdict": alert.verdict,
                    "indicator_count": len(alert.indicators),
                    "url_count": len(alert.urls_found),
                }
            }
        }
    
    def format_payload(self, alert: AlertPayload) -> Union[Dict[str, Any], str]:
        """Format alert based on configured format."""
        formatters = {
            WebhookFormat.JSON: self._format_json,
            WebhookFormat.SPLUNK_HEC: self._format_splunk_hec,
            WebhookFormat.ELASTIC_ECS: self._format_elastic_ecs,
            WebhookFormat.SENTINEL_CEF: self._format_sentinel_cef,
            WebhookFormat.SLACK: self._format_slack,
            WebhookFormat.TEAMS: self._format_teams,
            WebhookFormat.PAGERDUTY: self._format_pagerduty,
        }
        
        formatter = formatters.get(self.config.format, self._format_json)
        return formatter(alert)
    
    async def send(self, alert: AlertPayload) -> bool:
        """Send alert to webhook endpoint."""
        if not self.config.enabled:
            return False
        
        # Check minimum severity
        severity_order = [AlertSeverity.INFO, AlertSeverity.LOW, AlertSeverity.MEDIUM, 
                         AlertSeverity.HIGH, AlertSeverity.CRITICAL]
        if severity_order.index(alert.severity) < severity_order.index(self.config.min_severity):
            logger.debug(f"Alert severity {alert.severity} below minimum {self.config.min_severity}")
            return False
        
        payload = self.format_payload(alert)
        
        # Prepare headers
        headers = dict(self.config.headers)
        if isinstance(payload, dict):
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        else:
            headers["Content-Type"] = "text/plain"
            body = payload
        
        # Add signature if secret configured
        if self.config.secret:
            headers["X-ScamShot-Signature"] = self._sign_payload(body)
        
        # Send with retries
        client = await self._get_client()
        last_error = None
        
        for attempt in range(self.config.retry_count):
            try:
                response = await client.post(
                    self.config.url,
                    content=body,
                    headers=headers
                )
                
                if response.status_code < 400:
                    logger.info(f"Webhook sent successfully to {self.config.url}")
                    return True
                else:
                    last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                    logger.warning(f"Webhook failed (attempt {attempt + 1}): {last_error}")
                    
            except Exception as e:
                last_error = str(e)
                logger.warning(f"Webhook error (attempt {attempt + 1}): {last_error}")
            
            if attempt < self.config.retry_count - 1:
                await asyncio.sleep(self.config.retry_delay * (attempt + 1))
        
        logger.error(f"Webhook failed after {self.config.retry_count} attempts: {last_error}")
        return False


def _severity_to_number(severity: AlertSeverity) -> int:
    """Convert severity enum to numeric value (1-100)."""
    mapping = {
        AlertSeverity.INFO: 10,
        AlertSeverity.LOW: 30,
        AlertSeverity.MEDIUM: 50,
        AlertSeverity.HIGH: 75,
        AlertSeverity.CRITICAL: 100,
    }
    return mapping.get(severity, 50)


def create_alert_from_report(
    report: Any,
    subject: Optional[str] = None,
    sender: Optional[str] = None,
) -> AlertPayload:
    """
    Create an AlertPayload from an AnalysisReport.
    
    Args:
        report: AnalysisReport object
        subject: Optional email subject
        sender: Optional email sender
        
    Returns:
        AlertPayload ready for webhook delivery
    """
    # Determine severity based on risk band
    severity_map = {
        "high": AlertSeverity.HIGH,
        "medium": AlertSeverity.MEDIUM,
        "low": AlertSeverity.LOW,
    }
    severity = severity_map.get(report.risk_band, AlertSeverity.MEDIUM)
    
    # Bump to critical for certain conditions
    if report.risk_score >= 90:
        severity = AlertSeverity.CRITICAL
    
    # Create title based on verdict
    if report.verdict == "scam":
        title = "High-Risk Phishing Email Detected"
    elif report.verdict == "suspicious":
        title = "Suspicious Email Detected"
    else:
        title = "Email Analysis Complete"
    
    # Build description from indicators
    indicator_descriptions = []
    for indicator in report.indicators[:5]:
        # Indicator model has: id, title, severity, evidence, data
        evidence_text = ', '.join(indicator.evidence[:2]) if indicator.evidence else ''
        desc = f"• {indicator.title}"
        if evidence_text:
            desc += f": {evidence_text}"
        indicator_descriptions.append(desc)
    
    description = f"Risk Score: {report.risk_score}/100, Verdict: {report.verdict.upper()}"
    if indicator_descriptions:
        description += "\n\nTop Indicators:\n" + "\n".join(indicator_descriptions)
    
    # Extract URLs
    urls = [url.url for url in getattr(report, 'url_findings', [])]
    
    # Get campaign fingerprint if available
    campaign_fp = None
    if hasattr(report, 'campaign_fingerprint') and report.campaign_fingerprint:
        campaign_fp = getattr(report.campaign_fingerprint, 'campaign_hash', None)
    
    return AlertPayload(
        alert_id=hashlib.sha256(f"{datetime.now(timezone.utc).isoformat()}{sender}{subject}".encode()).hexdigest()[:16],
        timestamp=datetime.now(timezone.utc).isoformat() + "Z",
        severity=severity,
        title=title,
        description=description,
        sender=sender or getattr(report.sender_domain, 'from_domain', None),
        subject=subject,
        risk_score=report.risk_score,
        risk_band=report.risk_band,
        verdict=report.verdict,
        indicators=[{"id": i.id, "title": i.title, "severity": i.severity, "evidence": i.evidence[:2] if i.evidence else []} for i in report.indicators],
        urls_found=urls,
        campaign_fingerprint=campaign_fp,
    )

