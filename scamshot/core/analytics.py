"""
Analytics and Statistics Module.

Provides analytics capabilities:
- Threat statistics aggregation
- Campaign tracking
- Detection trends
- Threat intelligence insights
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from collections import defaultdict
import json


@dataclass
class ThreatStat:
    """Individual threat statistic."""
    name: str
    count: int
    percentage: float = 0.0


@dataclass
class TimeSeriesPoint:
    """Single point in time series data."""
    timestamp: str
    value: int


@dataclass
class AnalyticsSummary:
    """Summary of analysis statistics."""
    # Overall stats
    total_analyzed: int = 0
    total_threats_detected: int = 0
    total_safe: int = 0
    average_risk_score: float = 0.0
    
    # Risk breakdown
    high_risk_count: int = 0
    medium_risk_count: int = 0
    low_risk_count: int = 0
    
    # Verdict breakdown
    scam_count: int = 0
    suspicious_count: int = 0
    safe_count: int = 0
    
    # Top threats by type
    top_threat_types: List[ThreatStat] = field(default_factory=list)
    
    # Top indicators
    top_indicators: List[ThreatStat] = field(default_factory=list)
    
    # Detection modules effectiveness
    module_detections: Dict[str, int] = field(default_factory=dict)
    
    # Campaign stats
    unique_campaigns: int = 0
    top_campaign_types: List[ThreatStat] = field(default_factory=list)
    
    # Time-based stats
    threats_over_time: List[TimeSeriesPoint] = field(default_factory=list)
    
    # Geographic/language stats
    language_distribution: List[ThreatStat] = field(default_factory=list)
    
    # BEC specific stats
    bec_attempts: int = 0
    crypto_scams: int = 0
    
    # URL stats
    total_urls_analyzed: int = 0
    malicious_urls: int = 0
    obfuscated_urls: int = 0


class AnalyticsCollector:
    """
    Collects and aggregates analysis statistics.
    
    This is an in-memory collector for demonstration purposes.
    In production, you'd want to use a proper database or time-series store.
    """
    
    def __init__(self, max_history: int = 1000):
        self.max_history = max_history
        self._reports: List[Dict[str, Any]] = []
        self._indicator_counts: Dict[str, int] = defaultdict(int)
        self._campaign_counts: Dict[str, int] = defaultdict(int)
        self._language_counts: Dict[str, int] = defaultdict(int)
        self._module_counts: Dict[str, int] = defaultdict(int)
    
    def record_analysis(self, report: Any) -> None:
        """
        Record an analysis report for statistics.
        
        Args:
            report: AnalysisReport object
        """
        # Store summarized data
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "risk_score": report.risk_score,
            "risk_band": report.risk_band,
            "verdict": report.verdict,
            "indicator_count": len(report.indicators),
        }
        
        # Record indicators
        for indicator in report.indicators:
            # Indicator model has: id, title, severity, evidence, data
            # Use title as the key instead of type
            indicator_key = indicator.title or indicator.id
            self._indicator_counts[indicator_key] = self._indicator_counts.get(indicator_key, 0) + 1
        
        # Record campaign if available
        campaign = getattr(report, 'campaign_fingerprint', None)
        if campaign:
            fp = getattr(campaign, 'fingerprint', campaign)
            template = getattr(fp, 'template_type', None)
            if template:
                self._campaign_counts[template] += 1
                record["campaign_type"] = template
        
        # Record language if available
        multilang = getattr(report, 'multilang_analysis', None)
        if multilang:
            primary = getattr(multilang, 'primary_language', None)
            if primary:
                lang_name = getattr(primary, 'name', 'Unknown')
                self._language_counts[lang_name] += 1
                record["language"] = lang_name
        
        # Record BEC detection
        bec = getattr(report, 'bec_analysis', None)
        if bec and getattr(bec, 'is_bec_likely', False):
            record["is_bec"] = True
            self._module_counts["bec_detection"] += 1
        
        # Record crypto scam detection
        crypto = getattr(report, 'crypto_analysis', None)
        if crypto and getattr(crypto, 'is_crypto_scam_likely', False):
            record["is_crypto_scam"] = True
            self._module_counts["crypto_detection"] += 1
        
        # Record URL stats
        url_findings = getattr(report, 'url_findings', [])
        record["url_count"] = len(url_findings)
        malicious_urls = sum(1 for u in url_findings if getattr(u, 'is_malicious', False) or 
                           getattr(u, 'is_obfuscated', False) or getattr(u, 'is_unknown_domain', False))
        record["malicious_url_count"] = malicious_urls
        
        # Record modules that contributed
        modules_run = getattr(report.meta, 'modules_run', [])
        for module in modules_run:
            self._module_counts[module] += 1
        
        self._reports.append(record)
        
        # Trim history if needed
        if len(self._reports) > self.max_history:
            self._reports = self._reports[-self.max_history:]
    
    def get_summary(self, hours: int = 24) -> AnalyticsSummary:
        """
        Get analytics summary for the specified time period.
        
        Args:
            hours: Number of hours to look back
            
        Returns:
            AnalyticsSummary with aggregated statistics
        """
        summary = AnalyticsSummary()
        
        # Filter reports by time
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        recent_reports = [
            r for r in self._reports 
            if datetime.fromisoformat(r["timestamp"]) >= cutoff
        ]
        
        if not recent_reports:
            return summary
        
        # Calculate basic stats
        summary.total_analyzed = len(recent_reports)
        
        risk_scores = [r["risk_score"] for r in recent_reports]
        summary.average_risk_score = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        
        # Risk band counts
        summary.high_risk_count = sum(1 for r in recent_reports if r["risk_band"] == "high")
        summary.medium_risk_count = sum(1 for r in recent_reports if r["risk_band"] == "medium")
        summary.low_risk_count = sum(1 for r in recent_reports if r["risk_band"] == "low")
        
        # Verdict counts
        summary.scam_count = sum(1 for r in recent_reports if r["verdict"] == "scam")
        summary.suspicious_count = sum(1 for r in recent_reports if r["verdict"] == "suspicious")
        summary.safe_count = sum(1 for r in recent_reports if r["verdict"] == "safe")
        
        summary.total_threats_detected = summary.scam_count + summary.suspicious_count
        summary.total_safe = summary.safe_count
        
        # Top indicators
        sorted_indicators = sorted(self._indicator_counts.items(), key=lambda x: x[1], reverse=True)
        total_indicators = sum(self._indicator_counts.values())
        summary.top_indicators = [
            ThreatStat(name=k, count=v, percentage=v/total_indicators*100 if total_indicators else 0)
            for k, v in sorted_indicators[:10]
        ]
        
        # Top threat types (based on indicators)
        threat_type_mapping = {
            "url_obfuscated": "URL Obfuscation",
            "domain_typosquat": "Domain Spoofing",
            "spf_fail": "Authentication Failure",
            "credential_request": "Credential Phishing",
            "urgency_language": "Social Engineering",
            "payment_request": "Financial Fraud",
            "unknown_domain": "Unknown Domain",
            "link_text_mismatch": "Link Deception",
        }
        
        threat_counts = defaultdict(int)
        for indicator_type, count in self._indicator_counts.items():
            threat_type = threat_type_mapping.get(indicator_type, "Other")
            threat_counts[threat_type] += count
        
        sorted_threats = sorted(threat_counts.items(), key=lambda x: x[1], reverse=True)
        total_threats = sum(threat_counts.values())
        summary.top_threat_types = [
            ThreatStat(name=k, count=v, percentage=v/total_threats*100 if total_threats else 0)
            for k, v in sorted_threats[:8]
        ]
        
        # Campaign stats
        sorted_campaigns = sorted(self._campaign_counts.items(), key=lambda x: x[1], reverse=True)
        summary.unique_campaigns = len(self._campaign_counts)
        total_campaigns = sum(self._campaign_counts.values())
        summary.top_campaign_types = [
            ThreatStat(name=k.replace('_', ' ').title(), count=v, percentage=v/total_campaigns*100 if total_campaigns else 0)
            for k, v in sorted_campaigns[:5]
        ]
        
        # Module effectiveness
        summary.module_detections = dict(self._module_counts)
        
        # BEC and crypto stats
        summary.bec_attempts = sum(1 for r in recent_reports if r.get("is_bec", False))
        summary.crypto_scams = sum(1 for r in recent_reports if r.get("is_crypto_scam", False))
        
        # URL stats
        summary.total_urls_analyzed = sum(r.get("url_count", 0) for r in recent_reports)
        summary.malicious_urls = sum(r.get("malicious_url_count", 0) for r in recent_reports)
        
        # Language distribution
        sorted_languages = sorted(self._language_counts.items(), key=lambda x: x[1], reverse=True)
        total_langs = sum(self._language_counts.values())
        summary.language_distribution = [
            ThreatStat(name=k, count=v, percentage=v/total_langs*100 if total_langs else 0)
            for k, v in sorted_languages[:8]
        ]
        
        # Time series - group by hour
        hourly_counts = defaultdict(int)
        for record in recent_reports:
            ts = datetime.fromisoformat(record["timestamp"])
            hour_key = ts.strftime("%Y-%m-%d %H:00")
            if record["verdict"] in ["scam", "suspicious"]:
                hourly_counts[hour_key] += 1
        
        summary.threats_over_time = [
            TimeSeriesPoint(timestamp=k, value=v)
            for k, v in sorted(hourly_counts.items())
        ]
        
        return summary
    
    def get_recent_threats(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get most recent threat detections."""
        threats = [
            r for r in self._reports 
            if r["verdict"] in ["scam", "suspicious"]
        ]
        return sorted(threats, key=lambda x: x["timestamp"], reverse=True)[:limit]
    
    def export_stats(self) -> str:
        """Export statistics as JSON."""
        summary = self.get_summary(hours=168)  # Last week
        return json.dumps({
            "summary": {
                "total_analyzed": summary.total_analyzed,
                "threats_detected": summary.total_threats_detected,
                "average_risk_score": summary.average_risk_score,
                "high_risk": summary.high_risk_count,
                "medium_risk": summary.medium_risk_count,
                "low_risk": summary.low_risk_count,
            },
            "top_threats": [{"name": t.name, "count": t.count} for t in summary.top_threat_types],
            "campaigns": [{"name": c.name, "count": c.count} for c in summary.top_campaign_types],
            "module_effectiveness": summary.module_detections,
            "bec_attempts": summary.bec_attempts,
            "crypto_scams": summary.crypto_scams,
        }, indent=2)
    
    def reset(self) -> None:
        """Reset all statistics."""
        self._reports.clear()
        self._indicator_counts.clear()
        self._campaign_counts.clear()
        self._language_counts.clear()
        self._module_counts.clear()


# Global analytics collector instance
_analytics_collector: Optional[AnalyticsCollector] = None


def get_analytics_collector() -> AnalyticsCollector:
    """Get or create the global analytics collector."""
    global _analytics_collector
    if _analytics_collector is None:
        _analytics_collector = AnalyticsCollector()
    return _analytics_collector

