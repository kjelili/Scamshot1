"""
Advanced Threat Visualization Module for ScamShot.

Provides interactive visualizations:
- Network graphs (emails, domains, IPs)
- Threat timelines
- Campaign visualization
- Geographic distribution
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import json

from scamshot.core.schemas import AnalysisReport


@dataclass
class NetworkNode:
    """A node in the network graph."""
    id: str
    label: str
    type: str  # "email", "domain", "ip", "url"
    risk_score: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkEdge:
    """An edge in the network graph."""
    source: str
    target: str
    relationship: str  # "contains", "links_to", "from", "redirects_to"
    weight: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkGraph:
    """Complete network graph representation."""
    nodes: List[NetworkNode] = field(default_factory=list)
    edges: List[NetworkEdge] = field(default_factory=list)


@dataclass
class TimelinePoint:
    """A point on the threat timeline."""
    timestamp: str
    event_type: str  # "email_received", "analysis_complete", "threat_detected"
    description: str
    risk_score: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CampaignData:
    """Campaign visualization data."""
    campaign_id: str
    campaign_name: str
    email_count: int
    first_seen: str
    last_seen: str
    affected_domains: List[str] = field(default_factory=list)
    threat_types: List[str] = field(default_factory=list)
    total_risk_score: int = 0


class VisualizationEngine:
    """Engine for generating threat visualizations."""
    
    def build_network_graph(self, report: AnalysisReport, email_id: Optional[str] = None) -> NetworkGraph:
        """
        Build network graph from analysis report.
        
        Args:
            report: AnalysisReport to visualize
            email_id: Optional unique ID for the email
            
        Returns:
            NetworkGraph with nodes and edges
        """
        graph = NetworkGraph()
        email_id = email_id or "email_1"
        
        # Add email node
        email_node = NetworkNode(
            id=email_id,
            label=f"Email (Score: {report.risk_score})",
            type="email",
            risk_score=report.risk_score,
            metadata={"verdict": report.verdict, "risk_band": report.risk_band},
        )
        graph.nodes.append(email_node)
        
        # Add sender domain node
        sender_domain = getattr(report.sender_domain, 'from_domain', None)
        if sender_domain:
            domain_node = NetworkNode(
                id=f"domain_{sender_domain}",
                label=sender_domain,
                type="domain",
                risk_score=report.risk_score,
                metadata={"domain": sender_domain},
            )
            graph.nodes.append(domain_node)
            graph.edges.append(
                NetworkEdge(
                    source=email_id,
                    target=domain_node.id,
                    relationship="from",
                    weight=1.0,
                )
            )
        
        # Add URL nodes
        for i, url_obj in enumerate(report.urls):
            url_id = f"url_{i}"
            url = url_obj.url if hasattr(url_obj, 'url') else str(url_obj)
            
            # Extract domain from URL
            try:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                url_domain = parsed.netloc
            except:
                url_domain = "unknown"
            
            url_node = NetworkNode(
                id=url_id,
                label=url[:50] + "..." if len(url) > 50 else url,
                type="url",
                risk_score=self._calculate_url_risk(url_obj),
                metadata={"url": url, "domain": url_domain},
            )
            graph.nodes.append(url_node)
            graph.edges.append(
                NetworkEdge(
                    source=email_id,
                    target=url_id,
                    relationship="contains",
                    weight=1.0,
                )
            )
            
            # Add domain node for URL if different from sender
            if url_domain and url_domain != sender_domain:
                domain_id = f"domain_{url_domain}"
                if not any(n.id == domain_id for n in graph.nodes):
                    domain_node = NetworkNode(
                        id=domain_id,
                        label=url_domain,
                        type="domain",
                        risk_score=self._calculate_url_risk(url_obj),
                        metadata={"domain": url_domain},
                    )
                    graph.nodes.append(domain_node)
                
                graph.edges.append(
                    NetworkEdge(
                        source=url_id,
                        target=domain_id,
                        relationship="links_to",
                        weight=1.0,
                    )
                )
        
        return graph
    
    def _calculate_url_risk(self, url_obj: Any) -> int:
        """Calculate risk score for a URL."""
        risk = 0
        
        if hasattr(url_obj, 'reputation'):
            rep = url_obj.reputation
            if hasattr(rep, 'verdict'):
                if rep.verdict == "malicious":
                    risk = 80
                elif rep.verdict == "suspicious":
                    risk = 50
                else:
                    risk = 20
        
        if hasattr(url_obj, 'is_unknown_domain') and url_obj.is_unknown_domain:
            risk = max(risk, 40)
        
        if hasattr(url_obj, 'is_newly_registered') and url_obj.is_newly_registered:
            risk = max(risk, 60)
        
        return risk
    
    def build_timeline(self, report: AnalysisReport, email_date: Optional[str] = None) -> List[TimelinePoint]:
        """
        Build threat timeline from analysis report.
        
        Args:
            report: AnalysisReport to visualize
            email_date: Optional email received date
            
        Returns:
            List of TimelinePoint events
        """
        timeline = []
        now = datetime.now(timezone.utc).isoformat()
        
        # Email received
        timeline.append(
            TimelinePoint(
                timestamp=email_date or now,
                event_type="email_received",
                description="Email received",
                risk_score=0,
            )
        )
        
        # Analysis started
        timeline.append(
            TimelinePoint(
                timestamp=now,
                event_type="analysis_started",
                description="Analysis started",
                risk_score=0,
            )
        )
        
        # Add events for each major indicator
        high_risk_indicators = [ind for ind in report.indicators if ind.severity == "high"]
        for indicator in high_risk_indicators[:5]:
            timeline.append(
                TimelinePoint(
                    timestamp=now,
                    event_type="threat_detected",
                    description=f"{indicator.title} detected",
                    risk_score=report.risk_score,
                    metadata={"indicator_id": indicator.id, "severity": indicator.severity},
                )
            )
        
        # Analysis complete
        timeline.append(
            TimelinePoint(
                timestamp=now,
                event_type="analysis_complete",
                description=f"Analysis complete - Score: {report.risk_score}/100",
                risk_score=report.risk_score,
                metadata={"verdict": report.verdict, "risk_band": report.risk_band},
            )
        )
        
        return timeline
    
    def build_campaign_data(self, report: AnalysisReport) -> Optional[CampaignData]:
        """
        Build campaign visualization data.
        
        Args:
            report: AnalysisReport to analyze
            
        Returns:
            CampaignData if campaign detected, None otherwise
        """
        campaign_fp = getattr(report, 'campaign_fingerprint', None)
        if not campaign_fp or not getattr(campaign_fp, 'is_template_based', False):
            return None
        
        now = datetime.now(timezone.utc).isoformat()
        
        # Extract domains
        domains = []
        if hasattr(report.sender_domain, 'from_domain') and report.sender_domain.from_domain:
            domains.append(report.sender_domain.from_domain)
        
        for url_obj in report.urls:
            if hasattr(url_obj, 'url'):
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(url_obj.url)
                    if parsed.netloc:
                        domains.append(parsed.netloc)
                except:
                    pass
        
        # Extract threat types
        threat_types = []
        if getattr(report, 'bec_analysis', None) and getattr(report.bec_analysis, 'is_bec_likely', False):
            threat_types.append("BEC")
        if getattr(report, 'crypto_analysis', None) and getattr(report.crypto_analysis, 'is_crypto_scam_likely', False):
            threat_types.append("Crypto Scam")
        
        template_type = getattr(campaign_fp, 'template_type', 'Unknown')
        
        return CampaignData(
            campaign_id=getattr(campaign_fp, 'campaign_hash', 'unknown')[:16],
            campaign_name=f"{template_type.replace('_', ' ').title()} Campaign",
            email_count=1,  # Would be aggregated in real system
            first_seen=now,
            last_seen=now,
            affected_domains=list(set(domains)),
            threat_types=threat_types or ["Phishing"],
            total_risk_score=report.risk_score,
        )
    
    def export_network_graph_json(self, graph: NetworkGraph) -> str:
        """Export network graph as JSON for visualization libraries."""
        data = {
            "nodes": [
                {
                    "id": node.id,
                    "label": node.label,
                    "type": node.type,
                    "risk_score": node.risk_score,
                    "metadata": node.metadata,
                }
                for node in graph.nodes
            ],
            "edges": [
                {
                    "source": edge.source,
                    "target": edge.target,
                    "relationship": edge.relationship,
                    "weight": edge.weight,
                    "metadata": edge.metadata,
                }
                for edge in graph.edges
            ],
        }
        return json.dumps(data, indent=2)
    
    def export_timeline_json(self, timeline: List[TimelinePoint]) -> str:
        """Export timeline as JSON for visualization libraries."""
        data = [
            {
                "timestamp": point.timestamp,
                "event_type": point.event_type,
                "description": point.description,
                "risk_score": point.risk_score,
                "metadata": point.metadata,
            }
            for point in timeline
        ]
        return json.dumps(data, indent=2)


def visualize_report(report: AnalysisReport, email_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Generate all visualizations for an analysis report.
    
    Args:
        report: AnalysisReport to visualize
        email_id: Optional unique ID for the email
        
    Returns:
        Dictionary with all visualization data
    """
    engine = VisualizationEngine()
    
    network_graph = engine.build_network_graph(report, email_id)
    timeline = engine.build_timeline(report)
    campaign_data = engine.build_campaign_data(report)
    
    return {
        "network_graph": {
            "json": engine.export_network_graph_json(network_graph),
            "nodes": network_graph.nodes,
            "edges": network_graph.edges,
        },
        "timeline": {
            "json": engine.export_timeline_json(timeline),
            "points": timeline,
        },
        "campaign": campaign_data.__dict__ if campaign_data else None,
    }
