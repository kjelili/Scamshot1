"""
Test Phase 3 Enhancement Features.

Tests:
- Threat Attribution & APT Tracking
- Threat Hunting Mode
- Compliance Automation
"""
import pytest
from scamshot.core.threat_attribution import get_attribution_engine, attribute_threat, APTGroup
from scamshot.core.threat_hunting import get_hunting_engine, QueryField, QueryOperator, QueryCondition
from scamshot.core.compliance import get_compliance_engine, ComplianceFramework


def test_threat_attribution():
    """Test threat attribution to APT groups."""
    attribution = attribute_threat(
        indicators=["crypto", "bitcoin", "wallet"],
        urls=["malicious-url.com"],
        content_flags=["investment_scam"],
    )
    
    assert attribution is not None
    assert attribution.apt_group is not None
    assert 0.0 <= attribution.confidence <= 1.0


def test_attribution_engine():
    """Test attribution engine."""
    engine = get_attribution_engine()
    
    # Test campaign tracking
    campaign = engine.track_campaign(
        campaign_id="test_campaign_1",
        campaign_name="Test Campaign",
        apt_group=APTGroup.LAZARUS,
        domains=["test-domain.com"],
    )
    
    assert campaign is not None
    assert campaign.campaign_id == "test_campaign_1"
    assert campaign.email_count >= 1
    
    # Test listing campaigns
    campaigns = engine.list_campaigns()
    assert len(campaigns) >= 1


def test_threat_hunting():
    """Test threat hunting engine."""
    engine = get_hunting_engine()
    
    # Test query templates
    templates = engine.get_query_templates()
    assert len(templates) > 0
    
    # Test IOC search
    matches = engine.search_iocs(["test-ioc.com"], time_range_days=30)
    assert isinstance(matches, list)


def test_hunting_query():
    """Test threat hunting query creation and execution."""
    engine = get_hunting_engine()
    
    query = engine.create_query(
        query_id="test_query",
        name="Test Query",
        description="Test description",
        conditions=[
            QueryCondition(
                field=QueryField.RISK_SCORE,
                operator=QueryOperator.GREATER_THAN,
                value=70,
            )
        ],
    )
    
    assert query is not None
    assert query.query_id == "test_query"
    
    # Execute query
    result = engine.execute_query(query)
    assert result is not None
    assert result.query_id == "test_query"


def test_compliance_engine():
    """Test compliance engine."""
    engine = get_compliance_engine()
    
    # Test supported frameworks
    frameworks = engine.get_supported_frameworks()
    assert len(frameworks) > 0
    
    # Test report generation
    report = engine.generate_report(ComplianceFramework.GDPR)
    assert report is not None
    assert report.framework == ComplianceFramework.GDPR
    assert report.overall_status is not None


def test_compliance_report():
    """Test compliance report generation."""
    engine = get_compliance_engine()
    
    # Test GDPR report
    gdpr_report = engine.generate_report(ComplianceFramework.GDPR)
    assert gdpr_report.framework == ComplianceFramework.GDPR
    assert len(gdpr_report.requirements) > 0
    
    # Test SOC 2 report
    soc2_report = engine.generate_report(ComplianceFramework.SOC2)
    assert soc2_report.framework == ComplianceFramework.SOC2
    
    # Test export
    json_export = engine.export_report_json(gdpr_report)
    assert json_export is not None
    assert "framework" in json_export


def test_apt_group_enum():
    """Test APT group enum."""
    assert APTGroup.LAZARUS is not None
    assert APTGroup.APT28 is not None
    assert APTGroup.UNKNOWN is not None


def test_compliance_frameworks():
    """Test compliance framework enum."""
    assert ComplianceFramework.GDPR is not None
    assert ComplianceFramework.SOC2 is not None
    assert ComplianceFramework.PCI_DSS is not None
