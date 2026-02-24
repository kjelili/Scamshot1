"""
Test Phase 1 Enhancement Features.

Tests:
- AI Explainability
- Threat Visualization
- Remediation Suggestions
"""
import pytest
from scamshot.core.explainability import explain_report, ExplainabilityEngine
from scamshot.core.visualization import visualize_report, VisualizationEngine
from scamshot.core.remediation import generate_remediation_plan, RemediationEngine
from scamshot.core.schemas import AnalysisReport, Indicator, HeaderAuthSummary, SenderDomainSummary


@pytest.fixture
def sample_report():
    """Create a sample analysis report for testing."""
    return AnalysisReport(
        risk_score=75,
        risk_band="high",
        verdict="phishing-likely",
        indicators=[
            Indicator(
                id="url_obfuscated",
                title="Obfuscated URL Detected",
                severity="high",
                evidence=["URL contains hxxp:// instead of http://"],
            ),
            Indicator(
                id="sender_impersonation",
                title="Sender Impersonation",
                severity="high",
                evidence=["Display name 'PayPal Support' from gmail.com"],
            ),
        ],
        header_auth=HeaderAuthSummary(
            dkim_present=False,
            spf_observed="fail",
            composite_risk="high",
        ),
            sender_domain=SenderDomainSummary(
                from_domain="gmail.com",
                impersonation_flags=["Display name impersonation"],
            ),
            urls=[],
        )


def test_explainability_engine(sample_report):
    """Test explainability engine."""
    engine = ExplainabilityEngine()
    explanation = engine.explain_analysis(sample_report)
    
    assert explanation is not None
    assert explanation.overall_confidence >= 0.0
    assert explanation.overall_confidence <= 1.0
    assert len(explanation.feature_importance) > 0
    assert len(explanation.reasoning_chain) > 0


def test_explain_report_function(sample_report):
    """Test explain_report convenience function."""
    explanation = explain_report(sample_report)
    
    assert explanation is not None
    assert hasattr(explanation, 'feature_importance')
    assert hasattr(explanation, 'overall_confidence')


def test_visualization_engine(sample_report):
    """Test visualization engine."""
    engine = VisualizationEngine()
    network_graph = engine.build_network_graph(sample_report, "test_email_1")
    
    assert network_graph is not None
    assert len(network_graph.nodes) > 0
    assert len(network_graph.edges) >= 0


def test_visualize_report_function(sample_report):
    """Test visualize_report convenience function."""
    viz_data = visualize_report(sample_report, "test_email_1")
    
    assert viz_data is not None
    assert "network_graph" in viz_data
    assert "timeline" in viz_data
    assert "campaign" in viz_data


def test_remediation_engine(sample_report):
    """Test remediation engine."""
    engine = RemediationEngine()
    playbook = engine.generate_remediation_plan(sample_report)
    
    assert playbook is not None
    assert len(playbook.actions) > 0
    assert playbook.threat_type is not None
    assert playbook.estimated_total_time is not None


def test_generate_remediation_plan_function(sample_report):
    """Test generate_remediation_plan convenience function."""
    playbook = generate_remediation_plan(sample_report)
    
    assert playbook is not None
    assert hasattr(playbook, 'threat_type')
    assert hasattr(playbook, 'actions')
    assert len(playbook.actions) > 0


def test_feature_importance_calculation(sample_report):
    """Test that feature importance is calculated correctly."""
    explanation = explain_report(sample_report)
    
    # Should have features
    assert len(explanation.feature_importance) > 0
    
    # Importance scores should be between 0 and 1
    for feature in explanation.feature_importance:
        assert 0.0 <= feature.importance_score <= 1.0
        assert feature.contribution_to_score >= 0


def test_confidence_interval(sample_report):
    """Test confidence interval calculation."""
    explanation = explain_report(sample_report)
    
    if explanation.confidence_interval:
        assert explanation.confidence_interval.lower_bound >= 0
        assert explanation.confidence_interval.upper_bound <= 100
        assert explanation.confidence_interval.lower_bound <= explanation.confidence_interval.upper_bound
        assert 0.0 <= explanation.confidence_interval.confidence_level <= 1.0


def test_remediation_playbook_structure(sample_report):
    """Test remediation playbook has correct structure."""
    playbook = generate_remediation_plan(sample_report)
    
    assert playbook.threat_type is not None
    assert playbook.threat_name is not None
    assert playbook.description is not None
    
    for action in playbook.actions:
        assert action.action_type is not None
        assert action.title is not None
        assert action.description is not None
        assert action.severity is not None
        assert 1 <= action.priority <= 10
