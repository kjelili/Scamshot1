"""
AI Explainability Module for ScamShot.

Provides transparent AI decision-making with:
- Feature importance scores
- Decision tree visualization
- Confidence intervals
- Counterfactual explanations
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from enum import Enum

from scamshot.core.schemas import AnalysisReport, Indicator


class ExplanationType(str, Enum):
    """Types of explanations available."""
    FEATURE_IMPORTANCE = "feature_importance"
    DECISION_TREE = "decision_tree"
    CONFIDENCE_INTERVAL = "confidence_interval"
    COUNTERFACTUAL = "counterfactual"


@dataclass
class FeatureImportance:
    """Feature importance score for a detection signal."""
    feature_name: str
    category: str  # e.g., "url", "sender", "content", "auth"
    importance_score: float  # 0.0 to 1.0
    contribution_to_score: int  # How many points this feature added
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0  # How confident we are in this feature's impact


@dataclass
class DecisionNode:
    """A node in the decision tree."""
    condition: str  # e.g., "URL obfuscated"
    outcome: str  # e.g., "+15 points"
    children: List['DecisionNode'] = field(default_factory=list)
    confidence: float = 0.0


@dataclass
class ConfidenceInterval:
    """Confidence interval for risk score."""
    lower_bound: int
    upper_bound: int
    confidence_level: float  # 0.0 to 1.0
    factors_affecting_confidence: List[str] = field(default_factory=list)


@dataclass
class CounterfactualExplanation:
    """Counterfactual explanation - what if scenario."""
    original_score: int
    modified_score: int
    change_description: str  # e.g., "If URL was not obfuscated"
    impact: int  # Score difference


@dataclass
class AIExplanation:
    """Complete AI explanation for an analysis."""
    feature_importance: List[FeatureImportance] = field(default_factory=list)
    decision_tree: Optional[DecisionNode] = None
    confidence_interval: Optional[ConfidenceInterval] = None
    counterfactuals: List[CounterfactualExplanation] = field(default_factory=list)
    overall_confidence: float = 0.0
    reasoning_chain: List[str] = field(default_factory=list)


class ExplainabilityEngine:
    """Engine for generating AI explanations."""
    
    def __init__(self):
        self.feature_categories = {
            "url": ["url_obfuscated", "link_text_mismatch", "unknown_domain", "url_shortener", "suspicious_path"],
            "sender": ["sender_impersonation", "display_name_mismatch", "typosquat", "lookalike_domain"],
            "auth": ["spf_fail", "dkim_missing", "dmarc_fail", "no_authentication", "alignment_fail"],
            "content": ["credential_request", "urgency_language", "payment_request", "grammar_errors"],
            "html": ["hidden_text", "suspicious_script", "obfuscation", "tracking_pixel"],
            "behavioral": ["bec_pattern", "crypto_scam", "social_engineering", "template_match"],
            "attachment": ["executable_file", "double_extension", "macro_enabled"],
            "domain": ["newly_registered", "young_domain", "suspicious_tld"],
        }
    
    def explain_analysis(self, report: AnalysisReport) -> AIExplanation:
        """
        Generate comprehensive explanation for an analysis report.
        
        Args:
            report: AnalysisReport to explain
            
        Returns:
            AIExplanation with all explanation components
        """
        # Calculate feature importance
        feature_importance = self._calculate_feature_importance(report)
        
        # Build decision tree
        decision_tree = self._build_decision_tree(report, feature_importance)
        
        # Calculate confidence interval
        confidence_interval = self._calculate_confidence_interval(report, feature_importance)
        
        # Generate counterfactuals
        counterfactuals = self._generate_counterfactuals(report, feature_importance)
        
        # Build reasoning chain
        reasoning_chain = self._build_reasoning_chain(report, feature_importance)
        
        # Calculate overall confidence
        overall_confidence = self._calculate_overall_confidence(report, feature_importance)
        
        return AIExplanation(
            feature_importance=feature_importance,
            decision_tree=decision_tree,
            confidence_interval=confidence_interval,
            counterfactuals=counterfactuals,
            overall_confidence=overall_confidence,
            reasoning_chain=reasoning_chain,
        )
    
    def _calculate_feature_importance(self, report: AnalysisReport) -> List[FeatureImportance]:
        """Calculate importance scores for each feature."""
        importance_scores = []
        
        # Map indicators to features
        feature_contributions: Dict[str, Dict[str, Any]] = {}
        
        for indicator in report.indicators:
            # Determine category
            category = self._categorize_indicator(indicator)
            
            # Calculate contribution based on severity
            severity_scores = {"high": 15, "medium": 8, "low": 3, "info": 1}
            contribution = severity_scores.get(indicator.severity, 0)
            
            # Calculate importance (normalized)
            feature_id = indicator.id or indicator.title.lower().replace(" ", "_")
            
            if feature_id not in feature_contributions:
                feature_contributions[feature_id] = {
                    "name": indicator.title,
                    "category": category,
                    "total_contribution": 0,
                    "evidence": [],
                    "confidence": 0.8 if indicator.severity in ["high", "medium"] else 0.6,
                }
            
            feature_contributions[feature_id]["total_contribution"] += contribution
            feature_contributions[feature_id]["evidence"].extend(indicator.evidence[:3])
        
        # Add module-based contributions
        module_contributions = self._get_module_contributions(report)
        feature_contributions.update(module_contributions)
        
        # Calculate total contribution for normalization
        total_contribution = sum(f["total_contribution"] for f in feature_contributions.values())
        
        # Build feature importance list
        for feature_id, data in feature_contributions.items():
            if total_contribution > 0:
                importance_score = data["total_contribution"] / total_contribution
            else:
                importance_score = 0.0
            
            importance_scores.append(
                FeatureImportance(
                    feature_name=data["name"],
                    category=data["category"],
                    importance_score=importance_score,
                    contribution_to_score=data["total_contribution"],
                    evidence=data["evidence"],
                    confidence=data["confidence"],
                )
            )
        
        # Sort by importance
        importance_scores.sort(key=lambda x: x.importance_score, reverse=True)
        
        return importance_scores[:15]  # Top 15 features
    
    def _categorize_indicator(self, indicator: Indicator) -> str:
        """Categorize an indicator into a feature category."""
        indicator_id = (indicator.id or "").lower()
        indicator_title = indicator.title.lower()
        
        for category, keywords in self.feature_categories.items():
            for keyword in keywords:
                if keyword in indicator_id or keyword in indicator_title:
                    return category
        
        return "other"
    
    def _get_module_contributions(self, report: AnalysisReport) -> Dict[str, Dict[str, Any]]:
        """Get contributions from analysis modules."""
        contributions = {}
        
        # HTML Analysis
        html_analysis = getattr(report, 'html_analysis', None)
        if html_analysis and getattr(html_analysis, 'risk_score', 0) > 0:
            contributions["html_analysis"] = {
                "name": "HTML Structure Analysis",
                "category": "html",
                "total_contribution": getattr(html_analysis, 'risk_score', 0),
                "evidence": getattr(html_analysis, 'flags', [])[:3],
                "confidence": 0.85,
            }
        
        # Threat Intelligence
        threat_intel = getattr(report, 'threat_intel', None)
        if threat_intel:
            phishing = getattr(threat_intel, 'known_phishing_urls', 0)
            malware = getattr(threat_intel, 'known_malware_urls', 0)
            if phishing > 0 or malware > 0:
                contributions["threat_intelligence"] = {
                    "name": "Threat Intelligence Match",
                    "category": "url",
                    "total_contribution": (phishing + malware) * 20,  # High weight
                    "evidence": [f"{phishing} known phishing URLs", f"{malware} known malware URLs"],
                    "confidence": 0.95,  # Very high confidence
                }
        
        # Domain Age
        domain_age = getattr(report, 'domain_age', None)
        if domain_age and getattr(domain_age, 'is_newly_registered', False):
            contributions["domain_age"] = {
                "name": "Newly Registered Domain",
                "category": "domain",
                "total_contribution": 18,
                "evidence": [f"Domain registered {getattr(domain_age, 'age_days', 0)} days ago"],
                "confidence": 0.9,
            }
        
        # BEC Detection
        bec_analysis = getattr(report, 'bec_analysis', None)
        if bec_analysis and getattr(bec_analysis, 'is_bec_likely', False):
            contributions["bec_detection"] = {
                "name": "Business Email Compromise",
                "category": "behavioral",
                "total_contribution": 25,
                "evidence": [f"BEC type: {getattr(bec_analysis, 'bec_type', 'Unknown')}"],
                "confidence": getattr(bec_analysis, 'confidence_score', 75) / 100.0,
            }
        
        # Crypto Scam
        crypto_analysis = getattr(report, 'crypto_analysis', None)
        if crypto_analysis and getattr(crypto_analysis, 'is_crypto_scam_likely', False):
            contributions["crypto_scam"] = {
                "name": "Cryptocurrency Scam",
                "category": "behavioral",
                "total_contribution": 22,
                "evidence": [f"Scam type: {getattr(crypto_analysis, 'scam_type', 'Unknown')}"],
                "confidence": getattr(crypto_analysis, 'confidence_score', 70) / 100.0,
            }
        
        return contributions
    
    def _build_decision_tree(self, report: AnalysisReport, features: List[FeatureImportance]) -> Optional[DecisionNode]:
        """Build a decision tree showing how the score was calculated."""
        if not features:
            return None
        
        # Root node
        root = DecisionNode(
            condition="Email Analysis Started",
            outcome=f"Initial Score: 0",
            confidence=1.0,
        )
        
        # Build tree from top features
        current_score = 0
        for feature in features[:5]:  # Top 5 features
            current_score += feature.contribution_to_score
            node = DecisionNode(
                condition=f"{feature.feature_name} detected",
                outcome=f"+{feature.contribution_to_score} points (Total: {current_score})",
                confidence=feature.confidence,
            )
            root.children.append(node)
        
        # Final node
        final_node = DecisionNode(
            condition="Final Calculation",
            outcome=f"Final Score: {report.risk_score}/100",
            confidence=self._calculate_overall_confidence(report, features),
        )
        root.children.append(final_node)
        
        return root
    
    def _calculate_confidence_interval(self, report: AnalysisReport, features: List[FeatureImportance]) -> ConfidenceInterval:
        """Calculate confidence interval for the risk score."""
        if not features:
            return ConfidenceInterval(
                lower_bound=max(0, report.risk_score - 10),
                upper_bound=min(100, report.risk_score + 10),
                confidence_level=0.5,
                factors_affecting_confidence=["Limited data available"],
            )
        
        # Calculate average confidence
        avg_confidence = sum(f.confidence for f in features) / len(features) if features else 0.5
        
        # Calculate uncertainty based on confidence
        uncertainty = int((1 - avg_confidence) * 15)  # Max 15 points uncertainty
        
        # Factors affecting confidence
        factors = []
        if len(features) < 3:
            factors.append("Few indicators detected")
        if any(f.confidence < 0.7 for f in features):
            factors.append("Some indicators have low confidence")
        if report.risk_score < 20 or report.risk_score > 80:
            factors.append("Score at extreme range")
        
        return ConfidenceInterval(
            lower_bound=max(0, report.risk_score - uncertainty),
            upper_bound=min(100, report.risk_score + uncertainty),
            confidence_level=avg_confidence,
            factors_affecting_confidence=factors or ["High confidence indicators"],
        )
    
    def _generate_counterfactuals(self, report: AnalysisReport, features: List[FeatureImportance]) -> List[CounterfactualExplanation]:
        """Generate counterfactual explanations."""
        counterfactuals = []
        
        # Generate counterfactuals for top 3 features
        for feature in features[:3]:
            if feature.contribution_to_score > 0:
                new_score = max(0, report.risk_score - feature.contribution_to_score)
                counterfactuals.append(
                    CounterfactualExplanation(
                        original_score=report.risk_score,
                        modified_score=new_score,
                        change_description=f"If {feature.feature_name.lower()} was not present",
                        impact=-feature.contribution_to_score,
                    )
                )
        
        return counterfactuals
    
    def _build_reasoning_chain(self, report: AnalysisReport, features: List[FeatureImportance]) -> List[str]:
        """Build a human-readable reasoning chain."""
        chain = []
        
        chain.append(f"Analysis started with risk score of 0.")
        
        for i, feature in enumerate(features[:5], 1):
            chain.append(
                f"Step {i}: {feature.feature_name} was detected "
                f"(category: {feature.category}), adding {feature.contribution_to_score} points. "
                f"Confidence: {feature.confidence:.0%}."
            )
        
        chain.append(f"Final risk score: {report.risk_score}/100 ({report.risk_band} risk).")
        
        return chain
    
    def _calculate_overall_confidence(self, report: AnalysisReport, features: List[FeatureImportance]) -> float:
        """Calculate overall confidence in the analysis."""
        if not features:
            return 0.5
        
        # Weighted average of feature confidences
        total_weight = sum(f.importance_score for f in features)
        if total_weight > 0:
            weighted_confidence = sum(
                f.confidence * f.importance_score for f in features
            ) / total_weight
        else:
            weighted_confidence = 0.5
        
        # Adjust based on number of indicators
        indicator_bonus = min(0.1, len(report.indicators) * 0.01)
        
        return min(1.0, weighted_confidence + indicator_bonus)


def explain_report(report: AnalysisReport) -> AIExplanation:
    """
    Generate AI explanation for an analysis report.
    
    Args:
        report: AnalysisReport to explain
        
    Returns:
        AIExplanation with comprehensive explanation
    """
    engine = ExplainabilityEngine()
    return engine.explain_analysis(report)
