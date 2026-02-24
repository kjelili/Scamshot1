from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import List, Optional

from scamshot.core.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class AIAnalysisResult:
    """Result from AI-powered analysis."""
    enhanced_risk_score: Optional[int] = None
    ai_explanation: Optional[str] = None
    ai_flags: List[str] = None
    confidence: float = 0.0
    model_used: Optional[str] = None


class AIAnalyzer:
    """AI-powered email analysis using various providers."""
    
    def __init__(self):
        self.settings = get_settings()
        self._openai_client = None
        self._anthropic_client = None
    
    def _get_openai_client(self):
        """Lazy load OpenAI client."""
        if self._openai_client is None and self.settings.openai_api_key:
            try:
                import openai
                self._openai_client = openai.OpenAI(api_key=self.settings.openai_api_key)
            except ImportError:
                logger.warning("OpenAI package not installed")
        return self._openai_client
    
    def _get_anthropic_client(self):
        """Lazy load Anthropic client."""
        if self._anthropic_client is None and self.settings.anthropic_api_key:
            try:
                import anthropic
                self._anthropic_client = anthropic.Anthropic(api_key=self.settings.anthropic_api_key)
            except ImportError:
                logger.warning("Anthropic package not installed")
        return self._anthropic_client
    
    async def analyze_content(
        self,
        email_subject: str,
        email_body: str,
        from_domain: Optional[str],
        urls: List[str],
        existing_flags: List[str],
    ) -> AIAnalysisResult:
        """Use AI to analyze email content for phishing/scam indicators."""
        if not self.settings.ai_enabled or not self.settings.ai_enhanced_analysis:
            return AIAnalysisResult()
        
        provider = self.settings.ai_provider or "openai"
        
        if provider == "openai":
            return await self._analyze_with_openai(email_subject, email_body, from_domain, urls, existing_flags)
        elif provider == "anthropic":
            return await self._analyze_with_anthropic(email_subject, email_body, from_domain, urls, existing_flags)
        else:
            logger.warning(f"Unknown AI provider: {provider}")
            return AIAnalysisResult()
    
    async def _analyze_with_openai(
        self,
        email_subject: str,
        email_body: str,
        from_domain: Optional[str],
        urls: List[str],
        existing_flags: List[str],
    ) -> AIAnalysisResult:
        """Analyze using OpenAI."""
        client = self._get_openai_client()
        if not client:
            return AIAnalysisResult()
        
        try:
            prompt = self._build_analysis_prompt(email_subject, email_body, from_domain, urls, existing_flags)
            
            response = client.chat.completions.create(
                model=self.settings.openai_model,
                messages=[
                    {
                        "role": "system",
                        "content": "You are an expert email security analyst. Analyze emails for phishing and scam indicators. Provide concise, actionable insights.",
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.3,
                max_tokens=500,
            )
            
            explanation = response.choices[0].message.content
            
            # Extract risk score from explanation (AI provides 0-100)
            risk_score = self._extract_risk_score(explanation)
            
            return AIAnalysisResult(
                enhanced_risk_score=risk_score,
                ai_explanation=explanation,
                ai_flags=self._extract_flags(explanation),
                confidence=0.8,
                model_used=self.settings.openai_model,
            )
        except Exception as e:
            logger.error(f"OpenAI analysis error: {e}")
            return AIAnalysisResult()
    
    async def _analyze_with_anthropic(
        self,
        email_subject: str,
        email_body: str,
        from_domain: Optional[str],
        urls: List[str],
        existing_flags: List[str],
    ) -> AIAnalysisResult:
        """Analyze using Anthropic Claude."""
        client = self._get_anthropic_client()
        if not client:
            return AIAnalysisResult()
        
        try:
            prompt = self._build_analysis_prompt(email_subject, email_body, from_domain, urls, existing_flags)
            
            message = client.messages.create(
                model=self.settings.anthropic_model,
                max_tokens=500,
                temperature=0.3,
                messages=[
                    {
                        "role": "user",
                        "content": f"You are an expert email security analyst. Analyze this email for phishing and scam indicators.\n\n{prompt}",
                    }
                ],
            )
            
            explanation = message.content[0].text
            
            risk_score = self._extract_risk_score(explanation)
            
            return AIAnalysisResult(
                enhanced_risk_score=risk_score,
                ai_explanation=explanation,
                ai_flags=self._extract_flags(explanation),
                confidence=0.8,
                model_used=self.settings.anthropic_model,
            )
        except Exception as e:
            logger.error(f"Anthropic analysis error: {e}")
            return AIAnalysisResult()
    
    def _build_analysis_prompt(
        self,
        email_subject: str,
        email_body: str,
        from_domain: Optional[str],
        urls: List[str],
        existing_flags: List[str],
    ) -> str:
        """Build prompt for AI analysis."""
        prompt = f"""Analyze this email for phishing/scam indicators:

Subject: {email_subject[:200]}
From Domain: {from_domain or "Unknown"}
URLs Found: {', '.join(urls[:5]) if urls else "None"}
Existing Flags: {', '.join(existing_flags[:10]) if existing_flags else "None"}

Email Body (first 2000 chars):
{email_body[:2000]}

Provide:
1. A risk score (0-100) where 0=safe, 100=definitely phishing
2. Key indicators you found
3. A brief explanation of your assessment

Format: RISK_SCORE: [number], INDICATORS: [list], EXPLANATION: [text]"""
        return prompt
    
    def _extract_risk_score(self, text: str) -> Optional[int]:
        """Extract risk score from AI response."""
        import re
        match = re.search(r"RISK_SCORE:\s*(\d+)", text, re.IGNORECASE)
        if match:
            return min(100, max(0, int(match.group(1))))
        return None
    
    def _extract_flags(self, text: str) -> List[str]:
        """Extract flags from AI response."""
        import re
        match = re.search(r"INDICATORS:\s*(.+)", text, re.IGNORECASE | re.DOTALL)
        if match:
            indicators = match.group(1).strip()
            # Split by comma or newline
            flags = [f.strip() for f in re.split(r"[,;\n]", indicators) if f.strip()]
            return flags[:10]  # Limit to 10 flags
        return []
    
    async def generate_explanation(
        self,
        risk_score: int,
        indicators: List[str],
        verdict: str,
    ) -> Optional[str]:
        """Generate AI-powered explanation of the analysis."""
        if not self.settings.ai_enabled or not self.settings.ai_explanations:
            return None
        
        provider = self.settings.ai_provider or "openai"
        
        try:
            prompt = f"""Explain this email security analysis in simple, user-friendly terms:

Risk Score: {risk_score}/100
Verdict: {verdict}
Key Indicators: {', '.join(indicators[:5])}

Provide a 2-3 sentence explanation that helps a non-technical user understand why this email was flagged (or not flagged) and what they should do."""
            
            if provider == "openai":
                client = self._get_openai_client()
                if client:
                    response = client.chat.completions.create(
                        model=self.settings.openai_model,
                        messages=[
                            {"role": "system", "content": "You are a helpful security advisor explaining email threats in simple terms."},
                            {"role": "user", "content": prompt},
                        ],
                        temperature=0.5,
                        max_tokens=200,
                    )
                    return response.choices[0].message.content
            
            elif provider == "anthropic":
                client = self._get_anthropic_client()
                if client:
                    message = client.messages.create(
                        model=self.settings.anthropic_model,
                        max_tokens=200,
                        temperature=0.5,
                        messages=[{"role": "user", "content": prompt}],
                    )
                    return message.content[0].text
        except Exception as e:
            logger.error(f"AI explanation error: {e}")
        
        return None


# Global AI analyzer instance
_ai_analyzer: Optional[AIAnalyzer] = None


def get_ai_analyzer() -> AIAnalyzer:
    """Get or create AI analyzer instance."""
    global _ai_analyzer
    if _ai_analyzer is None:
        _ai_analyzer = AIAnalyzer()
    return _ai_analyzer

