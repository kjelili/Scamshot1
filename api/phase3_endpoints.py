# === Phase 3: Threat Attribution & APT Tracking ===
# This file contains Phase 3 endpoint definitions
# Imported and registered in api/app.py

from typing import List, Optional
from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from scamshot.core.threat_attribution import get_attribution_engine, attribute_threat, APTGroup
from scamshot.core.threat_hunting import get_hunting_engine
from scamshot.core.compliance import get_compliance_engine, ComplianceFramework
from scamshot.core.config import get_settings

settings = get_settings()


class AttributionRequest(BaseModel):
    indicators: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    content_flags: List[str] = Field(default_factory=list)
    campaign_fingerprint: Optional[str] = None


def register_phase3_endpoints(app):
    """Register Phase 3 endpoints with the FastAPI app."""
    
    @app.post("/attribution/analyze")
    async def analyze_attribution(req: AttributionRequest, request: Request = None):
        """Analyze threat attribution to APT groups."""
        if settings.api_key_required and request:
            api_key = request.headers.get("X-API-Key")
            from scamshot.core.security import validate_api_key
            validate_api_key(api_key)
        
        attribution = attribute_threat(
            req.indicators,
            req.urls,
            req.content_flags,
            req.campaign_fingerprint,
        )
        
        return {
            "apt_group": attribution.apt_group.value,
            "confidence": round(attribution.confidence, 2),
            "indicators": attribution.indicators,
            "ttps": [
                {
                    "technique_id": t.technique_id,
                    "technique_name": t.technique_name,
                    "category": t.category.value,
                }
                for t in attribution.ttps
            ],
        }
    
    @app.get("/attribution/campaigns")
    async def list_campaigns(apt_group: Optional[str] = None, request: Request = None):
        """List tracked campaigns."""
        if settings.api_key_required and request:
            api_key = request.headers.get("X-API-Key")
            from scamshot.core.security import validate_api_key
            validate_api_key(api_key)
        
        campaigns = get_attribution_engine().list_campaigns(
            APTGroup(apt_group.lower()) if apt_group else None
        )
        
        return {
            "campaigns": [
                {
                    "campaign_id": c.campaign_id,
                    "campaign_name": c.campaign_name,
                    "apt_group": c.apt_group.value if c.apt_group else None,
                    "email_count": c.email_count,
                }
                for c in campaigns
            ],
        }
    
    # === Phase 3: Threat Hunting ===
    
    @app.get("/hunting/templates")
    async def get_hunting_templates():
        """Get threat hunting query templates."""
        return {"templates": get_hunting_engine().get_query_templates()}
    
    class IOCSearchRequest(BaseModel):
        iocs: List[str] = Field(..., description="List of IOCs")
        time_range_days: int = Field(default=30, ge=1, le=365)
    
    @app.post("/hunting/search-iocs")
    async def search_iocs(req: IOCSearchRequest, request: Request = None):
        """Search for IOCs."""
        if settings.api_key_required and request:
            api_key = request.headers.get("X-API-Key")
            from scamshot.core.security import validate_api_key
            validate_api_key(api_key)
        
        matches = get_hunting_engine().search_iocs(req.iocs, req.time_range_days)
        return {
            "iocs_searched": req.iocs,
            "matches_found": len(matches),
            "matches": matches[:100],
        }
    
    # === Phase 3: Compliance ===
    
    @app.get("/compliance/report")
    async def get_compliance_report(
        framework: str = Query(...),
        request: Request = None,
    ):
        """Generate compliance report."""
        if settings.api_key_required and request:
            api_key = request.headers.get("X-API-Key")
            from scamshot.core.security import validate_api_key
            validate_api_key(api_key)
        
        try:
            comp_framework = ComplianceFramework(framework.lower())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid framework")
        
        report = get_compliance_engine().generate_report(comp_framework)
        return {
            "framework": report.framework.value,
            "overall_status": report.overall_status.value,
            "coverage_percentage": round(report.coverage_percentage, 2),
            "requirements": [
                {
                    "requirement_id": r.requirement_id,
                    "title": r.title,
                    "status": r.status.value,
                    "evidence": r.evidence,
                }
                for r in report.requirements
            ],
        }
    
    @app.get("/compliance/frameworks")
    async def list_compliance_frameworks():
        """List supported frameworks."""
        return {
            "frameworks": [f.value for f in get_compliance_engine().get_supported_frameworks()],
        }
