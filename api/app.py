from __future__ import annotations

from typing import Any, Dict, List, Optional
import json
import logging
from datetime import datetime, timezone

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from starlette.requests import Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, FileResponse, JSONResponse, RedirectResponse
from fastapi.openapi.docs import get_swagger_ui_html, get_redoc_html
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator
import os

logger = logging.getLogger(__name__)

from scamshot.core.config import get_settings
from scamshot.core.pipeline import analyze_email
from scamshot.core.security import (
    require_api_key,
    sanitize_input,
    validate_email_content,
    validate_email_size,
)
from scamshot.core.analytics import get_analytics_collector
from scamshot.core.analysis_history import get_analysis_history
from scamshot.core.email_convert import convert_to_eml, is_msg_supported
from scamshot.core.integrations import (
    generate_pdf_report,
    REPORTLAB_AVAILABLE,
    WebhookClient,
    WebhookConfig,
    WebhookFormat,
    create_alert_from_report,
)
from scamshot.core.training_mode import (
    get_training_challenge,
    evaluate_challenge,
    get_learning_tip,
    get_available_categories,
    DifficultyLevel,
    ChallengeType,
)
from scamshot.core.feedback_system import (
    create_feedback,
    get_feedback_stats,
    get_indicator_accuracy,
    get_suggested_weights,
    FeedbackType,
)
from scamshot.core.explainability import explain_report
from scamshot.core.visualization import visualize_report
from scamshot.core.remediation import generate_remediation_plan
from scamshot.core.community_intel import get_community_intel, ThreatPatternType
from scamshot.core.rule_builder import get_rule_engine
from scamshot.core.forensics import analyze_email_forensics
from scamshot.core.integrations.marketplace import get_integration_marketplace
from scamshot.core.threat_attribution import get_attribution_engine, attribute_threat, APTGroup
from scamshot.core.threat_hunting import get_hunting_engine, QueryField, QueryOperator, QueryCondition
from scamshot.core.compliance import get_compliance_engine, ComplianceFramework

# Register Phase 3 endpoints
try:
    from api.phase3_endpoints import register_phase3_endpoints
    # Will be called after app is created
except ImportError:
    def register_phase3_endpoints(app):
        pass  # Fallback if import fails

settings = get_settings()

# Setup structured logging
try:
    from scamshot.core.logging_config import setup_logging
    import os
    log_level = os.getenv("SCAMSHOT_LOG_LEVEL", "INFO")
    log_json = os.getenv("SCAMSHOT_LOG_JSON", "false").lower() == "true"
    log_dir = os.getenv("SCAMSHOT_LOG_DIR", None)
    if log_dir:
        from pathlib import Path
        log_dir = Path(log_dir)
    setup_logging(level=log_level, json_format=log_json, log_dir=log_dir)
except Exception as e:
    # Fallback to basic logging if setup fails
    logging.basicConfig(level=logging.INFO)
    logger.warning(f"Failed to setup structured logging: {e}")

# Setup static files and templates (after app creation)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.join(BASE_DIR, "web")
STATIC_DIR = os.path.join(WEB_DIR, "static")
TEMPLATES_DIR = os.path.join(WEB_DIR, "templates")

# Setup templates
templates = None
if os.path.exists(TEMPLATES_DIR):
    try:
        templates = Jinja2Templates(directory=TEMPLATES_DIR)
    except:
        pass

app = FastAPI(
    title="ScamShot",
    version="1.0.0",
    description="Enterprise Email Security & Phishing Detection API with BEC, Crypto Scam, Campaign Detection, Multi-Language Support, AI capabilities, SMTP Proxy, and Office Add-ins",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# CORS middleware
if settings.enable_cors:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list if "*" not in settings.allowed_origins_list else ["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Security headers middleware
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Add security headers to all responses."""
    response = await call_next(request)
    
    # Disable caching for static files in development
    if request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

# Rate limiting middleware
from scamshot.api.middleware import rate_limit_middleware
app.middleware("http")(rate_limit_middleware)

# Mount static files (after app is created)
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Register Phase 3 endpoints (after app is created)
try:
    from api.phase3_endpoints import register_phase3_endpoints
    register_phase3_endpoints(app)
except ImportError as e:
    logger.warning(f"Could not load Phase 3 endpoints: {e}")


class AnalyzeRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=10_000_000)  # Max 10MB
    
    @field_validator("raw_email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        """Validate and sanitize email input."""
        if not v or not v.strip():
            raise ValueError("Email content cannot be empty")
        return sanitize_input(v, max_length=10_000_000)


# === Simple Session Manager (No Database) ===
import secrets
import time
from typing import Dict, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta

@dataclass
class Session:
    """User session data."""
    session_id: str
    username: str
    is_admin: bool
    created_at: datetime
    expires_at: datetime
    
    def is_expired(self) -> bool:
        """Check if session has expired."""
        return datetime.now() > self.expires_at

class SessionManager:
    """Simple in-memory session manager."""
    
    def __init__(self, session_timeout_hours: int = 24):
        self.sessions: Dict[str, Session] = {}
        self.session_timeout = timedelta(hours=session_timeout_hours)
        self._cleanup_interval = 3600
        self._last_cleanup = time.time()
    
    def _cleanup_expired(self):
        """Remove expired sessions."""
        current_time = time.time()
        if current_time - self._last_cleanup < self._cleanup_interval:
            return
        
        expired_sessions = [
            sid for sid, session in self.sessions.items()
            if session.is_expired()
        ]
        
        for sid in expired_sessions:
            del self.sessions[sid]
        
        self._last_cleanup = current_time
        
        if expired_sessions:
            logger.debug(f"Cleaned up {len(expired_sessions)} expired sessions")
    
    def create_session(self, username: str, is_admin: bool = False) -> str:
        """Create a new session for a user."""
        self._cleanup_expired()
        session_id = secrets.token_urlsafe(32)
        now = datetime.now()
        session = Session(
            session_id=session_id,
            username=username,
            is_admin=is_admin,
            created_at=now,
            expires_at=now + self.session_timeout
        )
        self.sessions[session_id] = session
        logger.info(f"Created session for user: {username} (admin: {is_admin})")
        return session_id
    
    def get_session(self, session_id: str) -> Optional[Session]:
        """Get session by ID."""
        self._cleanup_expired()
        session = self.sessions.get(session_id)
        if not session:
            return None
        if session.is_expired():
            del self.sessions[session_id]
            return None
        return session
    
    def delete_session(self, session_id: str) -> bool:
        """Delete a session."""
        if session_id in self.sessions:
            username = self.sessions[session_id].username
            del self.sessions[session_id]
            logger.info(f"Deleted session for user: {username}")
            return True
        return False
    
    def get_username(self, session_id: str) -> Optional[str]:
        """Get username from session ID."""
        session = self.get_session(session_id)
        return session.username if session else None
    
    def is_admin(self, session_id: str) -> bool:
        """Check if session belongs to admin user."""
        session = self.get_session(session_id)
        return session.is_admin if session else False
    
    def get_user_info(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get full user info from session ID."""
        session = self.get_session(session_id)
        if session:
            return {
                "username": session.username,
                "is_admin": session.is_admin
            }
        return None

# Global session manager instance
_session_manager = None

def get_session_manager() -> SessionManager:
    """Get global session manager instance."""
    global _session_manager
    if _session_manager is None:
        _session_manager = SessionManager()
    return _session_manager

def get_current_user(request: Request) -> Optional[Dict[str, Any]]:
    """Get current user info from request session."""
    session_id = request.cookies.get("session_id")
    if not session_id:
        return None
    session_manager = get_session_manager()
    return session_manager.get_user_info(session_id)

# === Authentication Endpoints ===

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100, description="Username to sign in")

class UserInfo(BaseModel):
    username: Optional[str] = None
    is_logged_in: bool = False
    is_admin: bool = False

@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request):
    """Simple login - just stores username in session."""
    username = req.username.strip()
    if not username:
        raise HTTPException(status_code=400, detail="Username cannot be empty")
    
    # Check if user is admin (from environment variable)
    admin_users_str = os.getenv("SCAMSHOT_ADMIN_USERS", "")
    admin_users = [u.strip().lower() for u in admin_users_str.split(",") if u.strip()] if admin_users_str else []
    is_admin = username.lower() in admin_users
    
    session_manager = get_session_manager()
    session_id = session_manager.create_session(username, is_admin=is_admin)
    
    response = JSONResponse({"success": True, "username": username, "is_admin": is_admin})
    response.set_cookie(
        key="session_id",
        value=session_id,
        max_age=86400,  # 24 hours
        httponly=True,
        samesite="lax",
        secure=False  # Set to True in production with HTTPS
    )
    
    return response

@app.post("/api/auth/logout")
async def logout(request: Request):
    """Logout - clears session."""
    session_id = request.cookies.get("session_id")
    if session_id:
        session_manager = get_session_manager()
        session_manager.delete_session(session_id)
    
    response = JSONResponse({"success": True})
    response.delete_cookie("session_id")
    return response

@app.get("/api/auth/user", response_model=UserInfo)
async def get_user(request: Request):
    """Get current user info from session."""
    session_id = request.cookies.get("session_id")
    if not session_id:
        return UserInfo(is_logged_in=False, is_admin=False)
    
    session_manager = get_session_manager()
    user_info = session_manager.get_user_info(session_id)
    
    if user_info:
        return UserInfo(
            username=user_info["username"],
            is_logged_in=True,
            is_admin=user_info["is_admin"]
        )
    else:
        return UserInfo(is_logged_in=False, is_admin=False)


# Serve main web interface
@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    """Serve the main web interface."""
    if templates:
        return templates.TemplateResponse("index.html", {"request": request})
    else:
        # Fallback: return simple HTML
        html_path = os.path.join(TEMPLATES_DIR, "index.html")
        if os.path.exists(html_path):
            with open(html_path, "r", encoding="utf-8") as f:
                return HTMLResponse(content=f.read())
        return HTMLResponse(content="<h1>ScamShot API</h1><p>Web interface not found. Use API endpoints.</p>")

@app.get("/health")
def health():
    """Enhanced health check endpoint with system status."""
    try:
        from scamshot.core.health import get_system_health
        return get_system_health()
    except Exception as e:
        logger.error(f"Health check failed: {e}", exc_info=True)
        return {
            "status": "error",
            "error": "Health check failed",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


@app.get("/readiness")
def readiness():
    """Kubernetes readiness probe."""
    try:
        from scamshot.core.health import get_readiness
        return get_readiness()
    except Exception as e:
        logger.error(f"Readiness check failed: {e}", exc_info=True)
        return {
            "ready": False,
            "status": "error",
            "error": str(e),
        }


@app.get("/liveness")
def liveness():
    """Kubernetes liveness probe."""
    try:
        from scamshot.core.health import get_liveness
        return get_liveness()
    except Exception as e:
        logger.error(f"Liveness check failed: {e}", exc_info=True)
        return {
            "alive": False,
            "status": "error",
            "error": str(e),
        }

@app.get("/api/status")
def api_status():
    """API status endpoint showing configuration and API key status."""
    from scamshot.core.config import get_settings
    settings = get_settings()
    
    # Check API key presence (without revealing actual keys)
    def mask_key(key: Optional[str]) -> str:
        if not key:
            return "Not configured"
        if len(key) <= 8:
            return "Configured (invalid length)"
        return f"Configured ({key[:4]}...{key[-4:]})"
    
    status = {
        "status": "ok",
        "api_keys": {
            "openai": {
                "configured": bool(settings.openai_api_key),
                "masked": mask_key(settings.openai_api_key),
                "enabled": settings.ai_enabled and settings.ai_enhanced_analysis,
                "provider": settings.ai_provider or "none",
            },
            "virustotal": {
                "configured": bool(settings.virustotal_api_key),
                "masked": mask_key(settings.virustotal_api_key),
            },
            "abuseipdb": {
                "configured": bool(settings.abuseipdb_api_key),
                "masked": mask_key(settings.abuseipdb_api_key),
            },
            "safe_browsing": {
                "configured": bool(settings.safe_browsing_api_key),
                "masked": mask_key(settings.safe_browsing_api_key),
            },
        },
        "ai_config": {
            "enabled": settings.ai_enabled,
            "provider": settings.ai_provider or "none",
            "enhanced_analysis": settings.ai_enhanced_analysis,
            "explanations": settings.ai_explanations,
        },
        "security": {
            "api_key_required": settings.api_key_required,
            "rate_limit": settings.rate_limit_per_minute,
            "cors_enabled": settings.enable_cors,
        },
    }
    
    return status

@app.get("/metrics")
def metrics():
    """Prometheus-compatible metrics endpoint."""
    try:
        from scamshot.core.cache import get_cache
        from scamshot.core.health import get_system_health
        
        cache = get_cache()
        cache_stats = cache.get_stats()
        health = get_system_health()
        
        # Simple metrics format (can be enhanced with prometheus_client later)
        metrics_data = {
            "cache": cache_stats,
            "health": {
                "status": health.get("status"),
                "disk": health.get("checks", {}).get("disk", {}).get("status"),
                "memory": health.get("checks", {}).get("memory", {}).get("status"),
            },
        }
        
        return metrics_data
    except Exception as e:
        logger.error(f"Metrics collection failed: {e}", exc_info=True)
        return {"error": "Metrics collection failed"}


@app.get("/api/info")
def api_info():
    """API information endpoint."""
    try:
        from scamshot.core.features import get_feature_flags
        feature_flags = get_feature_flags().to_dict()
    except:
        feature_flags = {}
    
    return {
        "name": "ScamShot",
        "version": "1.0.0",
        "status": "ok",
        "supported_formats": {
            ".eml": "RFC822/MIME standard (native)",
            ".txt": "Raw email text (native)",
            ".msg": "Microsoft Outlook (requires extract-msg package)",
            ".mbox": "Unix mailbox format (extracts first email)",
            ".mboxrd": "Unix mailbox format with Return Delimiters",
            ".mboxcl": "Unix mailbox format with Content-Length",
            ".emlx": "Apple Mail format (macOS)",
            "eml": True,
            "txt": True,
            "msg": is_msg_supported(),
        },
        "features": [
            "BEC Detection",
            "Crypto Scam Detection", 
            "Campaign Fingerprinting",
            "Multi-Language Phishing",
            "Context Classification",
            "Confidence Scoring",
            "Template Matching",
            "AI Analysis",
            "PDF Reports",
            "Webhook Integration",
            "Analytics Dashboard",
            "Training Mode",
            "Batch Analysis",
            "Safe Link Preview",
            "Feedback System",
            "AI Explainability",
            "Threat Visualization",
            "Automated Remediation",
            "Community Threat Intel",
            "Threat Attribution",
            "Threat Hunting",
            "Compliance Automation",
        ],
        "endpoints": {
            "health": "/health",
            "status": "/api/status",
            "openapi": "/openapi.json",
            "docs": "/docs",
            "analyze": "/analyze",
            "analyze_file": "/analyze_file",
            "analyze_batch": "/analyze/batch",
            "analyze_eml": "/analyze_eml (legacy)",
            "analyze_pdf": "/analyze/pdf",
            "preview_link": "/preview/link",
            "training_challenge": "/training/challenge",
            "training_submit": "/training/submit",
            "feedback": "/feedback",
            "feedback_stats": "/feedback/stats",
            "analytics_summary": "/analytics/summary",
            "analytics_recent": "/analytics/recent-threats",
            "analytics_export": "/analytics/export",
            "webhook_test": "/webhook/test",
        },
    }


def _calculate_confidence(report: Any) -> int:
    """
    Calculate confidence score (0-100) based on indicators, risk score, and domain trust.
    
    Confidence is based on:
    - Risk score alignment (low risk + trusted domain = high confidence in safety)
    - Number and severity of indicators (more high-severity = higher confidence in threat)
    - Domain trust level (trusted domains with low risk = high confidence)
    - Coherence (if indicators point to same verdict)
    """
    try:
        indicators = getattr(report, 'indicators', []) or []
        risk_score = getattr(report, 'risk_score', 0) or 0
        verdict = getattr(report, 'verdict', '').lower() or 'unknown'
        risk_band = getattr(report, 'risk_band', '').lower() or 'unknown'
        
        # Get sender domain to check trust level
        sender_domain = getattr(report, 'sender_domain', None)
        from_domain = getattr(sender_domain, 'from_domain', '') if sender_domain else ''
        from_domain_lower = from_domain.lower()
        
        # Check if domain is highly trusted (educational, government)
        highly_trusted_patterns = [
            ".ac.uk", ".edu", ".edu.au", ".edu.cn", ".ac.jp", ".ac.nz", ".edu.sg", ".edu.in",
            ".gov", ".gov.uk", ".gov.au", ".mil", ".police.uk"
        ]
        is_highly_trusted = any(from_domain_lower.endswith(pattern) for pattern in highly_trusted_patterns)
        
        # Check authentication quality
        header_auth = getattr(report, 'header_auth', None)
        auth_is_good = False
        if header_auth:
            spf_ok = getattr(header_auth, 'spf_observed', '').lower() == 'pass'
            dkim_ok = getattr(header_auth, 'dkim_present', False)
            auth_is_good = spf_ok or dkim_ok
        
        if not indicators:
            # No indicators = base confidence depends on risk and trust
            if is_highly_trusted and auth_is_good and risk_score < 30:
                return 85  # High confidence in safety for trusted domains
            elif risk_score < 20:
                return 70  # Medium-high confidence for very low risk
            else:
                return 50  # Medium confidence
        
        # Count indicators by severity
        severity_weights = {
            "critical": 4.0,
            "high": 3.0,
            "medium": 2.0,
            "low": 1.0,
            "info": 0.5,
        }
        
        # Calculate weighted indicator count
        total_weight = sum(
            severity_weights.get(getattr(ind, 'severity', 'low'), 1.0)
            for ind in indicators
        )
        
        # Count high-severity indicators
        high_severity_count = sum(
            1 for ind in indicators
            if getattr(ind, 'severity', '').lower() in ['critical', 'high']
        )
        
        # Count info-level indicators (often false positives)
        info_count = sum(
            1 for ind in indicators
            if getattr(ind, 'severity', '').lower() == 'info'
        )
        
        # Base confidence from indicators
        indicator_confidence = min(90, 30 + (total_weight * 2))
        
        # Adjust based on risk score alignment
        # If risk is LOW but we have many indicators, might be false positives
        if risk_score < 40:
            # Low risk score - check if confidence should be adjusted
            if is_highly_trusted and auth_is_good:
                # Trusted domain with good auth and low risk = HIGH confidence in safety
                # Reduce confidence in threat detection (we're confident it's safe)
                indicator_confidence = max(60, indicator_confidence - 20)
                # Boost overall confidence (we're confident in our assessment)
                base_confidence = 80
            elif high_severity_count == 0 and info_count > 3:
                # Many info-level indicators with low risk = likely false positives
                # Lower confidence in threat assessment
                indicator_confidence = max(50, indicator_confidence - 15)
                base_confidence = 65
            else:
                # Low risk with some indicators - moderate confidence
                base_confidence = 70
        elif risk_score >= 70:
            # High risk - boost confidence if we have strong indicators
            if high_severity_count >= 2:
                indicator_confidence = min(95, indicator_confidence + 10)
            base_confidence = indicator_confidence
        else:
            # Medium risk
            base_confidence = indicator_confidence
        
        # Boost confidence if we have multiple high/critical indicators (for high-risk emails)
        if risk_score >= 50 and high_severity_count >= 3:
            base_confidence = min(95, base_confidence + 10)
        elif risk_score >= 50 and high_severity_count >= 2:
            base_confidence = min(90, base_confidence + 5)
        
        # For trusted domains with low risk, confidence should reflect trust in safety
        if is_highly_trusted and auth_is_good and risk_score < 40:
            # We're confident this is safe (high confidence in safety assessment)
            base_confidence = max(75, base_confidence)
        
        # Check if confidence_scoring exists and use it if available
        confidence_scoring = getattr(report, 'confidence_scoring', None)
        if confidence_scoring:
            overall_confidence = getattr(confidence_scoring, 'overall_confidence', None)
            if overall_confidence is not None:
                # Convert 0-1 to 0-100
                scoring_confidence = int(overall_confidence * 100)
                # Weighted average: 60% base_confidence, 40% scoring_confidence
                return int((base_confidence * 0.6) + (scoring_confidence * 0.4))
        
        return int(base_confidence)
    except Exception as e:
        logger.debug(f"Error calculating confidence: {e}")
        # Default based on risk score
        risk_score = getattr(report, 'risk_score', 0) or 0
        if risk_score < 30:
            return 70  # Medium-high confidence for low risk
        return 65  # Medium confidence


@app.post("/analyze")
async def analyze(req: AnalyzeRequest, request: Request):
    """Analyze raw email content. Requires API key if SCAMSHOT_API_KEY_REQUIRED=true."""
    # Check API key if required
    if settings.api_key_required:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        # Enhanced security validation
        try:
            from scamshot.core.security_enhanced import validate_email_content as validate_email_enhanced
            is_valid, error_msg = validate_email_enhanced(req.raw_email)
            if not is_valid:
                raise ValueError(f"Email validation failed: {error_msg}")
        except ImportError:
            # Fallback to basic validation
            validate_email_content(req.raw_email)
        
        # Check cache first (simple in-memory cache)
        try:
            from scamshot.core.cache import get_cache
            import hashlib
            cache = get_cache()
            email_hash = hashlib.sha256(req.raw_email.encode()).hexdigest()
            cache_key = f"analysis:{email_hash}"
            
            cached_result = cache.get(cache_key)
            if cached_result:
                logger.debug("Cache hit for email analysis")
                return cached_result
        except Exception as cache_error:
            logger.debug(f"Cache check failed: {cache_error}")
        
        # Get user preference for auto-sharing (from request or default to False)
        auto_share = False
        if request:
            # Check if user has auto-share enabled (could be from session or request header)
            # For now, default to False - user must explicitly enable
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        # Analyze email
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Get current user for history tracking
        current_user = get_current_user(request)
        username = current_user["username"] if current_user else None
        
        # Record for analytics
        try:
            analytics = get_analytics_collector()
            analytics.record_analysis(report)
        except Exception as e:
            logger.warning(f"Failed to record analytics: {e}")
        
        # Save to history with username
        try:
            history = get_analysis_history()
            sender_domain = getattr(report, 'sender_domain', None)
            email_from = getattr(sender_domain, 'from_domain', 'Unknown') if sender_domain else 'Unknown'
            email_to = getattr(sender_domain, 'to_domain', 'Unknown') if sender_domain else 'Unknown'
            email_subject = getattr(report, 'subject', 'Unknown') or 'Unknown'
            
            history.add_entry(
                email_content=req.raw_email,
                email_subject=email_subject[:100],
                email_from=email_from[:100],
                email_to=email_to[:100],
                risk_score=report.risk_score,
                risk_band=str(report.risk_band),
                verdict=str(report.verdict),
                indicator_count=len(report.indicators),
                url_count=len(report.url_findings) if hasattr(report, 'url_findings') else 0,
                has_attachments=bool(getattr(report, 'attachments', None)),
                auth_status="pass" if (getattr(report, 'header_auth', None) and 
                                      getattr(report.header_auth, 'composite_risk', '') == 'low') else "fail",
                key_indicators=[ind.title[:50] for ind in report.indicators[:5]],
                username=username,
            )
        except Exception as e:
            logger.warning(f"Failed to save to history: {e}")
        
        # Calculate confidence score
        confidence_score = _calculate_confidence(report)
        
        # Convert to dict and add confidence
        report_dict = report.model_dump()
        report_dict['confidence'] = confidence_score
        
        # Cache result (1 hour TTL)
        try:
            from scamshot.core.cache import get_cache
            import hashlib
            cache = get_cache()
            email_hash = hashlib.sha256(req.raw_email.encode()).hexdigest()
            cache_key = f"analysis:{email_hash}"
            cache.set(cache_key, report_dict, ttl=3600)
        except Exception as cache_error:
            logger.debug(f"Cache set failed: {cache_error}")
        
        return report_dict
    except HTTPException:
        # Re-raise HTTP exceptions as-is
        raise
    except ValueError as e:
        logger.error(f"Validation error: {e}", exc_info=True)
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        # Log the actual error for debugging
        logger.error(f"Analysis error: {type(e).__name__}: {e}", exc_info=True)
        
        # Capture in error tracking if enabled
        try:
            from scamshot.core.error_tracking import capture_exception
            capture_exception(e, context={"endpoint": "/analyze", "request_id": getattr(request.state, "request_id", None)})
        except:
            pass
        
        # Return more helpful error message in development, generic in production
        import traceback
        error_detail = str(e)
        if len(error_detail) > 200:
            error_detail = f"{type(e).__name__}: {error_detail[:200]}..."
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {error_detail}",
        )


@app.post("/analyze_file")
async def analyze_file(file: UploadFile = File(...), request: Request = None):
    """
    Analyze email file in various formats.
    
    Supported formats:
    - .eml (RFC822/MIME standard)
    - .txt (raw email text)
    - .msg (Microsoft Outlook) - requires extract-msg package
    - .mbox (Unix mailbox format) - extracts first email from mailbox
    - .emlx (Apple Mail format) - macOS email format
    
    Requires API key if SCAMSHOT_API_KEY_REQUIRED=true.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    filename = file.filename or "unnamed_file"
    
    try:
        content = await file.read()
        
        # Comprehensive file validation (size, extension, signature, path traversal)
        supported_extensions = [".eml", ".txt", ".msg", ".mbox", ".mboxrd", ".mboxcl", ".emlx"]
        max_size = int(settings.max_email_size_mb * 1024 * 1024)
        
        from scamshot.core.security import validate_upload_file
        is_valid, error_msg = validate_upload_file(
            filename=filename,
            content=content,
            allowed_extensions=supported_extensions,
            max_size=max_size
        )
        
        if not is_valid:
            raise HTTPException(status_code=400, detail=error_msg)
        
        # Additional check for .msg support
        filename_lower = filename.lower()
        if filename_lower.endswith('.msg') and not is_msg_supported():
            raise HTTPException(
                status_code=400,
                detail="Microsoft Outlook .msg support not available. Install extract-msg package."
            )
        
        # Convert to RFC822 format if needed
        eml_bytes, error = convert_to_eml(content, filename)
        if error:
            raise HTTPException(status_code=400, detail=error)
        
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(eml_bytes=eml_bytes, auto_share_threats=auto_share)
        
        # Get current user for history tracking
        current_user = get_current_user(request)
        username = current_user["username"] if current_user else None
        
        # Record for analytics
        analytics = get_analytics_collector()
        analytics.record_analysis(report)
        
        # Save to history with username (for /analyze_file endpoint)
        try:
            history = get_analysis_history()
            sender_domain = getattr(report, 'sender_domain', None)
            email_from = getattr(sender_domain, 'from_domain', 'Unknown') if sender_domain else 'Unknown'
            email_to = getattr(sender_domain, 'to_domain', 'Unknown') if sender_domain else 'Unknown'
            email_subject = getattr(report, 'subject', 'Unknown') or 'Unknown'
            email_content = eml_bytes.decode('utf-8', errors='replace')[:1000]  # First 1000 chars for ID generation
            
            history.add_entry(
                email_content=email_content,
                email_subject=email_subject[:100],
                email_from=email_from[:100],
                email_to=email_to[:100],
                risk_score=report.risk_score,
                risk_band=str(report.risk_band),
                verdict=str(report.verdict),
                indicator_count=len(report.indicators),
                url_count=len(report.url_findings) if hasattr(report, 'url_findings') else 0,
                has_attachments=bool(getattr(report, 'attachments', None)),
                auth_status="pass" if (getattr(report, 'header_auth', None) and 
                                      getattr(report.header_auth, 'composite_risk', '') == 'low') else "fail",
                key_indicators=[ind.title[:50] for ind in report.indicators[:5]],
                username=username,
            )
        except Exception as e:
            logger.warning(f"Failed to save to history: {e}")
        
        # Calculate confidence score
        confidence_score = _calculate_confidence(report)
        
        # Convert to dict and add confidence
        report_dict = report.model_dump()
        report_dict['confidence'] = confidence_score
        
        return report_dict
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        # Don't leak internal errors
        raise HTTPException(
            status_code=500,
            detail="An error occurred during analysis. Please check your file and try again.",
        )


@app.post("/analyze_eml")
async def analyze_eml(file: UploadFile = File(...), request: Request = None):
    """
    Analyze .eml file (legacy endpoint).
    
    Use /analyze_file for support of additional formats (.msg, .txt).
    Requires API key if SCAMSHOT_API_KEY_REQUIRED=true.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    filename = file.filename or "unnamed_file"
    
    try:
        content = await file.read()
        
        # Comprehensive file validation (size, extension, signature, path traversal)
        supported_extensions = [".eml", ".txt", ".msg", ".mbox", ".mboxrd", ".mboxcl", ".emlx"]
        max_size = int(settings.max_email_size_mb * 1024 * 1024)
        
        from scamshot.core.security import validate_upload_file
        is_valid, error_msg = validate_upload_file(
            filename=filename,
            content=content,
            allowed_extensions=supported_extensions,
            max_size=max_size
        )
        
        if not is_valid:
            raise HTTPException(status_code=400, detail=error_msg)
        
        # Additional check for .msg support
        filename_lower = filename.lower()
        if filename_lower.endswith('.msg') and not is_msg_supported():
            raise HTTPException(
                status_code=400,
                detail="Microsoft Outlook .msg support not available. Install extract-msg package."
            )
        
        # Convert to RFC822 format if needed
        eml_bytes, error = convert_to_eml(content, filename)
        if error:
            raise HTTPException(status_code=400, detail=error)
        
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(eml_bytes=eml_bytes, auto_share_threats=auto_share)
        
        # Record for analytics
        analytics = get_analytics_collector()
        analytics.record_analysis(report)
        
        # Calculate confidence score
        confidence_score = _calculate_confidence(report)
        
        # Convert to dict and add confidence
        report_dict = report.model_dump()
        report_dict['confidence'] = confidence_score
        
        return report_dict
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        # Don't leak internal errors
        raise HTTPException(
            status_code=500,
            detail="An error occurred during analysis. Please check your file and try again.",
        )


# === Analytics Endpoints ===

@app.get("/api/total-analyses")
async def get_total_analyses(request: Request = None):
    """Get total number of analyses performed (public endpoint, no auth required)."""
    try:
        history = get_analysis_history()
        stats = history.get_stats()
        return {
            "total_analyzed": stats.get("total_analyzed", 0),
        }
    except Exception as e:
        logger.error(f"Total analyses error: {type(e).__name__}: {e}", exc_info=True)
        return {
            "total_analyzed": 0,
        }

@app.get("/analytics/summary")
async def get_analytics_summary(
    hours: int = Query(default=24, ge=1, le=168, description="Hours to look back (1-168)"),
    request: Request = None,
):
    """
    Get analytics summary for the specified time period.
    
    Returns aggregated statistics including:
    - Total emails analyzed
    - Threat detection counts
    - Risk band distribution
    - Top threat types
    - Campaign statistics
    - Module effectiveness
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    analytics = get_analytics_collector()
    summary = analytics.get_summary(hours=hours)
    
    return {
        "period_hours": hours,
        "total_analyzed": summary.total_analyzed,
        "threats_detected": summary.total_threats_detected,
        "safe_emails": summary.total_safe,
        "average_risk_score": round(summary.average_risk_score, 2),
        "risk_distribution": {
            "high": summary.high_risk_count,
            "medium": summary.medium_risk_count,
            "low": summary.low_risk_count,
        },
        "verdict_distribution": {
            "scam": summary.scam_count,
            "suspicious": summary.suspicious_count,
            "safe": summary.safe_count,
        },
        "top_threat_types": [
            {"name": t.name, "count": t.count, "percentage": round(t.percentage, 2)}
            for t in summary.top_threat_types[:8]
        ],
        "top_indicators": [
            {"name": t.name, "count": t.count, "percentage": round(t.percentage, 2)}
            for t in summary.top_indicators[:10]
        ],
        "campaigns": {
            "unique_count": summary.unique_campaigns,
            "top_types": [
                {"name": c.name, "count": c.count}
                for c in summary.top_campaign_types[:5]
            ],
        },
        "standout_features": {
            "bec_attempts": summary.bec_attempts,
            "crypto_scams": summary.crypto_scams,
        },
        "url_analysis": {
            "total_analyzed": summary.total_urls_analyzed,
            "malicious": summary.malicious_urls,
        },
        "language_distribution": [
            {"name": l.name, "count": l.count, "percentage": round(l.percentage, 2)}
            for l in summary.language_distribution[:8]
        ],
        "module_detections": summary.module_detections,
    }


@app.get("/analytics/recent-threats")
async def get_recent_threats(
    limit: int = Query(default=10, ge=1, le=100, description="Number of recent threats to return"),
    request: Request = None,
):
    """Get the most recent threat detections."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    analytics = get_analytics_collector()
    return {
        "recent_threats": analytics.get_recent_threats(limit=limit),
    }


@app.get("/analytics/export")
async def export_analytics(request: Request = None):
    """Export analytics data as JSON for external analysis."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    analytics = get_analytics_collector()
    return Response(
        content=analytics.export_stats(),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=scamshot_analytics.json"},
    )


# === PDF Report Endpoint ===

class PDFReportRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=10_000_000)
    
    @field_validator("raw_email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Email content cannot be empty")
        return sanitize_input(v, max_length=10_000_000)


@app.post("/analyze/pdf")
async def analyze_with_pdf(req: PDFReportRequest, request: Request = None):
    """
    Analyze email and return PDF report.
    
    Returns a PDF file with the complete analysis report.
    Requires reportlab to be installed.
    """
    if not REPORTLAB_AVAILABLE:
        raise HTTPException(
            status_code=501,
            detail="PDF generation not available. Install reportlab: pip install reportlab",
        )
    
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    # Log start of PDF generation for debugging
    logger.info("Starting PDF generation...")
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Record for analytics
        analytics = get_analytics_collector()
        analytics.record_analysis(report)
        
        # Extract subject from email
        email_subject = None
        try:
            from scamshot.core.email_parse import parse_email_raw
            parsed = parse_email_raw(req.raw_email)
            email_subject = parsed.subject or None
        except Exception:
            # If parsing fails, try to extract from report metadata if available
            pass
        
        # Fetch AI explanation if available
        ai_explanation = None
        try:
            from scamshot.core.explainability import ExplainabilityEngine
            explainer = ExplainabilityEngine()
            explanation = explainer.explain(report)
            if explanation:
                # Safely extract reasoning_chain
                reasoning_chain = None
                try:
                    if hasattr(explanation, 'reasoning_chain'):
                        rc = explanation.reasoning_chain
                        if isinstance(rc, list):
                            reasoning_chain = rc
                        elif isinstance(rc, str):
                            reasoning_chain = rc
                        else:
                            reasoning_chain = str(rc) if rc else None
                except Exception:
                    reasoning_chain = None
                
                # Safely extract feature_importance
                feature_importance = []
                try:
                    if hasattr(explanation, 'feature_importance') and explanation.feature_importance:
                        for f in (explanation.feature_importance or [])[:10]:
                            try:
                                if f:
                                    feature_importance.append({
                                        "feature_name": getattr(f, 'feature_name', getattr(f, 'feature', 'Unknown')),
                                        "category": getattr(f, 'category', 'General'),
                                        "importance_score": getattr(f, 'importance_score', 0),
                                    })
                            except Exception:
                                continue
                except Exception:
                    pass
                
                # Safely extract confidence_interval
                confidence_interval = None
                try:
                    if hasattr(explanation, 'confidence_interval') and explanation.confidence_interval:
                        ci = explanation.confidence_interval
                        confidence_interval = {
                            "lower_bound": getattr(ci, 'lower_bound', None),
                            "upper_bound": getattr(ci, 'upper_bound', None),
                            "confidence_level": getattr(ci, 'confidence_level', None),
                        }
                except Exception:
                    pass
                
                ai_explanation = {
                    "overall_confidence": getattr(explanation, 'overall_confidence', 0),
                    "reasoning_chain": reasoning_chain,
                    "feature_importance": feature_importance,
                    "confidence_interval": confidence_interval,
                }
        except Exception as explain_error:
            logger.debug(f"Could not generate AI explanation for PDF: {explain_error}", exc_info=True)
            # Continue without explanation - it's optional
        
        # Get username from session for PDF
        username = None
        if request:
            session_id = request.cookies.get("session_id")
            if session_id:
                session_manager = get_session_manager()
                username = session_manager.get_username(session_id)
        
        # Generate PDF
        try:
            logger.info("Preparing PDF generation parameters...")
            sender_domain = None
            if hasattr(report, 'sender_domain') and report.sender_domain:
                sender_domain = getattr(report.sender_domain, 'from_domain', None)
            
            logger.info(f"Calling generate_pdf_report with report type: {type(report)}")
            # Call PDF generation with all parameters
            pdf_bytes = generate_pdf_report(
                report=report,
                subject=email_subject,  # Use subject parameter for backward compatibility
                sender=sender_domain or "Unknown",  # Use sender parameter for backward compatibility
                email_subject=email_subject,
                email_from=sender_domain or "Unknown",
                email_to="Unknown",
                email_date="Unknown",
                ai_explanation=ai_explanation,
                username=username,  # Pass username to PDF
            )
            logger.info(f"PDF generation completed. PDF size: {len(pdf_bytes) if pdf_bytes else 0} bytes")
            
            if not pdf_bytes:
                logger.error("PDF generation returned None - reportlab may not be installed or generation failed silently")
                raise HTTPException(status_code=500, detail="Failed to generate PDF - reportlab may not be installed or generation failed")
        except HTTPException:
            raise
        except Exception as pdf_error:
            import traceback
            error_trace = traceback.format_exc()
            logger.error(f"PDF generation failed: {type(pdf_error).__name__}: {pdf_error}")
            logger.error(f"PDF generation traceback:\n{error_trace}")
            
            # Extract the actual error message
            error_msg = str(pdf_error)
            if "PDF generation error:" in error_msg:
                # Extract the actual error from the wrapped exception
                error_msg = error_msg.replace("PDF generation error: ", "")
            
            # Get the original exception message if available
            if hasattr(pdf_error, '__cause__') and pdf_error.__cause__:
                original_error = str(pdf_error.__cause__)
                if original_error and len(original_error) < 200:
                    error_msg = original_error
            
            if len(error_msg) > 300:
                error_msg = error_msg[:300] + "..."
            
            logger.error(f"Final error message to user: {error_msg}")
            raise HTTPException(
                status_code=500,
                detail=f"PDF generation failed: {error_msg}. Check server terminal for full traceback.",
            )
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=scamshot_report_{getattr(report, 'risk_band', 'unknown')}.pdf",
            },
        )
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        # Log the actual error for debugging
        logger.error(f"PDF generation error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Failed to generate PDF: {str(e)[:200]}",
        )


# === Webhook Configuration Endpoint ===

class WebhookTestRequest(BaseModel):
    webhook_url: str = Field(..., description="Webhook URL to test")
    format: str = Field(default="json", description="Payload format (json, slack, teams, splunk_hec, elastic_ecs)")
    secret: Optional[str] = Field(default=None, description="HMAC secret for signing")


@app.post("/webhook/test")
async def test_webhook(req: WebhookTestRequest, request: Request = None):
    """
    Test a webhook configuration by sending a test alert.
    
    Useful for verifying SIEM/notification integrations.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        # Parse format
        webhook_format = WebhookFormat(req.format.lower())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid format. Supported: {[f.value for f in WebhookFormat]}",
        )
    
    # Create test alert
    from scamshot.core.integrations.webhook import AlertPayload, AlertSeverity
    from datetime import datetime, timezone
    import hashlib
    
    test_alert = AlertPayload(
        alert_id=hashlib.sha256(f"test_{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:16],
        timestamp=datetime.now(timezone.utc).isoformat() + "Z",
        severity=AlertSeverity.INFO,
        title="ScamShot Webhook Test",
        description="This is a test alert from ScamShot to verify your webhook integration.",
        sender="test@example.com",
        subject="[TEST] ScamShot Webhook Integration",
        risk_score=25,
        risk_band="low",
        verdict="safe",
        indicators=[{"type": "test", "description": "Test indicator", "severity": "info"}],
    )
    
    # Create webhook client
    config = WebhookConfig(
        url=req.webhook_url,
        format=webhook_format,
        secret=req.secret,
        timeout=10,
        retry_count=1,
    )
    client = WebhookClient(config)
    
    try:
        success = await client.send(test_alert)
        await client.close()
        
        if success:
            return {"status": "success", "message": "Test alert sent successfully"}
        else:
            return {"status": "failed", "message": "Failed to send test alert"}
    except Exception as e:
        await client.close()
        raise HTTPException(status_code=500, detail=f"Webhook test failed: {str(e)}")


# === Batch Analysis Endpoints ===

class BatchEmailItem(BaseModel):
    id: str = Field(..., description="Unique identifier for this email")
    raw_email: Optional[str] = Field(default=None, description="Raw email content")
    eml_base64: Optional[str] = Field(default=None, description="Base64-encoded EML file")


class BatchAnalyzeRequest(BaseModel):
    emails: List[BatchEmailItem] = Field(..., description="List of emails to analyze", max_length=50)


@app.post("/analyze/batch")
async def analyze_batch(req: BatchAnalyzeRequest, request: Request = None):
    """
    Analyze multiple emails in a single request.
    
    Maximum 50 emails per batch. Each email needs either raw_email or eml_base64.
    Returns results keyed by the provided email IDs.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    # Security: Limit batch size
    if len(req.emails) > 50:
        raise HTTPException(status_code=400, detail="Maximum 50 emails per batch")
    
    if len(req.emails) == 0:
        raise HTTPException(status_code=400, detail="At least one email required")
    
    # Security: Validate total size to prevent memory exhaustion
    total_size = 0
    max_total_size = 100 * 1024 * 1024  # 100MB total for batch
    for email_item in req.emails:
        if email_item.raw_email:
            total_size += len(email_item.raw_email.encode('utf-8'))
        elif email_item.eml_base64:
            # Base64 is ~33% larger than original
            total_size += len(email_item.eml_base64) * 3 // 4
    
    if total_size > max_total_size:
        raise HTTPException(
            status_code=413,
            detail=f"Total batch size too large. Maximum: {max_total_size / (1024 * 1024):.1f}MB"
        )
    
    results = {}
    errors = {}
    analytics = get_analytics_collector()
    
    for email_item in req.emails:
        try:
            # Get user preference for auto-sharing
            auto_share = False
            if request:
                auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
                auto_share = auto_share_header.lower() == "true"
            
            if email_item.raw_email:
                validate_email_content(email_item.raw_email)
                report = await analyze_email(raw=email_item.raw_email, auto_share_threats=auto_share)
            elif email_item.eml_base64:
                import base64
                eml_bytes = base64.b64decode(email_item.eml_base64)
                max_size = int(settings.max_email_size_mb * 1024 * 1024)
                validate_email_size(eml_bytes, max_size)
                report = await analyze_email(eml_bytes=eml_bytes, auto_share_threats=auto_share)
            else:
                errors[email_item.id] = "Must provide either raw_email or eml_base64"
                continue
            
            # Record for analytics
            analytics.record_analysis(report)
            
            results[email_item.id] = {
                "risk_score": report.risk_score,
                "risk_band": report.risk_band,
                "verdict": report.verdict,
                "indicator_count": len(report.indicators),
                "top_indicators": [
                    {"title": i.title, "severity": i.severity}
                    for i in report.indicators[:5]
                ],
            }
        except Exception as e:
            errors[email_item.id] = str(e)
    
    return {
        "processed": len(results),
        "errors": len(errors),
        "results": results,
        "error_details": errors if errors else None,
    }


# === Training Mode Endpoints ===

@app.get("/training/categories")
async def get_training_categories():
    """Get available training categories."""
    return {
        "categories": get_available_categories(),
        "difficulties": [d.value for d in DifficultyLevel],
        "challenge_types": [c.value for c in ChallengeType],
    }


@app.get("/training/challenge")
async def get_challenge(
    difficulty: str = Query(default="beginner", description="Difficulty level"),
    category: Optional[str] = Query(default=None, description="Optional category filter"),
):
    """
    Get a training challenge.
    
    Returns a phishing/legitimate email for users to analyze with quiz questions.
    """
    try:
        diff = DifficultyLevel(difficulty.lower())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid difficulty. Options: {[d.value for d in DifficultyLevel]}",
        )
    
    challenge = get_training_challenge(difficulty=diff, category=category)
    
    return {
        "challenge_id": challenge.id,
        "title": challenge.title,
        "description": challenge.description,
        "difficulty": challenge.difficulty.value,
        "time_limit_seconds": challenge.time_limit_seconds,
        "passing_score": challenge.passing_score,
        "email": {
            "subject": challenge.email.subject,
            "from": challenge.email.from_header,
            "preview": challenge.email.body_preview,
        },
        "questions": [
            {
                "id": q.id,
                "question": q.question,
                "options": q.options,
                "points": q.points,
                "hint": q.hint,
            }
            for q in challenge.questions
        ],
    }


class ChallengeSubmission(BaseModel):
    challenge_id: str
    answers: List[int] = Field(..., description="List of answer indices")
    time_taken_seconds: int = Field(default=0, description="Time taken to complete")


@app.post("/training/submit")
async def submit_challenge(submission: ChallengeSubmission):
    """
    Submit answers for a training challenge.
    
    Returns score, feedback, and explanations.
    """
    # Get the challenge (in production, would retrieve from storage)
    challenge = get_training_challenge()  # Simplified for demo
    
    # Evaluate
    from scamshot.core.training_mode import evaluate_challenge as eval_challenge
    result = eval_challenge(
        challenge=challenge,
        user_answers=submission.answers,
        time_taken=submission.time_taken_seconds,
    )
    
    return {
        "score": result.score,
        "max_score": result.max_score,
        "percentage": round(result.score / result.max_score * 100) if result.max_score > 0 else 0,
        "passed": result.passed,
        "feedback": result.feedback,
        "areas_to_improve": result.areas_to_improve,
        "tips": [get_learning_tip(area) for area in result.areas_to_improve],
    }


@app.get("/training/tip/{area}")
async def get_tip(area: str):
    """Get a learning tip for a specific area."""
    tip = get_learning_tip(area)
    return {"area": area, "tip": tip}


# === Feedback System Endpoints ===

class FeedbackRequest(BaseModel):
    analysis_id: str = Field(..., description="ID of the analysis to provide feedback on")
    feedback_type: str = Field(..., description="Type: false_positive, false_negative, accurate, partial")
    overall_comment: Optional[str] = Field(default="", description="User's comment")
    user_suggested_verdict: Optional[str] = Field(default="", description="What user thinks verdict should be")
    indicators_flagged: Optional[List[str]] = Field(default=None, description="Indicators from analysis")
    disputed_indicators: Optional[List[dict]] = Field(default=None, description="Specific indicators disputed")


@app.post("/feedback")
async def submit_feedback(req: FeedbackRequest, request: Request = None):
    """
    Submit feedback on an analysis result.
    
    Helps improve detection accuracy over time.
    """
    try:
        fb_type = FeedbackType(req.feedback_type.lower())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid feedback type. Options: {[f.value for f in FeedbackType]}",
        )
    
    feedback = create_feedback(
        analysis_id=req.analysis_id,
        feedback_type=fb_type,
        original_risk_score=0,  # Would be stored with analysis
        original_verdict="",
        items=req.disputed_indicators or [],
        overall_comment=req.overall_comment or "",
        user_suggested_verdict=req.user_suggested_verdict or "",
        indicators_flagged=req.indicators_flagged or [],
    )
    
    return {
        "feedback_id": feedback.feedback_id,
        "status": "received",
        "message": "Thank you for your feedback! This helps improve our detection accuracy.",
    }


@app.get("/feedback/stats")
async def feedback_statistics(request: Request = None):
    """
    Get feedback statistics.
    
    Shows accuracy metrics and commonly disputed indicators.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    stats = get_feedback_stats()
    
    return {
        "total_feedback": stats.total_feedback,
        "accuracy_rate": round(stats.accuracy_rate * 100, 1),
        "false_positive_count": stats.false_positives,
        "false_negative_count": stats.false_negatives,
        "accurate_count": stats.accurate,
        "most_disputed_indicators": stats.most_disputed_indicators[:10],
        "suggested_weight_adjustments": get_suggested_weights(),
    }


@app.get("/feedback/indicator/{indicator_id}")
async def indicator_feedback(indicator_id: str):
    """Get feedback stats for a specific indicator."""
    stats = get_indicator_accuracy(indicator_id)
    return stats


# === Safe Link Preview Endpoint ===

class LinkPreviewRequest(BaseModel):
    url: str = Field(..., description="URL to preview")


@app.post("/preview/link")
async def preview_link(req: LinkPreviewRequest, request: Request = None):
    """
    Get safe preview information for a suspicious URL.
    
    Analyzes the URL and provides information without visiting it directly.
    In production, this would integrate with a sandboxed browser or 
    screenshot service.
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    from urllib.parse import urlparse
    import re
    
    try:
        parsed = urlparse(req.url)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid URL format")
    
    domain = parsed.netloc.lower()
    path = parsed.path
    
    # Analyze URL characteristics
    warnings = []
    
    # Check for IP address
    if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        warnings.append("URL uses IP address instead of domain name")
    
    # Check for suspicious TLDs
    from scamshot.core.signals.url_checks import is_suspicious_tld, _is_known_legitimate_domain
    if is_suspicious_tld(domain):
        warnings.append(f"Suspicious top-level domain detected")
    
    # Check for lookalike domain
    brand_keywords = ["paypal", "microsoft", "google", "amazon", "apple", "netflix", "bank"]
    for brand in brand_keywords:
        if brand in domain and not _is_known_legitimate_domain(domain):
            warnings.append(f"Domain contains '{brand}' but may not be legitimate")
            break
    
    # Check for suspicious path
    from scamshot.core.signals.url_checks import has_suspicious_path, has_suspicious_query
    if has_suspicious_path(req.url):
        warnings.append("URL path contains suspicious keywords (login, verify, etc.)")
    
    if has_suspicious_query(req.url):
        warnings.append("URL contains suspicious query parameters")
    
    # Check URL shortener
    from scamshot.core.signals.url_checks import is_url_shortener
    if is_url_shortener(domain):
        warnings.append("URL shortener detected - actual destination unknown")
    
    # Determine risk level
    if len(warnings) >= 3:
        risk_level = "high"
    elif len(warnings) >= 1:
        risk_level = "medium"
    else:
        risk_level = "low"
    
    is_known = _is_known_legitimate_domain(domain)
    
    return {
        "url": req.url,
        "domain": domain,
        "path": path,
        "is_known_legitimate": is_known,
        "risk_level": risk_level,
        "warnings": warnings,
        "recommendation": (
            "This appears to be a known legitimate domain." if is_known else
            "Exercise caution - verify this URL through official channels before clicking."
            if risk_level != "high" else
            "HIGH RISK - Do not click this link. Multiple suspicious characteristics detected."
        ),
        "note": "For full screenshot preview, integrate with a sandboxing service.",
    }


# === Phase 1: AI Explainability Endpoints ===

class ExplainRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=10_000_000)
    
    @field_validator("raw_email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Email content cannot be empty")
        return sanitize_input(v, max_length=10_000_000)


@app.post("/explain")
async def explain_analysis(req: ExplainRequest, request: Request = None):
    """
    Analyze email and provide AI explainability insights.
    
    Returns detailed explanation including:
    - Feature importance scores
    - Decision tree
    - Confidence intervals
    - Counterfactual explanations
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Generate explanation
        explanation = explain_report(report)
        
        return {
            "report": report.model_dump(),
            "explanation": {
                "feature_importance": [
                    {
                        "feature_name": f.feature_name,
                        "category": f.category,
                        "importance_score": round(f.importance_score, 3),
                        "contribution_to_score": f.contribution_to_score,
                        "confidence": round(f.confidence, 2),
                        "evidence": f.evidence,
                    }
                    for f in explanation.feature_importance
                ],
                "overall_confidence": round(explanation.overall_confidence, 2),
                "reasoning_chain": explanation.reasoning_chain,
                "confidence_interval": {
                    "lower_bound": explanation.confidence_interval.lower_bound if explanation.confidence_interval else None,
                    "upper_bound": explanation.confidence_interval.upper_bound if explanation.confidence_interval else None,
                    "confidence_level": round(explanation.confidence_interval.confidence_level, 2) if explanation.confidence_interval else None,
                    "factors": explanation.confidence_interval.factors_affecting_confidence if explanation.confidence_interval else [],
                },
                "counterfactuals": [
                    {
                        "original_score": c.original_score,
                        "modified_score": c.modified_score,
                        "change_description": c.change_description,
                        "impact": c.impact,
                    }
                    for c in explanation.counterfactuals
                ],
            },
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail="An error occurred during analysis.",
        )


# === Phase 1: Visualization Endpoints ===

class VisualizeRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=10_000_000)
    email_id: Optional[str] = Field(default=None, description="Optional unique ID for the email")
    
    @field_validator("raw_email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Email content cannot be empty")
        return sanitize_input(v, max_length=10_000_000)


@app.post("/visualize")
async def visualize_analysis(req: VisualizeRequest, request: Request = None):
    """
    Analyze email and generate visualization data.
    
    Returns:
    - Network graph (nodes and edges)
    - Threat timeline
    - Campaign data (if applicable)
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Generate visualizations
        viz_data = visualize_report(report, req.email_id)
        
        return {
            "report": report.model_dump(),
            "visualizations": viz_data,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail="An error occurred during analysis.",
        )


# === Phase 1: Remediation Endpoints ===

class RemediationRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=10_000_000)
    
    @field_validator("raw_email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Email content cannot be empty")
        return sanitize_input(v, max_length=10_000_000)


@app.post("/remediate")
async def get_remediation_plan(req: RemediationRequest, request: Request = None):
    """
    Analyze email and generate remediation playbook.
    
    Returns actionable remediation steps including:
    - Recommended actions
    - Playbook steps
    - User notification templates
    - Estimated completion time
    """
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Generate remediation plan
        playbook = generate_remediation_plan(report)
        
        # Get notification template
        from scamshot.core.remediation import RemediationEngine
        engine = RemediationEngine()
        notification = engine.get_notification_template(playbook.threat_type)
        
        return {
            "report": report.model_dump(),
            "remediation": {
                "threat_type": playbook.threat_type.value,
                "threat_name": playbook.threat_name,
                "description": playbook.description,
                "estimated_total_time": playbook.estimated_total_time,
                "success_criteria": playbook.success_criteria,
                "actions": [
                    {
                        "action_type": action.action_type.value,
                        "title": action.title,
                        "description": action.description,
                        "severity": action.severity.value,
                        "priority": action.priority,
                        "automated": action.automated,
                        "requires_approval": action.requires_approval,
                        "estimated_time": action.estimated_time,
                        "steps": action.steps,
                        "integration_required": action.integration_required,
                    }
                    for action in playbook.actions
                ],
                "user_notification": {
                    "subject": notification.subject,
                    "body": notification.body,
                    "urgency_level": notification.urgency_level,
                } if notification else None,
            },
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail="An error occurred during analysis.",
        )


# === Community Intel Endpoints ===

class ShareThreatRequest(BaseModel):
    pattern: str = Field(..., description="Threat pattern to share (URL, domain, etc.)")
    pattern_type: str = Field(..., description="Type of pattern: url_pattern, domain_pattern, content_pattern")
    metadata: Optional[Dict[str, Any]] = Field(default=None, description="Optional metadata about the threat")

@app.get("/api/community/feed")
async def get_community_feed(
    limit: int = Query(default=20, ge=1, le=100),
    request: Request = None,
):
    """Get recent threat patterns from the community network."""
    try:
        from scamshot.core.community_intel import get_community_intel, ThreatPatternType
        
        community_intel = get_community_intel()
        feed = community_intel.get_threat_feed(limit=limit)
        
        # Convert to API-friendly format
        threats = []
        for pattern in feed:
            # Determine threat level
            if pattern.reputation_score >= 0.8 and pattern.report_count >= 5:
                threat_level = "high"
            elif pattern.reputation_score >= 0.6 and pattern.report_count >= 3:
                threat_level = "medium"
            else:
                threat_level = "low"
            
            # Handle pattern_type - could be enum or string (from JSON deserialization)
            pattern_type_value = pattern.pattern_type
            if hasattr(pattern_type_value, 'value'):
                pattern_type_value = pattern_type_value.value
            elif not isinstance(pattern_type_value, str):
                pattern_type_value = str(pattern_type_value)
            
            threats.append({
                "pattern_hash": pattern.pattern_hash,
                "pattern_type": pattern_type_value,
                "normalized_pattern": pattern.normalized_pattern,
                "threat_level": threat_level,
                "report_count": pattern.report_count,
                "reputation_score": round(pattern.reputation_score, 2),
                "first_seen": pattern.first_seen,
                "last_seen": pattern.last_seen,
            })
        
        stats = community_intel.get_statistics()
        
        return {
            "threats": threats,
            "total": len(threats),
            "stats": stats,
        }
    except Exception as e:
        logger.error(f"Community feed error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Failed to get community feed: {str(e)[:200]}",
        )

@app.post("/api/community/share")
async def share_threat_pattern(req: ShareThreatRequest, request: Request = None):
    """Manually share a threat pattern with the community (privacy-preserving)."""
    try:
        from scamshot.core.community_intel import get_community_intel, ThreatPatternType
        
        # Validate pattern type
        try:
            pattern_type = ThreatPatternType(req.pattern_type)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid pattern_type. Must be one of: {[pt.value for pt in ThreatPatternType]}"
            )
        
        community_intel = get_community_intel()
        
        # Get optional organization ID (anonymous)
        organization_id = None
        if request:
            current_user = get_current_user(request)
            if current_user:
                # Use hashed username as anonymous org ID
                import hashlib
                organization_id = hashlib.sha256(current_user["username"].encode()).hexdigest()[:16]
        
        pattern_hash = community_intel.share_threat_pattern(
            pattern=req.pattern,
            pattern_type=pattern_type,
            organization_id=organization_id,
            metadata=req.metadata,
        )
        
        return {
            "success": True,
            "pattern_hash": pattern_hash,
            "message": "Threat pattern shared with community (privacy-preserving)",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Share threat error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Failed to share threat: {str(e)[:200]}",
        )

@app.get("/api/community/stats")
async def get_community_stats(request: Request = None):
    """Get community network statistics."""
    try:
        from scamshot.core.community_intel import get_community_intel
        
        community_intel = get_community_intel()
        stats = community_intel.get_statistics()
        
        return stats
    except Exception as e:
        logger.error(f"Community stats error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Failed to get community stats: {str(e)[:200]}",
        )


# === Week 1-2: History & Export Endpoints ===

@app.get("/history")
async def get_analysis_history_endpoint(
    limit: int = Query(default=50, ge=1, le=500),
    search: Optional[str] = Query(default=None),
    risk_band: Optional[str] = Query(default=None),
    verdict: Optional[str] = Query(default=None),
    request: Request = None,
):
    """Get analysis history with optional filtering. Regular users see only their analyses, admins see all."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    # Get current user info
    current_user = get_current_user(request) if request else None
    username = current_user["username"] if current_user else None
    is_admin = current_user["is_admin"] if current_user else False
    
    # Require login for history access
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to view history")
    
    try:
        history = get_analysis_history()
        
        # Filter entries based on user role
        if is_admin:
            # Admin sees all entries
            entries = history.entries[:limit]
        else:
            # Regular users see only their own entries
            entries = history.get_entries_by_user(username)[:limit]
        
        # Apply filters
        if search:
            entries = history.search(search, username=username, is_admin=is_admin)
            entries = entries[:limit]
        
        if risk_band:
            entries = [e for e in entries if e.risk_band.lower() == risk_band.lower()]
        
        if verdict:
            entries = [e for e in entries if e.verdict.lower() == verdict.lower()]
        
        # Calculate stats based on filtered entries
        if is_admin:
            stats = history.get_stats()
        else:
            user_entries = history.get_entries_by_user(username)
            if not user_entries:
                stats = {
                    "total_analyzed": 0,
                    "safe_count": 0,
                    "suspicious_count": 0,
                    "high_risk_count": 0,
                    "avg_score": 0,
                }
            else:
                safe_count = sum(1 for e in user_entries if e.risk_score < 35)
                suspicious_count = sum(1 for e in user_entries if 35 <= e.risk_score < 70)
                high_risk_count = sum(1 for e in user_entries if e.risk_score >= 70)
                avg_score = sum(e.risk_score for e in user_entries) / len(user_entries)
                stats = {
                    "total_analyzed": len(user_entries),
                    "safe_count": safe_count,
                    "suspicious_count": suspicious_count,
                    "high_risk_count": high_risk_count,
                    "avg_score": round(avg_score, 1),
                }
        
        return {
            "entries": [
                {
                    "id": e.id,
                    "timestamp": e.timestamp,
                    "subject": e.email_subject,
                    "from": e.email_from,
                    "to": e.email_to,
                    "risk_score": e.risk_score,
                    "risk_band": e.risk_band,
                    "verdict": e.verdict,
                    "indicator_count": e.indicator_count,
                    "url_count": e.url_count,
                    "has_attachments": e.has_attachments,
                    "auth_status": e.auth_status,
                    "key_indicators": e.key_indicators,
                    "username": e.username,  # Include username in response
                }
                for e in entries
            ],
            "total": len(entries),
            "stats": stats,
            "is_admin": is_admin,  # Include admin status in response
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"History error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to retrieve history: {str(e)[:200]}")


@app.get("/history/{entry_id}")
async def get_history_entry(entry_id: str, request: Request = None):
    """Get a specific history entry by ID. Regular users can only access their own entries."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    # Get current user info
    current_user = get_current_user(request) if request else None
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to view history")
    
    username = current_user["username"]
    is_admin = current_user["is_admin"]
    
    try:
        history = get_analysis_history()
        entry = history.get_entry(entry_id)
        
        if not entry:
            raise HTTPException(status_code=404, detail="Entry not found")
        
        # Check access: regular users can only see their own entries
        if not is_admin and entry.username != username:
            raise HTTPException(status_code=403, detail="Access denied: You can only view your own analyses")
        
        return {
            "id": entry.id,
            "timestamp": entry.timestamp,
            "subject": entry.email_subject,
            "from": entry.email_from,
            "to": entry.email_to,
            "risk_score": entry.risk_score,
            "risk_band": entry.risk_band,
            "verdict": entry.verdict,
            "indicator_count": entry.indicator_count,
            "url_count": entry.url_count,
            "has_attachments": entry.has_attachments,
            "auth_status": entry.auth_status,
            "key_indicators": entry.key_indicators,
            "username": entry.username,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"History entry error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to retrieve entry: {str(e)[:200]}")


@app.get("/history/stats")
async def get_history_stats(request: Request = None):
    """Get aggregated history statistics. Regular users see only their stats, admins see all."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    # Get current user info
    current_user = get_current_user(request) if request else None
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to view history stats")
    
    username = current_user["username"]
    is_admin = current_user["is_admin"]
    
    try:
        history = get_analysis_history()
        
        if is_admin:
            # Admin sees all stats
            return history.get_stats()
        else:
            # Regular users see only their own stats
            user_entries = history.get_entries_by_user(username)
            if not user_entries:
                return {
                    "total_analyzed": 0,
                    "safe_count": 0,
                    "suspicious_count": 0,
                    "high_risk_count": 0,
                    "avg_score": 0,
                }
            
            safe_count = sum(1 for e in user_entries if e.risk_score < 35)
            suspicious_count = sum(1 for e in user_entries if 35 <= e.risk_score < 70)
            high_risk_count = sum(1 for e in user_entries if e.risk_score >= 70)
            avg_score = sum(e.risk_score for e in user_entries) / len(user_entries)
            
            return {
                "total_analyzed": len(user_entries),
                "safe_count": safe_count,
                "suspicious_count": suspicious_count,
                "high_risk_count": high_risk_count,
                "avg_score": round(avg_score, 1),
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"History stats error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to retrieve stats: {str(e)[:200]}")


@app.post("/export/json")
async def export_json(req: PDFReportRequest, request: Request = None):
    """Export analysis report as JSON."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        # Calculate confidence
        confidence_score = _calculate_confidence(report)
        report_dict = report.model_dump()
        report_dict['confidence'] = confidence_score
        
        json_str = json.dumps(report_dict, indent=2, default=str)
        
        return Response(
            content=json_str,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=scamshot_report_{getattr(report, 'risk_band', 'unknown')}.json",
            },
        )
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"JSON export error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to export JSON: {str(e)[:200]}")


@app.get("/test/pdf")
async def test_pdf_generation():
    """Test endpoint to verify PDF generation works."""
    if not REPORTLAB_AVAILABLE:
        return JSONResponse(
            status_code=501,
            content={"error": "reportlab not installed", "detail": "Install reportlab: pip install reportlab"}
        )
    
    try:
        from scamshot.core.integrations.pdf_report import generate_pdf_report
        from scamshot.core.schemas import AnalysisReport
        
        # Create a minimal test report
        test_report = AnalysisReport(
            risk_score=50,
            risk_band="medium",
            verdict="suspicious",
        )
        
        # Try to generate PDF
        pdf_bytes = generate_pdf_report(
            report=test_report,
            subject="Test Email",
            sender="test@example.com",
            email_subject="Test Email",
            email_from="test@example.com",
            email_to="recipient@example.com",
            email_date="2024-01-01",
        )
        
        if pdf_bytes:
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": "attachment; filename=test.pdf"}
            )
        else:
            return JSONResponse(
                status_code=500,
                content={"error": "PDF generation returned None"}
            )
    except Exception as e:
        import traceback
        error_trace = traceback.format_exc()
        logger.error(f"Test PDF generation failed: {e}")
        logger.error(f"Traceback:\n{error_trace}")
        return JSONResponse(
            status_code=500,
            content={
                "error": str(e),
                "type": type(e).__name__,
                "traceback": error_trace
            }
        )


@app.post("/export/csv")
async def export_csv(req: PDFReportRequest, request: Request = None):
    """Export analysis report summary as CSV."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        validate_email_content(req.raw_email)
        # Get user preference for auto-sharing
        auto_share = False
        if request:
            auto_share_header = request.headers.get("X-Auto-Share-Threats", "false")
            auto_share = auto_share_header.lower() == "true"
        
        report = await analyze_email(raw=req.raw_email, auto_share_threats=auto_share)
        
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow([
            "Risk Score", "Risk Band", "Verdict", "Confidence",
            "Subject", "From Domain", "SPF", "DKIM", "DMARC",
            "Indicators", "URLs", "Threat Types"
        ])
        
        # Write data
        confidence_score = _calculate_confidence(report)
        sender_domain = getattr(report.sender_domain, 'from_domain', 'Unknown') if report.sender_domain else 'Unknown'
        spf = getattr(report.header_auth, 'spf_observed', 'Unknown') if report.header_auth else 'Unknown'
        dkim = "Present" if getattr(report.header_auth, 'dkim_present', False) else "Missing"
        dmarc = getattr(report.header_auth, 'dmarc_policy', 'Unknown') if report.header_auth else 'Unknown'
        indicators = ', '.join([ind.title for ind in report.indicators[:5]])
        urls = ', '.join([getattr(u, 'url', str(u))[:50] for u in report.urls[:3]])
        
        writer.writerow([
            report.risk_score,
            report.risk_band,
            report.verdict,
            confidence_score,
            "Email Analysis",
            sender_domain,
            spf,
            dkim,
            dmarc,
            indicators[:100],
            urls[:200],
            ', '.join(set([ind.severity for ind in report.indicators[:10]]))
        ])
        
        csv_str = output.getvalue()
        output.close()
        
        return Response(
            content=csv_str,
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename=scamshot_report_{getattr(report, 'risk_band', 'unknown')}.csv",
            },
        )
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"CSV export error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to export CSV: {str(e)[:200]}")


# === OpenAPI Documentation ===
# FastAPI automatically generates OpenAPI/Swagger docs at /docs and /redoc

@app.get("/openapi.json", include_in_schema=False)
async def get_openapi_schema():
    """Get OpenAPI schema (for external documentation tools)."""
    return app.openapi()


# === Month 3+: SMTP Proxy Endpoints ===

@app.get("/proxy/stats")
async def get_proxy_stats(request: Request = None):
    """Get SMTP proxy statistics."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        # In production, would get from running proxy instance
        # For now, return placeholder stats
        return {
            "emails_processed": 0,
            "emails_blocked": 0,
            "emails_quarantined": 0,
            "emails_allowed": 0,
            "block_rate_percent": 0.0,
            "status": "not_running",
            "message": "SMTP proxy is not currently running. Use /proxy/start to start it.",
        }
    except Exception as e:
        logger.error(f"Proxy stats error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to get stats: {str(e)[:200]}")


@app.post("/proxy/start")
async def start_smtp_proxy(
    listen_host: str = Query(default="0.0.0.0"),
    listen_port: int = Query(default=2525, ge=1, le=65535),
    upstream_host: str = Query(default="127.0.0.1"),
    upstream_port: int = Query(default=25, ge=1, le=65535),
    block_high_risk: bool = Query(default=True),
    quarantine_threshold: int = Query(default=70, ge=0, le=100),
    request: Request = None,
):
    """Start SMTP proxy server."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        from scamshot.core.smtp_proxy import create_proxy_with_analysis
        import asyncio
        
        # Create and start proxy (would run in background in production)
        # For now, just return success
        proxy = await create_proxy_with_analysis(
            listen_host=listen_host,
            listen_port=listen_port,
            upstream_host=upstream_host,
            upstream_port=upstream_port,
            block_high_risk=block_high_risk,
            quarantine_threshold=quarantine_threshold,
        )
        
        # In production, would store proxy instance and run in background task
        # For now, return configuration
        return {
            "status": "configured",
            "listen_host": listen_host,
            "listen_port": listen_port,
            "upstream_host": upstream_host,
            "upstream_port": upstream_port,
            "block_high_risk": block_high_risk,
            "quarantine_threshold": quarantine_threshold,
            "message": "SMTP proxy configured. In production, this would start the proxy server.",
        }
    except Exception as e:
        logger.error(f"Proxy start error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to start proxy: {str(e)[:200]}")


@app.post("/proxy/stop")
async def stop_smtp_proxy(request: Request = None):
    """Stop SMTP proxy server."""
    # Check API key if required
    if settings.api_key_required and request:
        api_key = request.headers.get("X-API-Key")
        from scamshot.core.security import validate_api_key
        validate_api_key(api_key)
    
    try:
        # In production, would stop running proxy instance
        return {
            "status": "stopped",
            "message": "SMTP proxy stopped (or was not running).",
        }
    except Exception as e:
        logger.error(f"Proxy stop error: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to stop proxy: {str(e)[:200]}")
