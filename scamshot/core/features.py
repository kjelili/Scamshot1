"""
Feature Flags and Complex Feature Isolation

This module isolates complex features to keep the core app simple.
Complex features can be enabled/disabled via environment variables.
"""
from __future__ import annotations

import os
from typing import Dict, Any
from scamshot.core.config import get_settings


class FeatureFlags:
    """
    Feature flags to enable/disable complex features.
    Keeps the app simple by making complex features optional.
    """
    
    def __init__(self):
        settings = get_settings()
        
        # Multi-tenant support (complex - isolate)
        self.multi_tenant = os.getenv("SCAMSHOT_MULTI_TENANT", "false").lower() == "true"
        
        # AI model fine-tuning (complex - isolate)
        self.ai_fine_tuning = os.getenv("SCAMSHOT_AI_FINE_TUNING", "false").lower() == "true"
        
        # Advanced forensics (complex - isolate)
        self.advanced_forensics = os.getenv("SCAMSHOT_ADVANCED_FORENSICS", "false").lower() == "true"
        
        # Real-time collaboration (complex - isolate)
        self.real_time_collaboration = os.getenv("SCAMSHOT_REAL_TIME_COLLAB", "false").lower() == "true"
        
        # Background job queue (optional - can use sync for simplicity)
        self.background_jobs = os.getenv("SCAMSHOT_BACKGROUND_JOBS", "false").lower() == "true"
        
        # Redis caching (optional - can use in-memory for simplicity)
        self.redis_cache = os.getenv("SCAMSHOT_REDIS_CACHE", "false").lower() == "true"
        
        # Database (SQLite by default, PostgreSQL optional)
        self.use_postgres = os.getenv("SCAMSHOT_USE_POSTGRES", "false").lower() == "true"
    
    def to_dict(self) -> Dict[str, Any]:
        """Get feature flags as dictionary."""
        return {
            "multi_tenant": self.multi_tenant,
            "ai_fine_tuning": self.ai_fine_tuning,
            "advanced_forensics": self.advanced_forensics,
            "real_time_collaboration": self.real_time_collaboration,
            "background_jobs": self.background_jobs,
            "redis_cache": self.redis_cache,
            "use_postgres": self.use_postgres,
        }


# Global feature flags instance
_feature_flags: FeatureFlags = None


def get_feature_flags() -> FeatureFlags:
    """Get feature flags instance."""
    global _feature_flags
    if _feature_flags is None:
        _feature_flags = FeatureFlags()
    return _feature_flags


def is_feature_enabled(feature: str) -> bool:
    """Check if a feature is enabled."""
    flags = get_feature_flags()
    return getattr(flags, feature, False)
