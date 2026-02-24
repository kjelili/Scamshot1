from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Find the .env file (look in current dir and parent dirs)
def _find_env_file() -> Optional[str]:
    """Find .env file in current or parent directories."""
    current = Path.cwd()
    for _ in range(5):  # Check up to 5 levels up
        env_path = current / ".env"
        if env_path.exists():
            return str(env_path)
        current = current.parent
    return None


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables.

    Keep this intentionally small for MVP; add providers/features behind flags later.
    """

    model_config = SettingsConfigDict(
        env_prefix="SCAMSHOT_", 
        extra="ignore",
        env_file=_find_env_file(),
        env_file_encoding="utf-8",
    )

    # URL reputation (Google Safe Browsing v4)
    safe_browsing_api_key: Optional[str] = Field(default=None)
    safe_browsing_client_id: str = Field(default="scamshot")
    safe_browsing_client_version: str = Field(default="0.1.0")

    # Optional allowlist for corporate/known-good domains (comma-separated string)
    allowlist_domains: str = Field(default="")
    
    @property
    def allowlist_domains_list(self) -> List[str]:
        """Parse comma-separated allowlist domains into a list."""
        if not self.allowlist_domains:
            return []
        return [d.strip() for d in self.allowlist_domains.split(",") if d.strip()]

    # Network/DNS
    dns_timeout_seconds: float = Field(default=3.0)
    
    # High sensitivity mode (lower thresholds, higher weights for suspicious signals)
    high_sensitivity_mode: bool = Field(default=False)
    
    # Security settings
    api_key_required: bool = Field(default=False)
    api_keys: str = Field(default="")  # Comma-separated API keys
    
    @property
    def api_keys_list(self) -> List[str]:
        """Parse comma-separated API keys into a list."""
        if not self.api_keys:
            return []
        return [key.strip() for key in self.api_keys.split(",") if key.strip()]
    max_email_size_mb: float = Field(default=10.0)  # Max email size in MB
    rate_limit_per_minute: int = Field(default=60)  # Requests per minute per IP
    enable_cors: bool = Field(default=True)
    allowed_origins: str = Field(default="*")  # CORS origins (comma-separated)
    
    @property
    def allowed_origins_list(self) -> List[str]:
        """Parse comma-separated CORS origins into a list."""
        if not self.allowed_origins:
            return ["*"]
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]
    
    # AI Integration
    ai_provider: Optional[str] = Field(default=None)  # "openai" | "anthropic" | None
    openai_api_key: Optional[str] = Field(default=None)
    openai_model: str = Field(default="gpt-4o-mini")  # Model to use
    anthropic_api_key: Optional[str] = Field(default=None)
    anthropic_model: str = Field(default="claude-3-haiku-20240307")
    ai_enabled: bool = Field(default=False)  # Master switch for AI features
    ai_enhanced_analysis: bool = Field(default=False)  # Use AI for content analysis
    ai_explanations: bool = Field(default=False)  # Generate AI explanations
    
    # Threat Intelligence APIs
    virustotal_api_key: Optional[str] = Field(default=None)  # VirusTotal API key
    abuseipdb_api_key: Optional[str] = Field(default=None)  # AbuseIPDB API key
    
    # Additional Free APIs (no keys required, but can be configured)
    # APIs that require free signup:
    emailrep_api_key: Optional[str] = Field(default=None)  # EmailRep.io API key
    urlscan_api_key: Optional[str] = Field(default=None)  # URLScan.io API key
    ipqualityscore_api_key: Optional[str] = Field(default=None)  # IPQualityScore API key
    shodan_api_key: Optional[str] = Field(default=None)  # Shodan API key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


