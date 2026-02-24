"""
Simple Error Tracking Module

Optional integration with Sentry for error tracking.
Keeps the app simple - if Sentry is not configured, errors are just logged.
"""
from __future__ import annotations

import logging
import os
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

# Optional Sentry integration
_sentry_enabled = False
_sentry_client = None

try:
    sentry_dsn = os.getenv("SCAMSHOT_SENTRY_DSN")
    if sentry_dsn:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.logging import LoggingIntegration
        
        sentry_sdk.init(
            dsn=sentry_dsn,
            integrations=[
                FastApiIntegration(),
                LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
            ],
            traces_sample_rate=0.1,  # 10% of transactions
            environment=os.getenv("SCAMSHOT_ENVIRONMENT", "production"),
            release=os.getenv("SCAMSHOT_VERSION", "1.0.0"),
        )
        _sentry_enabled = True
        _sentry_client = sentry_sdk
        logger.info("Sentry error tracking enabled")
    else:
        logger.debug("Sentry not configured (SCAMSHOT_SENTRY_DSN not set)")
except ImportError:
    logger.debug("Sentry SDK not installed - error tracking disabled")
except Exception as e:
    logger.warning(f"Failed to initialize Sentry: {e}")


def capture_exception(error: Exception, context: Optional[Dict[str, Any]] = None) -> None:
    """
    Capture an exception for error tracking.
    
    Args:
        error: Exception to capture
        context: Additional context (user_id, request_id, etc.)
    """
    if _sentry_enabled and _sentry_client:
        try:
            with _sentry_client.push_scope() as scope:
                if context:
                    for key, value in context.items():
                        scope.set_context(key, value)
                _sentry_client.capture_exception(error)
        except Exception as e:
            logger.warning(f"Failed to capture exception in Sentry: {e}")
    
    # Always log locally
    logger.error(f"Exception: {error}", exc_info=True, extra=context or {})


def capture_message(message: str, level: str = "error", context: Optional[Dict[str, Any]] = None) -> None:
    """
    Capture a message for error tracking.
    
    Args:
        message: Message to capture
        level: Log level (error, warning, info)
        context: Additional context
    """
    if _sentry_enabled and _sentry_client:
        try:
            with _sentry_client.push_scope() as scope:
                if context:
                    for key, value in context.items():
                        scope.set_context(key, value)
                _sentry_client.capture_message(message, level=level)
        except Exception as e:
            logger.warning(f"Failed to capture message in Sentry: {e}")
    
    # Always log locally
    log_func = getattr(logger, level.lower(), logger.error)
    log_func(message, extra=context or {})


def is_enabled() -> bool:
    """Check if error tracking is enabled."""
    return _sentry_enabled
