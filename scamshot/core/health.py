"""
Health Check Module - Simple and Reliable System Health Monitoring

Provides comprehensive health checks without external dependencies.
Keeps the app simple while ensuring reliability.
"""
from __future__ import annotations

import os
import psutil
import shutil
from pathlib import Path
from typing import Dict, Any, Optional
from datetime import datetime, timezone

logger = None
try:
    import logging
    logger = logging.getLogger(__name__)
except:
    pass


def check_disk_space(path: Path = None, min_free_gb: float = 1.0) -> Dict[str, Any]:
    """Check available disk space."""
    try:
        if path is None:
            path = Path.cwd()
        
        stat = shutil.disk_usage(path)
        free_gb = stat.free / (1024 ** 3)
        total_gb = stat.total / (1024 ** 3)
        used_percent = (stat.used / stat.total) * 100
        
        return {
            "status": "healthy" if free_gb >= min_free_gb else "warning",
            "free_gb": round(free_gb, 2),
            "total_gb": round(total_gb, 2),
            "used_percent": round(used_percent, 2),
            "min_required_gb": min_free_gb,
        }
    except Exception as e:
        if logger:
            logger.warning(f"Disk space check failed: {e}")
        return {
            "status": "error",
            "error": str(e),
        }


def check_memory(threshold_percent: float = 90.0) -> Dict[str, Any]:
    """Check system memory usage."""
    try:
        mem = psutil.virtual_memory()
        return {
            "status": "healthy" if mem.percent < threshold_percent else "warning",
            "used_percent": round(mem.percent, 2),
            "available_gb": round(mem.available / (1024 ** 3), 2),
            "total_gb": round(mem.total / (1024 ** 3), 2),
            "threshold_percent": threshold_percent,
        }
    except Exception as e:
        if logger:
            logger.warning(f"Memory check failed: {e}")
        return {
            "status": "error",
            "error": str(e),
        }


def check_data_directory(data_path: Path = None) -> Dict[str, Any]:
    """Check if data directory is accessible and writable."""
    try:
        if data_path is None:
            data_path = Path("data")
        
        # Check if directory exists
        if not data_path.exists():
            data_path.mkdir(parents=True, exist_ok=True)
        
        # Check if writable
        test_file = data_path / ".health_check"
        try:
            test_file.write_text("test")
            test_file.unlink()
            writable = True
        except:
            writable = False
        
        return {
            "status": "healthy" if writable else "error",
            "path": str(data_path),
            "exists": data_path.exists(),
            "writable": writable,
        }
    except Exception as e:
        if logger:
            logger.warning(f"Data directory check failed: {e}")
        return {
            "status": "error",
            "error": str(e),
        }


def check_external_apis() -> Dict[str, Any]:
    """Check external API availability (non-blocking, quick check)."""
    results = {}
    
    # Check OpenAI (if configured)
    try:
        from scamshot.core.config import get_settings
        settings = get_settings()
        
        if settings.openai_api_key:
            results["openai"] = {
                "status": "configured",
                "available": None,  # Don't actually ping to keep it fast
            }
        else:
            results["openai"] = {
                "status": "not_configured",
            }
        
        if settings.virustotal_api_key:
            results["virustotal"] = {
                "status": "configured",
            }
        else:
            results["virustotal"] = {
                "status": "not_configured",
            }
            
    except Exception as e:
        if logger:
            logger.debug(f"External API check failed: {e}")
        results["error"] = str(e)
    
    return results


def get_system_health() -> Dict[str, Any]:
    """
    Get comprehensive system health status.
    Simple, fast, and reliable - no external dependencies required.
    """
    health = {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": {},
    }
    
    # Disk space check
    disk = check_disk_space()
    health["checks"]["disk"] = disk
    if disk.get("status") == "error":
        health["status"] = "degraded"
    
    # Memory check
    memory = check_memory()
    health["checks"]["memory"] = memory
    if memory.get("status") == "error":
        health["status"] = "degraded"
    elif memory.get("status") == "warning" and health["status"] == "healthy":
        health["status"] = "warning"
    
    # Data directory check
    data_dir = check_data_directory()
    health["checks"]["data_directory"] = data_dir
    if data_dir.get("status") == "error":
        health["status"] = "unhealthy"
    
    # External APIs (non-blocking)
    health["checks"]["external_apis"] = check_external_apis()
    
    return health


def get_readiness() -> Dict[str, Any]:
    """
    Kubernetes readiness probe - checks if app is ready to serve traffic.
    """
    health = get_system_health()
    
    # App is ready if data directory is writable
    data_dir_status = health["checks"].get("data_directory", {}).get("status")
    
    return {
        "ready": data_dir_status == "healthy",
        "status": "ready" if data_dir_status == "healthy" else "not_ready",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def get_liveness() -> Dict[str, Any]:
    """
    Kubernetes liveness probe - checks if app is alive.
    """
    return {
        "alive": True,
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
