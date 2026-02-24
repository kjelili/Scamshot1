"""
Email Breach Checking Module

Uses Have I Been Pwned API to check if email addresses have been compromised.
FREE - No API key required (uses k-anonymity model for privacy).
"""
from __future__ import annotations

import hashlib
import logging
from typing import Optional, Dict, Any, List
import httpx
import asyncio

logger = logging.getLogger(__name__)


async def check_email_breach(email: str) -> Dict[str, Any]:
    """
    Check if email address has been in data breaches using Have I Been Pwned API.
    
    Uses k-anonymity model - only sends first 5 chars of SHA1 hash, never the full email.
    
    Args:
        email: Email address to check
        
    Returns:
        Dictionary with breach information
    """
    try:
        # Create SHA1 hash of email (lowercase)
        email_lower = email.lower().strip()
        email_hash = hashlib.sha1(email_lower.encode()).hexdigest().upper()
        
        # Get first 5 characters (k-anonymity)
        hash_prefix = email_hash[:5]
        hash_suffix = email_hash[5:]
        
        # Query Have I Been Pwned API
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(
                f"https://api.pwnedpasswords.com/range/{hash_prefix}",
                headers={"User-Agent": "ScamShot/1.0"}
            )
            
            if response.status_code == 200:
                # Response contains all hashes with this prefix
                # Format: SUFFIX:COUNT (one per line)
                lines = response.text.strip().split("\n")
                
                # Check if our hash suffix is in the results
                for line in lines:
                    if ":" in line:
                        suffix, count = line.split(":", 1)
                        if suffix == hash_suffix:
                            breach_count = int(count.strip())
                            
                            return {
                                "breached": True,
                                "breach_count": breach_count,
                                "source": "haveibeenpwned",
                                "details": {
                                    "message": f"Email found in {breach_count} data breach(es)",
                                    "severity": "high" if breach_count > 5 else "medium" if breach_count > 1 else "low",
                                }
                            }
                
                # Hash suffix not found = email not breached
                return {
                    "breached": False,
                    "breach_count": 0,
                    "source": "haveibeenpwned",
                }
            else:
                logger.debug(f"Have I Been Pwned API returned status {response.status_code}")
                return {
                    "breached": None,  # Unknown
                    "error": f"API returned status {response.status_code}",
                }
    
    except Exception as e:
        logger.debug(f"Email breach check failed: {e}")
        return {
            "breached": None,  # Unknown
            "error": str(e),
        }


async def check_domain_breach(domain: str) -> Dict[str, Any]:
    """
    Check if domain has been in data breaches.
    
    Args:
        domain: Domain to check
        
    Returns:
        Dictionary with breach information
    """
    try:
        # Have I Been Pwned also has a domain API, but it requires API key
        # For now, we'll use the email check for the domain
        # In the future, can add domain API if user gets free API key
        
        # For now, return that domain checking requires API key
        return {
            "breached": None,
            "message": "Domain breach checking requires Have I Been Pwned API key (free signup)",
            "source": "haveibeenpwned",
        }
    except Exception as e:
        logger.debug(f"Domain breach check failed: {e}")
        return {
            "breached": None,
            "error": str(e),
        }


async def check_email_reputation(email: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Check email reputation using EmailRep.io API.
    
    NOTE: This function is currently DISABLED due to API key authentication issues.
    EmailRep.io integration has been removed from the main pipeline.
    
    Args:
        email: Email address to check
        api_key: EmailRep.io API key (optional, but recommended)
        
    Returns:
        Dictionary with email reputation information
    """
    # EmailRep.io integration disabled
    return {
        "reputation": None,
        "message": "EmailRep.io integration disabled - API key authentication issues",
        "disabled": True,
    }
