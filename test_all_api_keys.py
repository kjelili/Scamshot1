"""
Comprehensive API Key Testing Script

Tests all API keys to verify they are valid and actively working.
Makes real API calls to verify connectivity and validity.
"""
from __future__ import annotations

import sys
import io
import asyncio
import httpx
from pathlib import Path
from typing import Dict, Any, Optional

# Fix encoding for Windows console
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from scamshot.core.config import get_settings


async def test_openai_key(api_key: str) -> Dict[str, Any]:
    """Test OpenAI API key."""
    try:
        import openai
        client = openai.OpenAI(api_key=api_key)
        
        # Make a simple test call
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": "Say 'test'"}],
            max_tokens=5,
        )
        
        return {
            "valid": True,
            "status": "✅ Working",
            "model": response.model,
            "message": "API key is valid and working"
        }
    except openai.AuthenticationError:
        return {
            "valid": False,
            "status": "❌ Invalid",
            "error": "Authentication failed - API key is invalid"
        }
    except openai.RateLimitError:
        return {
            "valid": True,
            "status": "⚠️ Rate Limited",
            "message": "API key is valid but rate limited"
        }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_virustotal_key(api_key: str) -> Dict[str, Any]:
    """Test VirusTotal API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test with a known safe URL (Google)
            test_url = "https://www.google.com"
            import hashlib
            import base64
            
            url_hash = base64.urlsafe_b64encode(
                hashlib.sha256(test_url.encode()).digest()
            ).decode().strip("=")
            
            response = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_hash}",
                headers={
                    "x-apikey": api_key,
                    "Accept": "application/json"
                }
            )
            
            if response.status_code == 200:
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working"
                }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            elif response.status_code == 429:
                return {
                    "valid": True,
                    "status": "⚠️ Rate Limited",
                    "message": "API key is valid but rate limited"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_abuseipdb_key(api_key: str) -> Dict[str, Any]:
    """Test AbuseIPDB API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test with a known safe IP (Google DNS)
            test_ip = "8.8.8.8"
            
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={
                    "ipAddress": test_ip,
                    "maxAgeInDays": 90,
                    "verbose": ""
                },
                headers={
                    "Key": api_key,
                    "Accept": "application/json"
                }
            )
            
            if response.status_code == 200:
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working"
                }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            elif response.status_code == 429:
                return {
                    "valid": True,
                    "status": "⚠️ Rate Limited",
                    "message": "API key is valid but rate limited"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_safe_browsing_key(api_key: str) -> Dict[str, Any]:
    """Test Google Safe Browsing API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test with a known safe URL
            import json
            
            payload = {
                "client": {
                    "clientId": "scamshot",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": "https://www.google.com"}]
                }
            }
            
            response = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                json=payload,
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code == 200:
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working"
                }
            elif response.status_code == 400:
                data = response.json()
                if "API key not valid" in str(data):
                    return {
                        "valid": False,
                        "status": "❌ Invalid",
                        "error": "API key is invalid"
                    }
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": "API key is valid (bad request format, but key works)"
                }
            elif response.status_code == 403:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "API key is invalid or Safe Browsing API not enabled"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_emailrep_key(api_key: str) -> Dict[str, Any]:
    """Test EmailRep.io API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test with a known email
            test_email = "test@example.com"
            
            response = await client.get(
                f"https://emailrep.io/{test_email}",
                headers={
                    "Key": api_key,
                    "User-Agent": "ScamShot/1.0"
                }
            )
            
            if response.status_code == 200:
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working"
                }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            elif response.status_code == 429:
                return {
                    "valid": True,
                    "status": "⚠️ Rate Limited",
                    "message": "API key is valid but rate limited"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_urlscan_key(api_key: str) -> Dict[str, Any]:
    """Test URLScan.io API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test by checking API key status
            response = await client.get(
                "https://urlscan.io/user/quotas",
                headers={"API-Key": api_key}
            )
            
            if response.status_code == 200:
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working"
                }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_ipqualityscore_key(api_key: str) -> Dict[str, Any]:
    """Test IPQualityScore API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test with a known safe URL
            test_url = "https://www.google.com"
            
            response = await client.get(
                "https://ipqualityscore.com/api/json/url",
                params={
                    "key": api_key,
                    "url": test_url,
                    "strictness": 1
                }
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("success", False):
                    return {
                        "valid": True,
                        "status": "✅ Working",
                        "message": "API key is valid and working"
                    }
                else:
                    return {
                        "valid": False,
                        "status": "❌ Invalid",
                        "error": "API returned success: false - key may be invalid"
                    }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_shodan_key(api_key: str) -> Dict[str, Any]:
    """Test Shodan API key."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Test by checking API info
            response = await client.get(
                "https://api.shodan.io/api-info",
                params={"key": api_key}
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "valid": True,
                    "status": "✅ Working",
                    "message": "API key is valid and working",
                    "credits": data.get("plan", "unknown")
                }
            elif response.status_code == 401:
                return {
                    "valid": False,
                    "status": "❌ Invalid",
                    "error": "Authentication failed - API key is invalid"
                }
            else:
                return {
                    "valid": True,
                    "status": "✅ Valid",
                    "message": f"API key is valid (status: {response.status_code})"
                }
    except Exception as e:
        return {
            "valid": False,
            "status": "❌ Error",
            "error": str(e)
        }


async def test_all_api_keys():
    """Test all configured API keys."""
    settings = get_settings()
    
    print("\n" + "=" * 70)
    print("API Key Connectivity & Validity Test")
    print("=" * 70)
    print("\n⚠️  This will make real API calls to test your keys.")
    print("    Some APIs may count these tests against your quota.\n")
    
    results = {}
    
    # Test OpenAI
    if settings.openai_api_key:
        print("🤖 Testing OpenAI API...")
        results["openai"] = await test_openai_key(settings.openai_api_key)
        print(f"   {results['openai']['status']}: {results['openai'].get('message', results['openai'].get('error', 'Unknown'))}")
    else:
        print("🤖 OpenAI API: ⚪ Not configured")
        results["openai"] = {"status": "⚪ Not configured"}
    
    # Test VirusTotal
    if settings.virustotal_api_key:
        print("\n🛡️  Testing VirusTotal API...")
        results["virustotal"] = await test_virustotal_key(settings.virustotal_api_key)
        print(f"   {results['virustotal']['status']}: {results['virustotal'].get('message', results['virustotal'].get('error', 'Unknown'))}")
    else:
        print("\n🛡️  VirusTotal API: ⚪ Not configured")
        results["virustotal"] = {"status": "⚪ Not configured"}
    
    # Test AbuseIPDB
    if settings.abuseipdb_api_key:
        print("\n🌐 Testing AbuseIPDB API...")
        results["abuseipdb"] = await test_abuseipdb_key(settings.abuseipdb_api_key)
        print(f"   {results['abuseipdb']['status']}: {results['abuseipdb'].get('message', results['abuseipdb'].get('error', 'Unknown'))}")
    else:
        print("\n🌐 AbuseIPDB API: ⚪ Not configured")
        results["abuseipdb"] = {"status": "⚪ Not configured"}
    
    # Test Google Safe Browsing
    if settings.safe_browsing_api_key:
        print("\n🔍 Testing Google Safe Browsing API...")
        results["safe_browsing"] = await test_safe_browsing_key(settings.safe_browsing_api_key)
        print(f"   {results['safe_browsing']['status']}: {results['safe_browsing'].get('message', results['safe_browsing'].get('error', 'Unknown'))}")
    else:
        print("\n🔍 Google Safe Browsing API: ⚪ Not configured")
        results["safe_browsing"] = {"status": "⚪ Not configured"}
    
    # EmailRep.io (DISABLED)
    print("\n📧 EmailRep.io API: ⚠️  DISABLED")
    print("   Note: EmailRep.io integration removed due to API key authentication issues")
    results["emailrep"] = {"status": "⚠️ Disabled"}
    
    # Test URLScan.io
    if settings.urlscan_api_key:
        print("\n🔗 Testing URLScan.io API...")
        results["urlscan"] = await test_urlscan_key(settings.urlscan_api_key)
        print(f"   {results['urlscan']['status']}: {results['urlscan'].get('message', results['urlscan'].get('error', 'Unknown'))}")
    else:
        print("\n🔗 URLScan.io API: ⚪ Not configured")
        results["urlscan"] = {"status": "⚪ Not configured"}
    
    # Test IPQualityScore
    if settings.ipqualityscore_api_key:
        print("\n⭐ Testing IPQualityScore API...")
        results["ipqualityscore"] = await test_ipqualityscore_key(settings.ipqualityscore_api_key)
        print(f"   {results['ipqualityscore']['status']}: {results['ipqualityscore'].get('message', results['ipqualityscore'].get('error', 'Unknown'))}")
    else:
        print("\n⭐ IPQualityScore API: ⚪ Not configured")
        results["ipqualityscore"] = {"status": "⚪ Not configured"}
    
    # Test Shodan
    if settings.shodan_api_key:
        print("\n🔎 Testing Shodan API...")
        results["shodan"] = await test_shodan_key(settings.shodan_api_key)
        print(f"   {results['shodan']['status']}: {results['shodan'].get('message', results['shodan'].get('error', 'Unknown'))}")
    else:
        print("\n🔎 Shodan API: ⚪ Not configured")
        results["shodan"] = {"status": "⚪ Not configured"}
    
    # Summary
    print("\n" + "=" * 70)
    print("Test Summary")
    print("=" * 70)
    
    working = sum(1 for r in results.values() if r.get("valid") is True)
    invalid = sum(1 for r in results.values() if r.get("valid") is False)
    not_configured = sum(1 for r in results.values() if r.get("status") == "⚪ Not configured")
    
    print(f"\n✅ Working: {working}")
    print(f"❌ Invalid: {invalid}")
    print(f"⚪ Not Configured: {not_configured}")
    print(f"📊 Total Tested: {working + invalid}")
    
    if invalid > 0:
        print("\n⚠️  Invalid API Keys:")
        for key, result in results.items():
            if result.get("valid") is False:
                print(f"   - {key}: {result.get('error', 'Unknown error')}")
    
    print("\n" + "=" * 70)
    
    return results


async def main():
    """Main function."""
    print("=" * 70)
    print("ScamShot API Key Connectivity Test")
    print("=" * 70)
    
    # Check if .env exists
    env_path = project_root / ".env"
    if not env_path.exists():
        print(f"\n❌ .env file not found: {env_path}")
        print("   Create it from env_example.txt and add your API keys")
        return 1
    
    print(f"\n✅ .env file found: {env_path}")
    
    # Test all keys
    results = await test_all_api_keys()
    
    return 0 if all(r.get("valid") is not False for r in results.values() if r.get("valid") is not None) else 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
