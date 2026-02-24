"""
Quick script to check if API keys in .env are configured and working.

This script:
1. Checks if .env file exists
2. Verifies API keys are loaded from environment
3. Tests if API keys are actually working (optional)
"""
import sys
import io
from pathlib import Path

# Fix encoding for Windows console
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from scamshot.core.config import get_settings


def check_env_file():
    """Check if .env file exists."""
    env_path = project_root / ".env"
    if env_path.exists():
        print(f"✅ .env file found: {env_path}")
        return True
    else:
        print(f"❌ .env file not found: {env_path}")
        print(f"   Create it from env_example.txt")
        return False


def check_api_keys():
    """Check API key configuration."""
    settings = get_settings()
    
    print("\n" + "=" * 60)
    print("API Key Configuration Status")
    print("=" * 60)
    
    # OpenAI
    print("\n🤖 OpenAI AI Integration:")
    print(f"   Configured: {'✅ Yes' if settings.openai_api_key else '❌ No'}")
    if settings.openai_api_key:
        masked = f"{settings.openai_api_key[:4]}...{settings.openai_api_key[-4:]}"
        print(f"   Key: {masked}")
    print(f"   Enabled: {'✅ Yes' if settings.ai_enabled else '❌ No'}")
    print(f"   Provider: {settings.ai_provider or 'none'}")
    print(f"   Enhanced Analysis: {'✅ Yes' if settings.ai_enhanced_analysis else '❌ No'}")
    print(f"   Explanations: {'✅ Yes' if settings.ai_explanations else '❌ No'}")
    
    if settings.openai_api_key and not settings.ai_enabled:
        print("   ⚠️  Key is set but AI is disabled. Set SCAMSHOT_AI_ENABLED=true")
    
    # VirusTotal
    print("\n🛡️  VirusTotal Threat Intelligence:")
    print(f"   Configured: {'✅ Yes' if settings.virustotal_api_key else '❌ No'}")
    if settings.virustotal_api_key:
        masked = f"{settings.virustotal_api_key[:4]}...{settings.virustotal_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_VIRUSTOTAL_API_KEY to .env for URL reputation checks")
    
    # AbuseIPDB
    print("\n🌐 AbuseIPDB Threat Intelligence:")
    print(f"   Configured: {'✅ Yes' if settings.abuseipdb_api_key else '❌ No'}")
    if settings.abuseipdb_api_key:
        masked = f"{settings.abuseipdb_api_key[:4]}...{settings.abuseipdb_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_ABUSEIPDB_API_KEY to .env for IP reputation checks")
    
    # Safe Browsing
    print("\n🔍 Google Safe Browsing:")
    print(f"   Configured: {'✅ Yes' if settings.safe_browsing_api_key else '❌ No'}")
    if settings.safe_browsing_api_key:
        masked = f"{settings.safe_browsing_api_key[:4]}...{settings.safe_browsing_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_SAFE_BROWSING_API_KEY to .env for URL reputation checks")
    
    # EmailRep.io (DISABLED)
    print("\n📧 EmailRep.io Email Reputation:")
    print("   Status: ⚠️  DISABLED (API key authentication issues)")
    print("   Note: EmailRep.io integration has been removed from the pipeline")
    
    # URLScan.io
    print("\n🔗 URLScan.io URL Scanning:")
    print(f"   Configured: {'✅ Yes' if settings.urlscan_api_key else '❌ No'}")
    if settings.urlscan_api_key:
        masked = f"{settings.urlscan_api_key[:4]}...{settings.urlscan_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_URLSCAN_API_KEY to .env for URL scanning")
    
    # IPQualityScore
    print("\n⭐ IPQualityScore:")
    print(f"   Configured: {'✅ Yes' if settings.ipqualityscore_api_key else '❌ No'}")
    if settings.ipqualityscore_api_key:
        masked = f"{settings.ipqualityscore_api_key[:4]}...{settings.ipqualityscore_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_IPQUALITYSCORE_API_KEY to .env for fraud scoring")
    
    # Shodan
    print("\n🔎 Shodan IP Intelligence:")
    print(f"   Configured: {'✅ Yes' if settings.shodan_api_key else '❌ No'}")
    if settings.shodan_api_key:
        masked = f"{settings.shodan_api_key[:4]}...{settings.shodan_api_key[-4:]}"
        print(f"   Key: {masked}")
    else:
        print("   ⚠️  Add SCAMSHOT_SHODAN_API_KEY to .env for IP intelligence")
    
    # Summary
    print("\n" + "=" * 60)
    print("Summary")
    print("=" * 60)
    
    keys_configured = sum([
        bool(settings.openai_api_key),
        bool(settings.virustotal_api_key),
        bool(settings.abuseipdb_api_key),
        bool(settings.safe_browsing_api_key),
        # EmailRep.io disabled
        bool(settings.urlscan_api_key),
        bool(settings.ipqualityscore_api_key),
        bool(settings.shodan_api_key),
    ])
    
    print(f"Total API keys configured: {keys_configured}/7 (EmailRep.io disabled)")
    
    if keys_configured == 0:
        print("\n⚠️  No API keys configured. The app will work but with limited features:")
        print("   - Basic email analysis: ✅ Works")
        print("   - AI-powered analysis: ❌ Disabled")
        print("   - URL reputation checks: ⚠️  Limited (no external APIs)")
        print("   - IP reputation checks: ❌ Disabled")
    else:
        print("\n✅ API keys are configured!")
        if settings.ai_enabled and settings.openai_api_key:
            print("   - AI features: ✅ Enabled")
        if settings.virustotal_api_key or settings.safe_browsing_api_key:
            print("   - URL reputation: ✅ Enabled")
        if settings.abuseipdb_api_key:
            print("   - IP reputation: ✅ Enabled")
    
    return keys_configured > 0


def main():
    """Main function."""
    print("=" * 60)
    print("ScamShot API Key Configuration Checker")
    print("=" * 60)
    
    env_exists = check_env_file()
    if not env_exists:
        print("\n💡 Tip: Copy env_example.txt to .env and add your API keys")
        return 1
    
    keys_configured = check_api_keys()
    
    print("\n" + "=" * 60)
    print("Next Steps")
    print("=" * 60)
    print("\n1. To test if API keys are working (connectivity test), run:")
    print("   python test_all_api_keys.py")
    print("\n2. To test AI integration specifically, run:")
    print("   python test_ai_integration.py")
    print("\n3. Or check the API status endpoint:")
    print("   http://localhost:8000/api/status")
    print("\n4. Or use the web interface:")
    print("   http://localhost:8000")
    
    return 0 if keys_configured else 1


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
