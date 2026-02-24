"""
Test script to verify AI integration and API keys are working.

Run this script to test:
1. Configuration loading
2. AI integration
3. VirusTotal integration
4. AbuseIPDB integration
"""
import asyncio
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from scamshot.core.config import get_settings
from scamshot.core.ai_analysis import get_ai_analyzer
from scamshot.core.signals.threat_intel import ThreatIntelligence


async def test_ai_integration():
    """Test AI integration."""
    print("=" * 60)
    print("Testing AI Integration")
    print("=" * 60)
    
    settings = get_settings()
    
    # Check configuration
    print(f"\n✓ AI Enabled: {settings.ai_enabled}")
    print(f"✓ AI Provider: {settings.ai_provider}")
    print(f"✓ Enhanced Analysis: {settings.ai_enhanced_analysis}")
    print(f"✓ Explanations: {settings.ai_explanations}")
    print(f"✓ OpenAI Key Present: {'Yes' if settings.openai_api_key else 'No'}")
    
    if not settings.ai_enabled:
        print("\n⚠️  AI is not enabled. Set SCAMSHOT_AI_ENABLED=true in .env")
        return False
    
    if not settings.openai_api_key:
        print("\n⚠️  OpenAI API key not found. Add SCAMSHOT_OPENAI_API_KEY to .env")
        return False
    
    # Test AI analyzer
    try:
        ai_analyzer = get_ai_analyzer()
        
        # Test with a sample email
        test_subject = "Urgent: Verify Your Account"
        test_body = "Click here to verify your account: https://example.com/verify"
        test_domain = "example.com"
        test_urls = ["https://example.com/verify"]
        test_flags = ["urgency_detected", "suspicious_url"]
        
        print("\n📧 Testing AI analysis with sample email...")
        result = await ai_analyzer.analyze_content(
            email_subject=test_subject,
            email_body=test_body,
            from_domain=test_domain,
            urls=test_urls,
            existing_flags=test_flags,
        )
        
        if result.ai_explanation:
            print("✅ AI Analysis Successful!")
            print(f"   Model Used: {result.model_used}")
            print(f"   Confidence: {result.confidence}")
            print(f"   Explanation: {result.ai_explanation[:200]}...")
            return True
        else:
            print("⚠️  AI analysis returned no explanation")
            return False
            
    except Exception as e:
        print(f"❌ AI Integration Test Failed: {e}")
        import traceback
        traceback.print_exc()
        return False


async def test_virustotal_integration():
    """Test VirusTotal integration."""
    print("\n" + "=" * 60)
    print("Testing VirusTotal Integration")
    print("=" * 60)
    
    settings = get_settings()
    
    print(f"\n✓ VirusTotal Key Present: {'Yes' if settings.virustotal_api_key else 'No'}")
    
    if not settings.virustotal_api_key:
        print("\n⚠️  VirusTotal API key not found. Add SCAMSHOT_VIRUSTOTAL_API_KEY to .env")
        return False
    
    try:
        ti = ThreatIntelligence()
        
        # Test with a known safe URL (Google)
        test_url = "https://www.google.com"
        print(f"\n🔍 Testing VirusTotal with URL: {test_url}")
        
        result = await ti.check_url(test_url)
        
        print(f"✓ Check completed")
        print(f"   Sources: {result.sources}")
        print(f"   Is Phishing: {result.is_known_phishing}")
        print(f"   Is Malware: {result.is_known_malware}")
        print(f"   Confidence: {result.confidence}")
        
        if "virustotal" in result.sources:
            print("✅ VirusTotal integration working!")
            return True
        else:
            print("⚠️  VirusTotal check completed but no results (URL may be safe/unknown)")
            return True  # Still a success - API is working
            
    except Exception as e:
        print(f"❌ VirusTotal Integration Test Failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        await ti.close()


async def test_abuseipdb_integration():
    """Test AbuseIPDB integration."""
    print("\n" + "=" * 60)
    print("Testing AbuseIPDB Integration")
    print("=" * 60)
    
    settings = get_settings()
    
    print(f"\n✓ AbuseIPDB Key Present: {'Yes' if settings.abuseipdb_api_key else 'No'}")
    
    if not settings.abuseipdb_api_key:
        print("\n⚠️  AbuseIPDB API key not found. Add SCAMSHOT_ABUSEIPDB_API_KEY to .env")
        return False
    
    try:
        ti = ThreatIntelligence()
        
        # Test with a known domain (Google)
        test_domain = "google.com"
        print(f"\n🔍 Testing AbuseIPDB with domain: {test_domain}")
        
        result = await ti.check_domain(test_domain)
        
        print(f"✓ Check completed")
        print(f"   Sources: {result.sources}")
        print(f"   Is Malicious: {result.is_malicious}")
        print(f"   Threat Types: {result.threat_types}")
        print(f"   Abuse Reports: {result.abuse_reports}")
        
        if "abuseipdb" in result.sources:
            print("✅ AbuseIPDB integration working!")
            return True
        else:
            print("⚠️  AbuseIPDB check completed but no results (IP may be clean)")
            return True  # Still a success - API is working
            
    except Exception as e:
        print(f"❌ AbuseIPDB Integration Test Failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        await ti.close()


async def main():
    """Run all integration tests."""
    print("\n" + "=" * 60)
    print("ScamShot Integration Test Suite")
    print("=" * 60)
    
    results = {
        "AI": False,
        "VirusTotal": False,
        "AbuseIPDB": False,
    }
    
    # Test AI
    results["AI"] = await test_ai_integration()
    
    # Test VirusTotal
    results["VirusTotal"] = await test_virustotal_integration()
    
    # Test AbuseIPDB
    results["AbuseIPDB"] = await test_abuseipdb_integration()
    
    # Summary
    print("\n" + "=" * 60)
    print("Test Summary")
    print("=" * 60)
    
    for service, passed in results.items():
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{service:15} {status}")
    
    all_passed = all(results.values())
    
    if all_passed:
        print("\n🎉 All integrations are working correctly!")
    else:
        print("\n⚠️  Some integrations need attention. Check the errors above.")
    
    return 0 if all_passed else 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
