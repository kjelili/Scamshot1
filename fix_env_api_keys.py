"""
Script to validate and fix API key formats in .env file.

This script:
1. Reads the .env file
2. Validates API key formats
3. Suggests fixes for malformed keys
"""
import sys
import io
import re
from pathlib import Path

# Fix encoding for Windows console
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

project_root = Path(__file__).parent
env_path = project_root / ".env"


def validate_emailrep_key(key: str) -> tuple[bool, str, str]:
    """
    Validate EmailRep.io API key format.
    Returns: (is_valid, cleaned_key, error_message)
    """
    if not key:
        return False, "", "Key is empty"
    
    # Check if it has URL parameters appended (common mistake)
    if '&' in key or '?' in key or 'url=' in key.lower():
        # Extract just the key part (before & or ?)
        cleaned = key.split('&')[0].split('?')[0].strip()
        if cleaned and len(cleaned) > 10:
            return False, cleaned, f"Key has URL parameters appended. Should be: {cleaned}"
        return False, "", "Key appears to have URL parameters but couldn't extract valid key"
    
    # EmailRep.io keys are typically alphanumeric, 20-50 chars
    if len(key) < 10:
        return False, key, "Key seems too short"
    
    if len(key) > 100:
        return False, key, "Key seems too long"
    
    return True, key, ""


def validate_ipqualityscore_key(key: str) -> tuple[bool, str, str]:
    """
    Validate IPQualityScore API key format.
    Returns: (is_valid, cleaned_key, error_message)
    """
    if not key:
        return False, "", "Key is empty"
    
    # Check if it has URL parameters appended
    if '&' in key or '?' in key:
        cleaned = key.split('&')[0].split('?')[0].strip()
        if cleaned and len(cleaned) > 10:
            return False, cleaned, f"Key has URL parameters appended. Should be: {cleaned}"
        return False, "", "Key appears to have URL parameters but couldn't extract valid key"
    
    # IPQualityScore keys are typically alphanumeric, 20-50 chars
    if len(key) < 10:
        return False, key, "Key seems too short"
    
    if len(key) > 100:
        return False, key, "Key seems too long"
    
    return True, key, ""


def analyze_env_file():
    """Analyze .env file for API key issues."""
    if not env_path.exists():
        print(f"❌ .env file not found: {env_path}")
        return
    
    print("=" * 70)
    print("API Key Format Validation")
    print("=" * 70)
    print(f"\n📄 Reading: {env_path}\n")
    
    issues = []
    fixes = {}
    
    with open(env_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    for i, line in enumerate(lines, 1):
        line = line.strip()
        
        # Skip comments and empty lines
        if not line or line.startswith('#'):
            continue
        
        # Check EmailRep.io key
        if line.startswith('SCAMSHOT_EMAILREP_API_KEY='):
            key_value = line.split('=', 1)[1].strip()
            is_valid, cleaned_key, error = validate_emailrep_key(key_value)
            
            if not is_valid:
                issues.append({
                    'line': i,
                    'key': 'SCAMSHOT_EMAILREP_API_KEY',
                    'current': key_value,
                    'fixed': cleaned_key,
                    'error': error
                })
                if cleaned_key:
                    fixes['SCAMSHOT_EMAILREP_API_KEY'] = cleaned_key
        
        # Check IPQualityScore key
        elif line.startswith('SCAMSHOT_IPQUALITYSCORE_API_KEY='):
            key_value = line.split('=', 1)[1].strip()
            is_valid, cleaned_key, error = validate_ipqualityscore_key(key_value)
            
            if not is_valid:
                issues.append({
                    'line': i,
                    'key': 'SCAMSHOT_IPQUALITYSCORE_API_KEY',
                    'current': key_value,
                    'fixed': cleaned_key,
                    'error': error
                })
                if cleaned_key:
                    fixes['SCAMSHOT_IPQUALITYSCORE_API_KEY'] = cleaned_key
    
    # Report issues
    if issues:
        print("⚠️  Issues Found:\n")
        for issue in issues:
            print(f"Line {issue['line']}: {issue['key']}")
            print(f"   Current: {issue['current'][:50]}...")
            print(f"   Error: {issue['error']}")
            if issue['fixed']:
                print(f"   ✅ Fixed: {issue['fixed']}")
            print()
        
        print("=" * 70)
        print("Recommended Fixes")
        print("=" * 70)
        print("\nUpdate your .env file with these corrected keys:\n")
        
        for key_name, fixed_value in fixes.items():
            print(f"{key_name}={fixed_value}")
        
        print("\n" + "=" * 70)
        print("Specific Issues:")
        print("=" * 70)
        
        # EmailRep.io specific
        emailrep_issue = next((i for i in issues if 'EMAILREP' in i['key']), None)
        if emailrep_issue:
            print("\n📧 EmailRep.io API Key Issue:")
            print(f"   Problem: The key has URL parameters appended")
            print(f"   Current: {emailrep_issue['current']}")
            print(f"   The key should ONLY be: {emailrep_issue['fixed']}")
            print(f"   Remove everything after '&' or '?'")
        
        # IPQualityScore specific
        ipqs_issue = next((i for i in issues if 'IPQUALITYSCORE' in i['key']), None)
        if ipqs_issue:
            print("\n⭐ IPQualityScore API Key Issue:")
            if ipqs_issue['fixed']:
                print(f"   Format looks OK: {ipqs_issue['fixed']}")
                print(f"   However, the API test showed it as invalid.")
                print(f"   This could mean:")
                print(f"   - The key is incorrect/expired")
                print(f"   - The key doesn't have API access enabled")
                print(f"   - You need to verify the key at https://www.ipqualityscore.com/")
            else:
                print(f"   Problem: {ipqs_issue['error']}")
        
        print("\n" + "=" * 70)
        print("How to Fix:")
        print("=" * 70)
        print("\n1. Open your .env file")
        print("2. Find the lines with the issues above")
        print("3. Replace them with the corrected values shown above")
        print("4. Save the file")
        print("5. Run: python test_all_api_keys.py")
        print("\n" + "=" * 70)
        
    else:
        print("✅ No format issues found in API keys!")
        print("\nHowever, if API tests are failing, the keys might be:")
        print("- Incorrect/expired")
        print("- Not activated in the service dashboard")
        print("- Missing required permissions")
        print("\nRun: python test_all_api_keys.py to test connectivity")
        print("=" * 70)


if __name__ == "__main__":
    analyze_env_file()
