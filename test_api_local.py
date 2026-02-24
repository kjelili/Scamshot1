"""Test the API locally to identify errors."""
import requests
import json

BASE_URL = "http://localhost:8000"

print("Testing ScamShot API...\n")

# Test 1: Health check
print("1. Testing /health...")
try:
    response = requests.get(f"{BASE_URL}/health")
    print(f"   Status: {response.status_code}")
    print(f"   Response: {response.json()}\n")
except Exception as e:
    print(f"   ERROR: {e}\n")

# Test 2: Analyze endpoint
print("2. Testing /analyze...")
test_email = """From: test@example.com
To: user@example.com
Subject: Test Email
Date: Mon, 1 Jan 2024 12:00:00 +0000

This is a test email."""

try:
    response = requests.post(
        f"{BASE_URL}/analyze",
        json={"raw_email": test_email},
        headers={"Content-Type": "application/json"}
    )
    print(f"   Status: {response.status_code}")
    if response.status_code == 200:
        data = response.json()
        print(f"   ✅ Success! Risk Score: {data.get('risk_score', 'N/A')}")
        print(f"   Verdict: {data.get('verdict', 'N/A')}\n")
    else:
        print(f"   ❌ Error: {response.status_code}")
        try:
            error_data = response.json()
            print(f"   Error detail: {error_data.get('detail', 'Unknown error')}\n")
        except:
            print(f"   Error text: {response.text[:200]}\n")
except Exception as e:
    print(f"   ❌ Exception: {type(e).__name__}: {e}\n")
    import traceback
    traceback.print_exc()

print("Test completed!")
