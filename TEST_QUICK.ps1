# Quick API Test Script
# Tests basic API endpoints

$baseUrl = "http://localhost:8000"

Write-Host "Testing ScamShot API..." -ForegroundColor Cyan
Write-Host ""

# Test Health
Write-Host "1. Testing /health..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "$baseUrl/health" -Method GET
    Write-Host "   ✅ Health check: $($response.status)" -ForegroundColor Green
} catch {
    Write-Host "   ❌ Health check failed: $_" -ForegroundColor Red
}

# Test API Info
Write-Host "2. Testing /api/info..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "$baseUrl/api/info" -Method GET
    Write-Host "   ✅ API Info: Version $($response.version)" -ForegroundColor Green
} catch {
    Write-Host "   ❌ API Info failed: $_" -ForegroundColor Red
}

# Test History Stats
Write-Host "3. Testing /history/stats..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "$baseUrl/history/stats" -Method GET
    Write-Host "   ✅ History Stats: $($response.total_analyzed) analyzed" -ForegroundColor Green
} catch {
    Write-Host "   ❌ History Stats failed: $_" -ForegroundColor Red
}

# Test Proxy Stats
Write-Host "4. Testing /proxy/stats..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "$baseUrl/proxy/stats" -Method GET
    Write-Host "   ✅ Proxy Stats: $($response.status)" -ForegroundColor Green
} catch {
    Write-Host "   ❌ Proxy Stats failed: $_" -ForegroundColor Red
}

Write-Host ""
Write-Host "API Testing Complete!" -ForegroundColor Cyan
Write-Host ""
Write-Host "To test email analysis:" -ForegroundColor Yellow
Write-Host "  1. Open http://localhost:8000 in browser" -ForegroundColor White
Write-Host "  2. Paste an email and click Analyze" -ForegroundColor White
Write-Host "  3. See HOW_TO_TEST.md for detailed steps" -ForegroundColor White
