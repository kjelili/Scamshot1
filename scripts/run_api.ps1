$ErrorActionPreference = "Stop"

Set-Location -Path (Split-Path -Parent $PSScriptRoot)

if (Get-Command py -ErrorAction SilentlyContinue) {
  py -3.13 -m uvicorn api.app:app --reload
} else {
  python -m uvicorn api.app:app --reload
}


