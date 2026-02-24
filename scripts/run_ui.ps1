$ErrorActionPreference = "Stop"

Set-Location -Path (Split-Path -Parent $PSScriptRoot)

if (Get-Command py -ErrorAction SilentlyContinue) {
  py -3.13 -m streamlit run ui/streamlit_app.py
} else {
  python -m streamlit run ui/streamlit_app.py
}


