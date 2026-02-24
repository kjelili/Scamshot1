from __future__ import annotations

import asyncio
import json
import html
from datetime import datetime, timezone
from typing import Optional

import streamlit as st

from scamshot.core.pipeline import analyze_email
from scamshot.core.email_convert import convert_to_eml, is_msg_supported
from scamshot.core.feedback_store import get_feedback_store, FeedbackEntry
from scamshot.core.pdf_report import generate_pdf_report
from scamshot.core.analysis_history import get_analysis_history
from scamshot.core.explainability import explain_report
from scamshot.core.visualization import visualize_report
from scamshot.core.remediation import generate_remediation_plan
from scamshot.core.analytics import get_analytics_collector
from scamshot.core.community_intel import get_community_intel, ThreatPatternType
from scamshot.core.forensics import analyze_email_forensics
from scamshot.core.integrations.marketplace import get_integration_marketplace

# Page configuration
st.set_page_config(
    page_title="ScamShot • Email Threat Analysis",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Enhanced modern theme with responsive design
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');
    
    /* Design System - Modern & Accessible */
    :root {
        --bg-main: #f8fafc;
        --bg-card: #ffffff;
        --bg-secondary: #f1f5f9;
        --bg-gradient-start: #3b82f6;
        --bg-gradient-end: #8b5cf6;
        --border: #e2e8f0;
        --border-light: #f1f5f9;
        --text-primary: #0f172a;
        --text-secondary: #475569;
        --text-muted: #64748b;
        --text-light: #94a3b8;
        --accent-blue: #3b82f6;
        --accent-blue-dark: #2563eb;
        --accent-green: #22c55e;
        --accent-red: #ef4444;
        --accent-yellow: #f59e0b;
        --accent-purple: #8b5cf6;
        --shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.05);
        --shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        --shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -2px rgba(0, 0, 0, 0.05);
        --shadow-xl: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04);
        --radius-sm: 8px;
        --radius-md: 12px;
        --radius-lg: 16px;
        --radius-xl: 24px;
        --spacing-xs: 0.5rem;
        --spacing-sm: 0.75rem;
        --spacing-md: 1rem;
        --spacing-lg: 1.5rem;
        --spacing-xl: 2rem;
        --spacing-2xl: 3rem;
    }
    
    /* Base Styles */
    .stApp {
        background: var(--bg-main);
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    }
    
    .main .block-container {
        padding-top: 1rem;
        padding-bottom: 2rem;
        max-width: 1200px;
    }
    
    /* Typography System */
    h1, h2, h3, h4, h5, h6, p, span, div, label, button {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
        color: var(--text-primary) !important;
        letter-spacing: -0.01em;
    }
    
    /* Hide Streamlit defaults */
    #MainMenu, footer, header {visibility: hidden;}
    .stDeployButton {display: none;}
    
    /* Hero Section - Modern Landing Page */
    .hero-section {
        background: linear-gradient(135deg, var(--bg-gradient-start) 0%, var(--bg-gradient-end) 100%);
        border-radius: var(--radius-xl);
        padding: var(--spacing-2xl) var(--spacing-xl);
        margin-bottom: var(--spacing-2xl);
        text-align: center;
        box-shadow: var(--shadow-xl);
        position: relative;
        overflow: hidden;
    }
    
    .hero-section::before {
        content: '';
        position: absolute;
        top: -50%;
        right: -50%;
        width: 200%;
        height: 200%;
        background: radial-gradient(circle, rgba(255,255,255,0.1) 0%, transparent 70%);
        animation: pulse 8s ease-in-out infinite;
    }
    
    @keyframes pulse {
        0%, 100% { transform: scale(1); opacity: 0.5; }
        50% { transform: scale(1.1); opacity: 0.8; }
    }
    
    .hero-title {
        font-size: clamp(2rem, 5vw, 3.5rem);
        font-weight: 800;
        color: white !important;
        margin: 0 0 var(--spacing-md) 0;
        line-height: 1.1;
        position: relative;
        z-index: 1;
        text-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    
    .hero-subtitle {
        font-size: clamp(1rem, 2vw, 1.25rem);
        color: rgba(255,255,255,0.95) !important;
        margin: 0 0 var(--spacing-lg) 0;
        font-weight: 400;
        line-height: 1.6;
        position: relative;
        z-index: 1;
        max-width: 700px;
        margin-left: auto;
        margin-right: auto;
    }
    
    .hero-badge {
        display: inline-block;
        background: rgba(255,255,255,0.2);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(255,255,255,0.3);
        border-radius: 9999px;
        padding: var(--spacing-xs) var(--spacing-md);
        font-size: 0.875rem;
        font-weight: 600;
        color: white !important;
        margin-bottom: var(--spacing-lg);
        position: relative;
        z-index: 1;
    }
    
    /* Features Grid - Landing Page */
    .features-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
        gap: var(--spacing-lg);
        margin: var(--spacing-2xl) 0;
    }
    
    .feature-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: var(--spacing-xl);
        text-align: center;
        box-shadow: var(--shadow-sm);
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }
    
    .feature-card::before {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 4px;
        background: linear-gradient(90deg, var(--accent-blue), var(--accent-purple));
        transform: scaleX(0);
        transition: transform 0.3s ease;
    }
    
    .feature-card:hover {
        transform: translateY(-4px);
        box-shadow: var(--shadow-md);
        border-color: var(--accent-blue);
    }
    
    .feature-card:hover::before {
        transform: scaleX(1);
    }
    
    .feature-icon {
        font-size: 2.5rem;
        margin-bottom: var(--spacing-md);
        display: block;
    }
    
    .feature-title {
        font-size: 1.125rem;
        font-weight: 600;
        color: var(--text-primary) !important;
        margin: 0 0 var(--spacing-sm) 0;
    }
    
    .feature-description {
        font-size: 0.875rem;
        color: var(--text-secondary) !important;
        line-height: 1.6;
        margin: 0;
    }
    
    /* Input Section - Modern Design */
    .input-section {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: var(--spacing-xl);
        margin-bottom: var(--spacing-xl);
        box-shadow: var(--shadow-sm);
    }
    
    .input-section-title {
        font-size: 1.25rem;
        font-weight: 600;
        color: var(--text-primary) !important;
        margin: 0 0 var(--spacing-lg) 0;
        display: flex;
        align-items: center;
        gap: var(--spacing-sm);
    }
    
    /* Score Card - Enhanced */
    .score-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: var(--spacing-2xl);
        text-align: center;
        box-shadow: var(--shadow-md);
        margin: var(--spacing-xl) 0;
        position: relative;
        overflow: hidden;
    }
    
    .score-card::before {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 6px;
        background: linear-gradient(90deg, var(--accent-blue), var(--accent-purple));
    }
    
    .score-label {
        font-size: 0.75rem;
        font-weight: 700;
        color: var(--text-muted) !important;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-bottom: var(--spacing-sm);
    }
    
    .score-number {
        font-size: clamp(3rem, 8vw, 5rem);
        font-weight: 800;
        line-height: 1;
        margin: var(--spacing-md) 0;
        background: linear-gradient(135deg, var(--accent-blue), var(--accent-purple));
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
    }
    
    .score-max {
        color: var(--text-muted) !important;
        font-size: 1rem;
        font-weight: 500;
    }
    
    .verdict-pill {
        display: inline-block;
        padding: var(--spacing-sm) var(--spacing-lg);
        border-radius: 9999px;
        font-weight: 600;
        font-size: 0.875rem;
        margin-top: var(--spacing-md);
        box-shadow: var(--shadow-sm);
    }
    
    .verdict-safe {
        background: #dcfce7;
        color: #166534 !important;
    }
    
    .verdict-suspicious {
        background: #fef3c7;
        color: #92400e !important;
    }
    
    .verdict-danger {
        background: #fee2e2;
        color: #991b1b !important;
    }
    
    /* Stats Grid - Responsive */
    .stats-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
        gap: var(--spacing-md);
        margin: var(--spacing-xl) 0;
    }
    
    .stat-box {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: var(--spacing-lg);
        text-align: center;
        box-shadow: var(--shadow-sm);
        transition: all 0.2s ease;
    }
    
    .stat-box:hover {
        transform: translateY(-2px);
        box-shadow: var(--shadow-md);
    }
    
    .stat-value {
        font-size: 1.75rem;
        font-weight: 700;
        color: var(--text-primary) !important;
        line-height: 1.2;
    }
    
    .stat-label {
        font-size: 0.75rem;
        font-weight: 600;
        color: var(--text-muted) !important;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-top: var(--spacing-xs);
    }
    
    /* Section Headers */
    .section-title {
        font-size: 1.25rem;
        font-weight: 700;
        color: var(--text-primary) !important;
        margin: var(--spacing-2xl) 0 var(--spacing-lg) 0;
        padding-bottom: var(--spacing-md);
        border-bottom: 2px solid var(--border);
        display: flex;
        align-items: center;
        gap: var(--spacing-sm);
    }
    
    /* Indicator Cards */
    .indicator-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: var(--spacing-md) var(--spacing-lg);
        margin-bottom: var(--spacing-sm);
        box-shadow: var(--shadow-sm);
        transition: all 0.2s ease;
    }
    
    .indicator-card:hover {
        box-shadow: var(--shadow-md);
        transform: translateX(4px);
    }
    
    .indicator-header {
        display: flex;
        align-items: center;
        gap: var(--spacing-sm);
        margin-bottom: var(--spacing-xs);
        flex-wrap: wrap;
    }
    
    .indicator-title {
        font-weight: 600;
        color: var(--text-primary) !important;
        font-size: 0.95rem;
    }
    
    .severity-badge {
        display: inline-block;
        font-size: 0.65rem;
        font-weight: 700;
        padding: 0.2rem 0.5rem;
        border-radius: 4px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    .sev-high {
        background: #fee2e2;
        color: #991b1b !important;
    }
    
    .sev-medium {
        background: #fef3c7;
        color: #92400e !important;
    }
    
    .sev-low {
        background: #dbeafe;
        color: #1e40af !important;
    }
    
    .evidence-text {
        background: var(--bg-secondary);
        border-radius: var(--radius-sm);
        padding: var(--spacing-sm) var(--spacing-md);
        margin-top: var(--spacing-xs);
        font-size: 0.8rem;
        color: var(--text-secondary) !important;
        font-family: 'SF Mono', 'Monaco', 'Inconsolata', monospace !important;
        word-break: break-all;
        line-height: 1.5;
    }
    
    /* URL Cards */
    .url-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: var(--spacing-md) var(--spacing-lg);
        margin-bottom: var(--spacing-sm);
        box-shadow: var(--shadow-sm);
        transition: all 0.2s ease;
    }
    
    .url-card:hover {
        box-shadow: var(--shadow-md);
    }
    
    .url-text {
        font-family: 'SF Mono', 'Monaco', 'Inconsolata', monospace !important;
        font-size: 0.85rem;
        color: var(--accent-blue) !important;
        word-break: break-all;
        line-height: 1.5;
    }
    
    .url-flags {
        margin-top: var(--spacing-xs);
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-xs);
    }
    
    .url-flag {
        display: inline-block;
        font-size: 0.7rem;
        font-weight: 600;
        padding: 0.25rem 0.625rem;
        border-radius: 4px;
    }
    
    .flag-danger {
        background: #fee2e2;
        color: #991b1b !important;
    }
    
    .flag-warning {
        background: #fef3c7;
        color: #92400e !important;
    }
    
    .flag-info {
        background: #dbeafe;
        color: #1e40af !important;
    }
    
    .flag-neutral {
        background: var(--bg-secondary);
        color: var(--text-secondary) !important;
    }
    
    /* Auth Pills */
    .auth-container {
        display: flex;
        gap: var(--spacing-xs);
        flex-wrap: wrap;
        margin-top: var(--spacing-xs);
    }
    
    .auth-pill {
        display: inline-block;
        font-size: 0.8rem;
        font-weight: 600;
        padding: var(--spacing-xs) var(--spacing-sm);
        border-radius: var(--radius-sm);
    }
    
    .auth-pass {
        background: #dcfce7;
        color: #166534 !important;
    }
    
    .auth-fail {
        background: #fee2e2;
        color: #991b1b !important;
    }
    
    .auth-unknown {
        background: var(--bg-secondary);
        color: var(--text-secondary) !important;
    }
    
    /* Info Boxes */
    .info-box {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: var(--spacing-lg);
        box-shadow: var(--shadow-sm);
    }
    
    .info-label {
        font-size: 0.75rem;
        font-weight: 600;
        color: var(--text-muted) !important;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: var(--spacing-xs);
    }
    
    .info-value {
        font-family: 'SF Mono', 'Monaco', 'Inconsolata', monospace !important;
        font-size: 0.9rem;
        color: var(--text-primary) !important;
        background: var(--bg-secondary);
        padding: var(--spacing-xs) var(--spacing-sm);
        border-radius: var(--radius-sm);
        margin-bottom: var(--spacing-xs);
    }
    
    /* Streamlit Component Overrides */
    .stTextArea textarea {
        background: var(--bg-card) !important;
        border: 1px solid var(--border) !important;
        border-radius: var(--radius-md) !important;
        color: var(--text-primary) !important;
        font-family: 'SF Mono', monospace !important;
        font-size: 0.875rem !important;
        padding: var(--spacing-md) !important;
        transition: all 0.2s ease;
    }
    
    .stTextArea textarea:focus {
        border-color: var(--accent-blue) !important;
        box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.1) !important;
    }
    
    .stTextArea textarea::placeholder {
        color: var(--text-muted) !important;
    }
    
    .stFileUploader {
        background: var(--bg-card) !important;
        border: 2px dashed var(--border) !important;
        border-radius: var(--radius-md) !important;
        padding: var(--spacing-lg) !important;
        transition: all 0.2s ease;
    }
    
    .stFileUploader:hover {
        border-color: var(--accent-blue) !important;
        background: var(--bg-secondary) !important;
    }
    
    .stButton > button {
        background: linear-gradient(135deg, var(--accent-blue) 0%, var(--accent-blue-dark) 100%) !important;
        color: white !important;
        font-weight: 600 !important;
        font-size: 1rem !important;
        border: none !important;
        border-radius: var(--radius-md) !important;
        padding: var(--spacing-md) var(--spacing-xl) !important;
        box-shadow: var(--shadow-md) !important;
        transition: all 0.3s ease !important;
        width: 100%;
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, var(--accent-blue-dark) 0%, #1d4ed8 100%) !important;
        box-shadow: var(--shadow-lg) !important;
        transform: translateY(-2px);
    }
    
    [data-testid="stExpander"] {
        background: var(--bg-card) !important;
        border: 1px solid var(--border) !important;
        border-radius: var(--radius-md) !important;
        margin-bottom: var(--spacing-md) !important;
    }
    
    [data-testid="stExpander"] summary {
        font-weight: 600 !important;
        color: var(--text-primary) !important;
        padding: var(--spacing-md) !important;
    }
    
    [data-testid="stExpander"] summary span {
        color: var(--text-primary) !important;
    }
    
    [data-testid="stExpander"] svg,
    [data-testid="stExpander"] [data-testid="stIconMaterial"],
    [data-testid="stExpander"] .material-icons,
    [data-testid="stExpander"] summary svg,
    [data-testid="stExpander"] summary > div > div:first-child,
    [data-testid="stExpander"] summary > div > span:first-child,
    [data-testid="stExpander"] details > summary > div > div:first-child {
        display: none !important;
        visibility: hidden !important;
        width: 0 !important;
        height: 0 !important;
        overflow: hidden !important;
        font-size: 0 !important;
        line-height: 0 !important;
        opacity: 0 !important;
    }
    
    [data-testid="stMetricValue"] {
        color: var(--text-primary) !important;
        font-weight: 700 !important;
    }
    
    [data-testid="stMetricLabel"] {
        color: var(--text-secondary) !important;
        font-weight: 500 !important;
    }
    
    .stAlert > div {
        color: var(--text-primary) !important;
        border-radius: var(--radius-md) !important;
    }
    
    /* Score Breakdown */
    .score-breakdown {
        background: var(--bg-secondary);
        border-radius: var(--radius-md);
        padding: var(--spacing-lg) var(--spacing-xl);
        margin: var(--spacing-lg) auto;
        max-width: 800px;
    }
    
    .breakdown-title {
        font-size: 0.75rem;
        font-weight: 700;
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-bottom: var(--spacing-xs);
        text-align: center;
    }
    
    .breakdown-subtitle {
        font-size: 0.7rem;
        color: var(--text-light);
        text-align: center;
        margin-bottom: var(--spacing-md);
    }
    
    .breakdown-bars {
        display: flex;
        justify-content: center;
        gap: var(--spacing-sm);
        flex-wrap: wrap;
    }
    
    .breakdown-item {
        display: flex;
        flex-direction: column;
        align-items: center;
        min-width: 70px;
    }
    
    .breakdown-bar-container {
        width: 50px;
        height: 60px;
        background: #e9ecef;
        border-radius: var(--radius-sm);
        position: relative;
        overflow: hidden;
        display: flex;
        align-items: flex-end;
    }
    
    .breakdown-bar {
        width: 100%;
        border-radius: var(--radius-sm) var(--radius-sm) 0 0;
        transition: height 0.5s ease;
    }
    
    .breakdown-label {
        font-size: 0.7rem;
        font-weight: 600;
        color: var(--text-secondary);
        margin-top: var(--spacing-xs);
        text-align: center;
    }
    
    .breakdown-value {
        font-size: 0.7rem;
        font-weight: 700;
        color: var(--text-primary);
        position: absolute;
        top: 3px;
        left: 50%;
        transform: translateX(-50%);
    }
    
    /* Responsive Design */
    @media (max-width: 768px) {
        .main .block-container {
            padding-left: 1rem;
            padding-right: 1rem;
        }
        
        .hero-section {
            padding: var(--spacing-xl) var(--spacing-md);
        }
        
        .features-grid {
            grid-template-columns: 1fr;
            gap: var(--spacing-md);
        }
        
        .stats-grid {
            grid-template-columns: repeat(2, 1fr);
        }
        
        .score-card {
            padding: var(--spacing-xl);
        }
    }
    
    @media (max-width: 480px) {
        .stats-grid {
            grid-template-columns: 1fr;
        }
        
        .breakdown-bars {
            gap: var(--spacing-xs);
        }
        
        .breakdown-item {
            min-width: 60px;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Sidebar
with st.sidebar:
    st.markdown("### 🛡️ ScamShot")
    st.markdown("##### Version 0.4.0")
    st.markdown("---")
    
    # === PHASE 1: REAL-TIME THREAT DASHBOARD ===
    st.markdown("**📊 Real-Time Dashboard**")
    try:
        analytics = get_analytics_collector()
        summary = analytics.get_summary(hours=24)
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Last 24h", summary.total_analyzed, help="Emails analyzed in last 24 hours")
        with col2:
            st.metric("Threats", summary.total_threats_detected, 
                     delta=f"{summary.total_threats_detected - summary.total_safe}" if summary.total_analyzed > 0 else None,
                     help="Threats detected in last 24 hours")
        
        # Threat breakdown
        if summary.total_analyzed > 0:
            threat_rate = (summary.total_threats_detected / summary.total_analyzed * 100) if summary.total_analyzed > 0 else 0
            st.markdown(f"""
            <div style="font-size: 0.75rem; padding: 8px; background: #f1f5f9; border-radius: 8px; margin-top: 8px;">
                <div style="font-weight: 600; margin-bottom: 4px;">Threat Rate: {threat_rate:.1f}%</div>
                <div>
                    <span style="color: #22c55e;">●</span> Safe: {summary.total_safe} &nbsp;
                    <span style="color: #f59e0b;">●</span> Suspicious: {summary.suspicious_count} &nbsp;
                    <span style="color: #ef4444;">●</span> High Risk: {summary.high_risk_count}
                </div>
            </div>
            """, unsafe_allow_html=True)
            
            # Top threats
            if summary.top_threat_types:
                with st.expander("🔝 Top Threats (24h)", expanded=False):
                    for threat in summary.top_threat_types[:5]:
                        st.caption(f"• {threat.name}: {threat.count} ({threat.percentage:.1f}%)")
    except Exception as e:
        st.caption("Real-time dashboard unavailable")
    
    st.markdown("---")
    
    # Analysis Statistics (Historical)
    st.markdown("**📈 Historical Stats**")
    try:
        history = get_analysis_history()
        stats = history.get_stats()
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Total", stats["total_analyzed"], help="Total emails analyzed (all time)")
        with col2:
            st.metric("Avg Score", stats["avg_score"], help="Average threat score (all time)")
        
        # Mini risk distribution
        if stats["total_analyzed"] > 0:
            st.markdown(f"""
            <div style="font-size: 0.75rem; padding: 8px; background: #f1f5f9; border-radius: 8px; margin-top: 8px;">
                <span style="color: #22c55e;">●</span> Safe: {stats["safe_count"]} &nbsp;
                <span style="color: #f59e0b;">●</span> Suspicious: {stats["suspicious_count"]} &nbsp;
                <span style="color: #ef4444;">●</span> High Risk: {stats["high_risk_count"]}
            </div>
            """, unsafe_allow_html=True)
    except Exception:
        st.caption("No analysis history yet")
    
    st.markdown("---")
    
    # Recent Analysis History
    st.markdown("**📜 Recent Analyses**")
    try:
        history = get_analysis_history()
        recent = history.get_recent(5)
        
        if recent:
            for entry in recent:
                # Color code by risk
                if entry.risk_score >= 70:
                    badge_color = "#ef4444"
                    badge_text = "🚨"
                elif entry.risk_score >= 35:
                    badge_color = "#f59e0b"
                    badge_text = "⚠️"
                else:
                    badge_color = "#22c55e"
                    badge_text = "✅"
                
                subject_short = entry.email_subject[:25] + "..." if len(entry.email_subject) > 25 else entry.email_subject
                from_short = entry.email_from[:20] + "..." if len(entry.email_from) > 20 else entry.email_from
                
                st.markdown(f"""
                <div style="font-size: 0.75rem; padding: 8px; background: #f8fafc; border-radius: 6px; margin-bottom: 6px; border-left: 3px solid {badge_color};">
                    <div style="font-weight: 600;">{badge_text} {subject_short}</div>
                    <div style="color: #64748b;">From: {from_short}</div>
                    <div style="color: #94a3b8;">Score: {entry.risk_score}/100</div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.caption("No analyses yet")
    except Exception:
        st.caption("History unavailable")
    
    st.markdown("---")
    
    st.markdown("**🎓 Training Mode**")
    st.markdown("_Learn to spot phishing!_")
    st.markdown("[Launch Training →](http://localhost:8000/docs#/default/get_challenge_training_challenge_get)")
    st.markdown("---")
    
    st.markdown("**📁 Supported Formats:**")
    formats = "`.eml` `.txt`"
    if is_msg_supported():
        formats += " `.msg`"
    st.markdown(formats)
    st.markdown("---")
    
    # Collapsible detection modules
    with st.expander("🔍 Detection Modules", expanded=False):
        st.markdown("""
        - 🌐 URL Intelligence
        - 👤 Sender Verification  
        - 🔐 Header Authentication
        - 📝 Content Analysis
        - 💼 BEC Detection
        - 💰 Crypto Scam Detection
        - 📋 Campaign Fingerprinting
        - 🌍 Multi-Language Detection
        - 🎯 Context Classification
        - 📊 Confidence Scoring
        """)

# Initialize session state for results
if 'report' not in st.session_state:
    st.session_state.report = None

# Landing Page Hero Section (only show when no report)
if st.session_state.report is None:
    st.markdown(
        """
        <div class="hero-section">
            <div class="hero-badge">🛡️ Enterprise Email Security</div>
            <h1 class="hero-title">ScamShot</h1>
            <p class="hero-subtitle">
                Advanced AI-powered email threat analysis and phishing detection. 
                Protect your organization with real-time security intelligence, 
                comprehensive risk scoring, and actionable insights.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    
    # Features Grid
    st.markdown(
        """
        <div class="features-grid">
            <div class="feature-card">
                <span class="feature-icon">🚨</span>
                <h3 class="feature-title">BEC Detection</h3>
                <p class="feature-description">Identify Business Email Compromise attacks with advanced behavioral analysis</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">💰</span>
                <h3 class="feature-title">Crypto Scam Detection</h3>
                <p class="feature-description">Detect cryptocurrency and wallet phishing attempts automatically</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">📋</span>
                <h3 class="feature-title">Campaign Fingerprinting</h3>
                <p class="feature-description">Track and identify phishing campaigns across your organization</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">🌍</span>
                <h3 class="feature-title">Multi-Language Support</h3>
                <p class="feature-description">Detect threats in multiple languages with advanced NLP</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">🎯</span>
                <h3 class="feature-title">Context-Aware Analysis</h3>
                <p class="feature-description">Reduce false positives with intelligent context classification</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">🔐</span>
                <h3 class="feature-title">Authentication Validation</h3>
                <p class="feature-description">Comprehensive SPF, DKIM, and DMARC verification</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    
    # Input Section
    st.markdown('<div class="input-section-title">📧 Analyze Your Email</div>', unsafe_allow_html=True)
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("**📁 Upload Email File**")
        supported_types = ["eml", "txt"]
        if is_msg_supported():
            supported_types.append("msg")
        uploaded = st.file_uploader(
            "Upload email file", 
            type=supported_types, 
            label_visibility="collapsed",
            help="Supported formats: .eml, .txt" + (", .msg (Outlook)" if is_msg_supported() else "")
        )
    
    with col2:
        st.markdown("**📝 Paste Raw Email**")
        raw = st.text_area(
            "Paste email", 
            height=150, 
            placeholder="Paste full email source including headers...", 
            label_visibility="collapsed"
        )
    
    # Analyze button
    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        analyze_button = st.button("🔍 Analyze Email", type="primary", use_container_width=True)

else:
    # Show header when report exists
    st.markdown(
        """
        <div class="hero-section" style="padding: 1.5rem 2rem; margin-bottom: 1.5rem;">
            <h1 class="hero-title" style="font-size: 2rem; margin: 0;">🛡️ ScamShot</h1>
            <p class="hero-subtitle" style="font-size: 0.95rem; margin: 0.5rem 0 0 0;">Email Threat Analysis Results</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    
    # Input section (collapsed when report exists)
    uploaded = None
    raw = None
    analyze_button = False
    
    with st.expander("📧 Analyze Another Email", expanded=False):
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("**📁 Upload Email File**")
            supported_types = ["eml", "txt"]
            if is_msg_supported():
                supported_types.append("msg")
            uploaded = st.file_uploader(
                "Upload email file", 
                type=supported_types, 
                label_visibility="collapsed",
                key="upload_retry"
            )
        
        with col2:
            st.markdown("**📝 Paste Raw Email**")
            raw = st.text_area(
                "Paste email", 
                height=150, 
                placeholder="Paste full email source including headers...", 
                label_visibility="collapsed",
                key="raw_retry"
            )
        
        col1, col2, col3 = st.columns([1, 1, 1])
        with col2:
            analyze_button = st.button("🔍 Analyze Email", type="primary", use_container_width=True, key="analyze_retry")

# Analysis - run when button is clicked
if analyze_button:
    if not uploaded and not raw:
        st.warning("Please upload an email file (.eml, .txt, .msg) or paste raw email content.")
    else:
        # Create progress container
        progress_container = st.empty()
        status_container = st.empty()
        
        # Show analysis progress
        progress_steps = [
            ("📨 Parsing email headers...", 10),
            ("🔐 Checking authentication (SPF/DKIM)...", 25),
            ("🔗 Analyzing URLs & links...", 40),
            ("🌐 Checking domain reputation...", 55),
            ("📝 Scanning content patterns...", 70),
            ("🎭 Detecting social engineering...", 85),
            ("📊 Calculating risk score...", 95),
        ]
        
        try:
            progress_bar = progress_container.progress(0)
            
            for step_text, progress_val in progress_steps:
                status_container.markdown(f"<div style='text-align: center; color: #64748b; font-size: 0.9rem;'>{step_text}</div>", unsafe_allow_html=True)
                progress_bar.progress(progress_val)
                import time
                time.sleep(0.15)  # Brief pause for visual feedback
            
            # Run actual analysis
            if uploaded is not None:
                # Convert file to RFC822 format if needed (.msg → .eml)
                file_content = uploaded.getvalue()
                filename = uploaded.name or "email.eml"
                
                eml_bytes, error = convert_to_eml(file_content, filename)
                if error:
                    st.error(f"File conversion failed: {error}")
                    st.session_state.report = None
                else:
                    st.session_state.report = asyncio.run(analyze_email(eml_bytes=eml_bytes))
            else:
                st.session_state.report = asyncio.run(analyze_email(raw=raw))
            
            progress_bar.progress(100)
            status_container.markdown("<div style='text-align: center; color: #22c55e; font-size: 0.9rem;'>✅ Analysis complete!</div>", unsafe_allow_html=True)
            import time
            time.sleep(0.3)
            
        except Exception as e:
            st.error(f"Analysis failed: {str(e)}")
            st.exception(e)
            st.session_state.report = None
        finally:
            # Clear progress indicators
            progress_container.empty()
            status_container.empty()
            st.rerun()

# Display results if we have them
if st.session_state.report is not None:
    report = st.session_state.report
    
    st.markdown("---")
    
    # Determine colors and verdict
    if report.risk_band == "high":
        score_color = "#ef4444"
        verdict_class = "verdict-danger"
        verdict_text = "🚨 High Risk"
    elif report.risk_band == "medium":
        score_color = "#f59e0b"
        verdict_class = "verdict-suspicious"
        verdict_text = "⚠️ Suspicious"
    else:
        score_color = "#22c55e"
        verdict_class = "verdict-safe"
        verdict_text = "✅ Safe"
    
    # Score display
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown(
            f"""
            <div class="score-card">
                <div class="score-label">THREAT SCORE</div>
                <div class="score-number" style="color: {score_color};">{report.risk_score}</div>
                <div class="score-max">out of 100</div>
                <div class="verdict-pill {verdict_class}">{verdict_text}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    
    # === SCORE BREAKDOWN ===
    # Calculate contribution from each category based on indicators
    auth_score = 0
    url_score = 0
    content_score = 0
    html_score = 0
    behavioral_score = 0
    sender_score = 0
    
    # Analyze indicators to estimate category scores
    for ind in report.indicators:
        ind_id = ind.id.lower() if ind.id else ""
        ind_title = ind.title.lower() if ind.title else ""
        sev_score = 15 if ind.severity == "high" else 8 if ind.severity == "medium" else 3 if ind.severity == "low" else 0
        
        # Skip info-level indicators
        if ind.severity == "info":
            continue
        
        # Authentication related
        if any(x in ind_id for x in ['spf', 'dkim', 'dmarc', 'header_auth', 'authentication', 'no_auth', 'message_id', 'suspicious_header']):
            auth_score += sev_score
        # URL related
        elif any(x in ind_id for x in ['url', 'link', 'domain_threat', 'shortener', 'unknown_domain']):
            url_score += sev_score
        # Content related
        elif any(x in ind_id for x in ['credential', 'payment', 'urgency', 'artifact', 'content']):
            content_score += sev_score
        # HTML related
        elif any(x in ind_id for x in ['html', 'hidden_text', 'script', 'obfuscat', 'tracking']):
            html_score += sev_score
        # Behavioral/BEC related
        elif any(x in ind_id for x in ['behavioral', 'bec', 'social_eng', 'evasion', 'template', 'phishing_template', 'campaign']):
            behavioral_score += sev_score
        # Sender/Impersonation related
        elif any(x in ind_id for x in ['sender', 'from_domain', 'reply', 'typosquat', 'lookalike', 'impersonation_flag']):
            sender_score += sev_score
        # Catch remaining high/medium severity indicators
        elif sev_score >= 8:
            # Try to categorize by title keywords
            if any(x in ind_title for x in ['auth', 'spf', 'dkim']):
                auth_score += sev_score
            elif any(x in ind_title for x in ['url', 'link', 'domain']):
                url_score += sev_score
            elif any(x in ind_title for x in ['credential', 'password', 'payment']):
                content_score += sev_score
            elif any(x in ind_title for x in ['html', 'hidden', 'script']):
                html_score += sev_score
            elif any(x in ind_title for x in ['impersonat', 'spoof', 'sender']):
                sender_score += sev_score
            else:
                behavioral_score += sev_score  # Default bucket for uncategorized
    
    # Also add scores from analysis modules
    html_analysis = getattr(report, 'html_analysis', None)
    if html_analysis:
        html_score += getattr(html_analysis, 'risk_score', 0) or getattr(html_analysis, 'risk_score_contribution', 0) or 0
    
    behavioral_analysis = getattr(report, 'behavioral_analysis', None)
    if behavioral_analysis:
        behavioral_score += getattr(behavioral_analysis, 'behavioral_score', 0) or 0
    
    advanced_content = getattr(report, 'advanced_content', None)
    if advanced_content:
        content_score += getattr(advanced_content, 'risk_score', 0) or 0
    
    # Calculate raw total for normalization
    raw_total = auth_score + url_score + content_score + html_score + behavioral_score + sender_score
    
    # Normalize scores to match actual threat score
    if raw_total > 0 and report.risk_score > 0:
        scale_factor = report.risk_score / raw_total
        auth_score = int(auth_score * scale_factor)
        url_score = int(url_score * scale_factor)
        content_score = int(content_score * scale_factor)
        html_score = int(html_score * scale_factor)
        behavioral_score = int(behavioral_score * scale_factor)
        sender_score = int(sender_score * scale_factor)
        
        # Handle rounding - add remainder to largest category
        normalized_total = auth_score + url_score + content_score + html_score + behavioral_score + sender_score
        remainder = report.risk_score - normalized_total
        
        if remainder != 0:
            scores = [
                ('auth', auth_score), ('url', url_score), ('content', content_score),
                ('html', html_score), ('behavioral', behavioral_score), ('sender', sender_score)
            ]
            largest = max(scores, key=lambda x: x[1])
            if largest[0] == 'auth':
                auth_score += remainder
            elif largest[0] == 'url':
                url_score += remainder
            elif largest[0] == 'content':
                content_score += remainder
            elif largest[0] == 'html':
                html_score += remainder
            elif largest[0] == 'behavioral':
                behavioral_score += remainder
            elif largest[0] == 'sender':
                sender_score += remainder
    
    # Only show categories that contribute
    categories = []
    if auth_score > 0:
        categories.append(("🔐 Auth", auth_score, "#e74c3c"))
    if url_score > 0:
        categories.append(("🔗 URLs", url_score, "#9b59b6"))
    if content_score > 0:
        categories.append(("📝 Content", content_score, "#e67e22"))
    if html_score > 0:
        categories.append(("🌐 HTML", html_score, "#3498db"))
    if behavioral_score > 0:
        categories.append(("🎭 Behavior", behavioral_score, "#1abc9c"))
    if sender_score > 0:
        categories.append(("👤 Sender", sender_score, "#f39c12"))
    
    # Show score breakdown if there are contributing categories
    if categories and report.risk_score > 0:
        st.markdown("""
        <style>
        .score-breakdown {
            background: #f8f9fa;
            border-radius: 12px;
            padding: 15px 20px;
            margin: 15px auto;
            max-width: 700px;
        }
        .breakdown-title {
            font-size: 12px;
            font-weight: 600;
            color: #6c757d;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 4px;
            text-align: center;
        }
        .breakdown-subtitle {
            font-size: 10px;
            color: #adb5bd;
            text-align: center;
            margin-bottom: 12px;
        }
        .breakdown-bars {
            display: flex;
            justify-content: center;
            gap: 8px;
            flex-wrap: wrap;
        }
        .breakdown-item {
            display: flex;
            flex-direction: column;
            align-items: center;
            min-width: 70px;
        }
        .breakdown-bar-container {
            width: 50px;
            height: 60px;
            background: #e9ecef;
            border-radius: 6px;
            position: relative;
            overflow: hidden;
            display: flex;
            align-items: flex-end;
        }
        .breakdown-bar {
            width: 100%;
            border-radius: 6px 6px 0 0;
            transition: height 0.3s ease;
        }
        .breakdown-label {
            font-size: 10px;
            font-weight: 600;
            color: #495057;
            margin-top: 5px;
            text-align: center;
        }
        .breakdown-value {
            font-size: 11px;
            font-weight: 700;
            color: #212529;
            position: absolute;
            top: 3px;
            left: 50%;
            transform: translateX(-50%);
        }
        </style>
        """, unsafe_allow_html=True)
        
        # Build the breakdown bars HTML
        max_score = max(score for _, score, _ in categories) if categories else 1
        bars_items = []
        for label, score, color in categories:
            bar_height = min(int((score / max_score) * 100), 100) if max_score > 0 else 0
            bars_items.append(
                f'<div class="breakdown-item">'
                f'<div class="breakdown-bar-container">'
                f'<div class="breakdown-value">+{score}</div>'
                f'<div class="breakdown-bar" style="height: {bar_height}%; background: {color};"></div>'
                f'</div>'
                f'<div class="breakdown-label">{label}</div>'
                f'</div>'
            )
        
        bars_html = "".join(bars_items)
        
        breakdown_html = f"""
        <div class="score-breakdown">
            <div class="breakdown-title">SCORE BREAKDOWN</div>
            <div class="breakdown-subtitle">Proportional contribution to the {report.risk_score}-point threat score</div>
            <div class="breakdown-bars">{bars_html}</div>
        </div>
        """
        
        st.markdown(breakdown_html, unsafe_allow_html=True)
    
    # Stats grid
    composite_risk = getattr(report.header_auth, 'composite_risk', 'unknown')
    artifacts = getattr(report.content, 'artifacts_requested', [])
    
    # Determine auth status more accurately
    dkim_present = getattr(report.header_auth, 'dkim_present', False)
    spf_observed = getattr(report.header_auth, 'spf_observed', None)
    auth_results = getattr(report.header_auth, 'authentication_results', [])
    
    has_any_auth = dkim_present or (spf_observed and spf_observed.lower() in ['pass', 'softfail']) or bool(auth_results)
    auth_ok = composite_risk == 'low' and has_any_auth
    
    has_no_auth_indicator = any(
        'no_authentication' in str(ind.evidence) or 'no authentication' in ind.title.lower()
        for ind in report.indicators
    )
    if has_no_auth_indicator:
        auth_ok = False
    
    auth_symbol = '✓' if auth_ok else '✗'
    auth_color = 'color: #10b981;' if auth_ok else 'color: #ef4444;'
    
    st.markdown(
        f"""
        <div class="stats-grid">
            <div class="stat-box">
                <div class="stat-value">{len(report.indicators)}</div>
                <div class="stat-label">Indicators</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{len(report.urls)}</div>
                <div class="stat-label">URLs Found</div>
            </div>
            <div class="stat-box">
                <div class="stat-value" style="{auth_color}">{auth_symbol}</div>
                <div class="stat-label">Auth Status</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{len(artifacts) if artifacts else 0}</div>
                <div class="stat-label">Artifacts</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    
    # Security Indicators
    if report.indicators:
        st.markdown('<div class="section-title">🚩 Security Indicators</div>', unsafe_allow_html=True)
        
        high = [i for i in report.indicators if i.severity == "high"]
        medium = [i for i in report.indicators if i.severity == "medium"]
        low = [i for i in report.indicators if i.severity in ("low", "info")]
        
        for indicators, sev_class in [(high, "high"), (medium, "medium"), (low, "low")]:
            for ind in indicators:
                evidence_html = ""
                if ind.evidence:
                    evidence_items = "".join([f'<div class="evidence-text">{ev[:200]}{"..." if len(ev) > 200 else ""}</div>' for ev in ind.evidence[:2]])
                    evidence_html = evidence_items
                
                st.markdown(
                    f"""
                    <div class="indicator-card">
                        <div class="indicator-header">
                            <span class="severity-badge sev-{sev_class}">{ind.severity.upper()}</span>
                            <span class="indicator-title">{ind.title}</span>
                        </div>
                        {evidence_html}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
    
    # URL Analysis
    if report.urls:
        st.markdown('<div class="section-title">🔗 URL Analysis</div>', unsafe_allow_html=True)
        
        for url in report.urls:
            flags = []
            if getattr(url, 'is_unknown_domain', False):
                flags.append('<span class="url-flag flag-danger">UNKNOWN DOMAIN</span>')
            if getattr(url, 'is_newly_registered', False):
                flags.append('<span class="url-flag flag-warning">NEW DOMAIN</span>')
            if getattr(url, 'link_text_mismatch', False):
                flags.append('<span class="url-flag flag-danger">LINK MISMATCH</span>')
            if getattr(url, 'is_obfuscated', False):
                flags.append('<span class="url-flag flag-warning">OBFUSCATED</span>')
            if getattr(url, 'is_shortener', False):
                flags.append('<span class="url-flag flag-info">SHORTENER</span>')
            
            rep_class = "flag-danger" if url.reputation.verdict == "malicious" else "flag-warning" if url.reputation.verdict == "suspicious" else "flag-neutral"
            flags_html = "".join(flags)
            verdict_text = url.reputation.verdict.upper()
            
            url_card_html = f'<div class="url-card"><div class="url-text">{url.url}</div><div class="url-flags"><span class="url-flag {rep_class}">{verdict_text}</span>{flags_html}</div></div>'
            st.markdown(url_card_html, unsafe_allow_html=True)
    
    # Sender & Authentication
    st.markdown('<div class="section-title">👤 Sender & Authentication</div>', unsafe_allow_html=True)
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("**Sender Information**")
        if report.sender_domain.from_domain:
            st.markdown(f'<div class="info-value">From: {report.sender_domain.from_domain}</div>', unsafe_allow_html=True)
        if report.sender_domain.reply_to_domain:
            st.markdown(f'<div class="info-value">Reply-To: {report.sender_domain.reply_to_domain}</div>', unsafe_allow_html=True)
        if report.sender_domain.return_path_domain:
            st.markdown(f'<div class="info-value">Return-Path: {report.sender_domain.return_path_domain}</div>', unsafe_allow_html=True)
        
        lookalike = getattr(report.sender_domain, 'lookalike_flags', [])
        impersonation = getattr(report.sender_domain, 'impersonation_flags', [])
        
        if impersonation:
            for f in impersonation:
                st.error(f"🚨 {f}")
        if lookalike:
            for f in lookalike:
                st.warning(f"⚠️ {f}")
        if not lookalike and not impersonation:
            st.success("✓ No sender anomalies")
    
    with col2:
        st.markdown("**Authentication**")
        spf = report.header_auth.spf_observed or "unknown"
        dkim = "present" if report.header_auth.dkim_present else "missing"
        
        spf_class = "auth-pass" if spf == "pass" else "auth-fail" if spf in ("fail", "softfail") else "auth-unknown"
        dkim_class = "auth-pass" if report.header_auth.dkim_present else "auth-fail"
        
        st.markdown(
            f"""
            <div class="auth-container">
                <span class="auth-pill {spf_class}">SPF: {spf.upper()}</span>
                <span class="auth-pill {dkim_class}">DKIM: {dkim.upper()}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        
        if report.header_auth.alignment_notes:
            for note in report.header_auth.alignment_notes[:2]:
                if "does not align" in note.lower():
                    st.error(f"❌ {note}")
                else:
                    st.info(f"ℹ️ {note}")
    
    # Enhanced Analysis
    html_analysis = getattr(report, 'html_analysis', None)
    threat_intel = getattr(report, 'threat_intel', None)
    domain_age = getattr(report, 'domain_age', None)
    advanced_content = getattr(report, 'advanced_content', None)
    
    has_enhanced = any([html_analysis, threat_intel, domain_age, advanced_content])
    
    if has_enhanced:
        st.markdown('<div class="section-title">🚀 Enhanced Analysis</div>', unsafe_allow_html=True)
        st.caption("Raw detection scores from individual analysis modules (before normalization)")
        
        cols = st.columns(4)
        col_idx = 0
        
        if html_analysis:
            with cols[col_idx]:
                st.metric(
                    "🌐 HTML Risk", 
                    html_analysis.risk_score,
                    help="Raw score from HTML structure analysis. Detects hidden text, scripts, obfuscation. Higher = more suspicious HTML patterns found."
                )
                if html_analysis.hidden_text_detected:
                    st.error("Hidden text detected!")
            col_idx += 1
        
        if threat_intel:
            with cols[col_idx]:
                threats = threat_intel.known_phishing_urls + threat_intel.known_malware_urls
                st.metric(
                    "🎯 Threats Found", 
                    threats,
                    help="Number of URLs/domains matching known phishing or malware databases."
                )
            col_idx += 1
        
        if domain_age:
            with cols[col_idx]:
                flags = getattr(domain_age, 'flags', [])
                
                if domain_age.age_days is not None:
                    if domain_age.age_days >= 365:
                        years = domain_age.age_days // 365
                        days_str = f"{years}+ years"
                    else:
                        days_str = f"{domain_age.age_days} days"
                    
                    if "major_provider" in flags:
                        help_text = "Well-established major email/service provider. Domain is highly trusted."
                    else:
                        help_text = "How long the sender's domain has existed. Newly registered domains (<30 days) are often used for phishing."
                elif "trusted_cctld" in flags or "government_or_education" in flags:
                    days_str = "✓ Trusted"
                    help_text = "Domain is from a trusted country-code TLD or government/education domain. Age verification not required."
                elif "whois_timeout" in flags or "no_event_loop" in flags:
                    days_str = "⏱️ Timeout"
                    help_text = "WHOIS lookup timed out. This can happen due to network restrictions. Domain may still be legitimate."
                elif "whois_socket_error" in flags:
                    days_str = "🔌 Unavailable"
                    help_text = "WHOIS server unreachable. This is common for some domain registrars. Domain may still be legitimate."
                elif "whois_failed" in flags:
                    days_str = "⚠️ Lookup Failed"
                    help_text = "Could not retrieve domain registration info. This doesn't indicate a problem with the domain."
                elif "heuristic_analysis" in flags:
                    days_str = "📊 Estimated"
                    help_text = "Age determined by heuristic analysis (domain structure, TLD type). WHOIS data was unavailable."
                else:
                    days_str = "—"
                    help_text = "Domain age could not be determined."
                
                st.metric(
                    "📅 Domain Age", 
                    days_str,
                    help=help_text
                )
            col_idx += 1
        
        if advanced_content:
            with cols[col_idx]:
                se_score = advanced_content.urgency_score + advanced_content.fear_score + advanced_content.authority_score
                st.metric(
                    "🧠 SE Score", 
                    se_score,
                    help="Social Engineering score (0-30). Combines urgency, fear, and authority manipulation tactics detected in the email content."
                )
        
        # Social Engineering Details
        if advanced_content:
            st.markdown("#### Social Engineering Breakdown")
            st.caption("Tactics used to manipulate the recipient (each scored 0-10)")
            c1, c2, c3 = st.columns(3)
            with c1:
                st.metric("Urgency", f"{advanced_content.urgency_score}/10", help="Time pressure tactics like 'Act now!', '24 hours'")
            with c2:
                st.metric("Fear", f"{advanced_content.fear_score}/10", help="Threatening consequences like 'Account suspended'")
            with c3:
                st.metric("Authority", f"{advanced_content.authority_score}/10", help="Impersonating authority figures like 'CEO', 'IT Dept', 'Security Team'")
            
            if advanced_content.grammar_errors > 0:
                st.warning(f"{advanced_content.grammar_errors} grammar errors detected")
            
            tactics = getattr(advanced_content, 'social_engineering_tactics', [])
            if tactics:
                st.markdown("**Tactics detected:** " + ", ".join(tactics))
    
    # === Standout Features Section ===
    bec_analysis = getattr(report, 'bec_analysis', None)
    crypto_analysis = getattr(report, 'crypto_analysis', None)
    campaign_fingerprint = getattr(report, 'campaign_fingerprint', None)
    multilang_analysis = getattr(report, 'multilang_analysis', None)
    
    has_standout = any([
        bec_analysis and (bec_analysis.is_bec_likely or bec_analysis.flags),
        crypto_analysis and (crypto_analysis.is_crypto_scam_likely or crypto_analysis.crypto_mentioned),
        campaign_fingerprint and campaign_fingerprint.is_template_based,
        multilang_analysis and multilang_analysis.primary_language,
    ])
    
    if has_standout:
        st.markdown('<div class="section-title">⭐ Advanced Threat Detection</div>', unsafe_allow_html=True)
        
        # BEC Detection
        if bec_analysis and (bec_analysis.is_bec_likely or bec_analysis.flags):
            if bec_analysis.is_bec_likely:
                st.markdown(
                    f"""
                    <div class="indicator-card" style="border-left: 4px solid #ef4444;">
                        <div class="indicator-header">
                            <span class="severity-badge sev-high">BEC ALERT</span>
                            <span class="indicator-title">🚨 Business Email Compromise Detected</span>
                        </div>
                        <div class="evidence-text">Type: {bec_analysis.bec_type or 'General BEC'} | Confidence: {bec_analysis.confidence_score}%</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                
                col1, col2, col3 = st.columns(3)
                with col1:
                    if bec_analysis.executive_impersonation:
                        st.error("👔 Executive Impersonation")
                    if bec_analysis.payment_request_detected:
                        st.error("💳 Payment Request")
                with col2:
                    if bec_analysis.wire_transfer_request:
                        st.error("🏦 Wire Transfer Request")
                    if bec_analysis.invoice_manipulation:
                        st.error("📄 Invoice Manipulation")
                with col3:
                    if bec_analysis.secrecy_request:
                        st.error("🤫 Secrecy Request")
                    if bec_analysis.account_change_request:
                        st.error("🔄 Account Change Request")
            elif bec_analysis.flags:
                st.warning("⚠️ Some BEC-like patterns detected: " + ", ".join(bec_analysis.flags[:3]))
        
        # Crypto Scam Detection
        if crypto_analysis and (crypto_analysis.is_crypto_scam_likely or crypto_analysis.crypto_mentioned):
            if crypto_analysis.is_crypto_scam_likely:
                scam_emoji = {"wallet_phishing": "🔑", "giveaway_scam": "🎁", "investment_scam": "📈", "airdrop_scam": "🪂"}.get(crypto_analysis.scam_type, "💰")
                st.markdown(
                    f"""
                    <div class="indicator-card" style="border-left: 4px solid #f59e0b;">
                        <div class="indicator-header">
                            <span class="severity-badge sev-high">CRYPTO SCAM</span>
                            <span class="indicator-title">{scam_emoji} Cryptocurrency Scam Detected</span>
                        </div>
                        <div class="evidence-text">Type: {(crypto_analysis.scam_type or 'Unknown').replace('_', ' ').title()} | Confidence: {crypto_analysis.confidence_score}%</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                
                col1, col2 = st.columns(2)
                with col1:
                    if crypto_analysis.wallet_phishing_detected:
                        st.error("🔑 Wallet Phishing - Never share seed phrases!")
                    if crypto_analysis.investment_scam_detected:
                        st.error("📈 Investment Scam")
                with col2:
                    if crypto_analysis.giveaway_scam_detected:
                        st.error("🎁 Giveaway Scam - Never send crypto first!")
                    if crypto_analysis.airdrop_scam_detected:
                        st.warning("🪂 Fake Airdrop")
                
                if crypto_analysis.wallets_found:
                    st.info(f"💎 {len(crypto_analysis.wallets_found)} wallet address(es) found in email")
            elif crypto_analysis.crypto_mentioned:
                st.info("ℹ️ Cryptocurrency mentioned in email")
        
        # Campaign Fingerprint
        if campaign_fingerprint and campaign_fingerprint.is_template_based:
            template_name = (campaign_fingerprint.template_type or 'Unknown').replace('_', ' ').title()
            st.markdown(
                f"""
                <div class="indicator-card" style="border-left: 4px solid #8b5cf6;">
                    <div class="indicator-header">
                        <span class="severity-badge sev-medium">CAMPAIGN</span>
                        <span class="indicator-title">📋 Phishing Campaign Detected</span>
                    </div>
                    <div class="evidence-text">Template: {template_name}</div>
                    <div class="evidence-text">Hash: {campaign_fingerprint.campaign_hash[:24]}...</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if campaign_fingerprint.known_campaign_match:
                st.error(f"⚠️ Matches known campaign: {campaign_fingerprint.matched_campaign_name}")
        
        # Multi-Language Analysis
        if multilang_analysis and multilang_analysis.primary_language:
            lang_name = multilang_analysis.primary_language.name
            lang_conf = round(multilang_analysis.primary_language.confidence * 100, 1)
            
            st.markdown(
                f"""
                <div class="indicator-card" style="border-left: 4px solid #3b82f6;">
                    <div class="indicator-header">
                        <span class="severity-badge sev-low">LANGUAGE</span>
                        <span class="indicator-title">🌍 Language: {lang_name} ({lang_conf}% confidence)</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            
            if multilang_analysis.phishing_detected:
                st.error(f"🚨 Phishing content detected in {lang_name}")
            if multilang_analysis.language_mismatch:
                st.error("⚠️ Language mismatch: Content doesn't match claimed sender origin")
            if multilang_analysis.is_mixed_language:
                st.warning("📝 Multiple languages detected in email")
    
    # === Context Classification & Template Matching ===
    context_classification = getattr(report, 'context_classification', None)
    template_matching = getattr(report, 'template_matching', None)
    
    has_context = context_classification and context_classification.primary_context != "unknown"
    has_template = template_matching and template_matching.best_match
    
    if has_context or has_template:
        st.markdown('<div class="section-title">🎯 Context Intelligence</div>', unsafe_allow_html=True)
        st.caption("Email type detection and scoring adjustments to reduce false positives")
        
        if has_context:
            context = context_classification.primary_context
            confidence = round(context_classification.confidence * 100)
            
            context_emoji = {
                "marketing": "📧",
                "transactional": "🧾",
                "personal": "👤",
                "business": "💼",
                "automated": "🤖",
            }.get(context, "📨")
            
            context_desc = {
                "marketing": "Newsletter, promotional, or bulk email",
                "transactional": "Receipt, confirmation, or notification",
                "personal": "Individual to individual communication",
                "business": "B2B or internal communication",
                "automated": "System-generated alert or notification",
            }.get(context, "Unknown type")
            
            col1, col2 = st.columns([2, 1])
            with col1:
                st.markdown(
                    f"""
                    <div class="indicator-card" style="border-left: 4px solid #10b981;">
                        <div class="indicator-header">
                            <span class="severity-badge sev-low">CONTEXT</span>
                            <span class="indicator-title">{context_emoji} Email Type: {context.title()}</span>
                        </div>
                        <div class="evidence-text">{context_desc} ({confidence}% confidence)</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with col2:
                st.metric(
                    "Confidence", 
                    f"{confidence}%",
                    help=f"How certain the system is that this is a {context} email. Higher confidence = more reliable scoring adjustments."
                )
            
            if context_classification.hidden_text_adjustment != 1.0 or context_classification.urgency_adjustment != 1.0:
                hidden_pct = context_classification.hidden_text_adjustment * 100
                urgency_pct = context_classification.urgency_adjustment * 100
                st.info(
                    f"📊 **Context-Aware Scoring Applied:** "
                    f"Hidden text penalty reduced to {hidden_pct:.0f}% (normal in {context} emails), "
                    f"Urgency penalty reduced to {urgency_pct:.0f}% (common in {context} emails)"
                )
                st.caption("💡 These adjustments reduce false positives by recognizing that some patterns are legitimate in certain email types.")
            
            if context_classification.is_newsletter:
                st.markdown("📰 Identified as newsletter/digest email")
            if context_classification.is_receipt:
                st.markdown("🧾 Identified as receipt/confirmation email")
            if context_classification.is_bulk_mail:
                st.markdown("📬 Bulk/mass email detected")
        
        if has_template:
            best = template_matching.best_match
            similarity = round(best.similarity_score * 100)
            
            severity_class = "sev-high" if similarity >= 80 else "sev-medium" if similarity >= 60 else "sev-low"
            
            st.markdown(
                f"""
                <div class="indicator-card" style="border-left: 4px solid #ef4444;">
                    <div class="indicator-header">
                        <span class="severity-badge {severity_class}">TEMPLATE MATCH</span>
                        <span class="indicator-title">📋 Matches Known Phishing Template</span>
                    </div>
                    <div class="evidence-text">Template: {best.template_name}</div>
                    <div class="evidence-text">Brand: {best.brand_impersonated} | Similarity: {similarity}%</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            
            if similarity >= 80:
                st.error(f"🚨 High confidence match ({similarity}%) to known {best.brand_impersonated} phishing template!")
            elif similarity >= 60:
                st.warning(f"⚠️ Moderate match ({similarity}%) to {best.brand_impersonated} phishing pattern")
            else:
                st.info(f"ℹ️ Possible match ({similarity}%) to {best.brand_impersonated} template")
            
            if best.matched_features:
                st.markdown("**Matched Features:** " + ", ".join(best.matched_features[:5]))
    
    # === PHASE 1: AI EXPLAINABILITY DASHBOARD ===
    st.markdown("---")
    st.markdown('<div class="section-title">🧠 AI Explainability Dashboard</div>', unsafe_allow_html=True)
    st.caption("Transparent AI decision-making - understand WHY the system made its assessment")
    
    try:
        explanation = explain_report(report)
        
        # Overall Confidence
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Overall Confidence", f"{explanation.overall_confidence:.0%}", 
                     help="How confident the system is in this analysis")
        with col2:
            if explanation.confidence_interval:
                st.metric("Score Range", 
                         f"{explanation.confidence_interval.lower_bound}-{explanation.confidence_interval.upper_bound}",
                         help="Confidence interval for the risk score")
        with col3:
            st.metric("Key Features", len(explanation.feature_importance),
                     help="Number of significant features contributing to the score")
        
        # Feature Importance
        if explanation.feature_importance:
            st.markdown("#### Feature Importance")
            st.caption("Top features contributing to the risk score (sorted by importance)")
            
            for i, feature in enumerate(explanation.feature_importance[:10], 1):
                importance_pct = feature.importance_score * 100
                col1, col2, col3 = st.columns([3, 1, 1])
                with col1:
                    st.markdown(f"**{i}. {feature.feature_name}** ({feature.category})")
                    st.progress(importance_pct / 100)
                with col2:
                    st.metric("Contribution", f"+{feature.contribution_to_score} pts")
                with col3:
                    st.metric("Confidence", f"{feature.confidence:.0%}")
                if feature.evidence:
                    with st.expander(f"Evidence for {feature.feature_name}"):
                        for ev in feature.evidence[:3]:
                            st.code(ev[:200], language=None)
        
        # Reasoning Chain
        if explanation.reasoning_chain:
            st.markdown("#### Decision Reasoning Chain")
            st.caption("Step-by-step explanation of how the score was calculated")
            for step in explanation.reasoning_chain:
                st.markdown(f"• {step}")
        
        # Counterfactuals
        if explanation.counterfactuals:
            st.markdown("#### Counterfactual Analysis")
            st.caption("What if scenarios - how the score would change if certain features were different")
            for cf in explanation.counterfactuals:
                st.info(f"**{cf.change_description}**: Score would be {cf.modified_score} instead of {cf.original_score} (change: {cf.impact:+d} points)")
        
        # Confidence Factors
        if explanation.confidence_interval and explanation.confidence_interval.factors_affecting_confidence:
            st.markdown("#### Confidence Factors")
            for factor in explanation.confidence_interval.factors_affecting_confidence:
                st.caption(f"• {factor}")
                
    except Exception as e:
        st.warning(f"Explainability analysis unavailable: {str(e)}")
    
    # === PHASE 1: ADVANCED THREAT VISUALIZATION ===
    st.markdown("---")
    st.markdown('<div class="section-title">📊 Advanced Threat Visualization</div>', unsafe_allow_html=True)
    st.caption("Interactive visualizations of threat relationships and timeline")
    
    try:
        viz_data = visualize_report(report)
        
        # Network Graph Summary
        if viz_data.get("network_graph"):
            st.markdown("#### Network Graph")
            st.caption("Relationships between email, domains, and URLs")
            
            network = viz_data["network_graph"]
            col1, col2 = st.columns(2)
            with col1:
                st.metric("Nodes", len(network.get("nodes", [])))
            with col2:
                st.metric("Connections", len(network.get("edges", [])))
            
            # Show network structure
            with st.expander("View Network Structure"):
                st.json(viz_data["network_graph"]["json"])
        
        # Timeline
        if viz_data.get("timeline"):
            st.markdown("#### Threat Timeline")
            st.caption("Sequence of events during analysis")
            
            timeline = viz_data["timeline"]["points"]
            for point in timeline:
                emoji = {"email_received": "📧", "analysis_started": "🔍", "threat_detected": "🚨", "analysis_complete": "✅"}.get(point["event_type"], "•")
                st.markdown(f"{emoji} **{point['description']}** (Risk: {point['risk_score']})")
        
        # Campaign Data
        if viz_data.get("campaign"):
            st.markdown("#### Campaign Information")
            campaign = viz_data["campaign"]
            st.info(f"**Campaign:** {campaign.get('campaign_name', 'Unknown')} | "
                   f"**ID:** {campaign.get('campaign_id', 'N/A')} | "
                   f"**Threat Types:** {', '.join(campaign.get('threat_types', []))}")
            
    except Exception as e:
        st.warning(f"Visualization unavailable: {str(e)}")
    
    # === PHASE 1: AUTOMATED REMEDIATION SUGGESTIONS ===
    st.markdown("---")
    st.markdown('<div class="section-title">🔧 Automated Remediation Suggestions</div>', unsafe_allow_html=True)
    st.caption("Actionable remediation steps and playbooks")
    
    try:
        playbook = generate_remediation_plan(report)
        
        # Playbook Summary
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Threat Type", playbook.threat_type.value.upper())
        with col2:
            st.metric("Actions", len(playbook.actions))
        with col3:
            st.metric("Est. Time", playbook.estimated_total_time)
        
        st.markdown(f"**{playbook.threat_name}**")
        st.caption(playbook.description)
        
        # Actions
        st.markdown("#### Recommended Actions")
        for i, action in enumerate(playbook.actions, 1):
            severity_color = {
                "critical": "#ef4444",
                "high": "#f59e0b",
                "medium": "#3b82f6",
                "low": "#64748b",
            }.get(action.severity.value, "#64748b")
            
            col1, col2 = st.columns([3, 1])
            with col1:
                st.markdown(
                    f"""
                    <div class="indicator-card" style="border-left: 4px solid {severity_color};">
                        <div class="indicator-header">
                            <span class="severity-badge sev-{action.severity.value}">{action.severity.value.upper()}</span>
                            <span class="indicator-title">{action.title}</span>
                        </div>
                        <div class="evidence-text">{action.description}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with col2:
                st.metric("Priority", action.priority)
                if action.automated:
                    st.success("🤖 Automated")
                else:
                    st.info("👤 Manual")
            
            if action.steps:
                with st.expander(f"Steps for: {action.title}"):
                    for step in action.steps:
                        st.markdown(f"• {step}")
            
            if action.integration_required:
                st.caption(f"💡 Requires integration: {action.integration_required}")
        
        # Success Criteria
        if playbook.success_criteria:
            st.markdown("#### Success Criteria")
            for criterion in playbook.success_criteria:
                st.markdown(f"✅ {criterion}")
        
        # User Notification Template
        from scamshot.core.remediation import RemediationEngine
        engine = RemediationEngine()
        notification = engine.get_notification_template(playbook.threat_type)
        
        if notification:
            st.markdown("#### User Notification Template")
            with st.expander("View Notification Template"):
                st.markdown(f"**Subject:** {notification.subject}")
                st.markdown(f"**Urgency:** {notification.urgency_level.upper()}")
                st.text_area("Body", notification.body, height=200, disabled=True)
                
    except Exception as e:
        st.warning(f"Remediation suggestions unavailable: {str(e)}")
    
    # === PHASE 2: COMMUNITY THREAT INTELLIGENCE ===
    st.markdown("---")
    st.markdown('<div class="section-title">🌐 Community Threat Intelligence</div>', unsafe_allow_html=True)
    st.caption("Privacy-preserving threat sharing with the community network")
    
    try:
        community_intel = get_community_intel()
        stats = community_intel.get_statistics()
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Total Patterns", stats.get("total_patterns", 0))
        with col2:
            st.metric("Total Reports", stats.get("total_reports", 0))
        with col3:
            st.metric("Organizations", stats.get("unique_organizations", 0))
        
        # Check URLs against community
        if report.urls:
            st.markdown("#### Community Pattern Check")
            community_matches = []
            for url_obj in report.urls:
                url = url_obj.url if hasattr(url_obj, 'url') else str(url_obj)
                threat = community_intel.check_threat_pattern(url, ThreatPatternType.URL_PATTERN)
                if threat:
                    community_matches.append((url, threat))
            
            if community_matches:
                st.warning(f"⚠️ {len(community_matches)} URL(s) matched known community threats!")
                for url, threat in community_matches[:3]:
                    st.markdown(
                        f"""
                        <div class="indicator-card" style="border-left: 4px solid #ef4444;">
                            <div class="indicator-header">
                                <span class="severity-badge sev-high">COMMUNITY MATCH</span>
                                <span class="indicator-title">🔗 {url[:60]}...</span>
                            </div>
                            <div class="evidence-text">
                                Threat Level: {threat.threat_level.upper()} | 
                                Confidence: {threat.confidence:.0%} | 
                                Reports: {threat.report_count} | 
                                Reputation: {threat.reputation.value}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("✅ No matches found in community database")
        
        # Share threat option
        with st.expander("📤 Share Threat with Community", expanded=False):
            st.caption("Share threat patterns anonymously (privacy-preserving)")
            if st.button("Share This Threat", type="secondary"):
                try:
                    # Share URLs
                    for url_obj in report.urls:
                        url = url_obj.url if hasattr(url_obj, 'url') else str(url_obj)
                        community_intel.share_threat_pattern(url, ThreatPatternType.URL_PATTERN)
                    
                    # Share domain
                    if report.sender_domain.from_domain:
                        community_intel.share_threat_pattern(
                            report.sender_domain.from_domain,
                            ThreatPatternType.DOMAIN_PATTERN
                        )
                    
                    st.success("✅ Threat patterns shared with community (anonymously)")
                except Exception as e:
                    st.error(f"Failed to share: {str(e)}")
                    
    except Exception as e:
        st.warning(f"Community intel unavailable: {str(e)}")
    
    # === PHASE 2: EMAIL FORENSICS MODE ===
    st.markdown("---")
    st.markdown('<div class="section-title">🔍 Email Forensics Mode</div>', unsafe_allow_html=True)
    st.caption("Deep-dive investigation tools for security analysts")
    
    try:
        # Get email content for forensics
        email_content_for_forensics = None
        if raw:
            email_content_for_forensics = raw.encode('utf-8')
        elif uploaded:
            email_content_for_forensics = uploaded.getvalue()
        
        if email_content_for_forensics:
            forensics_report = analyze_email_forensics(email_content_for_forensics)
            
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Headers", len(forensics_report.headers))
            with col2:
                st.metric("Attachments", len(forensics_report.attachments))
            with col3:
                st.metric("Suspicious", len(forensics_report.suspicious_findings))
            
            # Suspicious Findings
            if forensics_report.suspicious_findings:
                st.markdown("#### 🔴 Suspicious Findings")
                for finding in forensics_report.suspicious_findings:
                    st.error(f"• {finding}")
            
            # Headers Analysis
            with st.expander("📧 Header Analysis", expanded=False):
                st.caption("All email headers with decoded values")
                for header in forensics_report.headers[:20]:  # Limit to first 20
                    header_color = "#fee2e2" if header.suspicious else "#f8fafc"
                    st.markdown(
                        f"""
                        <div style="background: {header_color}; padding: 0.5rem; border-radius: 6px; margin-bottom: 0.5rem;">
                            <strong>{header.name}:</strong> {header.decoded_value[:200]}
                            {f'<br><small style="color: #991b1b;">⚠️ {", ".join(header.notes)}</small>' if header.notes else ""}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            
            # Attachments
            if forensics_report.attachments:
                st.markdown("#### 📎 Attachments")
                for att in forensics_report.attachments:
                    att_type = "🔴 Executable" if att.get("is_executable") else "📦 Archive" if att.get("is_archive") else "📄 Document" if att.get("is_document") else "📎 File"
                    st.markdown(f"{att_type} **{att.get('filename', 'Unknown')}** ({att.get('size', 0)} bytes, {att.get('content_type', 'unknown')})")
            
            # Metadata
            if forensics_report.metadata:
                with st.expander("📋 Email Metadata", expanded=False):
                    meta = forensics_report.metadata
                    st.markdown(f"**Message-ID:** `{meta.message_id or 'N/A'}`")
                    st.markdown(f"**Date:** {meta.date or 'N/A'}")
                    st.markdown(f"**Return-Path:** {meta.return_path or 'N/A'}")
                    st.markdown(f"**Reply-To:** {meta.reply_to or 'N/A'}")
                    st.markdown(f"**Received Headers:** {len(meta.received_headers)}")
                    if meta.x_headers:
                        st.markdown("**X-Headers:**")
                        for name, value in list(meta.x_headers.items())[:5]:
                            st.code(f"{name}: {value[:100]}")
        else:
            st.info("💡 Upload or paste an email to perform forensics analysis")
            
    except Exception as e:
        st.warning(f"Forensics analysis unavailable: {str(e)}")
    
    # === PHASE 2: INTEGRATION MARKETPLACE ===
    st.markdown("---")
    st.markdown('<div class="section-title">🏪 Integration Marketplace</div>', unsafe_allow_html=True)
    st.caption("Pre-built connectors for popular security and communication tools")
    
    try:
        marketplace = get_integration_marketplace()
        integrations = marketplace.get_available_integrations()
        configured = marketplace.list_configured_integrations()
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Available", len(integrations))
        with col2:
            st.metric("Configured", len(configured))
        
        # Show integration categories
        categories = {}
        for integration in integrations:
            cat = integration.category.value
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(integration)
        
        for category, ints in categories.items():
            with st.expander(f"📁 {category.replace('_', ' ').title()} ({len(ints)} integrations)", expanded=False):
                for integration in ints:
                    status_icon = "✅" if any(c.integration_id == integration.integration_id for c in configured) else "⚪"
                    st.markdown(f"{status_icon} **{integration.icon} {integration.name}**")
                    st.caption(integration.description)
                    if integration.required_fields:
                        st.caption(f"Required: {', '.join(integration.required_fields)}")
        
        # Configured integrations status
        if configured:
            st.markdown("#### Configured Integrations")
            for integration in configured:
                status_color = "#22c55e" if integration.status.value == "active" else "#f59e0b" if integration.status.value == "error" else "#64748b"
                st.markdown(
                    f"""
                    <div style="padding: 0.5rem; background: #f8fafc; border-radius: 6px; margin-bottom: 0.5rem; border-left: 3px solid {status_color};">
                        <strong>{integration.name}</strong> - {integration.status.value.upper()}
                        {f'<br><small style="color: #ef4444;">Error: {integration.error_message}</small>' if integration.error_message else ""}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("💡 No integrations configured yet. Use the API to configure integrations.")
            
    except Exception as e:
        st.warning(f"Integration marketplace unavailable: {str(e)}")
    
    # Metadata section
    st.markdown("---")
    st.markdown("#### Analysis Details")
    
    meta_cols = st.columns(2)
    with meta_cols[0]:
        st.markdown(f"**Version:** {getattr(report.meta, 'analysis_version', 'N/A')}")
        modules_run = getattr(report.meta, 'modules_run', [])
        if modules_run:
            st.markdown(f"**Modules:** {', '.join(modules_run)}")
    with meta_cols[1]:
        st.markdown(f"**Timestamp:** {getattr(report.meta, 'timestamp', 'N/A')}")
    
    # Raw JSON toggle
    st.markdown("---")
    if st.checkbox("Show Raw JSON Data", key="show_json"):
        st.json(report.model_dump())
    
    # === FEEDBACK & EXPORT SECTION ===
    st.markdown("---")
    st.markdown("### 📤 Actions & Feedback")
    
    # Get email details for exports
    email_subject = getattr(report, 'subject', 'Unknown')
    if not email_subject or email_subject == 'Unknown':
        for ind in report.indicators:
            if 'subject' in str(ind.evidence).lower():
                email_subject = "Email Analysis"
                break
    email_from = report.sender_domain.from_domain or "Unknown"
    
    # Save to history automatically
    try:
        history = get_analysis_history()
        email_content_for_history = raw if raw else (uploaded.getvalue().decode('utf-8', errors='ignore') if uploaded else "")
        
        auth_ok = (report.header_auth.dkim_present or 
                   (report.header_auth.spf_observed and report.header_auth.spf_observed.lower() == 'pass'))
        auth_status = "pass" if auth_ok else "fail"
        
        key_indicators = [ind.title for ind in report.indicators if ind.severity in ['high', 'critical']][:3]
        
        domain_age_days = None
        if hasattr(report, 'domain_age') and report.domain_age:
            domain_age_days = report.domain_age.age_days
        
        has_malicious_urls = any(
            url.reputation and url.reputation.verdict in ['malicious', 'phishing']
            for url in report.urls
        )
        
        history.add_entry(
            email_content=email_content_for_history,
            email_subject=email_subject,
            email_from=email_from,
            email_to="Recipient",
            risk_score=report.risk_score,
            risk_band=report.risk_band,
            verdict=report.risk_band,
            indicator_count=len(report.indicators),
            url_count=len(report.urls),
            has_attachments=bool(getattr(report, 'attachments', None)),
            auth_status=auth_status,
            key_indicators=key_indicators,
            domain_age_days=domain_age_days,
            has_malicious_urls=has_malicious_urls,
        )
    except Exception:
        pass
    
    # PDF Download button
    try:
        pdf_bytes = generate_pdf_report(
            report=report,
            email_subject=email_subject if email_subject else "Email Analysis",
            email_from=email_from,
            email_to="Recipient",
            email_date=datetime.now().strftime("%Y-%m-%d %H:%M"),
        )
        
        st.download_button(
            label="📄 Download PDF Report",
            data=pdf_bytes,
            file_name=f"scamshot_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            mime="application/pdf",
            key="download_full_pdf",
        )
    except Exception as e:
        st.error(f"PDF failed: {str(e)}")
    
    st.markdown("---")
    
    # Feedback section
    st.markdown("**🎓 Train the System:**")
    
    if 'feedback_submitted' not in st.session_state:
        st.session_state.feedback_submitted = False
    if 'email_content_for_feedback' not in st.session_state:
        st.session_state.email_content_for_feedback = None
    
    if raw and not st.session_state.email_content_for_feedback:
        st.session_state.email_content_for_feedback = raw
    elif uploaded and not st.session_state.email_content_for_feedback:
        st.session_state.email_content_for_feedback = "file_upload"
    
    feedback_cols = st.columns([1, 1, 1, 2])
    
    with feedback_cols[0]:
        if st.button("✅ This is SAFE", key="mark_safe", type="secondary", use_container_width=True):
            try:
                feedback_store = get_feedback_store()
                email_content = st.session_state.email_content_for_feedback or "unknown"
                feedback_store.add_feedback(
                    email_content=email_content,
                    user_verdict="safe",
                    original_score=report.risk_score,
                    original_verdict=report.risk_band,
                    sender_domain=report.sender_domain.from_domain or "unknown",
                )
                st.session_state.feedback_submitted = True
                st.success("✅ Thanks! Marked as SAFE - system will learn to trust similar emails.")
            except Exception as e:
                st.error(f"Feedback failed: {str(e)}")
    
    with feedback_cols[1]:
        if st.button("⚠️ SUSPICIOUS", key="mark_suspicious", type="secondary", use_container_width=True):
            try:
                feedback_store = get_feedback_store()
                email_content = st.session_state.email_content_for_feedback or "unknown"
                feedback_store.add_feedback(
                    email_content=email_content,
                    user_verdict="suspicious",
                    original_score=report.risk_score,
                    original_verdict=report.risk_band,
                    sender_domain=report.sender_domain.from_domain or "unknown",
                )
                st.session_state.feedback_submitted = True
                st.success("⚠️ Thanks! Marked as SUSPICIOUS - noted for future reference.")
            except Exception as e:
                st.error(f"Feedback failed: {str(e)}")
    
    with feedback_cols[2]:
        if st.button("🚨 PHISHING", key="mark_phishing", type="primary", use_container_width=True):
            try:
                feedback_store = get_feedback_store()
                email_content = st.session_state.email_content_for_feedback or "unknown"
                feedback_store.add_feedback(
                    email_content=email_content,
                    user_verdict="phishing",
                    original_score=report.risk_score,
                    original_verdict=report.risk_band,
                    sender_domain=report.sender_domain.from_domain or "unknown",
                )
                st.session_state.feedback_submitted = True
                st.success("🚨 Thanks! Marked as PHISHING - system will flag similar emails.")
            except Exception as e:
                st.error(f"Feedback failed: {str(e)}")
    
    with feedback_cols[3]:
        try:
            feedback_store = get_feedback_store()
            stats = feedback_store.get_training_stats()
            st.markdown(f"""
            <div style="font-size: 0.75rem; color: var(--text-muted); padding: 8px; background: var(--bg-secondary); border-radius: 8px;">
                <strong>🧠 Self-Training Stats</strong><br>
                Total Feedback: {stats['total_feedback']}<br>
                Trusted Domains: {stats['trusted_domains_learned']}<br>
                Blocked Domains: {stats['phishing_patterns_learned']}
            </div>
            """, unsafe_allow_html=True)
        except Exception:
            pass
