from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import dns.resolver

from scamshot.core.config import get_settings


@dataclass(frozen=True)
class HeaderAuthResult:
    authentication_results: List[str]
    dmarc_policy: Optional[str]
    dkim_present: bool
    spf_observed: Optional[str]
    alignment_notes: List[str]
    composite_risk: str  # "low" | "medium" | "high" - based on combination of signals


_AUTHRES_SPF_RE = re.compile(r"\bspf=(pass|fail|softfail|neutral|none|permerror|temperror)\b", re.IGNORECASE)


def summarize_authentication_results(auth_results_headers: List[str]) -> Optional[str]:
    if not auth_results_headers:
        return None
    # Pick the last hop (commonly the receiver) as the "most relevant" summary.
    return auth_results_headers[-1]


def extract_spf_observed(auth_results_headers: List[str]) -> Optional[str]:
    for header in reversed(auth_results_headers):
        m = _AUTHRES_SPF_RE.search(header)
        if m:
            return m.group(1).lower()
    return None


def dns_txt(domain: str) -> List[str]:
    settings = get_settings()
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = settings.dns_timeout_seconds
        answers = resolver.resolve(domain, "TXT")
        out: List[str] = []
        for rdata in answers:
            # dnspython returns a sequence of byte strings for TXT chunks
            parts = getattr(rdata, "strings", None)
            if parts:
                out.append(b"".join(parts).decode(errors="replace"))
            else:
                out.append(str(rdata).strip('"'))
        return [s for s in out if s]
    except Exception:
        return []


def lookup_dmarc_policy(from_domain: Optional[str]) -> Optional[str]:
    if not from_domain:
        return None
    txts = dns_txt(f"_dmarc.{from_domain}")
    for t in txts:
        if "v=DMARC1" in t.upper():
            return t
    return None


def detect_dkim_signature(headers: Dict[str, List[str]]) -> bool:
    return bool(headers.get("dkim-signature"))


def alignment_notes(from_domain: Optional[str], return_path_domain: Optional[str]) -> List[str]:
    notes: List[str] = []
    if from_domain and return_path_domain:
        if from_domain == return_path_domain:
            notes.append("From domain aligns with Return-Path domain.")
        else:
            notes.append("From domain does not align with Return-Path domain.")
    return notes


def _compute_composite_risk(
    spf_observed: Optional[str],
    dkim_present: bool,
    alignment_notes: List[str],
    dmarc_policy: Optional[str],
) -> str:
    """Compute composite risk based on combination of auth signals."""
    has_misalignment = any("does not align" in note for note in alignment_notes)
    spf_fail = spf_observed in {"fail", "softfail"}
    
    # High risk: misalignment + SPF fail + no DKIM
    if has_misalignment and spf_fail and not dkim_present:
        return "high"
    
    # Medium-high: misalignment + SPF fail (even with DKIM)
    if has_misalignment and spf_fail:
        return "high"
    
    # Medium: misalignment + no DKIM (even if SPF passes)
    if has_misalignment and not dkim_present:
        return "medium"
    
    # Medium: SPF fail + no DKIM (even if aligned)
    if spf_fail and not dkim_present:
        return "medium"
    
    # Low-medium: just misalignment (common in legitimate mail)
    if has_misalignment:
        return "low"
    
    # Low: everything looks good or insufficient data
    return "low"


def analyze_header_auth(
    *,
    from_domain: Optional[str],
    return_path_domain: Optional[str],
    auth_results_headers: List[str],
    headers_lc: Dict[str, List[str]],
) -> HeaderAuthResult:
    dmarc = lookup_dmarc_policy(from_domain)
    dkim_present = detect_dkim_signature(headers_lc)
    spf_obs = extract_spf_observed(auth_results_headers)
    notes = alignment_notes(from_domain, return_path_domain)
    
    composite = _compute_composite_risk(spf_obs, dkim_present, notes, dmarc)

    return HeaderAuthResult(
        authentication_results=auth_results_headers,
        dmarc_policy=dmarc,
        dkim_present=dkim_present,
        spf_observed=spf_obs,
        alignment_notes=notes,
        composite_risk=composite,
    )


