from __future__ import annotations

import asyncio
import logging
from typing import Dict, List, Optional, Tuple

from scamshot.core.ai_analysis import get_ai_analyzer
from scamshot.core.email_parse import ParsedEmail, extract_first_domain_from_header, parse_email_eml_bytes, parse_email_raw
from scamshot.core.schemas import (
    AdvancedContentSummary,
    AttachmentSummary,
    AuthChainSummary,
    BECAnalysisSummary,
    BehavioralAnalysisSummary,
    BehavioralSignal as BehavioralSignalSchema,
    CampaignFingerprintSummary,
    ConfidenceScoringSummary,
    ConfidentIndicator,
    ContentSummary,
    ContextClassificationSummary,
    CryptoScamSummary,
    CryptoWalletInfo,
    DomainAgeSummary,
    HeaderAnomalySummary,
    HeaderAuthSummary,
    HtmlAnalysisSummary,
    ImageAnalysisSummary,
    Indicator,
    LanguageInfo,
    MultiLangSummary,
    SenderDomainSummary,
    TemplateMatchInfo,
    TemplateMatchingSummary,
    ThreatIntelSummary,
    UrlFinding,
    UrlReputation,
)
from scamshot.core.scoring import score_report
from scamshot.core.signals.content_rules import analyze_content_rules
from scamshot.core.signals.domain_checks import check_domain_typosquat
from scamshot.core.signals.header_auth import analyze_header_auth
from scamshot.core.signals.url_checks import (
    analyze_url_deeply,
    decode_safelinks_url,
    detect_link_text_mismatch,
    extract_urls_with_analysis,
    has_suspicious_path,
    has_suspicious_query,
    is_newly_registered_domain,
    is_obfuscated_url,
    is_suspicious_tld,
    is_unknown_domain,
    is_url_shortener,
    safe_browsing_check,
    url_domain,
)

# Enhanced analysis imports
from scamshot.core.signals.html_analysis import analyze_html_structure
from scamshot.core.signals.threat_intel import check_urls_threat_intel, check_domain_threat_intel
from scamshot.core.signals.domain_analysis import analyze_domain_age, quick_domain_risk_check
from scamshot.core.signals.image_analysis import analyze_email_images, quick_image_check
from scamshot.core.signals.header_analysis import analyze_email_headers, quick_header_check
from scamshot.core.signals.attachment_analysis import analyze_attachments, quick_attachment_check
from scamshot.core.signals.advanced_content import analyze_advanced_content, quick_content_check
from scamshot.core.signals.auth_chain import analyze_auth_chain, quick_auth_check

# Standout feature imports
from scamshot.core.signals.bec_detection import analyze_bec
from scamshot.core.signals.crypto_detection import analyze_crypto_scam
from scamshot.core.signals.campaign_fingerprint import generate_fingerprint
from scamshot.core.signals.multilang_detection import analyze_multilang

# NEW: Context-aware analysis imports
from scamshot.core.signals.context_classifier import classify_email_context, ContextClassification
from scamshot.core.signals.template_matching import match_phishing_templates
from scamshot.core.signals.behavioral_analysis import analyze_behavioral_patterns

# Advanced detection imports
from scamshot.core.signals.advanced_detection import (
    analyze_advanced_detection,
    detect_homograph_attack,
    detect_advanced_typosquatting,
    detect_sophisticated_url_obfuscation,
    detect_brand_impersonation_advanced,
    detect_file_type_spoofing,
)

# Phase 2: Community Intel
from scamshot.core.community_intel import get_community_intel, ThreatPatternType

logger = logging.getLogger(__name__)


async def analyze_email(
    *, 
    raw: Optional[str] = None, 
    eml_bytes: Optional[bytes] = None,
    enhanced_analysis: bool = True,
    attachments: Optional[List[Tuple[str, str, bytes]]] = None,
    auto_share_threats: bool = False,  # User preference for auto-sharing
):
    """Analyze an email for phishing indicators.
    
    Args:
        raw: Raw email text (RFC822)
        eml_bytes: EML file bytes
        enhanced_analysis: Run enhanced analysis modules (default: True)
        attachments: List of (filename, content_type, data) for attachments
        
    Returns:
        AnalysisReport with all findings
    """
    if (raw is None) == (eml_bytes is None):
        raise ValueError("Provide exactly one of raw or eml_bytes")

    parsed: ParsedEmail = parse_email_raw(raw) if raw is not None else parse_email_eml_bytes(eml_bytes or b"")

    from_domain = extract_first_domain_from_header(parsed.from_header)
    reply_to_domain = extract_first_domain_from_header(parsed.reply_to)
    return_path_domain = extract_first_domain_from_header(parsed.return_path)

    modules_run = ["core"]
    
    # === Core Signals ===
    ha = analyze_header_auth(
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        auth_results_headers=parsed.authentication_results,
        headers_lc=parsed.headers,
    )
    dc = check_domain_typosquat(from_domain, reply_to_domain, return_path_domain, parsed.from_header)

    # Extract URLs with link text analysis (for HTML)
    urls_with_text = extract_urls_with_analysis(parsed.body_text, parsed.body_html)
    urls = [u for u, _, _ in urls_with_text]
    url_to_text = {u: text for u, text, _ in urls_with_text}
    url_to_obfuscated = {u: obf for u, _, obf in urls_with_text}
    
    reputations = await safe_browsing_check(urls)

    url_findings: List[UrlFinding] = []
    for u, rep in zip(urls, reputations):
        domain = url_domain(u)
        link_text = url_to_text.get(u)
        
        # Perform deep URL analysis (includes cloud storage abuse detection)
        deep_analysis = analyze_url_deeply(u, link_text)
        
        # PRIORITY: If this is a Microsoft Safe Links wrapper, mark as safe immediately
        # Safe Links itself is legitimate - only the underlying URL should be analyzed for threats
        if 'safelinks.protection.outlook.com' in u.lower():
            underlying_url = decode_safelinks_url(u)
            underlying_note = f" (underlying URL: {underlying_url[:80]}...)" if underlying_url else ""
            
            url_findings.append(
                UrlFinding(
                    url=u,
                    domain=domain,
                    reputation=UrlReputation(
                        provider=rep.provider, 
                        verdict="safe", 
                        details={
                            "microsoft_safelinks_wrapper": True, 
                            "reason": "Microsoft Safe Links wrapper (legitimate security tool)" + underlying_note,
                            "underlying_url": underlying_url if underlying_url else None
                        }
                    ),
                    checks_run=["extract_urls", "safelinks_detection"],
                    is_obfuscated=False,  # Safe Links wrapper is not obfuscated - it's a legitimate security tool
                    suspicious_path=False,
                    suspicious_query=False,
                    is_shortener=False,
                    link_text_mismatch=False,
                    is_unknown_domain=False,
                    is_suspicious_tld=False,
                    is_newly_registered=False,
                )
            )
            continue  # Skip to next URL - don't analyze Safe Links wrapper for threats
        
        # PRIORITY: If deep analysis marks URL as safe (e.g., malformed mailto), override all other checks
        if deep_analysis.is_safe and "malformed_mailto" in deep_analysis.flags:
            # This is a malformed mailto link - mark as safe and skip other checks
            url_findings.append(
                UrlFinding(
                    url=u,
                    domain=domain,
                    reputation=UrlReputation(provider=rep.provider, verdict="safe", details={"malformed_mailto": True, "reason": "Malformed mailto: link (common in Outlook emails) - not a threat"}),
                    checks_run=["extract_urls", "malformed_mailto_detection"],
                    is_obfuscated=False,
                    suspicious_path=False,
                    suspicious_query=False,
                    is_shortener=False,
                    link_text_mismatch=False,
                    is_unknown_domain=False,
                    is_suspicious_tld=False,
                    is_newly_registered=False,
                )
            )
            continue  # Skip to next URL
        
        # Enhanced URL analysis
        obfuscated = url_to_obfuscated.get(u, False) or is_obfuscated_url(u)
        suspicious_path_flag = has_suspicious_path(u)
        suspicious_query_flag = has_suspicious_query(u)
        shortener_flag = is_url_shortener(domain)
        mismatch_flag = detect_link_text_mismatch(u, link_text, from_domain)
        
        # Security: Unknown domain detection (HIGH SEVERITY)
        unknown_domain_flag = is_unknown_domain(domain, rep)
        suspicious_tld_flag = is_suspicious_tld(domain)
        newly_registered_flag = is_newly_registered_domain(domain)
        
        # Cloud storage abuse detection - OVERRIDE reputation verdict
        cloud_storage_abuse = "cloud_storage_abuse" in deep_analysis.flags
        # Note: Safe Links wrappers are handled above, so email_tracking_redirect won't apply to them
        # Only check email_tracking_redirect for non-Safe-Links URLs
        email_tracking_redirect = "email_tracking_redirect" in deep_analysis.flags and "microsoft_safelinks_wrapper" not in deep_analysis.flags
        
        # Determine final verdict
        # Cloud storage abuse and email tracking redirects should be flagged
        final_verdict = rep.verdict
        rep_details = dict(rep.details) if rep.details else {}
        
        if cloud_storage_abuse:
            # Override safe verdict when cloud storage is being abused
            if final_verdict == "safe" or final_verdict == "unknown":
                final_verdict = "suspicious"
            rep_details["cloud_storage_abuse"] = True
            rep_details["abuse_reasons"] = deep_analysis.suspicion_reasons
        
        if email_tracking_redirect:
            # Override safe verdict for email tracking URLs
            if final_verdict == "safe" or final_verdict == "unknown":
                final_verdict = "suspicious"
            rep_details["email_tracking_redirect"] = True
            rep_details["tracking_reasons"] = deep_analysis.suspicion_reasons
        
        checks = ["extract_urls"]
        if obfuscated:
            checks.append("obfuscation_detection")
        if suspicious_path_flag:
            checks.append("suspicious_path")
        if suspicious_query_flag:
            checks.append("suspicious_query")
        if shortener_flag:
            checks.append("url_shortener")
        if mismatch_flag:
            checks.append("link_text_mismatch")
        if unknown_domain_flag:
            checks.append("unknown_domain")
        if suspicious_tld_flag:
            checks.append("suspicious_tld")
        if newly_registered_flag:
            checks.append("newly_registered_domain")
        if cloud_storage_abuse:
            checks.append("cloud_storage_abuse")
        if email_tracking_redirect:
            checks.append("email_tracking_redirect")
        
        # Phase 2: Check against community intel
        community_intel = get_community_intel()
        community_threat = community_intel.check_threat_pattern(u, ThreatPatternType.URL_PATTERN)
        if community_threat:
            if community_threat.threat_level == "high":
                final_verdict = "malicious"
                rep_details["community_match"] = True
                rep_details["community_reports"] = community_threat.report_count
                rep_details["community_reputation"] = community_threat.reputation.value
                checks.append("community_intel_match")
            elif community_threat.threat_level == "medium" and final_verdict == "unknown":
                final_verdict = "suspicious"
                rep_details["community_match"] = True
                checks.append("community_intel_match")
        
        url_findings.append(
            UrlFinding(
                url=u,
                domain=domain,
                reputation=UrlReputation(provider=rep.provider, verdict=final_verdict, details=rep_details),
                checks_run=checks,
                is_obfuscated=obfuscated,
                suspicious_path=suspicious_path_flag,
                suspicious_query=suspicious_query_flag,
                is_shortener=shortener_flag,
                link_text_mismatch=mismatch_flag,
                is_unknown_domain=unknown_domain_flag,
                is_suspicious_tld=suspicious_tld_flag,
                is_newly_registered=newly_registered_flag,
            )
        )
        
        # Auto-share high-risk URLs to community (privacy-preserving, if user enabled)
        if auto_share_threats and (final_verdict in ["malicious", "suspicious"] or obfuscated or unknown_domain_flag):
            try:
                community_intel.share_threat_pattern(u, ThreatPatternType.URL_PATTERN)
            except Exception:
                pass  # Silent fail for sharing
    
    # === Advanced Detection Analysis ===
    # Perform advanced detection on domains, URLs, and content
    advanced_detection_flags = []
    advanced_detection_score = 0
    
    try:
        # Analyze sender domain with advanced detection (comprehensive analysis)
        if from_domain:
            # Comprehensive advanced detection with all parameters
            adv_detection = analyze_advanced_detection(
                domain=from_domain,
                display_name=parsed.display_name,
                subject=parsed.subject,
                body=parsed.body_text[:2000] if parsed.body_text else None,  # Increased for better detection
                url=None,  # Domain analysis only for sender domain
            )
            
            if adv_detection.homograph_attacks:
                advanced_detection_flags.extend(adv_detection.homograph_attacks)
                advanced_detection_score += 25
            
            if adv_detection.advanced_typosquatting:
                advanced_detection_flags.extend(adv_detection.advanced_typosquatting)
                advanced_detection_score += 20
            
            if adv_detection.brand_impersonation_advanced:
                advanced_detection_flags.extend(adv_detection.brand_impersonation_advanced)
                advanced_detection_score += 30
            
            # NEW: Zero-day pattern detection
            if adv_detection.zero_day_patterns:
                advanced_detection_flags.extend(adv_detection.zero_day_patterns)
                advanced_detection_score += 20
            
            # NEW: Multi-signal correlation
            if adv_detection.multi_signal_correlations:
                advanced_detection_flags.extend(adv_detection.multi_signal_correlations)
                advanced_detection_score += 15
        
        # Analyze URLs with advanced detection (comprehensive analysis)
        all_urls_text = " ".join(urls) if urls else ""
        for url_str in urls:
            if url_str and isinstance(url_str, str):
                url_adv = analyze_advanced_detection(
                    url=url_str,
                    domain=url_domain(url_str) if url_str else None,
                    subject=parsed.subject,
                    body=parsed.body_text[:1000] if parsed.body_text else None,
                )
                
                if url_adv.sophisticated_obfuscation:
                    advanced_detection_flags.extend(url_adv.sophisticated_obfuscation)
                    advanced_detection_score += 15
                
                # NEW: Zero-day URL patterns
                if url_adv.zero_day_patterns:
                    advanced_detection_flags.extend(url_adv.zero_day_patterns)
                    advanced_detection_score += 20
        
        # Analyze attachments with file type spoofing detection
        if attachments:
            for filename, content_type, content in attachments:
                file_adv = analyze_advanced_detection(
                    filename=filename,
                    file_content=content if isinstance(content, bytes) else None,
                )
                
                if file_adv.file_spoofing:
                    advanced_detection_flags.extend(file_adv.file_spoofing)
                    advanced_detection_score += 35
        
        if advanced_detection_flags:
            modules_run.append("advanced_detection")
            logger.debug(f"Advanced detection found {len(advanced_detection_flags)} flags")
    except Exception as e:
        logger.warning(f"Advanced detection analysis failed: {e}")

    cr = analyze_content_rules(parsed.body_text)

    header_auth = HeaderAuthSummary(
        authentication_results=parsed.authentication_results,
        dmarc_policy=ha.dmarc_policy,
        dkim_present=ha.dkim_present,
        spf_observed=ha.spf_observed,
        alignment_notes=ha.alignment_notes,
        composite_risk=ha.composite_risk,
    )
    sender_domain = SenderDomainSummary(
        from_domain=from_domain,
        reply_to_domain=reply_to_domain,
        return_path_domain=return_path_domain,
        lookalike_flags=dc.lookalike_flags,
        impersonation_flags=dc.impersonation_flags,
    )
    content = ContentSummary(
        language=cr.language,
        flags=cr.flags,
        excerpts=cr.excerpts,
        artifacts_requested=cr.artifacts_requested,
    )

    # === Enhanced Analysis (if enabled) ===
    html_summary = None
    threat_intel_summary = None
    domain_age_summary = None
    image_summary = None
    header_anomaly_summary = None
    attachment_summary = None
    advanced_content_summary = None
    auth_chain_summary = None
    
    # === Standout Features ===
    bec_summary = None
    crypto_summary = None
    campaign_summary = None
    multilang_summary = None
    
    if enhanced_analysis:
        try:
            # Run enhanced analysis modules in parallel where possible
            html_task = _analyze_html(parsed.body_html, parsed.body_text)
            threat_intel_task = _analyze_threat_intel(urls, from_domain)
            domain_age_task = _analyze_domain_age(from_domain)
            image_task = _analyze_images(parsed.body_html, attachments)
            header_anomaly_task = _analyze_header_anomalies(parsed.headers, parsed.received_headers)
            attachment_task = _analyze_attachments(attachments)
            advanced_content_task = _analyze_advanced_content(parsed.body_text, parsed.subject)
            auth_chain_task = _analyze_auth_chain(parsed.headers, from_domain)
            
            results = await asyncio.gather(
                html_task,
                threat_intel_task,
                domain_age_task,
                image_task,
                header_anomaly_task,
                attachment_task,
                advanced_content_task,
                auth_chain_task,
                return_exceptions=True
            )
            
            # Process results
            if not isinstance(results[0], Exception):
                html_summary = results[0]
                modules_run.append("html_analysis")
            else:
                logger.warning(f"HTML analysis failed: {results[0]}")
            
            if not isinstance(results[1], Exception):
                threat_intel_summary = results[1]
                modules_run.append("threat_intel")
            else:
                logger.warning(f"Threat intel failed: {results[1]}")
            
            if not isinstance(results[2], Exception):
                domain_age_summary = results[2]
                modules_run.append("domain_age")
            else:
                logger.warning(f"Domain age analysis failed: {results[2]}")
            
            if not isinstance(results[3], Exception):
                image_summary = results[3]
                modules_run.append("image_analysis")
            
            if not isinstance(results[4], Exception):
                header_anomaly_summary = results[4]
                modules_run.append("header_anomaly")
            
            if not isinstance(results[5], Exception):
                attachment_summary = results[5]
                modules_run.append("attachment_analysis")
            
            if not isinstance(results[6], Exception):
                advanced_content_summary = results[6]
                modules_run.append("advanced_content")
            
            if not isinstance(results[7], Exception):
                auth_chain_summary = results[7]
                modules_run.append("auth_chain")
                
        except Exception as e:
            logger.warning(f"Enhanced analysis failed: {e}")
    
    # === Standout Features (always run for differentiation) ===
    try:
        # BEC Detection
        bec_result = analyze_bec(
            from_header=parsed.from_header,
            display_name=parsed.display_name,
            subject=parsed.subject,
            body=parsed.body_text,
            reply_to=parsed.reply_to,
        )
        if bec_result.flags or bec_result.is_bec_likely:
            bec_summary = BECAnalysisSummary(
                is_bec_likely=bec_result.is_bec_likely,
                bec_type=bec_result.bec_type,
                confidence_score=bec_result.confidence_score,
                executive_impersonation=bec_result.executive_impersonation,
                payment_request_detected=bec_result.payment_request_detected,
                wire_transfer_request=bec_result.wire_transfer_request,
                invoice_manipulation=bec_result.invoice_manipulation,
                secrecy_request=bec_result.secrecy_request,
                account_change_request=bec_result.account_change_request,
                flags=bec_result.flags,
                risk_score=bec_result.risk_score,
            )
            modules_run.append("bec_detection")
        
        # Crypto Scam Detection
        crypto_result = analyze_crypto_scam(
            subject=parsed.subject,
            body=parsed.body_text,
            urls=urls,
        )
        if crypto_result.crypto_mentioned or crypto_result.is_crypto_scam_likely:
            crypto_summary = CryptoScamSummary(
                crypto_mentioned=crypto_result.crypto_mentioned,
                wallets_found=[
                    CryptoWalletInfo(
                        currency=w.currency,
                        address=w.address,
                        is_valid_format=w.is_valid_format,
                    ) for w in crypto_result.wallets_found
                ],
                scam_type=crypto_result.scam_type,
                is_crypto_scam_likely=crypto_result.is_crypto_scam_likely,
                confidence_score=crypto_result.confidence_score,
                investment_scam_detected=crypto_result.investment_scam_detected,
                airdrop_scam_detected=crypto_result.airdrop_scam_detected,
                wallet_phishing_detected=crypto_result.wallet_phishing_detected,
                giveaway_scam_detected=crypto_result.giveaway_scam_detected,
                flags=crypto_result.flags,
                risk_score=crypto_result.risk_score,
            )
            modules_run.append("crypto_detection")
        
        # Campaign Fingerprinting
        campaign_result = generate_fingerprint(
            subject=parsed.subject,
            body=parsed.body_text,
            from_header=parsed.from_header,
            urls=urls,
            html_content=parsed.body_html,
        )
        campaign_summary = CampaignFingerprintSummary(
            campaign_hash=campaign_result.fingerprint.campaign_hash,
            is_template_based=campaign_result.fingerprint.is_template_based,
            template_type=campaign_result.fingerprint.template_type,
            campaign_indicators=campaign_result.fingerprint.campaign_indicators,
            known_campaign_match=campaign_result.known_campaign_match,
            matched_campaign_name=campaign_result.matched_campaign_name,
            confidence_score=campaign_result.confidence_score,
            flags=campaign_result.flags,
            risk_score=campaign_result.risk_score,
        )
        modules_run.append("campaign_fingerprint")
        
        # Multi-Language Detection
        multilang_result = analyze_multilang(
            subject=parsed.subject,
            body=parsed.body_text,
            from_header=parsed.from_header,
        )
        if multilang_result.primary_language:
            multilang_summary = MultiLangSummary(
                primary_language=LanguageInfo(
                    code=multilang_result.primary_language.code,
                    name=multilang_result.primary_language.name,
                    confidence=multilang_result.primary_language.confidence,
                ) if multilang_result.primary_language else None,
                detected_languages=[
                    LanguageInfo(code=l.code, name=l.name, confidence=l.confidence)
                    for l in multilang_result.detected_languages
                ],
                is_mixed_language=multilang_result.is_mixed_language,
                phishing_detected=multilang_result.phishing_detected,
                scam_type=multilang_result.scam_type,
                language_mismatch=multilang_result.language_mismatch,
                flags=multilang_result.flags,
                matched_patterns=multilang_result.matched_patterns,
                risk_score=multilang_result.risk_score,
            )
            modules_run.append("multilang_detection")
            
    except Exception as e:
        logger.warning(f"Standout feature analysis failed: {e}")

    # === NEW: Context-Aware Analysis ===
    context_summary: Optional[ContextClassificationSummary] = None
    template_summary: Optional[TemplateMatchingSummary] = None
    
    try:
        # Context classification
        context_result = classify_email_context(
            subject=parsed.subject,
            body_text=parsed.body_text,
            from_header=parsed.from_header,
            headers=parsed.headers,
        )
        
        context_summary = ContextClassificationSummary(
            primary_context=context_result.primary_context.value,
            confidence=context_result.confidence,
            secondary_context=context_result.secondary_context.value if context_result.secondary_context else None,
            signals=context_result.signals,
            is_bulk_mail=context_result.is_bulk_mail,
            is_newsletter=context_result.is_newsletter,
            is_promotional=context_result.is_promotional,
            is_receipt=context_result.is_receipt,
            hidden_text_adjustment=context_result.hidden_text_adjustment,
            tracking_pixel_adjustment=context_result.tracking_pixel_adjustment,
            urgency_adjustment=context_result.urgency_adjustment,
        )
        modules_run.append("context_classification")
        
        # Template matching
        template_result = match_phishing_templates(
            subject=parsed.subject,
            body_text=parsed.body_text,
            html=parsed.body_html,
            from_header=parsed.from_header,
        )
        
        template_matches = []
        for match in template_result.matches:
            template_matches.append(TemplateMatchInfo(
                template_id=match.template_id,
                template_name=match.template_name,
                brand_impersonated=match.brand_impersonated,
                similarity_score=match.similarity_score,
                matched_features=match.matched_features,
                confidence=match.confidence,
            ))
        
        template_summary = TemplateMatchingSummary(
            best_match=TemplateMatchInfo(
                template_id=template_result.best_match.template_id,
                template_name=template_result.best_match.template_name,
                brand_impersonated=template_result.best_match.brand_impersonated,
                similarity_score=template_result.best_match.similarity_score,
                matched_features=template_result.best_match.matched_features,
                confidence=template_result.best_match.confidence,
            ) if template_result.best_match else None,
            matches=template_matches,
            is_known_template=template_result.is_known_template,
            structural_fingerprint=template_result.structural_fingerprint,
            content_fingerprint=template_result.content_fingerprint,
            risk_score=template_result.risk_score_contribution,
        )
        modules_run.append("template_matching")
        
    except Exception as e:
        logger.warning(f"Context-aware analysis failed: {e}")

    # === NEW: Behavioral Analysis ===
    behavioral_summary: Optional[BehavioralAnalysisSummary] = None
    
    try:
        behavioral_result = analyze_behavioral_patterns(
            from_header=parsed.from_header,
            display_name=parsed.display_name or "",
            subject=parsed.subject,
            body_text=parsed.body_text,
            body_html=parsed.body_html or "",
            date_header=parsed.headers.get("date", ""),
            received_headers=parsed.received_headers or [],
            headers=parsed.headers,
        )
        
        # Convert BehavioralSignal dataclasses to schema model
        behavioral_signals = []
        for sig in behavioral_result.signals:
            behavioral_signals.append(BehavioralSignalSchema(
                id=sig.id,
                name=sig.name,
                category=sig.category,
                severity=sig.severity,
                description=sig.description,
                confidence=sig.confidence,
                evidence=sig.evidence,
            ))
        
        behavioral_summary = BehavioralAnalysisSummary(
            signals=behavioral_signals,
            behavioral_score=behavioral_result.behavioral_score,
            risk_multiplier=behavioral_result.risk_multiplier,
            anomaly_count=behavioral_result.anomaly_count,
            impersonation_likelihood=behavioral_result.impersonation_likelihood,
            social_engineering_intensity=behavioral_result.social_engineering_intensity,
            evasion_tactics_detected=behavioral_result.evasion_tactics_detected,
            targeting_specificity=behavioral_result.targeting_specificity,
            flags=behavioral_result.flags,
        )
        modules_run.append("behavioral_analysis")
        
    except Exception as e:
        logger.warning(f"Behavioral analysis failed: {e}")

    indicators: List[Indicator] = []
    
    # Add advanced detection findings as indicators
    if advanced_detection_flags:
        # Group flags by category for better organization
        homograph_flags = [f for f in advanced_detection_flags if "homograph" in f.lower() or "punycode" in f.lower() or "mixed character" in f.lower()]
        typosquatting_flags = [f for f in advanced_detection_flags if "typosquatting" in f.lower() or "brand" in f.lower() and "impersonation" in f.lower()]
        obfuscation_flags = [f for f in advanced_detection_flags if "obfuscation" in f.lower() or "encoding" in f.lower()]
        file_spoofing_flags = [f for f in advanced_detection_flags if "file" in f.lower() and ("spoofing" in f.lower() or "type mismatch" in f.lower())]
        
        if homograph_flags:
            indicators.append(
                Indicator(
                    id="advanced_homograph_attack",
                    title="🚨 Advanced Threat: Homograph Attack Detected",
                    severity="high",
                    evidence=homograph_flags[:5],  # Top 5 flags
                    data={"flag_count": len(homograph_flags), "risk_contribution": 25},
                )
            )
        
        if typosquatting_flags:
            indicators.append(
                Indicator(
                    id="advanced_typosquatting",
                    title="🚨 Advanced Threat: Sophisticated Typosquatting Detected",
                    severity="high",
                    evidence=typosquatting_flags[:5],
                    data={"flag_count": len(typosquatting_flags), "risk_contribution": 20},
                )
            )
        
        if obfuscation_flags:
            indicators.append(
                Indicator(
                    id="advanced_obfuscation",
                    title="Advanced Threat: Sophisticated URL Obfuscation",
                    severity="high",
                    evidence=obfuscation_flags[:5],
                    data={"flag_count": len(obfuscation_flags), "risk_contribution": 15},
                )
            )
        
        if file_spoofing_flags:
            indicators.append(
                Indicator(
                    id="file_type_spoofing",
                    title="🚨 Critical: File Type Spoofing Detected",
                    severity="high",
                    evidence=file_spoofing_flags,
                    data={"flag_count": len(file_spoofing_flags), "risk_contribution": 35},
                )
            )
        
        # NEW: Zero-day pattern indicators
        zero_day_flags = [f for f in advanced_detection_flags if "zero-day" in f.lower() or "sophisticated social engineering" in f.lower() or "temporal pressure" in f.lower() or "unusual domain pattern" in f.lower()]
        if zero_day_flags:
            indicators.append(
                Indicator(
                    id="zero_day_pattern",
                    title="🚨 Zero-Day Attack Pattern Detected",
                    severity="high",
                    evidence=zero_day_flags[:5],
                    data={"flag_count": len(zero_day_flags), "risk_contribution": 20},
                )
            )
        
        # NEW: Multi-signal correlation indicators
        correlation_flags = [f for f in advanced_detection_flags if "multi-signal correlation" in f.lower() or "weak signals" in f.lower()]
        if correlation_flags:
            indicators.append(
                Indicator(
                    id="multi_signal_correlation",
                    title="🔍 Sophisticated Threat: Multiple Weak Signals Correlated",
                    severity="high",
                    evidence=correlation_flags[:5],
                    data={"flag_count": len(correlation_flags), "risk_contribution": 15},
                )
            )
    
    report = score_report(
        header_auth=header_auth,
        sender_domain=sender_domain,
        urls=url_findings,
        content=content,
        indicators=indicators,
        # Enhanced analysis results
        html_analysis=html_summary,
        threat_intel=threat_intel_summary,
        domain_age=domain_age_summary,
        image_analysis=image_summary,
        header_anomaly=header_anomaly_summary,
        attachments=attachment_summary,
        advanced_content=advanced_content_summary,
        auth_chain=auth_chain_summary,
        # Standout feature results
        bec_analysis=bec_summary,
        crypto_analysis=crypto_summary,
        campaign_fingerprint=campaign_summary,
        multilang_analysis=multilang_summary,
        # Context-aware results
        context_classification=context_summary,
        template_matching=template_summary,
        behavioral_analysis=behavioral_summary,
    )
    
    # Add enhanced summaries to report
    report.html_analysis = html_summary
    report.threat_intel = threat_intel_summary
    report.domain_age = domain_age_summary
    report.image_analysis = image_summary
    report.header_anomaly = header_anomaly_summary
    report.attachments = attachment_summary
    report.advanced_content = advanced_content_summary
    report.auth_chain = auth_chain_summary
    
    # Add standout feature summaries to report
    report.bec_analysis = bec_summary
    report.crypto_analysis = crypto_summary
    report.campaign_fingerprint = campaign_summary
    report.multilang_analysis = multilang_summary
    
    # Add context-aware analysis results
    report.context_classification = context_summary
    report.template_matching = template_summary
    report.behavioral_analysis = behavioral_summary
    
    # Email breach checking (Have I Been Pwned - FREE, no key required)
    # Note: EmailRep.io integration removed due to API key issues
    email_breach_info = None
    try:
        from core.email_parse import extract_email_address
        from scamshot.core.email_breach_check import check_email_breach
        
        from_email = extract_email_address(parsed.from_header)
        if from_email:
            # Check email breach (no key required)
            breach_result = await check_email_breach(from_email)
            if breach_result.get("breached"):
                email_breach_info = breach_result
                # Add as indicator
                indicators.append(
                    Indicator(
                        id="email_breach",
                        title="Email Address Found in Data Breach",
                        severity="warning" if breach_result.get("breach_count", 0) <= 5 else "high",
                        evidence=[f"Email found in {breach_result.get('breach_count', 0)} data breach(es)"],
                        data=breach_result.get("details", {}),
                    )
                )
            
            # EmailRep.io integration removed - API key authentication issues
            # Email reputation checking disabled
    except Exception as e:
        logger.debug(f"Email breach check failed: {e}")
    
    # AI-powered analysis (if enabled)
    ai_analyzer = get_ai_analyzer()
    ai_result = await ai_analyzer.analyze_content(
        email_subject=parsed.subject,
        email_body=parsed.body_text,
        from_domain=from_domain,
        urls=[u.url for u in url_findings],
        existing_flags=content.flags,
    )
    
    # Enhance report with AI insights if available
    ai_enhanced = False
    ai_model = None
    if ai_result.ai_explanation:
        ai_enhanced = True
        ai_model = ai_result.model_used
        modules_run.append("ai_analysis")
        # Add AI explanation as an indicator
        indicators.append(
            Indicator(
                id="ai_analysis",
                title="AI-Powered Analysis",
                severity="info",
                evidence=[ai_result.ai_explanation],
                data={
                    "model_used": ai_result.model_used,
                    "confidence": ai_result.confidence,
                    "ai_flags": ai_result.ai_flags,
                },
            )
        )
    
    # Update report meta with AI info
    report.meta.ai_enhanced = ai_enhanced
    report.meta.ai_model = ai_model
    report.meta.enhanced_analysis_enabled = enhanced_analysis
    report.meta.modules_run = modules_run
    
    # Generate AI explanation if enabled
    if ai_enhanced:
        ai_explanation = await ai_analyzer.generate_explanation(
            risk_score=report.risk_score,
            indicators=[ind.title for ind in report.indicators[:5]],
            verdict=report.verdict,
        )
        if ai_explanation:
            report.ai_explanation = ai_explanation
    
    return report


# === Helper functions for enhanced analysis ===

async def _analyze_html(body_html: Optional[str], body_text: str) -> Optional[HtmlAnalysisSummary]:
    """Analyze HTML structure."""
    if not body_html:
        return None
    
    result = analyze_html_structure(body_html, body_text)
    
    return HtmlAnalysisSummary(
        flags=result.flags,
        hidden_text_detected="hidden_text_css" in ' '.join(result.flags) or "hidden_text_zero_font" in ' '.join(result.flags),
        suspicious_scripts_detected=bool(result.suspicious_scripts),
        obfuscation_detected=bool(result.obfuscation_indicators),
        risk_score=result.risk_score_contribution,
    )


async def _analyze_threat_intel(urls: List[str], from_domain: Optional[str]) -> Optional[ThreatIntelSummary]:
    """Analyze URLs and domain against threat intelligence."""
    summary = ThreatIntelSummary(urls_checked=len(urls))
    
    if urls:
        results = await check_urls_threat_intel(urls[:10])  # Limit to 10 URLs
        
        for result in results:
            if result.is_known_phishing:
                summary.known_phishing_urls += 1
                summary.flags.append(f"known_phishing_{result.url[:50]}")
            if result.is_known_malware:
                summary.known_malware_urls += 1
                summary.flags.append(f"known_malware_{result.url[:50]}")
            summary.sources.extend(result.sources)
    
    if from_domain:
        domain_result = await check_domain_threat_intel(from_domain)
        if domain_result.is_malicious:
            summary.domain_threat_detected = True
            summary.flags.extend(domain_result.threat_types)
            summary.sources.extend(domain_result.sources)
    
    summary.sources = list(set(summary.sources))
    return summary


async def _analyze_domain_age(from_domain: Optional[str]) -> Optional[DomainAgeSummary]:
    """Analyze domain age and registration info."""
    if not from_domain:
        return None
    
    result = await analyze_domain_age(from_domain)
    
    return DomainAgeSummary(
        domain=result.domain,
        age_days=result.age_days,
        is_newly_registered=result.is_newly_registered,
        is_young=result.is_young,
        registrar=result.registrar,
        has_privacy_protection=result.has_privacy_protection,
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )


async def _analyze_images(body_html: Optional[str], attachments: Optional[List[Tuple[str, str, bytes]]]) -> Optional[ImageAnalysisSummary]:
    """Analyze images and QR codes."""
    if not body_html and not attachments:
        return None
    
    # Convert attachments format for image analysis
    image_attachments = None
    if attachments:
        image_attachments = [(f, d) for f, _, d in attachments]
    
    result = await analyze_email_images(body_html or "", image_attachments)
    
    return ImageAnalysisSummary(
        total_images=result.total_images,
        qr_codes_found=len(result.qr_codes),
        suspicious_qr_codes=len([q for q in result.qr_codes if q.is_suspicious]),
        tracking_pixels=sum(1 for f in result.flags if 'tracking' in f),
        brand_logos_detected=list(set(result.brand_logos_detected)),
        extracted_text_snippets=result.extracted_text[:3],
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )


async def _analyze_header_anomalies(
    headers: Dict[str, List[str]], 
    received_headers: List[str]
) -> Optional[HeaderAnomalySummary]:
    """Analyze email headers for anomalies."""
    result = analyze_email_headers(headers, received_headers)
    
    return HeaderAnomalySummary(
        hop_count=result.hop_count,
        routing_anomalies=result.routing_anomalies,
        timing_anomalies=result.timing_anomalies,
        ip_anomalies=result.ip_anomalies,
        suspicious_headers=result.suspicious_headers,
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )


async def _analyze_attachments(
    attachments: Optional[List[Tuple[str, str, bytes]]]
) -> Optional[AttachmentSummary]:
    """Analyze email attachments."""
    if not attachments:
        return None
    
    result = analyze_attachments(attachments)
    
    return AttachmentSummary(
        total_attachments=result.total_attachments,
        suspicious_count=result.suspicious_count,
        executable_count=result.executable_count,
        archive_count=result.archive_count,
        attachment_types=[a.filename.split('.')[-1] if '.' in a.filename else 'unknown' 
                         for a in result.attachments],
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )


async def _analyze_advanced_content(body_text: str, subject: str) -> Optional[AdvancedContentSummary]:
    """Run advanced content analysis."""
    if not body_text:
        return None
    
    result = analyze_advanced_content(body_text, subject)
    
    return AdvancedContentSummary(
        grammar_errors=result.grammar.error_count,
        matched_phishing_templates=result.template_match.matched_templates,
        social_engineering_tactics=result.social_engineering.tactics_detected,
        urgency_score=result.social_engineering.urgency_score,
        fear_score=result.social_engineering.fear_score,
        authority_score=result.social_engineering.authority_score,
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )


async def _analyze_auth_chain(
    headers: Dict[str, List[str]], 
    from_domain: Optional[str]
) -> Optional[AuthChainSummary]:
    """Analyze email authentication chain."""
    result = analyze_auth_chain(headers, from_domain)
    
    return AuthChainSummary(
        has_arc=result.arc.is_present,
        arc_valid=result.arc.arc_seal_valid,
        has_bimi=result.bimi.is_present,
        bimi_vmc=result.bimi.has_vmc,
        message_id_valid=result.message_id.is_valid_format,
        auth_level=result.auth_level,
        flags=result.flags,
        risk_score=result.risk_score_contribution,
    )
