"""
SMTP Proxy for Pre-delivery Email Filtering

Intercepts emails before delivery and analyzes them for threats.
Can be used as an SMTP proxy between email servers and clients.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import smtplib
from email import message_from_bytes
from email.message import EmailMessage
from typing import Optional, Dict, Any, Callable, Tuple, List
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class ProxyConfig:
    """Configuration for SMTP proxy."""
    listen_host: str = "0.0.0.0"
    listen_port: int = 2525  # Alternative SMTP port
    upstream_host: str = "localhost"
    upstream_port: int = 25
    enable_analysis: bool = True
    block_high_risk: bool = True
    quarantine_threshold: int = 70  # Risk score threshold
    log_all: bool = False


class SMTPProxyHandler:
    """Handles SMTP proxy connections and email filtering."""
    
    def __init__(
        self,
        config: ProxyConfig,
        analysis_callback: Optional[Callable[[EmailMessage], Dict[str, Any]]] = None,
    ):
        self.config = config
        self.analysis_callback = analysis_callback
        self.stats = {
            "emails_processed": 0,
            "emails_blocked": 0,
            "emails_quarantined": 0,
            "emails_allowed": 0,
        }
    
    async def analyze_email(self, email_msg: EmailMessage) -> Dict[str, Any]:
        """Analyze email for threats."""
        if not self.analysis_callback:
            return {"risk_score": 0, "verdict": "safe"}
        
        try:
            # Convert email message to raw format for analysis
            raw_email = email_msg.as_bytes()
            
            # Call analysis callback (would use scamshot analysis)
            result = await self.analysis_callback(raw_email)
            return result
        except Exception as e:
            logger.error(f"Error analyzing email: {e}", exc_info=True)
            return {"risk_score": 0, "verdict": "safe", "error": str(e)}
    
    def should_block(self, analysis_result: Dict[str, Any]) -> bool:
        """Determine if email should be blocked."""
        if not self.config.block_high_risk:
            return False
        
        risk_score = analysis_result.get("risk_score", 0)
        verdict = analysis_result.get("verdict", "").lower()
        
        # Block if risk score exceeds threshold or verdict is phishing
        if risk_score >= self.config.quarantine_threshold:
            return True
        if verdict in ("phishing_likely", "phishing"):
            return True
        
        return False
    
    async def handle_email(
        self,
        email_data: bytes,
        from_addr: str,
        to_addrs: list[str],
    ) -> tuple[bool, str]:
        """
        Handle incoming email.
        
        Returns:
            (allowed, reason): Whether email should be delivered and reason
        """
        try:
            # Parse email
            email_msg = message_from_bytes(email_data)
            
            # Analyze email
            if self.config.enable_analysis:
                analysis_result = await self.analyze_email(email_msg)
                
                self.stats["emails_processed"] += 1
                
                # Check if should block
                if self.should_block(analysis_result):
                    self.stats["emails_blocked"] += 1
                    reason = f"Blocked: Risk score {analysis_result.get('risk_score', 0)}"
                    logger.warning(f"Email blocked: {from_addr} -> {to_addrs}, {reason}")
                    return (False, reason)
                
                self.stats["emails_allowed"] += 1
                logger.info(f"Email allowed: {from_addr} -> {to_addrs}")
            else:
                self.stats["emails_allowed"] += 1
            
            return (True, "Allowed")
            
        except Exception as e:
            logger.error(f"Error handling email: {e}", exc_info=True)
            # Default to allow on error (fail open)
            self.stats["emails_allowed"] += 1
            return (True, f"Error: {str(e)}")
    
    async def forward_email(
        self,
        email_data: bytes,
        from_addr: str,
        to_addrs: list[str],
    ) -> bool:
        """Forward email to upstream SMTP server."""
        try:
            with smtplib.SMTP(
                self.config.upstream_host,
                self.config.upstream_port,
                timeout=30
            ) as smtp:
                smtp.sendmail(from_addr, to_addrs, email_data)
                return True
        except Exception as e:
            logger.error(f"Error forwarding email: {e}", exc_info=True)
            return False
    
    def get_stats(self) -> Dict[str, Any]:
        """Get proxy statistics."""
        total = self.stats["emails_processed"]
        block_rate = 0
        if total > 0:
            block_rate = (self.stats["emails_blocked"] / total) * 100
        
        return {
            **self.stats,
            "block_rate_percent": round(block_rate, 2),
        }


class SMTPServer:
    """Basic SMTP server for proxy functionality."""
    
    def __init__(self, handler: SMTPProxyHandler):
        self.handler = handler
        self.config = handler.config
        self.server = None
    
    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Handle SMTP client connection."""
        client_addr = writer.get_extra_info('peername')
        logger.info(f"New SMTP connection from {client_addr}")
        
        try:
            # Send greeting
            writer.write(b"220 ScamShot SMTP Proxy Ready\r\n")
            await writer.drain()
            
            # Simple SMTP protocol handling (basic implementation)
            # In production, use proper SMTP library like aiosmtpd
            
            email_data = b""
            from_addr = ""
            to_addrs = []
            
            while True:
                data = await reader.read(1024)
                if not data:
                    break
                
                email_data += data
                line = data.decode('utf-8', errors='ignore').strip().upper()
                
                # Basic SMTP command parsing
                if line.startswith('MAIL FROM:'):
                    from_addr = line.split(':', 1)[1].strip().strip('<>')
                    writer.write(b"250 OK\r\n")
                elif line.startswith('RCPT TO:'):
                    to_addr = line.split(':', 1)[1].strip().strip('<>')
                    to_addrs.append(to_addr)
                    writer.write(b"250 OK\r\n")
                elif line == 'DATA':
                    writer.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                elif line == '.':
                    # End of email data
                    allowed, reason = await self.handler.handle_email(
                        email_data, from_addr, to_addrs
                    )
                    
                    if allowed:
                        # Forward to upstream
                        success = await self.handler.forward_email(
                            email_data, from_addr, to_addrs
                        )
                        if success:
                            writer.write(b"250 OK: Message accepted\r\n")
                        else:
                            writer.write(b"550 Error forwarding message\r\n")
                    else:
                        writer.write(f"550 Message rejected: {reason}\r\n".encode())
                    
                    email_data = b""
                    from_addr = ""
                    to_addrs = []
                elif line == 'QUIT':
                    writer.write(b"221 Bye\r\n")
                    break
                else:
                    writer.write(b"250 OK\r\n")
                
                await writer.drain()
                
        except Exception as e:
            logger.error(f"Error handling SMTP client: {e}", exc_info=True)
        finally:
            writer.close()
            await writer.wait_closed()
    
    async def start(self):
        """Start SMTP proxy server."""
        self.server = await asyncio.start_server(
            self.handle_client,
            self.config.listen_host,
            self.config.listen_port
        )
        
        addr = self.server.sockets[0].getsockname()
        logger.info(f"SMTP Proxy listening on {addr[0]}:{addr[1]}")
        
        async with self.server:
            await self.server.serve_forever()
    
    async def stop(self):
        """Stop SMTP proxy server."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            logger.info("SMTP Proxy stopped")


# Helper function to create proxy with ScamShot analysis
async def create_proxy_with_analysis(
    listen_host: str = "0.0.0.0",
    listen_port: int = 2525,
    upstream_host: str = "localhost",
    upstream_port: int = 25,
    block_high_risk: bool = True,
    quarantine_threshold: int = 70,
) -> SMTPServer:
    """
    Create SMTP proxy with ScamShot email analysis.
    
    Args:
        listen_host: Host to listen on
        listen_port: Port to listen on
        upstream_host: Upstream SMTP server host
        upstream_port: Upstream SMTP server port
        block_high_risk: Whether to block high-risk emails
        quarantine_threshold: Risk score threshold for blocking
    
    Returns:
        SMTPServer instance
    """
    async def analysis_callback(raw_email: bytes) -> Dict[str, Any]:
        """Analysis callback using ScamShot."""
        try:
            from scamshot.core.pipeline import analyze_email
            
            # Analyze email
            report = await analyze_email(raw=raw_email.decode('utf-8', errors='ignore'))
            
            return {
                "risk_score": report.risk_score,
                "verdict": str(report.verdict),
                "risk_band": str(report.risk_band),
                "indicator_count": len(report.indicators),
            }
        except Exception as e:
            logger.error(f"Error in analysis callback: {e}", exc_info=True)
            return {"risk_score": 0, "verdict": "safe", "error": str(e)}
    
    config = ProxyConfig(
        listen_host=listen_host,
        listen_port=listen_port,
        upstream_host=upstream_host,
        upstream_port=upstream_port,
        block_high_risk=block_high_risk,
        quarantine_threshold=quarantine_threshold,
    )
    
    handler = SMTPProxyHandler(config, analysis_callback)
    return SMTPServer(handler)
