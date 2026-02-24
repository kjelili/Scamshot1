from __future__ import annotations

import time
from collections import defaultdict
from typing import Callable

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from scamshot.core.config import get_settings

# Rate limiter
limiter = Limiter(key_func=get_remote_address)

# Rate limit storage (in-memory, consider Redis for production)
rate_limit_storage: dict[str, list[float]] = defaultdict(list)


def setup_rate_limiting(app):
    """Setup rate limiting middleware."""
    settings = get_settings()
    
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    
    return app


async def rate_limit_middleware(request: Request, call_next: Callable) -> Response:
    """Custom rate limiting middleware."""
    settings = get_settings()
    client_ip = get_remote_address(request)
    current_time = time.time()
    
    # Clean old entries (older than 1 minute)
    if client_ip in rate_limit_storage:
        rate_limit_storage[client_ip] = [
            t for t in rate_limit_storage[client_ip] if current_time - t < 60
        ]
    
    # Check rate limit
    request_count = len(rate_limit_storage[client_ip])
    if request_count >= settings.rate_limit_per_minute:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": "Rate limit exceeded",
                "message": f"Maximum {settings.rate_limit_per_minute} requests per minute",
            },
        )
    
    # Add current request
    rate_limit_storage[client_ip].append(current_time)
    
    response = await call_next(request)
    return response

