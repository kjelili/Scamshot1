"""
Simple In-Memory Cache Module

Provides simple, reliable caching without external dependencies.
Can be upgraded to Redis later if needed, but keeps the app simple for now.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Optional, Dict
from collections import OrderedDict
from datetime import datetime, timedelta

logger = None
try:
    import logging
    logger = logging.getLogger(__name__)
except:
    pass


class SimpleCache:
    """
    Simple in-memory cache with TTL (Time To Live) support.
    Thread-safe for basic use cases.
    """
    
    def __init__(self, max_size: int = 1000, default_ttl: int = 3600):
        """
        Initialize cache.
        
        Args:
            max_size: Maximum number of items to cache (LRU eviction)
            default_ttl: Default TTL in seconds (1 hour)
        """
        self._cache: Dict[str, Dict[str, Any]] = OrderedDict()
        self.max_size = max_size
        self.default_ttl = default_ttl
        self._hits = 0
        self._misses = 0
    
    def _make_key(self, key: str) -> str:
        """Create a cache key from string."""
        return hashlib.sha256(key.encode()).hexdigest()[:16]
    
    def _is_expired(self, item: Dict[str, Any]) -> bool:
        """Check if cache item is expired."""
        if "expires_at" not in item:
            return False
        return time.time() > item["expires_at"]
    
    def _cleanup_expired(self):
        """Remove expired items from cache."""
        expired_keys = [
            key for key, item in self._cache.items()
            if self._is_expired(item)
        ]
        for key in expired_keys:
            del self._cache[key]
    
    def get(self, key: str, default: Any = None) -> Optional[Any]:
        """
        Get item from cache.
        
        Args:
            key: Cache key
            default: Default value if not found or expired
            
        Returns:
            Cached value or default
        """
        cache_key = self._make_key(key)
        
        # Cleanup expired items periodically
        if len(self._cache) > 0 and len(self._cache) % 100 == 0:
            self._cleanup_expired()
        
        if cache_key not in self._cache:
            self._misses += 1
            return default
        
        item = self._cache[cache_key]
        
        # Check if expired
        if self._is_expired(item):
            del self._cache[cache_key]
            self._misses += 1
            return default
        
        # Move to end (LRU)
        self._cache.move_to_end(cache_key)
        self._hits += 1
        return item["value"]
    
    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """
        Set item in cache.
        
        Args:
            key: Cache key
            value: Value to cache
            ttl: Time to live in seconds (uses default if None)
        """
        cache_key = self._make_key(key)
        ttl = ttl or self.default_ttl
        
        # Remove if exists
        if cache_key in self._cache:
            del self._cache[cache_key]
        
        # Add new item
        self._cache[cache_key] = {
            "value": value,
            "expires_at": time.time() + ttl,
            "created_at": time.time(),
        }
        
        # Evict oldest if over max size
        if len(self._cache) > self.max_size:
            self._cache.popitem(last=False)  # Remove oldest
    
    def delete(self, key: str) -> bool:
        """Delete item from cache."""
        cache_key = self._make_key(key)
        if cache_key in self._cache:
            del self._cache[cache_key]
            return True
        return False
    
    def clear(self) -> None:
        """Clear all items from cache."""
        self._cache.clear()
        self._hits = 0
        self._misses = 0
    
    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        self._cleanup_expired()
        total_requests = self._hits + self._misses
        hit_rate = (self._hits / total_requests * 100) if total_requests > 0 else 0
        
        return {
            "size": len(self._cache),
            "max_size": self.max_size,
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate": round(hit_rate, 2),
            "total_requests": total_requests,
        }


# Global cache instance
_cache_instance: Optional[SimpleCache] = None


def get_cache() -> SimpleCache:
    """Get global cache instance."""
    global _cache_instance
    if _cache_instance is None:
        _cache_instance = SimpleCache(max_size=1000, default_ttl=3600)
    return _cache_instance


def cache_result(key: str, ttl: int = 3600):
    """
    Decorator to cache function results.
    
    Usage:
        @cache_result("my_function", ttl=1800)
        def my_function(arg1, arg2):
            return expensive_computation(arg1, arg2)
    """
    def decorator(func):
        def wrapper(*args, **kwargs):
            cache = get_cache()
            
            # Create cache key from function name and arguments
            cache_key = f"{func.__name__}:{str(args)}:{str(kwargs)}"
            
            # Try to get from cache
            result = cache.get(cache_key)
            if result is not None:
                if logger:
                    logger.debug(f"Cache hit for {func.__name__}")
                return result
            
            # Compute result
            if logger:
                logger.debug(f"Cache miss for {func.__name__}")
            result = func(*args, **kwargs)
            
            # Store in cache
            cache.set(cache_key, result, ttl=ttl)
            
            return result
        return wrapper
    return decorator
