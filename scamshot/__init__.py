"""ScamShot package shim.

This repository originally organized modules at the repo root (e.g. `core/`, `api/`, `ui/`)
but code imports them as `scamshot.core...`. To keep imports stable for app testing and
packaging, we provide a lightweight `scamshot/` package that wraps the existing modules.
"""

__all__ = ["core", "api", "ui"]

