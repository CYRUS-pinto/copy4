"""
src/shared/__init__.py
Exposes ZenithPayload at the package level so teammates can do:
    from src.shared.payload import ZenithPayload
"""
from .payload import ZenithPayload

__all__ = ["ZenithPayload"]
