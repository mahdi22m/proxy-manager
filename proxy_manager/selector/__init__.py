"""Proxy selection package."""

from proxy_manager.selector.selector import ProxySelector, SelectionCandidate
from proxy_manager.selector.service import SelectionService

__all__ = ["ProxySelector", "SelectionCandidate", "SelectionService"]
