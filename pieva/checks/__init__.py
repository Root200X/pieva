"""All PieVa checks register themselves into REGISTRY on import."""
from .base import REGISTRY, Check  # noqa: F401
from . import crypto, windows, infra, data_stores, web, generic  # noqa: F401
