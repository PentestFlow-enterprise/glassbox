"""GlassBox — a live, interpreted attack map for security tools and AI agents.

Watch the black box work: GlassBox observes raw tool output, interprets it into
structured intel (open ports, discovered endpoints, confirmed vulnerabilities,
exposed secrets), and streams it to a live map in real time.
"""
__version__ = "0.1.0"

from . import interpreter, store  # noqa: F401
from .client import GlassBoxClient  # noqa: F401

__all__ = ["GlassBoxClient", "interpreter", "store"]
