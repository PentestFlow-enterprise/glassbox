"""GlassBox — make cyber agent actions observable, meaningful, and auditable.

The package turns an agent's raw command stream into enriched, classified records
(MITRE ATT&CK + kill-chain phase + risk + stated intent + approval decision) and
renders them as a timeline and a MITRE ATT&CK Navigator layer.

See ``docs/RESEARCH.md`` for the design rationale.
"""

from glassbox.schema import CommandRecord
from glassbox.recorder import GlassBoxRecorder
from glassbox.classifier import classify

__all__ = ["CommandRecord", "GlassBoxRecorder", "classify"]
__version__ = "0.1.0"
