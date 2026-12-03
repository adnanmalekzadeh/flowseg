"""FlowSeg — log-based application dependency mapping and micro-segmentation
policy generator.

Phase 1 MVP: Cisco ASA/FTD syslog + generic CSV ingestion, flow aggregation,
and dependency-graph export (JSON / Graphviz DOT). Standard library only.
"""

__version__ = "0.1.0"

from .models import FlowRecord, AggregatedFlow

__all__ = ["FlowRecord", "AggregatedFlow", "__version__"]
