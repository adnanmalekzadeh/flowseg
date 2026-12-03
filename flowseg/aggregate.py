"""Flow aggregation (DESIGN.md §2.2 / §4).

Collapses FlowRecords onto the key ``(src_ip, dst_ip, dst_port, protocol)``,
tracking hit counts (split into permit/deny), total bytes, and the
first/last-seen window. A configurable minimum-hit threshold suppresses
one-off noise; suppressed flows are returned separately, never deleted.
"""

from __future__ import annotations

from typing import Iterable, List, Tuple

from .models import AggregatedFlow, FlowRecord


def aggregate_flows(
    records: Iterable[FlowRecord], min_hits: int = 1
) -> Tuple[List[AggregatedFlow], List[AggregatedFlow]]:
    """Aggregate records. Returns ``(flows, suppressed)``.

    ``flows`` holds aggregates with ``hit_count >= min_hits``; the rest go to
    ``suppressed``. Both lists are sorted by hit count, descending.
    """
    by_key: dict = {}
    for record in records:
        key = record.key()
        agg = by_key.get(key)
        if agg is None:
            agg = AggregatedFlow(
                src_ip=record.src_ip,
                dst_ip=record.dst_ip,
                dst_port=record.dst_port,
                protocol=record.protocol,
            )
            by_key[key] = agg
        agg.add(record)

    flows: List[AggregatedFlow] = []
    suppressed: List[AggregatedFlow] = []
    for agg in by_key.values():
        (flows if agg.hit_count >= min_hits else suppressed).append(agg)

    sort_key = lambda a: (-a.hit_count, -a.total_bytes, a.src_ip, a.dst_ip, a.dst_port)
    flows.sort(key=sort_key)
    suppressed.sort(key=sort_key)
    return flows, suppressed
