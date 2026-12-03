"""Normalized data model for FlowSeg (see DESIGN.md, Section 3).

The MVP keeps the two core records from the design:

- ``FlowRecord``     — one normalized connection event from a log line.
- ``AggregatedFlow`` — many FlowRecords collapsed onto the aggregation key
  ``(src_ip, dst_ip, dst_port, protocol)``.

Timestamps are kept as strings exactly as they appear in the source
(ISO-8601 for CSV input, syslog timestamps for ASA input). ISO strings sort
lexicographically, which is all the aggregator needs for first/last seen.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FlowRecord:
    """One normalized connection event parsed from a log line."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # "tcp" | "udp" | "icmp" | "other"
    action: str  # "permit" | "deny"
    bytes: Optional[int] = None  # byte count, from teardown events when present
    timestamp: Optional[str] = None  # as written in the source log
    source_format: str = ""  # "asa" | "csv"
    # ASA/FTD connection id, used to merge a teardown into its built event so
    # a connection is never double-counted (DESIGN.md §2.1).
    connection_id: Optional[int] = None
    rule_name: Optional[str] = None  # ACL / access-group that matched, if logged
    # True when this record only carries the byte count for a connection whose
    # built event was already seen. Such records add bytes, not hits.
    bytes_only: bool = False

    def key(self) -> tuple:
        """Aggregation key: ephemeral source ports are discarded by design."""
        return (self.src_ip, self.dst_ip, self.dst_port, self.protocol)


@dataclass
class AggregatedFlow:
    """Connection events collapsed onto (src_ip, dst_ip, dst_port, protocol)."""

    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    hit_count: int = 0  # permit_count + deny_count
    permit_count: int = 0
    deny_count: int = 0
    total_bytes: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    rule_names: list = field(default_factory=list)

    def key(self) -> tuple:
        return (self.src_ip, self.dst_ip, self.dst_port, self.protocol)

    def add(self, record: FlowRecord) -> None:
        """Fold one FlowRecord into this aggregate."""
        if not record.bytes_only:
            self.hit_count += 1
            if record.action == "deny":
                self.deny_count += 1
            else:
                self.permit_count += 1
        if record.bytes:
            self.total_bytes += record.bytes
        if record.rule_name and record.rule_name not in self.rule_names:
            self.rule_names.append(record.rule_name)
        ts = record.timestamp
        if ts:
            if self.first_seen is None or ts < self.first_seen:
                self.first_seen = ts
            if self.last_seen is None or ts > self.last_seen:
                self.last_seen = ts

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "hit_count": self.hit_count,
            "permit_count": self.permit_count,
            "deny_count": self.deny_count,
            "total_bytes": self.total_bytes,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }
