"""Log parsers: Cisco ASA/FTD syslog and generic CSV flow exports.

Both parsers return ``(records, skipped)`` — lines/rows that do not match a
known format are counted as skipped (the design's "dead-letter" count), never
raised as exceptions. See DESIGN.md §2.1.

ASA/FTD message coverage (MVP):
- 302013  TCP built connection        -> permit
- 302015  UDP built connection        -> permit
- 302014  TCP teardown                -> bytes for the built event (no double count)
- 302016  UDP teardown                -> bytes for the built event (no double count)
- 106023  Deny ... by access-group    -> deny
- 106100  access-list ... denied ...  -> deny
"""

from __future__ import annotations

import csv
import re
from typing import Iterable, List, Optional, Tuple

from .models import FlowRecord

# --------------------------------------------------------------------------
# ASA / FTD syslog
# --------------------------------------------------------------------------

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_IFC = r"[\w\-]+"

# Leading syslog timestamp: "Dec  3 09:14:22" or ISO "2026-12-03T09:14:22",
# optionally preceded by a <pri> value.
_TS_RE = re.compile(
    r"^(?:<\d+>)?\s*("
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")"
)

# Built inbound TCP connection 101 for users:10.0.0.1/51234 (10.0.0.1/51234)
#   to servers:10.0.0.2/443 (10.0.0.2/443)
_BUILT_RE = re.compile(
    r"%ASA-\d-30201[35]: Built (?:inbound|outbound) (TCP|UDP) connection (\d+) for "
    + _IFC + r":(" + _IP + r")/(\d+) \([^)]*\) to "
    + _IFC + r":(" + _IP + r")/(\d+)"
)

# Teardown TCP connection 101 for users:10.0.0.1/51234 to servers:10.0.0.2/443
#   duration 0:01:12 bytes 54321 TCP FINs
_TEARDOWN_RE = re.compile(
    r"%ASA-\d-30201[46]: Teardown (TCP|UDP) connection (\d+) for "
    + _IFC + r":(" + _IP + r")/(\d+) to "
    + _IFC + r":(" + _IP + r")/(\d+)"
    r".*?\bbytes (\d+)\b"
)

# Deny tcp src users:10.0.0.9/44444 dst servers:10.0.0.2/443 by access-group "ACL_IN" [0x0, 0x0]
_DENY_106023_RE = re.compile(
    r"%ASA-\d-106023: Deny (\w+) src "
    + _IFC + r":(" + _IP + r")(?:/(\d+))? dst "
    + _IFC + r":(" + _IP + r")(?:/(\d+))?"
    r"(?: by access-group \"([^\"]+)\")?"
)

# access-list ACL_IN denied tcp users/10.0.0.9(44444) -> servers/10.0.0.2(443) hit-cnt 1 first hit
_DENY_106100_RE = re.compile(
    r"%ASA-\d-106100: access-list (\S+) denied (\w+) "
    + _IFC + r"/(" + _IP + r")\((\d+)\) -> "
    + _IFC + r"/(" + _IP + r")\((\d+)\)"
)


def _timestamp(line: str) -> Optional[str]:
    m = _TS_RE.match(line)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip()


def _proto(word: str) -> str:
    w = word.lower()
    return w if w in ("tcp", "udp", "icmp") else "other"


def parse_asa_lines(lines: Iterable[str]) -> Tuple[List[FlowRecord], int]:
    """Parse ASA/FTD syslog lines into FlowRecords.

    Teardowns whose connection id matches an earlier built event are emitted
    as bytes-only records, so the aggregator adds their byte count without
    double-counting the connection. A teardown with no matching built event
    (the log window started mid-connection) counts as a flow in its own right.
    """
    records: List[FlowRecord] = []
    skipped = 0
    built_ids = set()

    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        ts = _timestamp(line)

        m = _BUILT_RE.search(line)
        if m:
            proto, conn_id, src_ip, src_port, dst_ip, dst_port = m.groups()
            built_ids.add(int(conn_id))
            records.append(
                FlowRecord(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(src_port),
                    dst_port=int(dst_port),
                    protocol=_proto(proto),
                    action="permit",
                    timestamp=ts,
                    source_format="asa",
                    connection_id=int(conn_id),
                )
            )
            continue

        m = _TEARDOWN_RE.search(line)
        if m:
            proto, conn_id, src_ip, src_port, dst_ip, dst_port, nbytes = m.groups()
            cid = int(conn_id)
            records.append(
                FlowRecord(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(src_port),
                    dst_port=int(dst_port),
                    protocol=_proto(proto),
                    action="permit",
                    bytes=int(nbytes),
                    timestamp=ts,
                    source_format="asa",
                    connection_id=cid,
                    bytes_only=cid in built_ids,
                )
            )
            continue

        m = _DENY_106023_RE.search(line)
        if m:
            proto, src_ip, src_port, dst_ip, dst_port, rule = m.groups()
            records.append(
                FlowRecord(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(src_port) if src_port else 0,
                    dst_port=int(dst_port) if dst_port else 0,
                    protocol=_proto(proto),
                    action="deny",
                    timestamp=ts,
                    source_format="asa",
                    rule_name=rule,
                )
            )
            continue

        m = _DENY_106100_RE.search(line)
        if m:
            rule, proto, src_ip, src_port, dst_ip, dst_port = m.groups()
            records.append(
                FlowRecord(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(src_port),
                    dst_port=int(dst_port),
                    protocol=_proto(proto),
                    action="deny",
                    timestamp=ts,
                    source_format="asa",
                    rule_name=rule,
                )
            )
            continue

        skipped += 1

    return records, skipped


def parse_asa_file(path: str) -> Tuple[List[FlowRecord], int]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_asa_lines(fh)


# --------------------------------------------------------------------------
# Generic CSV flow export
# --------------------------------------------------------------------------

_ACTION_MAP = {
    "permit": "permit",
    "allow": "permit",
    "allowed": "permit",
    "accept": "permit",
    "pass": "permit",
    "deny": "deny",
    "denied": "deny",
    "block": "deny",
    "blocked": "deny",
    "drop": "deny",
    "dropped": "deny",
}

_PROTO_MAP = {"6": "tcp", "17": "udp", "1": "icmp"}


def _int_or_none(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_csv_lines(lines: Iterable[str]) -> Tuple[List[FlowRecord], int]:
    """Parse a CSV flow export with a header row.

    Expected columns (any order): timestamp, src_ip, src_port, dst_ip,
    dst_port, protocol, action, bytes. Rows missing a usable src/dst IP or
    destination port are counted as skipped.
    """
    records: List[FlowRecord] = []
    skipped = 0
    reader = csv.DictReader(lines)
    if reader.fieldnames is None:
        return records, skipped
    # Normalize header names so "Src IP" / "SRC_IP" style exports still work.
    reader.fieldnames = [str(f).strip().lower().replace(" ", "_") for f in reader.fieldnames]

    for row in reader:
        if row is None:
            continue
        row = {(k.strip().lower() if k else k): v for k, v in row.items()}
        src_ip = (row.get("src_ip") or "").strip()
        dst_ip = (row.get("dst_ip") or "").strip()
        dst_port = _int_or_none(row.get("dst_port"))
        if not src_ip or not dst_ip or dst_port is None:
            skipped += 1
            continue
        proto_raw = str(row.get("protocol") or "").strip().lower()
        protocol = _PROTO_MAP.get(proto_raw, _proto(proto_raw))
        action = _ACTION_MAP.get(str(row.get("action") or "permit").strip().lower(), "permit")
        records.append(
            FlowRecord(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=_int_or_none(row.get("src_port")) or 0,
                dst_port=dst_port,
                protocol=protocol,
                action=action,
                bytes=_int_or_none(row.get("bytes")),
                timestamp=(row.get("timestamp") or "").strip() or None,
                source_format="csv",
                rule_name=(row.get("rule_name") or row.get("rule") or None),
            )
        )
    return records, skipped


def parse_csv_file(path: str) -> Tuple[List[FlowRecord], int]:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return parse_csv_lines(fh)
