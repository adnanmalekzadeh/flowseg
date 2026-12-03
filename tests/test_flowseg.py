"""FlowSeg MVP tests — stdlib unittest only.

Run from the project root:  python3 -m unittest discover -s tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from flowseg.aggregate import aggregate_flows
from flowseg.graph import build_graph, graph_to_dot
from flowseg.models import FlowRecord
from flowseg.parsers import parse_asa_lines, parse_csv_lines

ASA_BUILT_TCP = (
    "Dec  3 09:01:07 FW-DC-01 %ASA-6-302013: Built inbound TCP connection 100001 "
    "for users:10.10.1.11/51000 (10.10.1.11/51000) to servers:10.10.11.21/443 (10.10.11.21/443)"
)
ASA_TEARDOWN_TCP = (
    "Dec  3 09:02:07 FW-DC-01 %ASA-6-302014: Teardown TCP connection 100001 "
    "for users:10.10.1.11/51000 to servers:10.10.11.21/443 duration 0:01:00 bytes 84210 TCP FINs"
)
ASA_BUILT_UDP = (
    "Dec  3 09:03:07 FW-DC-01 %ASA-6-302015: Built inbound UDP connection 100002 "
    "for servers:10.10.11.21/53001 (10.10.11.21/53001) to servers:10.10.10.53/53 (10.10.10.53/53)"
)
ASA_TEARDOWN_UDP_ORPHAN = (
    "Dec  3 09:04:07 FW-DC-01 %ASA-6-302016: Teardown UDP connection 999999 "
    "for servers:10.10.11.21/53002 to servers:10.10.10.53/53 duration 0:00:05 bytes 388 UDP connection"
)
ASA_DENY_106023 = (
    'Dec  3 09:05:07 FW-DC-01 %ASA-4-106023: Deny tcp src users:10.10.11.21/51500 '
    'dst servers:10.10.13.41/1433 by access-group "ACL_IN" [0x0, 0x0]'
)
ASA_DENY_106100 = (
    "Dec  3 09:06:07 FW-DC-01 %ASA-6-106100: access-list ACL_OUT denied tcp "
    "outside/203.0.113.66(44001) -> servers/10.10.11.21(22) hit-cnt 1 first hit [0x8a2f, 0x0]"
)
ASA_NOISE = "Dec  3 09:07:07 FW-DC-01 %ASA-5-111008: User 'admin' executed the 'show run' command"


class TestAsaParser(unittest.TestCase):
    def test_built_tcp(self):
        records, skipped = parse_asa_lines([ASA_BUILT_TCP])
        self.assertEqual(skipped, 0)
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual((r.src_ip, r.src_port), ("10.10.1.11", 51000))
        self.assertEqual((r.dst_ip, r.dst_port), ("10.10.11.21", 443))
        self.assertEqual(r.protocol, "tcp")
        self.assertEqual(r.action, "permit")
        self.assertIsNone(r.bytes)
        self.assertEqual(r.source_format, "asa")
        self.assertFalse(r.bytes_only)

    def test_built_udp(self):
        records, _ = parse_asa_lines([ASA_BUILT_UDP])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].protocol, "udp")
        self.assertEqual(records[0].dst_port, 53)

    def test_teardown_merges_with_built(self):
        records, skipped = parse_asa_lines([ASA_BUILT_TCP, ASA_TEARDOWN_TCP])
        self.assertEqual(skipped, 0)
        self.assertEqual(len(records), 2)
        teardown = records[1]
        self.assertEqual(teardown.bytes, 84210)
        # Same connection id as the built event -> bytes only, no extra hit.
        self.assertTrue(teardown.bytes_only)

    def test_orphan_teardown_counts_as_flow(self):
        records, _ = parse_asa_lines([ASA_TEARDOWN_UDP_ORPHAN])
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0].bytes_only)
        self.assertEqual(records[0].bytes, 388)

    def test_deny_106023(self):
        records, _ = parse_asa_lines([ASA_DENY_106023])
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r.action, "deny")
        self.assertEqual((r.src_ip, r.dst_ip, r.dst_port), ("10.10.11.21", "10.10.13.41", 1433))
        self.assertEqual(r.rule_name, "ACL_IN")

    def test_deny_106100(self):
        records, _ = parse_asa_lines([ASA_DENY_106100])
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r.action, "deny")
        self.assertEqual((r.src_ip, r.dst_ip, r.dst_port), ("203.0.113.66", "10.10.11.21", 22))
        self.assertEqual(r.rule_name, "ACL_OUT")

    def test_unmatched_lines_are_counted_not_fatal(self):
        records, skipped = parse_asa_lines([ASA_NOISE, "not a log line at all", ASA_BUILT_TCP])
        self.assertEqual(len(records), 1)
        self.assertEqual(skipped, 2)


class TestCsvParser(unittest.TestCase):
    CSV = [
        "timestamp,src_ip,src_port,dst_ip,dst_port,protocol,action,bytes",
        "2026-12-03T09:01:00,10.10.1.11,51001,10.10.11.21,443,tcp,permit,84210",
        "2026-12-03T09:02:00,10.10.11.21,51501,10.10.13.41,1433,tcp,deny,0",
        "2026-12-03T09:03:00,10.10.11.21,53001,10.10.10.53,53,udp,allow,412",
        "bad,row,here",
    ]

    def test_csv_rows(self):
        records, skipped = parse_csv_lines(self.CSV)
        self.assertEqual(len(records), 3)
        self.assertEqual(skipped, 1)
        first = records[0]
        self.assertEqual((first.src_ip, first.dst_ip, first.dst_port), ("10.10.1.11", "10.10.11.21", 443))
        self.assertEqual(first.bytes, 84210)
        self.assertEqual(first.source_format, "csv")
        self.assertEqual(records[1].action, "deny")
        self.assertEqual(records[2].action, "permit")  # "allow" normalized

    def test_csv_column_order_is_tolerated(self):
        lines = [
            "dst_port,protocol,dst_ip,action,src_port,bytes,timestamp,src_ip",
            "443,tcp,10.10.11.21,permit,51001,100,2026-12-03T09:01:00,10.10.1.11",
        ]
        records, skipped = parse_csv_lines(lines)
        self.assertEqual(skipped, 0)
        self.assertEqual(records[0].dst_port, 443)
        self.assertEqual(records[0].src_ip, "10.10.1.11")


def _rec(src, dst, dport, proto="tcp", action="permit", nbytes=None, ts=None, bytes_only=False):
    return FlowRecord(
        src_ip=src, dst_ip=dst, src_port=50000, dst_port=dport, protocol=proto,
        action=action, bytes=nbytes, timestamp=ts, source_format="csv",
        bytes_only=bytes_only,
    )


class TestAggregation(unittest.TestCase):
    def test_hit_counts_and_byte_sums(self):
        records = [
            _rec("10.0.0.1", "10.0.0.2", 443, nbytes=100, ts="2026-12-03T09:00:00"),
            _rec("10.0.0.1", "10.0.0.2", 443, nbytes=250, ts="2026-12-03T09:05:00"),
            _rec("10.0.0.1", "10.0.0.2", 443, action="deny", ts="2026-12-03T09:03:00"),
            _rec("10.0.0.1", "10.0.0.2", 443, nbytes=50, bytes_only=True),  # teardown bytes
            _rec("10.0.0.3", "10.0.0.2", 443, nbytes=10),
        ]
        flows, suppressed = aggregate_flows(records)
        self.assertEqual(len(flows), 2)
        self.assertEqual(suppressed, [])
        main = flows[0]
        self.assertEqual((main.src_ip, main.dst_ip, main.dst_port), ("10.0.0.1", "10.0.0.2", 443))
        self.assertEqual(main.hit_count, 3)       # bytes-only record adds no hit
        self.assertEqual(main.permit_count, 2)
        self.assertEqual(main.deny_count, 1)
        self.assertEqual(main.total_bytes, 400)   # 100 + 250 + 50
        self.assertEqual(main.first_seen, "2026-12-03T09:00:00")
        self.assertEqual(main.last_seen, "2026-12-03T09:05:00")

    def test_min_hits_suppresses(self):
        records = [_rec("10.0.0.1", "10.0.0.2", 443)] + [
            _rec("10.0.0.1", "10.0.0.2", 22) for _ in range(1)
        ] + [_rec("10.0.0.9", "10.0.0.2", 443) for _ in range(3)]
        flows, suppressed = aggregate_flows(records, min_hits=3)
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0].src_ip, "10.0.0.9")
        self.assertEqual(len(suppressed), 2)


class TestGraph(unittest.TestCase):
    def setUp(self):
        records = [
            _rec("10.0.0.1", "10.0.0.2", 443, nbytes=1000),
            _rec("10.0.0.1", "10.0.0.2", 443, nbytes=500),
            _rec("10.0.0.2", "10.0.0.3", 1433, nbytes=9000),
            _rec("203.0.113.66", "10.0.0.2", 22, action="deny"),
        ]
        flows, _ = aggregate_flows(records)
        self.graph = build_graph(flows)

    def test_graph_structure(self):
        g = self.graph
        self.assertIn("summary", g)
        self.assertIn("nodes", g)
        self.assertIn("edges", g)
        self.assertEqual(g["summary"]["unique_hosts"], 4)
        self.assertEqual(g["summary"]["total_aggregated_flows"], 3)
        self.assertEqual(g["summary"]["total_hits"], 4)
        ips = {n["ip"] for n in g["nodes"]}
        self.assertEqual(ips, {"10.0.0.1", "10.0.0.2", "10.0.0.3", "203.0.113.66"})
        edge = next(e for e in g["edges"] if e["dst_port"] == 443)
        self.assertEqual(edge["hits"], 2)
        self.assertEqual(edge["bytes"], 1500)
        web = next(n for n in g["nodes"] if n["ip"] == "10.0.0.2")
        self.assertEqual(web["services_provided"], [443])
        db = next(n for n in g["nodes"] if n["ip"] == "10.0.0.3")
        self.assertEqual(db["services_provided"], [1433])
        self.assertEqual(web["in_hits"], 3)
        self.assertEqual(g["summary"]["top_talkers"][0]["ip"], "10.0.0.1")

    def test_dot_export(self):
        dot = graph_to_dot(self.graph)
        self.assertTrue(dot.startswith("digraph flowseg"))
        self.assertIn('"10.0.0.1" -> "10.0.0.2"', dot)
        self.assertIn('color="red"', dot)  # denied-only edge rendered dashed red


if __name__ == "__main__":
    unittest.main()
