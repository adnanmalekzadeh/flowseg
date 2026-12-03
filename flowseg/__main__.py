"""FlowSeg CLI.

Usage:
    python -m flowseg --input <file> --format asa|csv [--out graph.json]
                      [--min-hits N]

Writes the dependency graph JSON to --out and a Graphviz DOT file next to
it (same basename, .dot extension), and prints a summary to stdout.
"""

from __future__ import annotations

import argparse
import os
import sys

from .aggregate import aggregate_flows
from .graph import build_graph, write_graph_dot, write_graph_json
from .parsers import parse_asa_file, parse_csv_file

_PARSERS = {"asa": parse_asa_file, "csv": parse_csv_file}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="flowseg",
        description="Build an application dependency graph from firewall logs.",
    )
    parser.add_argument("--input", required=True, help="Log file to parse")
    parser.add_argument(
        "--format",
        required=True,
        choices=sorted(_PARSERS),
        help="Input format: asa (ASA/FTD syslog) or csv (generic flow export)",
    )
    parser.add_argument(
        "--out",
        default="graph.json",
        help="Graph JSON output path (default: graph.json); a .dot file is written alongside",
    )
    parser.add_argument(
        "--min-hits",
        type=int,
        default=1,
        help="Suppress aggregated flows with fewer hits than this (default: 1)",
    )
    args = parser.parse_args(argv)

    records, skipped = _PARSERS[args.format](args.input)
    flows, suppressed = aggregate_flows(records, min_hits=args.min_hits)
    graph = build_graph(flows)

    write_graph_json(graph, args.out)
    dot_path = os.path.splitext(args.out)[0] + ".dot"
    write_graph_dot(graph, dot_path)

    s = graph["summary"]
    print(f"Input:              {args.input} (format: {args.format})")
    print(f"Flow records:       {len(records)} parsed, {skipped} lines skipped")
    print(f"Aggregated flows:   {s['total_aggregated_flows']} "
          f"({len(suppressed)} suppressed below min-hits={args.min_hits})")
    print(f"Unique hosts:       {s['unique_hosts']}")
    print(f"Total hits:         {s['total_hits']}")
    print(f"Total bytes:        {s['total_bytes']}")
    if s["top_talkers"]:
        top = ", ".join(f"{t['ip']} ({t['out_hits']})" for t in s["top_talkers"])
        print(f"Top talkers (out):  {top}")
    print(f"Graph JSON written: {args.out}")
    print(f"Graph DOT written:  {dot_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
