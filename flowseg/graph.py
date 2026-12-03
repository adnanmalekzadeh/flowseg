"""Dependency graph builder and exporters (DESIGN.md §2.3).

Nodes are workloads (IPs) with in/out rollups; edges are AggregatedFlows.
Exports: a JSON document ``{"summary": ..., "nodes": [...], "edges": [...]}``
and a Graphviz DOT rendering.
"""

from __future__ import annotations

import json
from typing import Dict, Iterable, List

from .models import AggregatedFlow


def build_graph(flows: Iterable[AggregatedFlow]) -> dict:
    """Build the dependency graph dict from aggregated flows."""
    flows = list(flows)
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []

    def node(ip: str) -> dict:
        if ip not in nodes:
            nodes[ip] = {
                "ip": ip,
                "out_hits": 0,
                "in_hits": 0,
                "out_bytes": 0,
                "in_bytes": 0,
                "services_provided": set(),  # dst ports this host serves
                "peers": set(),
            }
        return nodes[ip]

    total_hits = 0
    for f in flows:
        src = node(f.src_ip)
        dst = node(f.dst_ip)
        src["out_hits"] += f.hit_count
        src["out_bytes"] += f.total_bytes
        src["peers"].add(f.dst_ip)
        dst["in_hits"] += f.hit_count
        dst["in_bytes"] += f.total_bytes
        dst["peers"].add(f.src_ip)
        if f.permit_count:
            dst["services_provided"].add(f.dst_port)
        total_hits += f.hit_count
        edges.append(
            {
                "src": f.src_ip,
                "dst": f.dst_ip,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "hits": f.hit_count,
                "permit_count": f.permit_count,
                "deny_count": f.deny_count,
                "bytes": f.total_bytes,
                "first_seen": f.first_seen,
                "last_seen": f.last_seen,
            }
        )

    node_list = []
    for n in nodes.values():
        node_list.append(
            {
                "ip": n["ip"],
                "out_hits": n["out_hits"],
                "in_hits": n["in_hits"],
                "out_bytes": n["out_bytes"],
                "in_bytes": n["in_bytes"],
                "services_provided": sorted(n["services_provided"]),
                "peer_count": len(n["peers"]),
            }
        )
    node_list.sort(key=lambda n: (-(n["out_hits"] + n["in_hits"]), n["ip"]))
    edges.sort(key=lambda e: (-e["hits"], e["src"], e["dst"], e["dst_port"]))

    top_talkers = [
        {"ip": n["ip"], "out_hits": n["out_hits"]}
        for n in sorted(node_list, key=lambda n: -n["out_hits"])[:5]
        if n["out_hits"]
    ]
    summary = {
        "total_aggregated_flows": len(flows),
        "total_hits": total_hits,
        "total_bytes": sum(e["bytes"] for e in edges),
        "unique_hosts": len(node_list),
        "top_talkers": top_talkers,
    }
    return {"summary": summary, "nodes": node_list, "edges": edges}


def write_graph_json(graph: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(graph, fh, indent=2)
        fh.write("\n")


def graph_to_dot(graph: dict) -> str:
    """Render the graph as Graphviz DOT. Denied-only edges are dashed red."""
    lines = ["digraph flowseg {", '  rankdir="LR";', '  node [shape="box"];']
    for n in graph["nodes"]:
        label = n["ip"]
        if n["services_provided"]:
            ports = ",".join(str(p) for p in n["services_provided"])
            label += f"\\n:{ports}"
        lines.append(f'  "{n["ip"]}" [label="{label}"];')
    for e in graph["edges"]:
        attrs = f'label="{e["protocol"]}/{e["dst_port"]} ({e["hits"]})"'
        if e["permit_count"] == 0 and e["deny_count"] > 0:
            attrs += ', color="red", style="dashed"'
        lines.append(f'  "{e["src"]}" -> "{e["dst"]}" [{attrs}];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def write_graph_dot(graph: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(graph_to_dot(graph))
