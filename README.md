# FlowSeg

**Lightweight, log-based Application Dependency Mapping and Micro-segmentation Policy Generator**

FlowSeg discovers how your workloads actually talk to each other — using the firewall logs you already have — and turns that traffic into ready-to-review segmentation policy: Cisco ACI EPG/Contract suggestions in an Application-Centric model, and Group-Based Policy (GBP) groupings for other fabrics.

No agents. No TAPs. No new enforcement points. Just your logs, a dependency map, and a policy you can defend.

> **Status:** Phase 1 MVP in progress. The ASA/FTD syslog parser, generic CSV importer, flow aggregation, and dependency-graph export (JSON + Graphviz DOT) are **implemented and tested** — see Quick Start below. Clustering, the web UI, and ACI policy export are still at design stage ([DESIGN.md](DESIGN.md)).

---

## The Problem

Micro-segmentation projects rarely fail on technology. They fail on discovery:

- Nobody can produce an authoritative list of which servers talk to which, on which ports, and why.
- Application owners describe intended architecture, not observed traffic.
- Teams fall back to subnet-based rules that encode yesterday's network topology instead of today's application dependencies.
- The enterprise tools that solve this properly — Cisco Secure Workload, Illumio — require agents on every workload, per-host licensing, and a deployment project of their own. Many data centers, especially mid-size Cisco shops, never get there and stay with coarse perimeter rules.

Meanwhile, the ground truth is already sitting in your firewalls. Every Cisco FTD/ASA connection event is a recorded, permitted conversation between two workloads. FlowSeg mines that evidence.

## What FlowSeg Does

1. **Ingests** firewall logs — Cisco FTD/ASA syslog or CSV flow exports (Palo Alto and Fortinet planned).
2. **Normalizes and aggregates** connection events into flows: source, destination, port, protocol, hit counts, first/last seen, bytes where available.
3. **Builds a dependency map** — an interactive graph of workloads and the services they consume from each other.
4. **Clusters workloads into application groups** using observed communication patterns, shared service profiles, and subnet/asset metadata.
5. **Generates policy**:
   - **Cisco ACI:** suggested EPGs, contracts, filters, and subject definitions aligned with the Application-Centric model — exported as reviewable JSON/XML payloads.
   - **Group-Based Policy:** endpoint groupings and allowed-flow matrices for GBP-based fabrics.

Every generated rule traces back to observed flows. If FlowSeg suggests a contract, it can show you the log evidence behind it.

## Quick Start

Requires Python 3.10+. No third-party dependencies — standard library only.

```bash
# Parse the bundled ASA syslog sample and build the dependency graph
python3 -m flowseg --input examples/sample_asa.log --format asa --out graph.json

# Same, from a generic CSV flow export
python3 -m flowseg --input examples/sample_flows.csv --format csv --out graph.json

# Suppress one-off noise: keep only flows seen at least 3 times
python3 -m flowseg --input examples/sample_asa.log --format asa --min-hits 3

# Run the test suite
python3 -m unittest discover -s tests
```

Each run writes the graph JSON to `--out` (default `graph.json`) and a Graphviz
DOT file next to it (same basename, `.dot` extension), and prints a summary:
records parsed, lines skipped, aggregated flows, unique hosts, top talkers.

The ASA parser covers built/teardown connection events (302013/302015/302014/
302016 — teardowns are merged into their built event, so connections are never
double-counted) and denied traffic (106023, 106100). Lines that match nothing
are counted as skipped, never fatal. The CSV importer expects a header row with
`timestamp,src_ip,src_port,dst_ip,dst_port,protocol,action,bytes` in any order.

## Features (MVP)

- Syslog and CSV ingestion for Cisco FTD / ASA connection events (built / teardown / permitted / denied)
- Flow aggregation with configurable time windows and minimum hit thresholds
- Noise filtering: drops broadcast/multicast, scanning artifacts, and known infrastructure chatter (configurable)
- Interactive dependency graph (per-application and whole-fabric views)
- Workload clustering with manual override — rename, merge, split groups before policy generation
- ACI policy export: EPG + Contract + Filter suggestions as JSON, with an XML payload sketch for APIC
- GBP export: group definitions and inter-group flow matrix as JSON/CSV
- "Unexplained flow" report: traffic that doesn't fit any cluster — your blind spots, listed
- Fully offline operation: runs in your data center, logs never leave the building

## How It Compares

| | FlowSeg | Cisco Secure Workload | Illumio |
|---|---|---|---|
| Discovery source | Existing firewall logs | Host agents / flow telemetry | Host agents |
| Agent required | **No** | Yes | Yes |
| Enforcement | No (design-time tool) | Yes | Yes |
| Time to first map | Hours (a log export) | Weeks (agent rollout) | Weeks (agent rollout) |
| Cost model | Open / self-hosted | Per-workload license | Per-workload license |
| Best for | Policy discovery & design | Full workload security platform | Zero-trust segmentation at scale |

FlowSeg is not a replacement for those platforms — it is the discovery and policy-design front end that most teams are missing, and a practical on-ramp to them.

## Architecture (Sketch)

```
 ┌────────────────┐   ┌────────────────┐   ┌──────────────────┐
 │  Log Sources   │   │    FlowSeg     │   │     Outputs      │
 │                │   │                │   │                  │
 │ FTD / ASA      │──▶│ Parser &       │──▶│ Dependency graph │
 │ syslog / CSV   │   │ Normalizer     │   │ (web UI)         │
 │                │   │       │        │   │                  │
 │ (Palo Alto,    │   │       ▼        │──▶│ ACI EPG/Contract │
 │  Fortinet —    │   │ Flow Aggregator│   │ export (JSON/XML)│
 │  Phase 2)      │   │       │        │   │                  │
 │                │   │       ▼        │──▶│ GBP groups &     │
 └────────────────┘   │ Graph Builder  │   │ flow matrix      │
                      │       │        │   │                  │
                      │       ▼        │──▶│ Unexplained-flow │
                      │ Policy         │   │ report           │
                      │ Recommender    │   └──────────────────┘
                      └────────────────┘
```

See [DESIGN.md](DESIGN.md) for the full MVP technical design: data model, aggregation logic, clustering and policy-generation rules, and the phased roadmap.

## Input Formats

| Source | Format | Notes |
|---|---|---|
| Cisco FTD | Syslog (connection events) | FMC syslog / direct device syslog |
| Cisco ASA | Syslog (%ASA-6-302013 / 302015 / 302020, teardown 302014/302016/302021) | Built-connection events preferred |
| Any firewall | CSV flow export | Required columns: timestamp, src IP, dst IP, dst port, protocol, action; optional: src port, bytes, rule/app name |
| Asset inventory (optional) | CSV | IP, hostname, application, owner, environment — enriches clustering and naming |

## Outputs

- **Dependency map** — interactive graph + exportable adjacency matrix (CSV/JSON)
- **Cisco ACI policy pack** — JSON describing suggested tenant/application profile structure, EPGs, contracts, filters; XML sketch for APIC REST payloads
- **GBP pack** — group definitions and allowed inter-group flows (JSON/CSV)
- **Reports** — per-application flow summary, unexplained flows, denied-flow summary (attempted but blocked traffic worth knowing about)

## Roadmap

- **Phase 1 (MVP):** FTD/ASA syslog + CSV ingestion ✅, aggregation ✅, dependency graph export (JSON/DOT) ✅ — dependency graph UI, workload clustering, and ACI export in progress
- **Phase 2:** Palo Alto and Fortinet log support, GBP export, asset-inventory enrichment, saved projects
- **Phase 3:** Live syslog collector, traffic baselining ("new flow" detection over time), scheduled re-discovery and policy drift reports

## Design Principles

- **Evidence over opinion** — every suggestion links to the flows that justify it.
- **Human approves, tool proposes** — FlowSeg never pushes policy to a fabric. Generated policy is a reviewed design artifact, not an automated change.
- **Deny by insight, not by accident** — denied and unexplained flows are first-class output, not noise to hide.
- **Boring technology** — Python/FastAPI backend, SQLite/PostgreSQL storage, a simple web UI. It should run on a single VM in your DC.

## Disclaimer

FlowSeg is a design-stage project under active specification. The segmentation policies it will generate are **suggestions derived from observed traffic** and must be reviewed by a network/security engineer before implementation. Observed traffic is not proof of required traffic — always validate generated contracts against application owners before enforcing them in a production fabric.

## Author

Designed by **Adnan Malekzadeh** — Cisco network engineer specializing in data center fabrics (ACI, Nexus, VXLAN EVPN), network security (ISE, segmentation), Kubernetes networking, and industrial IT/OT infrastructure.

## License

TBD — to be decided before the first code release.
