# FlowSeg — MVP Technical Design

**Version:** 0.1 (design draft)
**Audience:** Cisco data-center / network security engineers
**Scope:** Phase 1 MVP — Cisco FTD/ASA log-based application dependency mapping with Cisco ACI policy export.

---

## 1. Goals and Non-Goals

### Goals (MVP)
- Turn a firewall log export (syslog file or CSV) into an accurate, aggregated workload communication map within minutes.
- Cluster workloads into application groups that a human can correct.
- Generate reviewable Cisco ACI EPG/Contract suggestions where every rule is traceable to observed flows.
- Run fully offline on a single VM.

### Non-Goals (MVP)
- No enforcement, no APIC push, no live config change of any kind.
- No host agents, no packet capture, no NetFlow/IPFIX (possible later input, not MVP).
- No user/identity context (no ISE pxGrid / SGT integration in Phase 1).
- No multi-tenant SaaS mode; single-project, single-user is acceptable for MVP.

---

## 2. System Components

```
[Log files] ──▶ Parser/Normalizer ──▶ Flow Store (DB)
                                            │
                                            ▼
                                     Flow Aggregator
                                            │
                                            ▼
                                  Dependency Graph Builder
                                            │
                          ┌─────────────────┴─────────────────┐
                          ▼                                   ▼
                   Clustering Engine                  Policy Recommender
                          │                                   │
                          └──────────────▶ Web UI ◀───────────┘
                                            │
                                            ▼
                                     Exporters (JSON / ACI XML sketch / CSV)
```

### 2.1 Log Parser / Normalizer
- **Inputs:** syslog text files (FTD, ASA), CSV flow exports.
- **Responsibilities:**
  - Detect source type (ASA message IDs, FTD event format, generic CSV header mapping).
  - Parse connection events; prefer **built-connection** events over teardowns to avoid double counting:
    - ASA: `%ASA-6-302013` (TCP built), `302015` (UDP built), `302020` (ICMP); teardowns `302014/302016/302021` used only when built events are absent.
    - Denied events (`%ASA-6-106100` ACL denies, FTD access-control denies) stored separately as *denied flows* — they are evidence of attempted communication, not allowed policy.
  - Extract: timestamp, src/dst IP, src/dst port, protocol, interface/zone names, bytes (when present in teardown), firewall rule name / ACP rule (FTD), NAT-translated addresses where present (keep both pre- and post-NAT; policy is generated on real workload IPs, with NAT noted).
  - Emit normalized `FlowRecord` objects (Section 3); unparseable lines go to a dead-letter counter with samples shown in the UI (never silently dropped).
- **Implementation notes:** streaming line-by-line parse (files can be multiple GB); regex-based extractors per vendor dialect, compiled once; target ≥ 20k lines/sec on one core.

### 2.2 Flow Aggregator
- Collapses raw connection events into **aggregated flows** keyed by `(src_ip, dst_ip, dst_port, protocol)`.
- Maintains hit count, total bytes, first-seen, last-seen, and the set of contributing firewall rule names.
- Ephemeral source ports are discarded by design; return traffic (dst→src on ephemeral ports) is **not** double-counted: direction is taken from the built-connection event's initiator.
- Configurable noise filters applied at aggregation time:
  - Drop dst = broadcast / multicast (unless user whitelists, e.g., clustering protocols).
  - Drop well-known infrastructure chatter list (configurable): DNS to designated resolvers, NTP, AD/Kerberos to DCs, backup agents, monitoring polls (SNMP/ICMP from NMS subnets), patch servers — these are tagged `infrastructure` rather than deleted, so they can be shown or hidden in the graph.
  - Minimum-hit threshold (default ≥ 3 hits in the window) to suppress one-off scans and typos; everything suppressed is still listed in the "suppressed flows" report.

### 2.3 Dependency Graph Builder
- Builds a directed graph: **nodes** = workloads (IPs, later hostnames/groups), **edges** = aggregated flows labeled with `(port/protocol, hits, bytes)`.
- Provides per-node rollups: "consumes services from", "provides services to", fan-in/fan-out.
- Detects patterns worth flagging:
  - **Any-to-any talkers** (a node talking to > N distinct destinations on the same port — candidate scanner or a genuine shared service like DNS).
  - **Orphan workloads** (no observed flows — possibly decommissioned or routed around the firewall; stated honestly as "no evidence", not "unused").
  - **Denied-flow edges** rendered distinctly in the UI.

### 2.4 Clustering Engine (Workload → Application Group)
Groups workloads into candidate application groups using, in priority order:

1. **Asset inventory (if provided):** explicit `application` / `owner` / `environment` tags win over all inference.
2. **Service-profile similarity:** workloads that *provide* the same set of services (same listening-port profile, e.g., two nodes serving TCP/443 + TCP/8443) are likely tiers of the same app (typical web-tier pair).
3. **Consumer similarity:** workloads that consume the *same set* of backends (e.g., both talk to the same DB pair on 1433 and the same cache on 6379) cluster as one application tier.
4. **Subnet hint:** same /24 (configurable) plus any shared flow pattern raises cluster confidence; subnet alone never creates a cluster.
5. **Communication cohesion:** dense mutual communication within a candidate set vs. sparse links outside it (simple modularity-style scoring; MVP can ship with rules 1–4 + cohesion as a score, not full community detection).

Every cluster carries a **confidence score and the reasons** ("grouped because: identical service profile 443/8443; both consume DB-01/DB-02:1433"). The UI allows rename, merge, split, and pin/unpin members; manual edits are stored as overrides and are never overwritten by re-runs.

### 2.5 Policy Recommender (ACI)
Translates groups + flows into an Application-Centric ACI design:

**EPG suggestion rules**
- One EPG per workload group (cluster), named `<APP>-<TIER>` (e.g., `SHOP-WEB`, `SHOP-APP`, `SHOP-DB`), placed under one Application Profile per application.
- Shared infrastructure services (DNS, AD, backup, monitoring) become **shared EPGs** in a common tenant (`common` or an infra app profile), consumed via contract — not duplicated per application.
- A workload that fits no cluster becomes a singleton EPG flagged `REVIEW` rather than being silently merged.

**Contract suggestion rules**
- For each inter-group flow set `Group A → Group B on ports P`:
  - Create/reuse a **filter** per distinct `(port, protocol)` (named `TCP-443`, etc.).
  - Create a **contract** named `<CONSUMER>-to-<PROVIDER>` with one subject referencing the filter(s) for those ports.
  - Provider group provides the contract; consumer group consumes it. Intra-EPG traffic defaults to the ACI model (unrestricted within EPG) — flagged in the export notes, since FlowSeg cannot observe intra-subnet traffic that never crosses a firewall (stated limitation, see Section 7).
- Port ranges observed (e.g., RPC dynamic ranges) are preserved as range filters but flagged `BROAD — review`, with the hit distribution shown.
- Denied flows generate **no** contract; they appear in a separate "attempted but blocked" section of the export for human decision.
- Flows below the confidence/hit threshold are exported as `candidate` contracts in a separate section, never mixed into the main policy pack.

**Output principle:** the export is a *design artifact for review*, structured so an engineer can diff it, edit names, and only then build APIC payloads from it.

### 2.6 Web UI
- Upload & project page: log files, parse stats (lines read, parsed, dead-lettered, time window covered).
- Graph view: interactive dependency graph (nodes = workloads/groups, edge labels = ports), with toggles: show/hide infrastructure, denied flows, group vs. workload level, minimum-hit slider.
- Groups page: cluster list with confidence and reasons; rename/merge/split controls.
- Policy page: suggested EPGs/contracts in a table; each row expandable to the underlying flows ("show evidence").
- Export page: download JSON pack, ACI XML sketch, CSV adjacency matrix, unexplained-flow report.

### 2.7 Exporters
- **JSON policy pack** — canonical, tool-neutral representation (Section 5).
- **ACI payload sketch** — APIC-style JSON/XML object sketches (`fvAEPg`, `vzContract`, `vzSubj`, `vzFilter`, `vzEntry`) generated from the pack for engineer adaptation; explicitly a sketch, not a push-ready config.
- **CSV** — adjacency matrix and per-group flow summaries for spreadsheet review with application owners.

---

## 3. Data Model

### 3.1 FlowRecord (normalized, one per log event)

| Field | Type | Notes |
|---|---|---|
| `ts` | datetime (UTC) | Event timestamp from the log line |
| `src_ip` | inet | Initiator (pre-NAT if available) |
| `dst_ip` | inet | Responder (pre-NAT if available) |
| `src_port` | int | Ephemeral; retained raw, ignored in aggregation |
| `dst_port` | int | Service port |
| `proto` | enum(`tcp`,`udp`,`icmp`,`other`) | |
| `action` | enum(`allow`,`deny`) | From event type / ACL result |
| `bytes` | int \| null | From teardown events when present |
| `device` | string | Source firewall hostname/IP |
| `rule_name` | string \| null | ACP / ACL rule that matched |
| `src_zone`, `dst_zone` | string \| null | Interface/zone names if present |
| `nat_src_ip`, `nat_dst_ip` | inet \| null | Post-NAT addresses when logged |
| `raw_ref` | string | File + line number, for evidence traceability |

### 3.2 AggregatedFlow

| Field | Type | Notes |
|---|---|---|
| `src_ip`, `dst_ip`, `dst_port`, `proto` | key | Aggregation key |
| `hits` | int | Connection count |
| `bytes_total` | int | Sum where available |
| `first_seen`, `last_seen` | datetime | Observation window |
| `rule_names` | string[] | Contributing firewall rules |
| `classification` | enum(`app`,`infrastructure`,`suppressed`,`denied`) | Set by filters/aggregator |

### 3.3 Group (cluster) and Policy objects

- `Group`: `id`, `name`, `members[]` (IPs), `confidence`, `reasons[]`, `overrides` (manual edits), `tier` (web/app/db/infra/unknown).
- `PolicySuggestion`: `consumer_group`, `provider_group`, `filters[]` (`proto`, `port|range`), `evidence` (aggregated flow IDs), `status` (`suggested` | `candidate` | `broad-review`).

---

## 4. Aggregation Logic (Summary)

1. Parse → normalize → store raw FlowRecords (optional retention; can be discarded after aggregation to save space).
2. Filter: remove broadcast/multicast; tag infrastructure flows; separate denied flows.
3. Group by `(src_ip, dst_ip, dst_port, proto)`; sum hits/bytes; track first/last seen and rule names.
4. Apply minimum-hit threshold (default 3) → below-threshold flows move to the suppressed list (visible, not deleted).
5. Build graph from surviving aggregated flows; compute per-node service profile (set of dst ports it *provides* = ports on which it is a destination with hits ≥ threshold) and consumer profile.
6. Cluster (Section 2.4) → groups with confidence + reasons.
7. Generate policy suggestions (Section 2.5) with evidence links.

**Worked example:** 50,000 ASA built-connection lines over 7 days collapse to ~600 aggregated flows; noise filters tag ~150 as infrastructure; clustering yields 6 application groups; the recommender emits 14 contracts, 3 of them flagged `candidate`, 1 flagged `BROAD — review` (an observed 49152–65535 RPC range).

---

## 5. Export Formats

### 5.1 JSON policy pack (canonical)

```json
{
  "project": "dc-east-discovery-2026-12",
  "generated_from": { "window": "2026-11-24/2026-12-01", "sources": ["FTD-01", "ASA-EDGE-02"] },
  "groups": [
    { "name": "SHOP-WEB", "tier": "web", "members": ["10.10.11.21", "10.10.11.22"], "confidence": 0.92,
      "reasons": ["identical service profile: 443", "both consume SHOP-APP:8443"] }
  ],
  "contracts": [
    { "name": "SHOP-WEB-to-SHOP-APP", "consumer": "SHOP-WEB", "provider": "SHOP-APP",
      "filters": [{ "proto": "tcp", "port": 8443 }], "status": "suggested",
      "evidence": [{ "src": "10.10.11.21", "dst": "10.10.12.31", "port": 8443, "hits": 18234 }] }
  ]
}
```

### 5.2 ACI payload sketch (APIC JSON, excerpt)

```json
{ "fvAEPg": { "attributes": { "name": "SHOP-WEB", "dn": "uni/tn-PROD/ap-SHOP/epg-SHOP-WEB" },
  "children": [
    { "fvRsConsumer": { "attributes": { "tDn": "uni/tn-PROD/brc-SHOP-WEB-to-SHOP-APP" } } }
  ] } }
{ "vzFilter": { "attributes": { "name": "TCP-8443" },
  "children": [
    { "vzEntry": { "attributes": { "name": "8443", "prot": "tcp", "dFromPort": "8443", "dToPort": "8443" } } }
  ] } }
```

Sketches intentionally omit tenant scaffolding the engineer may already have; the JSON pack (5.1) is the source of truth.

### 5.3 GBP export (Phase 2)

Group definitions (name, member prefixes/IPs) + inter-group allowed-flow matrix as JSON/CSV, shaped for translation into GBP policy on supporting fabrics.

---

## 6. Tech Stack Proposal

| Layer | Choice | Rationale |
|---|---|---|
| Backend | Python 3.12 + FastAPI | Fast to build; engineers can read/extend parsers; Pydantic models map cleanly to the data model |
| Parsing | stdlib `re` + streaming I/O | No heavy deps; predictable performance on multi-GB logs |
| Storage | SQLite (MVP) → PostgreSQL (Phase 2+) | Zero-ops for MVP; Postgres when projects/concurrent users grow |
| Graph | NetworkX (analysis) | Clustering metrics, rollups; graph serialized to JSON for the UI |
| Frontend | React + a graph library (e.g., Cytoscape.js) — or a server-rendered simple UI for the first cut | Graph interaction is the core UX; keep everything else plain |
| Packaging | Single Docker Compose (api + ui + db) | One-VM deployment inside a DC, fully offline |

---

## 7. Known Limitations (stated, not hidden)

- **Firewall-visible traffic only.** East-west traffic that never crosses a logged firewall (same-subnet, same-host, or routed paths bypassing the FTD/ASA) is invisible. FlowSeg maps *observed* dependencies, not all dependencies.
- **Log window bias.** A 7-day window misses monthly/quarterly jobs (backups, batch, DR tests). Recommend ≥ 30 days of logs for production policy design; the UI shows the covered window on every output.
- **Observed ≠ required.** Some observed flows are legacy or unwanted. Human review with application owners is a required step in the workflow, not an optional extra.
- **NAT and load balancers** can mask real endpoints; FlowSeg records pre/post-NAT where logged and flags flows terminating on known LB VIPs for review.

---

## 8. Phased Roadmap

### Phase 1 — MVP
- FTD/ASA syslog parser + generic CSV importer
- Aggregation, noise filtering, denied-flow separation
- Dependency graph builder + web graph view
- Rule-based clustering with manual overrides
- ACI policy recommender + JSON pack and ACI payload-sketch export
- Unexplained/suppressed flow reports

### Phase 2 — Breadth
- Palo Alto (Traffic/Threat logs) and Fortinet (FortiGate traffic logs) parsers
- GBP export
- Asset-inventory (CMDB CSV) enrichment: hostnames, owners, environment tags in graph and exports
- PostgreSQL storage, saved/multi-project support

### Phase 3 — Continuous discovery
- Live syslog collector (UDP/TCP/TLS) with rolling aggregation windows
- Baselining: "new flow" and "disappeared flow" detection between windows
- Policy drift report: current generated policy vs. previously approved policy
- Optional NetFlow/IPFIX input as a complementary source

---

## 9. Open Design Questions

1. Default minimum-hit threshold: 3 hits may still be low for busy fabrics; consider a combined rule (hits ≥ 3 **and** seen on ≥ 2 distinct days) for `suggested` vs `candidate` status.
2. How aggressively should the clustering engine merge tiers of the same application vs. keep them as separate EPGs? Current bias: separate EPGs per tier, one Application Profile per app.
3. Should denied flows influence clustering (evidence two workloads *try* to talk) or stay purely informational? Current decision: informational only.
4. Retention of raw FlowRecords vs. aggregates only — storage/privacy trade-off for long windows.

---

*Companion document: [README.md](README.md) — project overview, positioning, and feature summary.*
