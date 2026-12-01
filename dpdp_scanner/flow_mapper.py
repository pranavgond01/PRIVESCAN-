"""Data Flow Mapper: traces PII from collection forms/APIs to DBs, 3rd-party services, and logs."""

from __future__ import annotations

from .code_scanner import CodeSignals
from .models import DataFlowEdge, DataFlowMap, DataFlowNode, DatabaseTableSummary


def build_data_flow_map(
    signals: CodeSignals,
    db_inventory: list[DatabaseTableSummary],
    log_flow_events: list[dict],
) -> DataFlowMap:
    """Construct a layered DataFlowMap connecting collection -> API -> DB -> external -> logs."""
    nodes_by_id: dict[str, DataFlowNode] = {}
    edges: list[DataFlowEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _ensure_node(nid: str, label: str, layer: str, location: str, pii: list[str]) -> None:
        if nid not in nodes_by_id:
            nodes_by_id[nid] = DataFlowNode(
                id=nid, label=label, layer=layer, location=location, pii_fields=sorted(set(pii))
            )
        else:
            merged = set(nodes_by_id[nid].pii_fields) | set(pii)
            nodes_by_id[nid].pii_fields = sorted(merged)

    def _add_edge(src: str, dst: str, label: str, pii: list[str], risk: bool = False) -> None:
        key = (src, dst, label)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            DataFlowEdge(source=src, target=dst, label=label, pii_fields=sorted(set(pii)), risk_flag=risk)
        )

    # 1. Collection layer (HTML/JSX forms)
    form_ids: list[str] = []
    for idx, form in enumerate(signals.forms, start=1):
        fid = f"form_{idx}"
        form_ids.append(fid)
        _ensure_node(fid, form["name"], "collection", form["location"], form["pii_fields"])

    # 2. API / Backend layer
    api_ids: list[str] = []
    for idx, ep in enumerate(signals.endpoints, start=1):
        aid = f"api_{idx}"
        api_ids.append(aid)
        _ensure_node(aid, ep["name"], "api", ep["location"], ep["pii_fields"])
        for fid in form_ids:
            overlap = set(nodes_by_id[fid].pii_fields) & set(ep["pii_fields"])
            shared = sorted(overlap) if overlap else nodes_by_id[fid].pii_fields
            if shared:
                _add_edge(fid, aid, "submits PII", shared)

    if not api_ids and (signals.db_writes or signals.log_sinks or signals.external_sends):
        _ensure_node("api_default", "Backend Application", "api", "codebase", [])
        api_ids.append("api_default")
        for fid in form_ids:
            _add_edge(fid, "api_default", "submits PII", nodes_by_id[fid].pii_fields)

    def _match_api_node(source_label: str) -> str:
        for aid in api_ids:
            if nodes_by_id[aid].label == source_label or source_label in nodes_by_id[aid].location:
                return aid
        return api_ids[0] if api_ids else "api_default"

    # 3. Storage layer (DB tables with PII)
    db_ids: list[str] = []
    for idx, tbl in enumerate(db_inventory, start=1):
        if not tbl.pii_columns:
            continue
        did = f"db_{idx}"
        db_ids.append(did)
        all_pii = sorted({p for plist in tbl.pii_columns.values() for p in plist})
        _ensure_node(
            did,
            f"DB: {tbl.table_name} ({tbl.row_count} rows)",
            "storage",
            f"{tbl.db_path}::{tbl.table_name}",
            all_pii,
        )
        # Connect matching API or DB writes
        connected = False
        for w in signals.db_writes:
            src_api = _match_api_node(w["source"])
            if set(w["pii_fields"]) & set(all_pii):
                _add_edge(src_api, did, "persists", w["pii_fields"], risk=tbl.unmasked_pii_rows > 0)
                connected = True
        if not connected and api_ids:
            _add_edge(api_ids[0], did, "stores PII", all_pii, risk=tbl.unmasked_pii_rows > 0)

    # 4. External / Analytics services
    ext_ids: list[str] = []
    for idx, ext in enumerate(signals.external_sends, start=1):
        eid = f"ext_{idx}"
        ext_ids.append(eid)
        _ensure_node(eid, f"External: {ext['target']}", "external", ext["location"], ext["pii_fields"])
        src_api = _match_api_node(ext["source"])
        _add_edge(src_api, eid, "third-party egress", ext["pii_fields"], risk=True)

    # 5. Logs layer
    log_ids: list[str] = []
    for idx, lsink in enumerate(signals.log_sinks, start=1):
        lid = f"log_code_{idx}"
        log_ids.append(lid)
        _ensure_node(lid, f"Log Sink: {lsink['sink']}()", "logs", lsink["location"], lsink["pii_fields"])
        src_api = _match_api_node(lsink["source"])
        _add_edge(src_api, lid, "leaks to logs", lsink["pii_fields"], risk=True)

    for idx, levent in enumerate(log_flow_events, start=1):
        lid = f"log_file_{idx}"
        log_ids.append(lid)
        _ensure_node(lid, f"Log File: {levent['sink']}", "logs", levent["sink"], levent["pii_fields"])
        if api_ids:
            _add_edge(api_ids[0], lid, "writes unmasked PII", levent["pii_fields"], risk=True)

    # Build readable lineage paths
    paths: list[list[str]] = []
    start_nodes = form_ids or api_ids
    adj: dict[str, list[str]] = {}
    for e in edges:
        adj.setdefault(e.source, []).append(e.target)

    def _dfs(curr: str, chain: list[str]) -> None:
        nxts = adj.get(curr, [])
        if not nxts:
            if len(chain) > 1:
                paths.append([nodes_by_id[n].label for n in chain])
            return
        for nxt in nxts:
            if nxt not in chain:
                _dfs(nxt, chain + [nxt])

    for s in start_nodes:
        _dfs(s, [s])

    return DataFlowMap(
        nodes=list(nodes_by_id.values()),
        edges=edges,
        paths=paths[:15],
    )
