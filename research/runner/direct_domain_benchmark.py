"""SentinelGraph Direct-Domain Research Benchmark Runner.

Executes direct application-domain functions (build_networkx_graph, find_attack_paths,
verify_reachability, simulate_remediation) against controlled topology and capability
fixtures matching the Section 7 baseline protocol and Section 8 topology stress experiments.
"""

from __future__ import annotations

import json
import os
import platform
import random
import shutil
import subprocess
import sys
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Ensure backend/ is in sys.path when invoked directly
_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

import networkx as nx  # noqa: E402
import psutil  # noqa: E402

from app.domain.graph_engine import (  # noqa: E402
    build_networkx_graph,
    find_attack_paths,
    verify_reachability,
)
from app.domain.models import (  # noqa: E402
    AlgorithmType,
    FactKind,
    GraphEdge,
    GraphNode,
    NodeKind,
    PathSearchConstraints,
    RelationType,
    RemediationTransformType,
)
from app.domain.remediation_sim import RemediationTransform, simulate_remediation  # noqa: E402

OUT_DIR = Path("benchmark-results")
PROCESS = psutil.Process()
NOW = datetime(2026, 11, 12, tzinfo=UTC)


def _get_git_commit() -> str:
    git_bin = shutil.which("git") or "/usr/bin/git"
    try:
        res = subprocess.run(  # noqa: S603
            [git_bin, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5.0,
        )
        return res.stdout.strip()
    except Exception:
        return os.environ.get("GITHUB_SHA", "c51c1044a88fce763d559c9ea9976f9bd2bba91e")


COMMIT_SHA = _get_git_commit()


def make_node(
    idx: int,
    *,
    is_start: bool = False,
    is_target: bool = False,
    environment: str = "prod",
    node_kind: NodeKind = NodeKind.ASSET,
) -> GraphNode:
    meta: dict[str, Any] = {}
    if is_start:
        meta["initial_capabilities"] = ["session_token"]
    return GraphNode(
        node_kind=node_kind,
        node_id=f"n{idx}",
        label=f"N{idx}",
        criticality="critical" if is_target else "medium",
        environment=environment,
        is_external_entry=is_start,
        is_crown_jewel=is_target,
        metadata=meta,
    )


def make_edge(
    edge_idx: int,
    src_idx: int,
    tgt_idx: int,
    *,
    relation_type: RelationType = RelationType.CONNECTS_TO,
    metadata: dict[str, Any] | None = None,
    confidence: float = 0.90,
) -> GraphEdge:
    edge_meta = dict(metadata or {})
    if "network_reachable" not in edge_meta:
        edge_meta["network_reachable"] = True
    return GraphEdge(
        edge_id=f"e{edge_idx}",
        source_kind=NodeKind.ASSET,
        source_id=f"n{src_idx}",
        target_kind=NodeKind.ASSET,
        target_id=f"n{tgt_idx}",
        relation_type=relation_type,
        fact_kind=FactKind.OBSERVED_FACT,
        confidence=confidence,
        valid_from=NOW,
        edge_metadata=edge_meta,
    )


def build_topology_fixture(
    kind: str,
    n: int,
    seed: int,
) -> tuple[list[GraphNode], list[GraphEdge]]:
    rng = random.Random(seed)  # noqa: S311
    nodes = [make_node(i, is_start=(i == 0), is_target=(i == n - 1)) for i in range(n)]
    edges: list[GraphEdge] = []
    e_idx = 0

    if kind == "chain":
        for i in range(n - 1):
            m: dict[str, Any] = {}
            if i % 5 == 0:
                m["adds_capabilities"] = [f"c{i % 9}"]
            elif i % 5 == 2:
                m["removes_capabilities"] = [f"c{(i - 2) % 9}"]
            edges.append(make_edge(e_idx, i, i + 1, metadata=m))
            e_idx += 1

    elif kind == "cycle":
        for i in range(n):
            m_cycle = {"adds_capabilities": [f"c{i % 9}"]} if i % 2 == 0 else {}
            edges.append(make_edge(e_idx, i, (i + 1) % n, metadata=m_cycle))
            e_idx += 1
            for offset in (7, 31, 67, 131, 251):
                m_cross: dict[str, Any] = {}
                if rng.random() < 0.4:
                    m_cross["adds_capabilities"] = [f"c{rng.randrange(9)}"]
                if rng.random() < 0.3:
                    m_cross["removes_capabilities"] = [f"c{rng.randrange(9)}"]
                edges.append(make_edge(e_idx, i, (i + offset) % n, metadata=m_cross))
                e_idx += 1

    elif kind == "dag":
        for i in range(n):
            for offset in (1, 2, 5, 11, 23):
                if i + offset < n:
                    m_dag = {"adds_capabilities": [f"d{i % 11}"]} if offset in (1, 5) else {}
                    edges.append(make_edge(e_idx, i, i + offset, metadata=m_dag))
                    e_idx += 1

    elif kind == "enterprise":
        for i in range(n):
            # Backbone forward connectivity
            for offset in (1, 3, 7, 19, 43):
                if i + offset < n:
                    m_ent: dict[str, Any] = {}
                    if offset == 1 and i % 10 == 0:
                        m_ent["adds_capabilities"] = [f"role_{i % 5}"]
                    if offset == 3 and i % 15 == 0:
                        m_ent["requires_capabilities"] = [f"role_{i % 5}"]
                    edges.append(make_edge(e_idx, i, i + offset, metadata=m_ent))
                    e_idx += 1
            # Dense management & identity cross-links
            if i % 8 == 0 and i + 12 < n:
                edges.append(
                    make_edge(
                        e_idx,
                        i,
                        i + 12,
                        relation_type=RelationType.CAN_ADMINISTER,
                        metadata={"admin_enabled": True, "pam_enforced": False, "mfa_required": False},
                    )
                )
                e_idx += 1

    return nodes, edges


def default_constraints(
    nodes: list[GraphNode],
    max_hops: int,
    *,
    allow_unknown_preconditions: bool = False,
    max_candidates: int = 300,
    top_k: int = 10,
    timeout_seconds: float = 30.0,
) -> PathSearchConstraints:
    return PathSearchConstraints(
        start_node_keys=[nodes[0].key],
        target_node_keys=[nodes[-1].key],
        algorithm=AlgorithmType.DIJKSTRA,
        max_hops=max_hops,
        max_candidates=max_candidates,
        top_k=top_k,
        timeout_seconds=timeout_seconds,
        allow_unknown_preconditions=allow_unknown_preconditions,
        ranking_mode="structural",
    )


def run_single_topology_iteration(
    name: str,
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    max_hops: int,
    repeat_idx: int,
    *,
    allow_unknown_preconditions: bool = False,
) -> dict[str, Any]:
    constraints = default_constraints(
        nodes,
        max_hops,
        allow_unknown_preconditions=allow_unknown_preconditions,
    )
    rss_before = PROCESS.memory_info().rss
    tracemalloc.start()

    t_build0 = time.perf_counter()
    graph, _ = build_networkx_graph(nodes, edges, as_of=NOW)
    build_ms = (time.perf_counter() - t_build0) * 1000.0

    t_search0 = time.perf_counter()
    search_out = find_attack_paths(graph, constraints)
    search_ms = (time.perf_counter() - t_search0) * 1000.0

    t_verify0 = time.perf_counter()
    verification = verify_reachability(graph, constraints)
    verify_ms = (time.perf_counter() - t_verify0) * 1000.0

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_delta = PROCESS.memory_info().rss - rss_before
    total_ms = build_ms + search_ms + verify_ms

    return {
        "case": name,
        "repeat": repeat_idx,
        "execution_class": "DIRECT_SENTINELGRAPH_DOMAIN",
        "commit": COMMIT_SHA,
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "build_ms": round(build_ms, 6),
        "search_ms": round(search_ms, 6),
        "verify_ms": round(verify_ms, 6),
        "total_ms": round(total_ms, 6),
        "rss_delta_bytes": rss_delta,
        "python_peak_bytes": peak_bytes,
        "paths": len(search_out.paths),
        "candidates": search_out.candidates_evaluated,
        "search_complete": search_out.candidate_search_complete,
        "truncated": search_out.is_truncated,
        "status": verification.status,
        "verify_complete": verification.complete,
        "possible": verification.reachable_unbounded,
        "confirmed": verification.confirmed_reachable_unbounded,
    }


def compute_percentile(data: list[float], q: float) -> float:
    if not data:
        return 0.0
    s = sorted(data)
    idx = (len(s) - 1) * q
    i = int(idx)
    frac = idx - i
    if i + 1 < len(s):
        return round(s[i] + frac * (s[i + 1] - s[i]), 4)
    return round(s[i], 4)


def run_baseline_fixtures() -> dict[str, Any]:
    # 1. Deterministic capability-revocation fixture (Static BFS false-positive demonstration)
    ns_rev = [make_node(i, is_start=(i == 0), is_target=(i == 4)) for i in range(5)]
    es_rev = [
        make_edge(0, 0, 1, metadata={"adds_capabilities": ["session_token"]}),
        make_edge(1, 1, 2, metadata={"requires_capabilities": ["session_token"]}),
        make_edge(2, 2, 3, metadata={"removes_capabilities": ["session_token"]}),
        make_edge(3, 3, 4, metadata={"requires_capabilities": ["session_token"]}),
    ]
    g_rev, _ = build_networkx_graph(ns_rev, es_rev, as_of=NOW)
    c_rev = default_constraints(ns_rev, max_hops=4, allow_unknown_preconditions=False)
    try:
        static_bfs = bool(nx.shortest_path(nx.DiGraph(g_rev), ns_rev[0].key, ns_rev[-1].key))
    except nx.NetworkXNoPath:
        static_bfs = False
    v_rev = verify_reachability(g_rev, c_rev)

    # 2. 3-route diamond fixture, exact hitting set over complete simple path enumeration
    dn = [make_node(i, is_start=(i == 0), is_target=(i == 5)) for i in range(6)]
    de = [
        make_edge(10, 0, 1),
        make_edge(11, 1, 5),
        make_edge(12, 0, 2),
        make_edge(13, 2, 5),
        make_edge(14, 0, 3),
        make_edge(15, 3, 4),
        make_edge(16, 4, 5),
    ]
    dg, _ = build_networkx_graph(dn, de, as_of=NOW)
    paths: list[list[str]] = []
    stack: list[tuple[str, list[str], list[str]]] = [(dn[0].key, [dn[0].key], [])]
    while stack:
        curr, n_path, e_path = stack.pop()
        if curr == dn[-1].key and e_path:
            paths.append(e_path)
            continue
        for _, nxt, eid in dg.out_edges(curr, keys=True):
            if nxt not in n_path:
                stack.append((nxt, [*n_path, nxt], [*e_path, str(eid)]))

    best_cut: set[str] | None = None
    for mask in range(1 << len(de)):
        candidate_cut = {de[bit].edge_id for bit in range(len(de)) if (mask >> bit) & 1}
        if all(candidate_cut.intersection(p) for p in paths) and (
            best_cut is None or len(candidate_cut) < len(best_cut)
        ):
            best_cut = candidate_cut

    selected_cut = sorted(best_cut or [])
    transforms = [
        RemediationTransform(
            RemediationTransformType.REMOVE_RELATIONSHIP,
            relationship_id=eid,
        )
        for eid in selected_cut
    ]
    sim = simulate_remediation(
        nodes=dn,
        edges=de,
        constraints=default_constraints(dn, max_hops=5, allow_unknown_preconditions=False),
        transforms=transforms,
    )

    # 3. Deliberately induced incomplete verification to test INDETERMINATE safety trigger
    # Exponential branching ladder (18 steps) where distinct states exceed max_bfs_states (50,000)
    # Verifier cannot completely prove absence of reachability, correctly yielding status INDETERMINATE
    n_ladder = 18
    indet_nodes = [
        make_node(i, is_start=(i == 0), is_target=(i == n_ladder))
        for i in range(n_ladder + 1)
    ]
    indet_edges = []
    e_ladder_idx = 0
    for i in range(n_ladder - 1):
        indet_edges.append(
            make_edge(
                e_ladder_idx,
                i,
                i + 1,
                metadata={"adds_capabilities": [f"c{i}_0"], "network_reachable": True},
            )
        )
        e_ladder_idx += 1
        indet_edges.append(
            make_edge(
                e_ladder_idx,
                i,
                i + 1,
                metadata={"adds_capabilities": [f"c{i}_1"], "network_reachable": True},
            )
        )
        e_ladder_idx += 1

    all_ladder_caps = [f"c{i}_0" for i in range(n_ladder - 1)] + ["c_impossible"]
    indet_edges.append(
        make_edge(
            e_ladder_idx,
            n_ladder - 1,
            n_ladder,
            metadata={"requires_capabilities": all_ladder_caps, "network_reachable": True},
        )
    )
    g_indet, _ = build_networkx_graph(indet_nodes, indet_edges, as_of=NOW)
    v_indet = verify_reachability(g_indet, default_constraints(indet_nodes, max_hops=20))
    sim_indet = simulate_remediation(
        nodes=indet_nodes,
        edges=indet_edges,
        constraints=default_constraints(indet_nodes, max_hops=20),
        transforms=[
            RemediationTransform(
                RemediationTransformType.REMOVE_RELATIONSHIP,
                relationship_id="e0",
            )
        ],
    )

    return {
        "static_bfs_reachable": static_bfs,
        "sentinelgraph_status": v_rev.status,
        "verification_complete": v_rev.complete,
        "confirmed_reachable": v_rev.confirmed_reachable_unbounded,
        "static_bfs_false_positive": bool(
            static_bfs and v_rev.complete and not v_rev.confirmed_reachable_unbounded
        ),
        "indeterminate_not_counted": not v_rev.complete,
        "hitting_set_path_count": len(paths),
        "hitting_set_selected": selected_cut,
        "hitting_set_cardinality": len(selected_cut),
        "hitting_set_runtime_scope": "exact exhaustive subset search on complete 3-path fixture",
        "remediation_residual_status": sim.modelled.reachability_status,
        "residual_verification_complete": sim.modelled.reachability_verification_complete,
        "indeterminate_safety_trigger": v_indet.status == "INDETERMINATE",
        "indeterminate_reachability_status": v_indet.status,
        "indeterminate_verification_complete": v_indet.complete,
        "indeterminate_residual_status": sim_indet.modelled.reachability_status,
        "indeterminate_residual_complete": sim_indet.modelled.reachability_verification_complete,
    }


def main() -> None:
    profile = sys.argv[1] if len(sys.argv) > 1 else "section8"
    repeats = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 20261112

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {
        "commit": COMMIT_SHA,
        "profile": profile,
        "repeats": repeats,
        "seed": seed,
        "python": sys.version,
        "platform": platform.platform(),
        "networkx": nx.__version__,
        "generated_at_utc": datetime.now(UTC).isoformat(),
    }

    if profile in ("section8", "enterprise", "all", "full"):
        # Specifications: (case_name, topology_kind, num_nodes, max_hops)
        # All max_hops values properly sized to the diameter of each topology
        if profile == "enterprise":
            specs = [("enterprise5000", "enterprise", 5000, 150)]
        elif profile == "full":
            specs = [
                ("chain100", "chain", 100, 100),
                ("cyclic1000", "cycle", 1000, 15),
                ("layered2500", "dag", 2500, 125),
                ("layered5000", "dag", 5000, 250),
                ("enterprise5000", "enterprise", 5000, 150),
            ]
        else:
            specs = [
                ("chain100", "chain", 100, 100),
                ("cyclic1000", "cycle", 1000, 15),
                ("layered2500", "dag", 2500, 125),
                ("layered5000", "dag", 5000, 250),
            ]
        raw_rows: list[dict[str, Any]] = []
        raw_path = OUT_DIR / "topology_raw.jsonl"
        with open(raw_path, "w", encoding="utf-8") as f:
            for case_name, kind, n_nodes, h_limit in specs:
                print(
                    f"Running topology {case_name} ({n_nodes} nodes, {repeats} repeats, max_hops={h_limit})..."
                )
                nodes, edges = build_topology_fixture(kind, n_nodes, seed)
                for r in range(1, repeats + 1):
                    row = run_single_topology_iteration(case_name, nodes, edges, h_limit, r)
                    raw_rows.append(row)
                    f.write(json.dumps(row) + "\n")
                    f.flush()

        summary: list[dict[str, Any]] = []
        for case_name, _, n_nodes, _ in specs:
            matching = [row for row in raw_rows if row["case"] == case_name]
            if not matching:
                continue
            entry: dict[str, Any] = {
                "case": case_name,
                "nodes": n_nodes,
                "edges": matching[0]["edges"],
                "runs": len(matching),
            }
            for stage in ("build", "search", "verify", "total"):
                key = stage + "_ms"
                vals = [float(row[key]) for row in matching]
                entry[f"{stage}_ms_p50"] = compute_percentile(vals, 0.50)
                entry[f"{stage}_ms_p95"] = compute_percentile(vals, 0.95)
            entry["peak_python_bytes"] = max(row["python_peak_bytes"] for row in matching)
            entry["max_rss_delta_bytes"] = max(row["rss_delta_bytes"] for row in matching)
            entry["paths_found_p50"] = compute_percentile(
                [float(row["paths"]) for row in matching], 0.50
            )
            entry["candidates_p50"] = compute_percentile(
                [float(row["candidates"]) for row in matching], 0.50
            )
            entry["statuses"] = {
                st: sum(row["status"] == st for row in matching)
                for st in {r["status"] for r in matching}
            }
            entry["complete_runs"] = sum(row["verify_complete"] for row in matching)
            summary.append(entry)

        manifest["topology_summary"] = summary

    if profile in ("baseline", "all", "full"):
        print(f"Running Section 7 baselines ({repeats} repeats)...")
        baselines = [run_baseline_fixtures() for _ in range(repeats)]
        (OUT_DIR / "baseline_raw.json").write_text(json.dumps(baselines, indent=2), encoding="utf-8")
        manifest["baseline_runs"] = baselines

    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
