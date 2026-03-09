"""
Traffic flow and relationship graph analyzer using NetworkX.
Builds macro (zone-to-zone) and micro (address-to-address) traffic graphs.
"""

from dataclasses import dataclass, field
from typing import Any

from models.policy import FirewallPolicy
from utils.logger import get_logger

logger = get_logger(__name__)

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False
    logger.warning("traffic_flow_analyzer.networkx_missing", extra={
        "message": "networkx not installed — traffic graph features disabled"
    })


@dataclass
class TrafficFlowResult:
    macro_graph_data: dict[str, Any] = field(default_factory=dict)
    micro_graph_data: dict[str, Any] = field(default_factory=dict)
    top_talkers: list[dict] = field(default_factory=list)
    unused_policies: list[int] = field(default_factory=list)
    zone_connectivity: list[dict] = field(default_factory=list)


def analyze_traffic_flows(
    policies: list[FirewallPolicy],
    zone_interface_map: dict[str, str],
) -> TrafficFlowResult:
    """Build traffic flow graphs from all accept policies."""
    if not HAS_NETWORKX:
        return TrafficFlowResult()

    macro_graph = _build_macro_graph(policies, zone_interface_map)
    micro_graph = _build_micro_graph(policies)

    top_talkers = _get_top_talkers(macro_graph)
    zone_connectivity = _get_zone_connectivity(macro_graph)
    unused = _find_disabled_policies(policies)

    result = TrafficFlowResult(
        macro_graph_data=_graph_to_serializable(macro_graph),
        micro_graph_data=_graph_to_serializable(micro_graph, limit_nodes=50),
        top_talkers=top_talkers,
        unused_policies=unused,
        zone_connectivity=zone_connectivity,
    )

    logger.info("traffic_flow_analyzer.complete", extra={
        "macro_nodes": macro_graph.number_of_nodes(),
        "macro_edges": macro_graph.number_of_edges(),
    })

    return result


def _build_macro_graph(
    policies: list[FirewallPolicy],
    zone_interface_map: dict[str, str],
) -> "nx.DiGraph":
    G = nx.DiGraph()

    for policy in policies:
        if not policy.is_enabled:
            continue

        src_zones = [zone_interface_map.get(i, i) for i in policy.srcintf]
        dst_zones = [zone_interface_map.get(i, i) for i in policy.dstintf]

        for src_z in src_zones:
            for dst_z in dst_zones:
                if G.has_edge(src_z, dst_z):
                    G[src_z][dst_z]["policies"].append(policy.policy_id)
                    G[src_z][dst_z]["weight"] += 1
                else:
                    G.add_edge(
                        src_z, dst_z,
                        policies=[policy.policy_id],
                        weight=1,
                        action=policy.action,
                        risk=policy.risk_level,
                    )

    return G


def _build_micro_graph(policies: list[FirewallPolicy]) -> "nx.DiGraph":
    G = nx.DiGraph()

    for policy in policies:
        if not policy.is_enabled or not policy.is_accept:
            continue

        for src_addr in policy.srcaddr:
            for dst_addr in policy.dstaddr:
                if G.has_edge(src_addr, dst_addr):
                    G[src_addr][dst_addr]["policies"].append(policy.policy_id)
                    G[src_addr][dst_addr]["services"].extend(policy.service)
                else:
                    G.add_edge(
                        src_addr, dst_addr,
                        policies=[policy.policy_id],
                        services=list(policy.service),
                        risk=policy.risk_level,
                    )

    return G


def _get_top_talkers(graph: "nx.DiGraph") -> list[dict]:
    if graph.number_of_nodes() == 0:
        return []

    degree_data = []
    for node in graph.nodes():
        out_degree = graph.out_degree(node)
        in_degree = graph.in_degree(node)
        degree_data.append({
            "zone": node,
            "out_connections": out_degree,
            "in_connections": in_degree,
            "total": out_degree + in_degree,
        })

    return sorted(degree_data, key=lambda x: x["total"], reverse=True)[:10]


def _get_zone_connectivity(graph: "nx.DiGraph") -> list[dict]:
    """Return list of zone pairs with their policy counts."""
    connectivity = []
    for src, dst, data in graph.edges(data=True):
        connectivity.append({
            "source": src,
            "destination": dst,
            "policy_count": len(data.get("policies", [])),
            "policy_ids": data.get("policies", []),
            "risk": data.get("risk", "INFO"),
        })
    return sorted(connectivity, key=lambda x: x["policy_count"], reverse=True)


def _find_disabled_policies(policies: list[FirewallPolicy]) -> list[int]:
    return [p.policy_id for p in policies if not p.is_enabled]


def _graph_to_serializable(
    graph: "nx.DiGraph",
    limit_nodes: int = 200,
) -> dict[str, Any]:
    """Convert NetworkX graph to JSON-serializable dict for Plotly/D3."""
    nodes = list(graph.nodes())[:limit_nodes]
    node_set = set(nodes)

    node_list = [{"id": n, "label": n} for n in nodes]
    edge_list = [
        {
            "source": u,
            "target": v,
            "weight": data.get("weight", 1),
            "policies": data.get("policies", []),
            "risk": data.get("risk", "INFO"),
        }
        for u, v, data in graph.edges(data=True)
        if u in node_set and v in node_set
    ]

    return {"nodes": node_list, "edges": edge_list}
