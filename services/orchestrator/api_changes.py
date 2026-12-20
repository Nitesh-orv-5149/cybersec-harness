"""Read the latest API changes from the harness code graph."""

import harness


def inspect(project_id: str) -> dict:
    snapshot = harness.project_graph(project_id)
    graph = snapshot.get("graph") or {}
    impact = snapshot.get("lastImpact") or {}
    diff = snapshot.get("lastDiff") or {}
    affected = set(impact.get("affectedEndpoints", []))
    affected.update(diff.get("addedNodes", []))
    affected.update(diff.get("changedNodes", []))
    return {
        "graphVersion": snapshot.get("graphVersion"),
        "changedFiles": snapshot.get("lastChangedFiles") or [],
        "affectedEndpoints": [
            {"method": node["meta"]["method"], "path": node["meta"]["path"]}
            for node in graph.get("nodes", [])
            if node["kind"] == "endpoint" and node["id"] in affected
        ],
        "removedEndpointIds": [
            node_id for node_id in diff.get("removedNodes", []) if node_id.startswith("ep:")
        ],
    }
