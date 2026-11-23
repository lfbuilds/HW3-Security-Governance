
from pathlib import Path

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
MAX_PATH_LENGTH = 8


def count_goal_paths(graph, data):
    simple = nx.DiGraph(graph)
    total = 0

    for scenario in data["attacker_scenarios"]:
        source = state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )

        for goal in data["goals"]:
            target = state(
                goal["host"],
                goal["privilege"]
            )

            total += sum(
                1
                for _ in nx.all_simple_paths(
                    simple,
                    source,
                    target,
                    cutoff=MAX_PATH_LENGTH
                )
            )

    return total


def main():
    data, _ = load_network(INPUT)
    graph = build_attack_graph(data)

    baseline = count_goal_paths(graph, data)

    print("CRITICAL TRANSITION ANALYSIS")
    print(f"Baseline goal paths: {baseline}")

    results = []

    for source, target, key, attributes in graph.edges(
        keys=True,
        data=True
    ):
        reduced = graph.copy()
        reduced.remove_edge(source, target, key)

        remaining = count_goal_paths(reduced, data)

        results.append({
            "source": source,
            "target": target,
            "action": attributes.get("action", ""),
            "cve": attributes.get("cve", ""),
            "trust_id": attributes.get("trust_id", ""),
            "misconfig_id": attributes.get("misconfig_id", ""),
            "broken_paths": baseline - remaining
        })

    results.sort(
        key=lambda row: row["broken_paths"],
        reverse=True
    )

    print("\nMOST CRITICAL TRANSITIONS")

    for row in results[:10]:
        if row["broken_paths"] == 0:
            break

        print(
            f"{row['source']} -> {row['target']} | "
            f"Action: {row['action']} | "
            f"CVE: {row['cve'] or 'N/A'} | "
            f"Broken paths: {row['broken_paths']}"
        )

    if not results or results[0]["broken_paths"] == 0:
        print("No single transition interrupts a goal path.")


if __name__ == "__main__":
    main()
