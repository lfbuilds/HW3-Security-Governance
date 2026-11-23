
from pathlib import Path

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state
from MITIGATE import apply_mitigation
from MITIGATION_RISK import evaluate_risk
from RISK import load_cvss


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"

PORTFOLIOS = {
    "GREEDY": ["M07", "M11", "M17"],
    "EXACT": ["M06", "M07", "M15", "M17"]
}


def reachable_states(graph, data):
    reachable = set()

    for scenario in data["attacker_scenarios"]:
        source = state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )

        reachable.add(source)
        reachable.update(nx.descendants(graph, source))

    return reachable


def main():
    original, _ = load_network(INPUT)
    cvss = load_cvss()

    mitigations = {
        mitigation["id"]: mitigation
        for mitigation in original["mitigations"]
    }

    print("INDEPENDENT OPTIMIZATION VERIFICATION")

    for name, selected in PORTFOLIOS.items():
        modified = original
        total_cost = 0

        for mitigation_id in selected:
            mitigation = mitigations[mitigation_id]

            modified = apply_mitigation(
                modified,
                mitigation
            )

            total_cost += mitigation["cost"]

        graph = build_attack_graph(modified)
        reachable = reachable_states(graph, modified)
        risks = evaluate_risk(modified, cvss)

        print(f"\n{name}")
        print("Mitigations:", ", ".join(selected))
        print(f"Cost: EUR {total_cost:,}")
        print(f"Transitions: {graph.number_of_edges()}")
        print(f"Reachable states: {len(reachable)}")
        print(f"Reachable nodes: {sorted(reachable)}")

        total_paths = sum(
            result["paths"]
            for result in risks.values()
        )

        max_risk = max(
            result["risk"]
            for result in risks.values()
        )

        print(f"Total goal paths: {total_paths}")
        print(f"Maximum goal risk: {max_risk:.4f}")

        for goal_id, result in risks.items():
            print(
                f"{goal_id}: "
                f"paths={result['paths']}, "
                f"risk={result['risk']:.4f}"
            )

        assert len(reachable) == 2, (
            f"{name}: unexpected reachable states"
        )

        assert total_paths == 0, (
            f"{name}: unexpected attack paths"
        )

        assert max_risk == 0, (
            f"{name}: unexpected residual modeled risk"
        )

        print("Verification: PASS")


if __name__ == "__main__":
    main()
