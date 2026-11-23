
import networkx as nx
from pathlib import Path

from LOADER import load_network
from AG import build_attack_graph, state


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
MAX_PATH_LENGTH = 8


def reachable_states(graph, sources):
    reachable = set(sources)

    for source in sources:
        reachable.update(nx.descendants(graph, source))

    return reachable


def count_paths(graph, source, target):
    simple_graph = nx.DiGraph(graph)

    return sum(
        1 for _ in nx.all_simple_paths(
            simple_graph,
            source,
            target,
            cutoff=MAX_PATH_LENGTH
        )
    )


def main():
    data, _ = load_network(INPUT)

    baseline = build_attack_graph(data)
    without_mc2 = baseline.copy()

    # Remove only transitions based on MC2.
    mc2_edges = [
        (source, target, key)
        for source, target, key, attributes
        in without_mc2.edges(keys=True, data=True)
        if attributes.get("misconfig_id") == "MC2"
    ]

    without_mc2.remove_edges_from(mc2_edges)

    sources = {
        state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )
        for scenario in data["attacker_scenarios"]
    }

    baseline_reachable = reachable_states(
        baseline, sources
    )

    filtered_reachable = reachable_states(
        without_mc2, sources
    )

    lost_states = (
        baseline_reachable - filtered_reachable
    )

    print("MC2 SENSITIVITY ANALYSIS")

    print("\nBASELINE")
    print(f"Transitions: {baseline.number_of_edges()}")
    print(f"Reachable states: {len(baseline_reachable)}")

    print("\nWITHOUT MC2")
    print(f"Removed transitions: {len(mc2_edges)}")
    print(f"Remaining transitions: {without_mc2.number_of_edges()}")
    print(f"Reachable states: {len(filtered_reachable)}")

    print("\nSTATES NO LONGER REACHABLE")
    if lost_states:
        for node in sorted(lost_states):
            print(node)
    else:
        print("None")

    print("\nGOAL PATH COMPARISON")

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

            before = count_paths(
                baseline, source, target
            )

            after = count_paths(
                without_mc2, source, target
            )

            print(
                f"{scenario['id']} -> {goal['id']}: "
                f"before={before}, after={after}"
            )


if __name__ == "__main__":
    main()
