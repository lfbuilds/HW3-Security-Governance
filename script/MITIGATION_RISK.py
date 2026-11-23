
import math
from pathlib import Path

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state
from MITIGATE import apply_mitigation
from RISK import load_cvss, transition_time


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"

MAX_PATH_LENGTH = 8
LIKELIHOOD_HORIZON = 168.0

EXPLOIT_ACTIONS = {
    "local_privilege_escalation",
    "remote_privilege_escalation",
    "remote_code_execution"
}


def evaluate_path(graph, path, cvss, time_multiplier):
    total_time = 0.0

    for source, destination in zip(path[:-1], path[1:]):
        parallel_edges = graph.get_edge_data(source, destination)
        candidates = []

        for attributes in parallel_edges.values():
            duration = transition_time(attributes, cvss)

            if duration is None:
                continue

            if attributes.get("action") in EXPLOIT_ACTIONS:
                duration *= time_multiplier

            candidates.append(duration)

        if not candidates:
            return None

        total_time += min(candidates)

    return total_time


def evaluate_risk(data, cvss):
    graph = build_attack_graph(data)
    simple_graph = nx.DiGraph(graph)

    hosts = {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

    multiplier = data.get("attack_time_multiplier", 1.0)

    results = {}

    for goal in data["goals"]:
        impact = hosts[goal["host"]]["criticality"]
        risks = []
        times = []
        path_count = 0

        target = state(goal["host"], goal["privilege"])

        for scenario in data["attacker_scenarios"]:
            source = state(
                scenario.get("entry_host", "internet"),
                scenario["initial_privilege"]
            )

            paths = nx.all_simple_paths(
                simple_graph,
                source,
                target,
                cutoff=MAX_PATH_LENGTH
            )

            for path in paths:
                path_count += 1

                mtao = evaluate_path(
                    graph, path, cvss, multiplier
                )

                if mtao is None:
                    continue

                likelihood = math.exp(
                    -mtao / LIKELIHOOD_HORIZON
                )

                risks.append(likelihood * impact)
                times.append(mtao)

        results[goal["id"]] = {
            "paths": path_count,
            "evaluated_paths": len(risks),
            "risk": max(risks, default=0.0),
            "mtao": (
                min(times) if times else None
            )
        }

    return results


def print_results(label, results):
    print(f"\n{label}")

    for goal_id, result in results.items():
        mtao = (
            f"{result['mtao']:.2f} h"
            if result["mtao"] is not None
            else "N/A"
        )

        print(
            f"{goal_id}: "
            f"paths={result['paths']}, "
            f"evaluated={result['evaluated_paths']}, "
            f"MTAO={mtao}, "
            f"risk={result['risk']:.4f}"
        )


def main():
    data, _ = load_network(INPUT)
    cvss = load_cvss()

    mitigations = {
        mitigation["id"]: mitigation
        for mitigation in data["mitigations"]
    }

    print("MITIGATION RISK COMPARISON")

    baseline = evaluate_risk(data, cvss)
    print_results("BASELINE", baseline)

    for mitigation_id in ("M07", "M14", "M17"):
        mitigation = mitigations[mitigation_id]

        modified_data = apply_mitigation(
            data, mitigation
        )

        results = evaluate_risk(modified_data, cvss)

        print_results(
            f"{mitigation_id} - EUR {mitigation['cost']:,}",
            results
        )

    # Combined example: patch Zerologon and fix MC2.
    combined = apply_mitigation(data, mitigations["M07"])
    combined = apply_mitigation(combined, mitigations["M17"])

    combined_results = evaluate_risk(combined, cvss)

    print_results(
        "COMBINED M07 + M17 - EUR 3,500",
        combined_results
    )


if __name__ == "__main__":
    main()
