
import csv
import math
from pathlib import Path

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "output"

CVSS_FILE = OUTPUT / "cvss_metrics.csv"
RESULT_FILE = OUTPUT / "attack_path_risk.csv"

REFERENCE_EXPLOITABILITY = 3.9
REFERENCE_TIME = 24.0
CREDENTIAL_TIME = 4.0
LIKELIHOOD_HORIZON = 168.0
MAX_PATH_LENGTH = 8


def load_cvss():
    metrics = {}

    with open(CVSS_FILE, newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            if row["exploitability"]:
                metrics[row["cve"]] = float(row["exploitability"])

    return metrics


def transition_time(attributes, cvss):
    action = attributes["action"]

    if action == "credential_based_access":
        return CREDENTIAL_TIME

    cve = attributes.get("cve", "")
    exploitability = cvss.get(cve)

    if exploitability is None or exploitability <= 0:
        return None

    return (
        REFERENCE_TIME
        * REFERENCE_EXPLOITABILITY
        / exploitability
    )


def evaluate_path(graph, path, cvss):
    total_time = 0.0
    actions = []

    for source, destination in zip(path[:-1], path[1:]):
        parallel_edges = graph.get_edge_data(source, destination)

        candidates = []

        for attributes in parallel_edges.values():
            time_hours = transition_time(attributes, cvss)

            if time_hours is not None:
                candidates.append((time_hours, attributes))

        if not candidates:
            return None

        time_hours, attributes = min(
            candidates,
            key=lambda item: item[0]
        )

        total_time += time_hours

        actions.append(
            attributes.get(
                "cve",
                attributes.get("trust_id", attributes["action"])
            )
        )

    return total_time, actions


def main():
    data, _ = load_network(ROOT / "data" / "network.json")
    graph = build_attack_graph(data)
    simple_graph = nx.DiGraph(graph)
    cvss = load_cvss()

    hosts = {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

    results = []

    for scenario in data["attacker_scenarios"]:
        source = state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )

        for goal in data["goals"]:
            target = state(goal["host"], goal["privilege"])
            impact = hosts[goal["host"]]["criticality"]

            paths = nx.all_simple_paths(
                simple_graph,
                source,
                target,
                cutoff=MAX_PATH_LENGTH
            )

            for path in paths:
                evaluation = evaluate_path(graph, path, cvss)

                if evaluation is None:
                    print(
                        f"Skipped path with missing CVSS data: "
                        f"{' -> '.join(path)}"
                    )
                    continue

                mtao, actions = evaluation
                likelihood = math.exp(
                    -mtao / LIKELIHOOD_HORIZON
                )
                risk = likelihood * impact

                results.append({
                    "scenario": scenario["id"],
                    "goal": goal["id"],
                    "path": " -> ".join(path),
                    "actions": ";".join(actions),
                    "steps": len(path) - 1,
                    "mtao_hours": round(mtao, 2),
                    "likelihood": round(likelihood, 4),
                    "impact": impact,
                    "risk": round(risk, 4)
                })

    results.sort(key=lambda row: row["risk"], reverse=True)

    fields = [
        "scenario", "goal", "path", "actions",
        "steps", "mtao_hours", "likelihood",
        "impact", "risk"
    ]

    with open(RESULT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    print("Attack path risk analysis completed.")
    print(f"Evaluated paths: {len(results)}")

    print("\nPATH RISK RANKING")
    for index, row in enumerate(results, start=1):
        print(
            f"{index}. {row['scenario']} -> {row['goal']} | "
            f"MTAO: {row['mtao_hours']} h | "
            f"Likelihood: {row['likelihood']} | "
            f"Impact: {row['impact']} | "
            f"Risk: {row['risk']}"
        )
        print(f"   {row['path']}")

    print("\nMAXIMUM RISK PER GOAL")

    for goal in data["goals"]:
        risks = [
            row["risk"]
            for row in results
            if row["goal"] == goal["id"]
        ]

        if risks:
            print(f"{goal['id']}: {max(risks):.4f}")
        else:
            print(f"{goal['id']}: No evaluated path")

    print(f"\nSaved to: {RESULT_FILE}")


if __name__ == "__main__":
    main()
