
from functools import lru_cache
from pathlib import Path
import math

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state
from MITIGATE import apply_mitigation
from RISK import load_cvss, transition_time


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
CUTOFF = 8
HORIZON = 168.0

EXPLOIT_ACTIONS = {
    "local_privilege_escalation",
    "remote_privilege_escalation",
    "remote_code_execution"
}


def edge_signature(u, v, attrs):
    return (
        u, v,
        attrs.get("action", ""),
        attrs.get("cve", ""),
        attrs.get("trust_id", ""),
        attrs.get("misconfig_id", "")
    )


def main():
    data, _ = load_network(INPUT)
    mitigations = data["mitigations"]
    cvss = load_cvss()

    base = build_attack_graph(data)
    edges = [
        (u, v, attrs)
        for u, v, attrs in base.edges(data=True)
    ]

    signatures = [
        edge_signature(u, v, attrs)
        for u, v, attrs in edges
    ]

    if len(signatures) != len(set(signatures)):
        raise ValueError(
            "Duplicate edge signatures: refine edge identity."
        )

    edge_index = {
        signature: i
        for i, signature in enumerate(signatures)
    }

    adjacency = {}
    parallel = {}

    for i, (u, v, attrs) in enumerate(edges):
        adjacency.setdefault(u, []).append((v, i))
        parallel.setdefault((u, v), []).append((i, attrs))

    # Determine removed edges for every mitigation.
    removal_masks = []

    for mitigation in mitigations:
        modified = apply_mitigation(data, mitigation)
        modified_graph = build_attack_graph(modified)

        remaining = {
            edge_signature(u, v, attrs)
            for u, v, attrs
            in modified_graph.edges(data=True)
        }

        unexpected = remaining - set(edge_index)

        if unexpected:
            raise ValueError(
                f"{mitigation['id']} creates unexpected edges: "
                f"{unexpected}"
            )

        removed = 0

        for signature, i in edge_index.items():
            if signature not in remaining:
                removed |= 1 << i

        removal_masks.append(removed)

    # Initial attacker states and target states.
    sources = [
        state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )
        for scenario in data["attacker_scenarios"]
    ]

    host_criticality = {
        host["id"]: host["criticality"]
        for host in data["network"]["hosts"]
    }

    goals = [
        (
            goal["id"],
            state(goal["host"], goal["privilege"]),
            host_criticality[goal["host"]]
        )
        for goal in data["goals"]
    ]

    # Enumerate candidate state paths once.
    simple_graph = nx.DiGraph(base)
    candidate_paths = []

    for source in sources:
        for goal_id, target, impact in goals:
            for path in nx.all_simple_paths(
                simple_graph, source, target, cutoff=CUTOFF
            ):
                steps = [
                    parallel[(u, v)]
                    for u, v in zip(path[:-1], path[1:])
                ]
                candidate_paths.append(
                    (goal_id, impact, steps)
                )

    @lru_cache(maxsize=None)
    def evaluate(removed_mask, time_factor):
        # Determine states reachable after removals.
        visited = set(sources)
        queue = list(sources)

        while queue:
            u = queue.pop()

            for v, edge_id in adjacency.get(u, []):
                if removed_mask & (1 << edge_id):
                    continue

                if v not in visited:
                    visited.add(v)
                    queue.append(v)

        # Evaluate remaining candidate paths.
        goal_risks = {
            goal_id: 0.0
            for goal_id, _, _ in goals
        }

        for goal_id, impact, steps in candidate_paths:
            total_time = 0.0
            feasible = True

            for alternatives in steps:
                durations = []

                for edge_id, attrs in alternatives:
                    if removed_mask & (1 << edge_id):
                        continue

                    duration = transition_time(attrs, cvss)

                    if duration is None:
                        continue

                    if attrs.get("action") in EXPLOIT_ACTIONS:
                        duration *= time_factor

                    durations.append(duration)

                if not durations:
                    feasible = False
                    break

                total_time += min(durations)

            if feasible:
                risk = impact * math.exp(
                    -total_time / HORIZON
                )

                goal_risks[goal_id] = max(
                    goal_risks[goal_id], risk
                )

        return (
            round(max(goal_risks.values(), default=0), 8),
            len(visited),
            goal_risks
        )

    n = len(mitigations)
    costs = [m["cost"] for m in mitigations]
    total = sum(costs)
    budgets = [round(total * p) for p in (0.30, 0.60)]

    scale_index = next(
        (
            i for i, m in enumerate(mitigations)
            if m["id"] == "M14"
        ),
        None
    )

    def properties(mask):
        spent = 0
        removed = 0

        for i in range(n):
            if mask & (1 << i):
                spent += costs[i]
                removed |= removal_masks[i]

        factor = (
            2.0
            if scale_index is not None
            and mask & (1 << scale_index)
            else 1.0
        )

        risk, reachable, goal_risks = evaluate(
            removed, factor
        )

        return spent, risk, reachable, goal_risks

    def objective(mask):
        spent, risk, reachable, _ = properties(mask)

        # Lexicographic objective:
        # 1. lower risk
        # 2. fewer reachable states
        # 3. lower spending
        return (risk, reachable, spent)

    def greedy(budget):
        selected = 0

        while True:
            current = objective(selected)
            best_mask = None
            best_score = current

            for i in range(n):
                bit = 1 << i

                if selected & bit:
                    continue

                candidate = selected | bit
                spent, _, _, _ = properties(candidate)

                if spent > budget:
                    continue

                score = objective(candidate)

                if score < best_score:
                    best_score = score
                    best_mask = candidate

            if best_mask is None:
                break

            selected = best_mask

        return selected

    def exact(budget):
        best_mask = 0
        best_score = objective(0)

        # Exhaustive search over all 2^18 subsets.
        for mask in range(1, 1 << n):
            spent, risk, reachable, _ = properties(mask)

            if spent > budget:
                continue

            score = (risk, reachable, spent)

            if score < best_score:
                best_score = score
                best_mask = mask

        return best_mask

    def show(label, mask):
        spent, risk, reachable, goal_risks = properties(mask)
        chosen = [
            m["id"]
            for i, m in enumerate(mitigations)
            if mask & (1 << i)
        ]

        print(f"\n{label}")
        print("Selected:", ", ".join(chosen) if chosen else "None")
        print(f"Cost: EUR {spent:,}")
        print(f"Maximum goal risk: {risk:.4f}")
        print(f"Reachable states: {reachable}")

        for goal_id, value in goal_risks.items():
            print(f"  {goal_id}: {value:.4f}")

    print("MITIGATION OPTIMIZATION")
    print(f"Mitigations: {n}")
    print(f"Candidate goal paths: {len(candidate_paths)}")

    show("BASELINE", 0)

    for percentage, budget in zip((30, 60), budgets):
        print(f"\n{'=' * 50}")
        print(f"BUDGET {percentage}%: EUR {budget:,}")

        greedy_solution = greedy(budget)
        exact_solution = exact(budget)

        show("GREEDY", greedy_solution)
        show("EXACT", exact_solution)


if __name__ == "__main__":
    main()
