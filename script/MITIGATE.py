
from copy import deepcopy
from pathlib import Path

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"

MAX_PATH_LENGTH = 8


# --------------------------------------------------
# Apply mitigation to a copy of the network
# --------------------------------------------------

def apply_mitigation(data, mitigation):
    modified = deepcopy(data)
    network = modified["network"]

    mitigation_type = mitigation["type"]

    if mitigation_type == "patch":
        targets = {
            tuple(target)
            for target in mitigation["targets"]
        }

        for host in network["hosts"]:
            host["vulnerabilities"] = [
                vulnerability
                for vulnerability in host.get(
                    "vulnerabilities", []
                )
                if (
                    host["id"],
                    vulnerability["cve"]
                ) not in targets
            ]

    elif mitigation_type == "fix_misconfig":
        targets = set(mitigation["targets"])

        for host in network["hosts"]:
            host["misconfigurations"] = [
                misconfig
                for misconfig in host.get(
                    "misconfigurations", []
                )
                if misconfig["id"] not in targets
            ]

    elif mitigation_type == "remove_trust":
        targets = set(mitigation["trusts"])

        network["trust_relations"] = [
            relation
            for relation in network["trust_relations"]
            if relation["id"] not in targets
        ]

    elif mitigation_type == "block_flow":
        hosts = {
            host["id"]: host
            for host in network["hosts"]
        }

        zones = {
            zone["id"]
            for zone in network["zones"]
        }

        def endpoint(value):
            if value in hosts:
                return hosts[value]["zone"], value

            if value in zones:
                return value, "*"

            raise ValueError(
                f"Unknown firewall endpoint: {value}"
            )

        for source, destination, port in mitigation["flows"]:
            source_zone, source_host = endpoint(source)
            target_zone, target_host = endpoint(destination)

            # Explicit deny rules take precedence over allows
            # in AG.firewall_allows().
            network["firewall_rules"].append({
                "src_zone": source_zone,
                "src_host": source_host,
                "dst_zone": target_zone,
                "dst_host": target_host,
                "ports": [port],
                "action": "deny"
            })

    elif mitigation_type == "scale_time":
        # Does not change reachability.
        # The multiplier will be used by the risk model.
        modified["attack_time_multiplier"] = (
            modified.get("attack_time_multiplier", 1.0)
            * float(mitigation["factor"])
        )

    elif mitigation_type == "detect_only":
        # Detection-only intervention:
        # no change to path feasibility or MTAO.
        pass

    else:
        raise ValueError(
            f"Unsupported mitigation type: {mitigation_type}"
        )

    return modified


# --------------------------------------------------
# Evaluate graph reachability and attack paths
# --------------------------------------------------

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


def count_paths(graph, data):
    simple_graph = nx.DiGraph(graph)
    counts = {}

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

            counts[(scenario["id"], goal["id"])] = sum(
                1
                for _ in nx.all_simple_paths(
                    simple_graph,
                    source,
                    target,
                    cutoff=MAX_PATH_LENGTH
                )
            )

    return counts


def evaluate(graph, data):
    path_counts = count_paths(graph, data)

    return {
        "transitions": graph.number_of_edges(),
        "reachable_states": len(
            reachable_states(graph, data)
        ),
        "paths": path_counts,
        "total_paths": sum(path_counts.values()),
        "time_multiplier": data.get(
            "attack_time_multiplier", 1.0
        )
    }


# --------------------------------------------------
# Compare every mitigation independently
# --------------------------------------------------

def main():
    data, _ = load_network(INPUT)

    baseline_graph = build_attack_graph(data)
    baseline = evaluate(baseline_graph, data)

    print("MITIGATION EFFECTIVENESS ANALYSIS")

    print("\nBASELINE")
    print(f"Transitions: {baseline['transitions']}")
    print(
        f"Reachable states: "
        f"{baseline['reachable_states']}"
    )
    print(f"Total goal paths: {baseline['total_paths']}")

    print("\nINDIVIDUAL MITIGATION RESULTS")
    print(
        "ID | Cost | Type | "
        "Transitions | Reachable states | "
        "Goal paths | Time factor"
    )
    print("-" * 100)

    results = []

    for mitigation in data["mitigations"]:
        modified_data = apply_mitigation(
            data,
            mitigation
        )

        modified_graph = build_attack_graph(
            modified_data
        )

        result = evaluate(
            modified_graph,
            modified_data
        )

        results.append((mitigation, result))

        print(
            f"{mitigation['id']} | "
            f"EUR {mitigation['cost']:,} | "
            f"{mitigation['type']} | "
            f"{result['transitions']} | "
            f"{result['reachable_states']} | "
            f"{result['total_paths']} | "
            f"x{result['time_multiplier']:.1f}"
        )

    print("\nMITIGATIONS THAT REDUCE GOAL PATHS")

    found = False

    for mitigation, result in results:
        if result["total_paths"] < baseline["total_paths"]:
            found = True
            print(
                f"{mitigation['id']}: "
                f"{baseline['total_paths']} -> "
                f"{result['total_paths']} paths "
                f"(EUR {mitigation['cost']:,})"
            )

    if not found:
        print("None")

    print("\nBUDGET LIMITS")

    total_cost = sum(
        mitigation["cost"]
        for mitigation in data["mitigations"]
    )

    print(f"Total mitigation catalogue: EUR {total_cost:,}")
    print(f"30% budget: EUR {total_cost * 0.30:,.0f}")
    print(f"60% budget: EUR {total_cost * 0.60:,.0f}")


if __name__ == "__main__":
    main()
