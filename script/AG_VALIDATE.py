
from collections import Counter
from pathlib import Path
import csv

import networkx as nx

from LOADER import load_network
from AG import build_attack_graph, state


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output" / "attack_graph_validation.csv"


def classify_transition(attributes):
    action = attributes.get("action", "")
    cve = attributes.get("cve", "")
    trust_id = attributes.get("trust_id", "")
    misconfig_id = attributes.get("misconfig_id", "")

    if action == "local_privilege_escalation":
        return (
            "CONDITIONAL",
            "Requires an existing OS user session and "
            "successful local exploitation."
        )

    if action == "remote_privilege_escalation":
        return (
            "CONDITIONAL",
            "Network access and a vulnerable service are "
            "necessary, but exploitation is not guaranteed."
        )

    if action == "remote_code_execution":
        return (
            "CONDITIONAL",
            "Requires successful exploitation of the "
            "reachable vulnerable service."
        )

    if action == "credential_based_access":
        if trust_id == "T9":
            return (
                "CONDITIONAL",
                "Database credentials grant db_user access, "
                "not operating-system access."
            )

        return (
            "CONDITIONAL",
            "Declared trust relation; use of credentials "
            "still depends on authentication succeeding."
        )

    if misconfig_id == "MC1":
        return (
            "CONDITIONAL",
            "Default credentials are declared; "
            "authentication must succeed."
        )

    if misconfig_id == "MC2":
        return (
            "STRONG_ASSUMPTION",
            "No SSH lockout does not guarantee that "
            "a valid password can be guessed."
        )

    return (
        "REVIEW",
        f"Unrecognized transition: {action}, CVE={cve}"
    )


def main():
    data, _ = load_network(INPUT)
    graph = build_attack_graph(data)

    sources = {
        state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )
        for scenario in data["attacker_scenarios"]
    }

    reachable = set(sources)

    for source in sources:
        reachable.update(nx.descendants(graph, source))

    rows = []

    for source, destination, key, attributes in graph.edges(
        keys=True,
        data=True
    ):
        status, explanation = classify_transition(attributes)

        rows.append({
            "source": source,
            "destination": destination,
            "action": attributes.get("action", ""),
            "cve": attributes.get("cve", ""),
            "trust_id": attributes.get("trust_id", ""),
            "misconfig_id": attributes.get("misconfig_id", ""),
            "reachable_from_scenario": (
                "YES" if source in reachable else "NO"
            ),
            "validation_status": status,
            "explanation": explanation
        })

    fields = [
        "source",
        "destination",
        "action",
        "cve",
        "trust_id",
        "misconfig_id",
        "reachable_from_scenario",
        "validation_status",
        "explanation"
    ]

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    action_counts = Counter(
        row["action"] for row in rows
    )

    status_counts = Counter(
        row["validation_status"] for row in rows
    )

    reachable_edges = [
        row for row in rows
        if row["reachable_from_scenario"] == "YES"
    ]

    print("ATTACK GRAPH VALIDATION")
    print(f"Total states: {graph.number_of_nodes()}")
    print(f"Total transitions: {graph.number_of_edges()}")
    print(f"Reachable states: {len(reachable)}")
    print(f"Transitions from reachable states: {len(reachable_edges)}")

    print("\nTRANSITIONS BY ACTION")
    for action, count in sorted(action_counts.items()):
        print(f"{action}: {count}")

    print("\nVALIDATION CLASSIFICATION")
    for status, count in sorted(status_counts.items()):
        print(f"{status}: {count}")

    print("\nSTRONG ASSUMPTIONS REACHABLE BY ATTACKERS")
    for row in reachable_edges:
        if row["validation_status"] == "STRONG_ASSUMPTION":
            print(
                f"{row['source']} -> {row['destination']} "
                f"[{row['misconfig_id']}]"
            )

    print("\nT9 DATABASE PRIVILEGE CHECK")
    t9_edges = [
        row for row in rows
        if row["trust_id"] == "T9"
    ]

    if not t9_edges:
        print("No T9 transitions found.")
    else:
        for row in t9_edges:
            valid = row["destination"].endswith(":db_user")
            print(
                f"{row['source']} -> {row['destination']}: "
                f"{'PASS' if valid else 'FAIL'}"
            )

    print(f"\nSaved to: {OUTPUT}")


if __name__ == "__main__":
    main()
