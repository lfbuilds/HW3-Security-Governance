
from pathlib import Path
import time

import networkx as nx

from LOADER import load_network


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output" / "attack_graph.graphml"

PRIVILEGES = ("none", "user", "root")
MAX_PATH_LENGTH = 8

LOCAL_PRIVESC_CVES = {
    "CVE-2021-4034",
    "CVE-2021-3156",
    "CVE-2016-5195",
    "CVE-2022-0847"
}

REMOTE_RCE_CVES = {
    "CVE-2017-5638",
    "CVE-2022-26134",
    "CVE-2018-7600"
}

REMOTE_PRIVESC_CVES = {
    "CVE-2020-1472"
}

TRUST_SERVICES = {
    "ssh-key": ("ssh",),
    "backup-agent-credentials": ("postgres",),
    "ci-deploy-key": ("ssh",),
    "runner-token": ("https",),
    "cached-domain-admin-credentials": ("smb", "netlogon"),
    "domain-admin": ("smb", "ssh"),
    "db-credentials-in-config": ("mysql",)
}

MISCONFIG_ACTIONS = {
    "MC1": "default_credentials",
    "MC2": "ssh_password_guessing"
}


def state(host, privilege):
    return f"{host}:{privilege}"


# --------------------------------------------------
# Firewall reachability
# --------------------------------------------------

def firewall_allows(source, destination, port, data):
    hosts = {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

    source_zone = (
        "internet" if source == "internet"
        else hosts[source]["zone"]
    )

    matching_rules = [
        rule
        for rule in data["network"]["firewall_rules"]
        if rule["src_zone"] == source_zone
        and rule["dst_zone"] == destination["zone"]
        and rule["src_host"] in ("*", source)
        and rule["dst_host"] in ("*", destination["id"])
        and port in rule["ports"]
    ]

    allowed = any(
        rule["action"] == "allow"
        for rule in matching_rules
    )

    denied = any(
        rule["action"] == "deny"
        for rule in matching_rules
    )

    return allowed and not denied


# --------------------------------------------------
# Local privilege escalation
# --------------------------------------------------

def precondition_local(host, vulnerability, privilege):
    if privilege != "user":
        return False

    if vulnerability["cve"] not in LOCAL_PRIVESC_CVES:
        return False

    return any(
        service["name"] == vulnerability["service"]
        and service["port"] == 0
        for service in host["services"]
    )


def postcondition_local(host):
    return state(host["id"], "root")


# --------------------------------------------------
# Remote exploitation
# --------------------------------------------------

def precondition_remote(source, destination, vulnerability, data):
    if vulnerability["cve"] not in (
        REMOTE_RCE_CVES | REMOTE_PRIVESC_CVES
    ):
        return False

    service = next(
        (
            item
            for item in destination["services"]
            if item["name"] == vulnerability["service"]
        ),
        None
    )

    if service is None or service["port"] == 0:
        return False

    return firewall_allows(
        source,
        destination,
        service["port"],
        data
    )


def postcondition_remote(destination, vulnerability):
    privilege = (
        "root"
        if vulnerability["cve"] in REMOTE_PRIVESC_CVES
        else "user"
    )

    return state(destination["id"], privilege)


# --------------------------------------------------
# Trust relationships
# --------------------------------------------------

def precondition_trust(relation, privilege, data):
    hosts = {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

    source = relation["from_host"]
    destination = hosts[relation["to_host"]]

    required = relation.get("requires", "user on source")

    if required == "root on source" and privilege != "root":
        return False

    compatible_services = TRUST_SERVICES.get(
        relation["type"], ()
    )

    for service in destination["services"]:
        if service["name"] not in compatible_services:
            continue

        if service["port"] == 0:
            continue

        if firewall_allows(
            source,
            destination,
            service["port"],
            data
        ):
            return True

    return False


def postcondition_trust(relation):
    # Database credentials do not grant OS privileges.
    if relation["type"] == "db-credentials-in-config":
        return state(relation["to_host"], "db_user")

    return state(
        relation["to_host"],
        relation["grants"]
    )


# --------------------------------------------------
# Misconfigurations
# --------------------------------------------------

def precondition_misconfig(source, destination, misconfig, data):
    if misconfig["id"] not in MISCONFIG_ACTIONS:
        return False

    service = next(
        (
            item
            for item in destination["services"]
            if item["name"] == misconfig["service"]
        ),
        None
    )

    if service is None or service["port"] == 0:
        return False

    return firewall_allows(
        source,
        destination,
        service["port"],
        data
    )


def postcondition_misconfig(destination, misconfig):
    return state(
        destination["id"],
        misconfig["grants"]
    )


# --------------------------------------------------
# Attack graph generation
# --------------------------------------------------

def build_attack_graph(data):
    graph = nx.MultiDiGraph()
    hosts = data["network"]["hosts"]

    # Operating-system privilege states.
    for host in hosts:
        for privilege in PRIVILEGES:
            graph.add_node(
                state(host["id"], privilege),
                host=host["id"],
                privilege=privilege,
                type="privilege_state"
            )

    # Database-level access, separate from OS privileges.
    graph.add_node(
        state("H20", "db_user"),
        host="H20",
        privilege="db_user",
        type="application_privilege_state"
    )

    # External attacker state.
    graph.add_node(
        state("internet", "none"),
        host="internet",
        privilege="none",
        type="attacker_entry"
    )

    # Initial attacker scenarios.
    for scenario in data["attacker_scenarios"]:
        host = scenario.get("entry_host", "internet")

        graph.nodes[
            state(host, scenario["initial_privilege"])
        ]["initial_scenario"] = scenario["id"]

    # Attacker goals.
    for goal in data["goals"]:
        graph.nodes[
            state(goal["host"], goal["privilege"])
        ]["goal"] = goal["id"]

    # Local privilege escalation transitions.
    for host in hosts:
        for vulnerability in host.get("vulnerabilities", []):
            if not precondition_local(
                host, vulnerability, "user"
            ):
                continue

            graph.add_edge(
                state(host["id"], "user"),
                postcondition_local(host),
                action="local_privilege_escalation",
                cve=vulnerability["cve"],
                required_privilege="user",
                resulting_privilege="root"
            )

    sources = ["internet"] + [
        host["id"] for host in hosts
    ]

    # Remote vulnerability exploitation transitions.
    for destination in hosts:
        for vulnerability in destination.get(
            "vulnerabilities", []
        ):
            for source in sources:
                if source == destination["id"]:
                    continue

                if not precondition_remote(
                    source, destination, vulnerability, data
                ):
                    continue

                source_privileges = (
                    ["none"] if source == "internet"
                    else ["user", "root"]
                )

                is_privesc = (
                    vulnerability["cve"] in REMOTE_PRIVESC_CVES
                )

                for privilege in source_privileges:
                    graph.add_edge(
                        state(source, privilege),
                        postcondition_remote(
                            destination,
                            vulnerability
                        ),
                        action=(
                            "remote_privilege_escalation"
                            if is_privesc
                            else "remote_code_execution"
                        ),
                        cve=vulnerability["cve"],
                        required_privilege=privilege,
                        resulting_privilege=(
                            "root" if is_privesc else "user"
                        ),
                        service=vulnerability["service"]
                    )

    # Credential-based trust transitions.
    for relation in data["network"]["trust_relations"]:
        source = relation["from_host"]

        for privilege in ("user", "root"):
            if not precondition_trust(
                relation,
                privilege,
                data
            ):
                continue

            target = postcondition_trust(relation)

            graph.add_edge(
                state(source, privilege),
                target,
                action="credential_based_access",
                trust_id=relation["id"],
                trust_type=relation["type"],
                required_privilege=privilege,
                resulting_privilege=target.split(":")[1]
            )

    # Misconfiguration-based transitions.
    for destination in hosts:
        for misconfig in destination.get(
            "misconfigurations", []
        ):
            for source in sources:
                if source == destination["id"]:
                    continue

                if not precondition_misconfig(
                    source,
                    destination,
                    misconfig,
                    data
                ):
                    continue

                source_privileges = (
                    ["none"] if source == "internet"
                    else ["user", "root"]
                )

                for privilege in source_privileges:
                    graph.add_edge(
                        state(source, privilege),
                        postcondition_misconfig(
                            destination, misconfig
                        ),
                        action=MISCONFIG_ACTIONS[misconfig["id"]],
                        misconfig_id=misconfig["id"],
                        required_privilege=privilege,
                        resulting_privilege=misconfig["grants"],
                        service=misconfig["service"]
                    )

    return graph


# --------------------------------------------------
# Goal reachability
# --------------------------------------------------

def check_goal_reachability(graph, data):
    print("\nGOAL REACHABILITY")

    for scenario in data["attacker_scenarios"]:
        entry_host = scenario.get("entry_host", "internet")

        source = state(
            entry_host,
            scenario["initial_privilege"]
        )

        print(f"\nScenario {scenario['id']} ({source})")

        for goal in data["goals"]:
            target = state(
                goal["host"],
                goal["privilege"]
            )

            if nx.has_path(graph, source, target):
                path = nx.shortest_path(
                    graph,
                    source,
                    target
                )

                print(
                    f"{goal['id']}: REACHABLE "
                    f"({len(path) - 1} steps)"
                )
                print("  " + " -> ".join(path))
            else:
                print(f"{goal['id']}: NOT REACHABLE")


# --------------------------------------------------
# Attack path enumeration
# --------------------------------------------------

def enumerate_attack_paths(graph, data, cutoff=MAX_PATH_LENGTH):
    print("\nATTACK PATH ENUMERATION")

    # Count distinct sequences of privilege states.
    simple_graph = nx.DiGraph(graph)

    for scenario in data["attacker_scenarios"]:
        entry_host = scenario.get("entry_host", "internet")

        source = state(
            entry_host,
            scenario["initial_privilege"]
        )

        for goal in data["goals"]:
            target = state(
                goal["host"],
                goal["privilege"]
            )

            start_time = time.perf_counter()

            paths = list(
                nx.all_simple_paths(
                    simple_graph,
                    source=source,
                    target=target,
                    cutoff=cutoff
                )
            )

            elapsed = time.perf_counter() - start_time

            print(
                f"{scenario['id']} -> {goal['id']}: "
                f"{len(paths)} paths, "
                f"{elapsed:.6f} seconds"
            )

            for index, path in enumerate(
                paths[:3], start=1
            ):
                print(
                    f"  Path {index}: "
                    + " -> ".join(path)
                )


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():
    data, _ = load_network(INPUT)
    graph = build_attack_graph(data)

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    nx.write_graphml(graph, OUTPUT)

    print("Attack graph state model generated.")
    print(f"Privilege states: {graph.number_of_nodes()}")
    print(f"Attack transitions: {graph.number_of_edges()}")

    print("\nAttacker scenarios:")
    for scenario in data["attacker_scenarios"]:
        host = scenario.get("entry_host", "internet")
        print(
            f"{scenario['id']}: "
            f"{state(host, scenario['initial_privilege'])}"
        )

    print("\nGoals:")
    for goal in data["goals"]:
        print(
            f"{goal['id']}: "
            f"{state(goal['host'], goal['privilege'])}"
        )

    check_goal_reachability(graph, data)
    enumerate_attack_paths(graph, data)


if __name__ == "__main__":
    main()
