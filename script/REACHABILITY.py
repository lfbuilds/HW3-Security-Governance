
import csv
from pathlib import Path

from LOADER import load_network


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output"


def rule_matches(rule, source, destination, hosts):
    source_zone = (
        "internet" if source == "internet"
        else hosts[source]["zone"]
    )
    destination_zone = hosts[destination]["zone"]

    return (
        rule["src_zone"] == source_zone
        and rule["dst_zone"] == destination_zone
        and rule["src_host"] in ("*", source)
        and rule["dst_host"] in ("*", destination)
    )


def build_reachability(data):
    network = data["network"]
    hosts = {host["id"]: host for host in network["hosts"]}
    rules = network["firewall_rules"]

    sources = ["internet"] + sorted(hosts)
    destinations = sorted(hosts)

    matrix = {
        source: {destination: 0 for destination in destinations}
        for source in sources
    }

    details = []

    for source in sources:
        for destination in destinations:
            if source == destination:
                continue

            services = hosts[destination]["services"]

            # Port 0 represents a local component, not
            # a remotely accessible network service.
            service_ports = {
                service["port"] for service in services
                if service["port"] > 0
            }

            for port in sorted(service_ports):
                matching = [
                    rule for rule in rules
                    if rule_matches(rule, source, destination, hosts)
                    and port in rule["ports"]
                ]

                # Explicit deny takes precedence over allow.
                denied = any(
                    rule["action"] == "deny" for rule in matching
                )
                allowed = any(
                    rule["action"] == "allow" for rule in matching
                )

                if allowed and not denied:
                    matrix[source][destination] = 1
                    details.append({
                        "source": source,
                        "destination": destination,
                        "port": port
                    })

    return matrix, details


def export_results(matrix, details):
    OUTPUT.mkdir(parents=True, exist_ok=True)

    destinations = sorted(next(iter(matrix.values())))

    with open(
        OUTPUT / "reachability_matrix.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.writer(file)
        writer.writerow(["source"] + destinations)

        for source, row in matrix.items():
            writer.writerow(
                [source] + [row[d] for d in destinations]
            )

    with open(
        OUTPUT / "reachable_services.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["source", "destination", "port"]
        )
        writer.writeheader()
        writer.writerows(details)


def main():
    data, _ = load_network(INPUT)

    matrix, details = build_reachability(data)
    export_results(matrix, details)

    reachable_pairs = sum(
        value for row in matrix.values() for value in row.values()
    )

    print("Reachability analysis completed.")
    print(f"Sources: {len(matrix)}")
    print(f"Destinations: {len(next(iter(matrix.values())))}")
    print(f"Reachable source-destination pairs: {reachable_pairs}")
    print(f"Reachable source-destination-port entries: {len(details)}")
    print("Files saved in output/")


if __name__ == "__main__":
    main()
