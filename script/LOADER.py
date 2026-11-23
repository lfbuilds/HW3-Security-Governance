
import json
import sys
from pathlib import Path


class ValidationError(Exception):
    """Raised when the network configuration is invalid."""
    pass


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def validate_network(data):
    # Check the main JSON sections.
    require(isinstance(data, dict), "The root must be a JSON object.")

    for key in ("network", "attacker_scenarios", "goals", "mitigations"):
        require(key in data, f"Missing required section: {key}")

    network = data["network"]
    require(isinstance(network, dict), "'network' must be an object.")

    for key in ("zones", "hosts", "firewall_rules",
                "trust_relations", "data_flows"):
        require(isinstance(network.get(key), list),
                f"'network.{key}' must be a list.")

    zones = {}
    hosts = {}

    # Validate zones and unique identifiers.
    for zone in network["zones"]:
        require(isinstance(zone, dict), "Invalid zone entry.")
        zone_id = zone.get("id")
        require(isinstance(zone_id, str) and zone_id,
                "A zone has an invalid ID.")
        require(zone_id not in zones, f"Duplicate zone: {zone_id}")
        require(isinstance(zone.get("trusted"), bool),
                f"Invalid trust flag for zone {zone_id}")
        zones[zone_id] = zone

    # Validate hosts, services, and vulnerabilities.
    for host in network["hosts"]:
        require(isinstance(host, dict), "Invalid host entry.")
        host_id = host.get("id")
        require(isinstance(host_id, str) and host_id,
                "A host has an invalid ID.")
        require(host_id not in hosts, f"Duplicate host: {host_id}")
        require(host.get("zone") in zones,
                f"Unknown zone for host {host_id}")
        require(isinstance(host.get("criticality"), int)
                and 1 <= host["criticality"] <= 5,
                f"Invalid criticality for {host_id}")

        services = host.get("services")
        require(isinstance(services, list),
                f"Invalid services for {host_id}")

        service_names = set()
        for service in services:
            require(isinstance(service, dict),
                    f"Invalid service on {host_id}")
            name = service.get("name")
            port = service.get("port")
            require(isinstance(name, str) and name,
                    f"Invalid service name on {host_id}")
            require(isinstance(port, int) and not isinstance(port, bool)
                    and 0 <= port <= 65535,
                    f"Invalid service port on {host_id}")
            service_names.add(name)

        for vulnerability in host.get("vulnerabilities", []):
            require(isinstance(vulnerability, dict),
                    f"Invalid vulnerability on {host_id}")
            require(isinstance(vulnerability.get("cve"), str)
                    and vulnerability["cve"].startswith("CVE-"),
                    f"Invalid CVE on {host_id}")
            require(vulnerability.get("service") in service_names,
                    f"Unknown vulnerable service on {host_id}")

        hosts[host_id] = host

    # Validate firewall rules and their endpoints.
    for index, rule in enumerate(network["firewall_rules"], start=1):
        source_zone = rule.get("src_zone")
        target_zone = rule.get("dst_zone")

        require(source_zone in zones and target_zone in zones,
                f"Firewall rule {index}: unknown zone")

        for prefix, zone_id in (("src", source_zone),
                                ("dst", target_zone)):
            host_id = rule.get(prefix + "_host")
            require(host_id == "*" or host_id in hosts,
                    f"Firewall rule {index}: unknown {prefix} host")
            if host_id != "*":
                require(hosts[host_id]["zone"] == zone_id,
                        f"Firewall rule {index}: host-zone mismatch")

        ports = rule.get("ports")
        require(isinstance(ports, list) and bool(ports),
                f"Firewall rule {index}: invalid ports")
        require(all(isinstance(p, int) and not isinstance(p, bool)
                    and 1 <= p <= 65535 for p in ports),
                f"Firewall rule {index}: invalid port number")
        require(rule.get("action") in ("allow", "deny"),
                f"Firewall rule {index}: unknown action")

    # Validate trust relationships.
    trust_ids = set()
    for trust in network["trust_relations"]:
        trust_id = trust.get("id")
        require(isinstance(trust_id, str) and trust_id
                and trust_id not in trust_ids,
                f"Invalid or duplicate trust ID: {trust_id}")
        trust_ids.add(trust_id)
        require(trust.get("from_host") in hosts
                and trust.get("to_host") in hosts,
                f"Trust {trust_id}: unknown host")

    # Validate data flows and external entities.
    external_entities = {"ext-customer", "ext-partner", "ext-employee"}
    flow_ids = set()

    for flow in network["data_flows"]:
        flow_id = flow.get("id")
        require(isinstance(flow_id, str) and flow_id
                and flow_id not in flow_ids,
                f"Invalid or duplicate flow ID: {flow_id}")
        flow_ids.add(flow_id)
        for endpoint in ("src", "dst"):
            require(flow.get(endpoint) in hosts or
                    flow.get(endpoint) in external_entities,
                    f"Flow {flow_id}: unknown {endpoint}")

    # Validate attacker scenarios and goals.
    for scenario in data["attacker_scenarios"]:
        if "entry_host" in scenario:
            require(scenario["entry_host"] in hosts,
                    f"Unknown attacker entry host: {scenario['entry_host']}")
        if "entry_zone" in scenario:
            require(scenario["entry_zone"] in zones,
                    f"Unknown attacker entry zone: {scenario['entry_zone']}")

    for goal in data["goals"]:
        require(goal.get("host") in hosts,
                f"Unknown goal host: {goal.get('host')}")

    # Validate mitigation IDs and costs.
    mitigation_ids = set()
    for mitigation in data["mitigations"]:
        mid = mitigation.get("id")
        require(isinstance(mid, str) and mid
                and mid not in mitigation_ids,
                f"Invalid or duplicate mitigation ID: {mid}")
        mitigation_ids.add(mid)
        cost = mitigation.get("cost")
        require(isinstance(cost, (int, float))
                and not isinstance(cost, bool) and cost >= 0,
                f"Invalid mitigation cost: {mid}")

    return {
        "zones": len(zones),
        "hosts": len(hosts),
        "firewall_rules": len(network["firewall_rules"]),
        "trust_relations": len(network["trust_relations"]),
        "data_flows": len(network["data_flows"]),
        "unique_cves": len({
            v["cve"] for h in hosts.values()
            for v in h.get("vulnerabilities", [])
        })
    }


def load_network(path):
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, UnicodeError) as error:
        raise ValidationError(f"Cannot read input: {error}")
    except json.JSONDecodeError as error:
        raise ValidationError(
            f"Malformed JSON at line {error.lineno}, "
            f"column {error.colno}: {error.msg}"
        )

    summary = validate_network(data)
    return data, summary


if __name__ == "__main__":
    input_path = (
        Path(sys.argv[1]) if len(sys.argv) > 1
        else Path(__file__).resolve().parent.parent / "data" / "network.json"
    )

    try:
        network_data, summary = load_network(input_path)
        print("Network configuration successfully validated.")
        for name, value in summary.items():
            print(f"{name}: {value}")
    except ValidationError as error:
        print(f"VALIDATION ERROR: {error}", file=sys.stderr)
        sys.exit(1)
