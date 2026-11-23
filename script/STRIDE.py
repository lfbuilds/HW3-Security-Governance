
import csv
from pathlib import Path

from LOADER import load_network

ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output" / "stride_threats.csv"

PROPERTIES = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Accountability",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization"
}

# Host-specific threat templates based on declared CVEs.
# These describe candidate threats, not confirmed exploitability.
VULNERABILITY_RULES = {
    "CVE-2021-41773": (
        "Information Disclosure",
        "Potential unauthorized file access through vulnerable Apache httpd"
    ),
    "CVE-2019-11510": (
        "Information Disclosure",
        "Potential disclosure of sensitive VPN appliance files"
    ),
    "CVE-2011-2523": (
        "Tampering",
        "Potential unauthorized command execution through vulnerable FTP software"
    ),
    "CVE-2017-5638": (
        "Tampering",
        "Potential unauthorized application modification following remote code execution"
    ),
    "CVE-2012-2122": (
        "Spoofing",
        "Potential MySQL authentication bypass"
    ),
    "CVE-2016-5195": (
        "Elevation of Privilege",
        "Potential local privilege escalation through Dirty COW"
    ),
    "CVE-2021-4034": (
        "Elevation of Privilege",
        "Potential local privilege escalation through polkit"
    ),
    "CVE-2022-0847": (
        "Elevation of Privilege",
        "Potential local privilege escalation through Dirty Pipe"
    ),
    "CVE-2021-44228": (
        "Tampering",
        "Potential code execution through vulnerable Log4j processing"
    ),
    "CVE-2021-43798": (
        "Information Disclosure",
        "Potential unauthorized file disclosure through Grafana"
    ),
    "CVE-2020-1472": (
        "Elevation of Privilege",
        "Potential domain controller compromise through vulnerable Netlogon authentication"
    )
}


def generate_threats(data):
    network = data["network"]
    hosts = {h["id"]: h for h in network["hosts"]}
    flows = network["data_flows"]
    threats = []

    # Match the scope of the generated Level-1 DFD.
    used_hosts = set(hosts)

    def zone_of(endpoint):
        if endpoint.startswith("ext-"):
            return "internet"
        return hosts[endpoint]["zone"]

    def add(element, category, description, boundary, evidence):
        threats.append({
            "id": f"TH-{len(threats) + 1:03d}",
            "element": element,
            "stride_category": category,
            "violated_property": PROPERTIES[category],
            "description": description,
            "trust_boundary_crossed": boundary,
            "evidence": evidence,
            "status": "candidate"
        })

    # Threats associated with data flows.
    for flow in flows:
        src_zone = zone_of(flow["src"])
        dst_zone = zone_of(flow["dst"])

        boundary = (
            f"{src_zone} -> {dst_zone}"
            if src_zone != dst_zone else "None"
        )

        protocol = flow["protocol"].upper()

        # HTTP and traditional FTP do not provide
        # transport encryption by themselves.
        if protocol in ("HTTP", "FTP"):
            add(
                flow["id"],
                "Information Disclosure",
                f"Potential interception of {flow['data']} in transit",
                boundary,
                f"Declared {protocol} data flow"
            )

            add(
                flow["id"],
                "Tampering",
                f"Potential unauthorized modification of {flow['data']} in transit",
                boundary,
                f"Declared {protocol} data flow"
            )

    # Threats associated with vulnerable DFD components.
    for host_id in sorted(used_hosts):
        host = hosts[host_id]

        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability["cve"]

            if cve not in VULNERABILITY_RULES:
                continue

            category, description = VULNERABILITY_RULES[cve]

            add(
                host_id,
                category,
                description,
                "None (host-level threat)",
                cve
            )

    # Threats associated with declared misconfigurations.
    MISCONFIG_RULES = {
        "MC1": (
            "Spoofing",
            "Potential unauthorized access using default administrator credentials"
        ),
        "MC2": (
            "Spoofing",
            "Potential account impersonation through repeated SSH password attempts"
        )
    }

    for host_id, host in hosts.items():
        for misconfig in host.get("misconfigurations", []):
            mc_id = misconfig["id"]

            if mc_id in MISCONFIG_RULES:
                category, description = MISCONFIG_RULES[mc_id]

                add(
                    host_id,
                    category,
                    description,
                    "None (host-level threat)",
                    mc_id
                )

    # Availability threat on an explicitly Internet-exposed service.
    public_web_exposed = any(
        rule["src_zone"] == "internet"
        and rule["dst_host"] == "H01"
        and rule["action"] == "allow"
        and 443 in rule["ports"]
        for rule in network["firewall_rules"]
    )

    if public_web_exposed:
        add(
            "H01",
            "Denial of Service",
            "Potential service disruption caused by excessive requests to the public web application",
            "internet -> dmz",
            "Internet access to H01 on TCP/HTTPS port 443 (transport protocol assumed)"
        )

    return threats


def save_threats(threats):
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "id",
        "element",
        "stride_category",
        "violated_property",
        "description",
        "trust_boundary_crossed",
        "evidence",
        "status"
    ]

    with open(OUTPUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(threats)


def main():
    data, _ = load_network(INPUT)
    threats = generate_threats(data)
    save_threats(threats)

    print("STRIDE threat enumeration completed.")
    print(f"Threat candidates generated: {len(threats)}")

    for category in PROPERTIES:
        count = sum(
            t["stride_category"] == category for t in threats
        )
        print(f"{category}: {count}")

    print(f"Saved to: {OUTPUT}")


if __name__ == "__main__":
    main()
