
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from LOADER import load_network

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CATALOGUES = DATA / "catalogues"


def main():
    # Read and validate the network configuration.
    network, _ = load_network(DATA / "network.json")

    cves = sorted({
        vulnerability["cve"]
        for host in network["network"]["hosts"]
        for vulnerability in host.get("vulnerabilities", [])
    })

    # Validate the ATT&CK JSON catalogue.
    with open(
        CATALOGUES / "enterprise-attack-20.1.json",
        encoding="utf-8"
    ) as file:
        attack = json.load(file)

    # Validate the CAPEC XML catalogue.
    capec = ET.parse(CATALOGUES / "capec-3.9.xml")

    print("Catalogue validation completed.")
    print(f"Unique network CVEs: {len(cves)}")
    print(f"ATT&CK STIX objects: {len(attack['objects'])}")
    print(f"CAPEC root element: {capec.getroot().tag}")

    print("\nCVE identifiers:")
    for cve in cves:
        print(cve)


if __name__ == "__main__":
    main()
