
import csv
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "output"
CATALOGUES = ROOT / "data" / "catalogues"
NS = {"c": "http://capec.mitre.org/capec-3"}


def load_capec_attack():
    root = ET.parse(CATALOGUES / "capec-3.9.xml").getroot()
    mappings = defaultdict(set)

    for pattern in root.findall(".//c:Attack_Pattern", NS):
        capec_id = "CAPEC-" + pattern.attrib["ID"]

        for entry in pattern.findall(
            "./c:Taxonomy_Mappings/c:Taxonomy_Mapping", NS
        ):
            if entry.attrib.get("Taxonomy_Name", "").upper() != "ATTACK":
                continue

            raw_id = entry.findtext("c:Entry_ID", default="", namespaces=NS)
            raw_id = raw_id.strip().upper()

            # Older CAPEC entries may omit the leading T.
            technique_id = raw_id if raw_id.startswith("T") else "T" + raw_id

            if re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
                mappings[capec_id].add(technique_id)

    return mappings


def load_attack_techniques():
    with open(
        CATALOGUES / "enterprise-attack-20.1.json",
        encoding="utf-8"
    ) as file:
        bundle = json.load(file)

    techniques = {}

    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        ids = [
            ref["external_id"]
            for ref in obj.get("external_references", [])
            if ref.get("source_name") == "mitre-attack"
            and ref.get("external_id", "").startswith("T")
        ]

        tactics = sorted({
            phase["phase_name"]
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        })

        for technique_id in ids:
            techniques[technique_id] = {
                "name": obj.get("name", ""),
                "tactics": tactics
            }

    return techniques


def main():
    capec_attack = load_capec_attack()
    techniques = load_attack_techniques()

    with open(
        OUTPUT / "cve_cwe_capec_mapping.csv",
        newline="",
        encoding="utf-8"
    ) as file:
        source_rows = list(csv.DictReader(file))

    results = []

    for row in source_rows:
        capec_id = row["capec"]
        attack_ids = sorted(capec_attack.get(capec_id, set()))

        if not capec_id:
            status = row["status"]
        elif not attack_ids:
            status = "no_attack_mapping"
        else:
            status = "mapped"

        if not attack_ids:
            results.append({
                **row,
                "attack_id": "",
                "attack_name": "",
                "tactics": "",
                "status": status
            })
            continue

        for attack_id in attack_ids:
            technique = techniques.get(attack_id)

            results.append({
                **row,
                "attack_id": attack_id,
                "attack_name": technique["name"] if technique else "",
                "tactics": ";".join(technique["tactics"]) if technique else "",
                "status": "mapped" if technique else "not_in_attack_version"
            })

    path = OUTPUT / "cve_cwe_capec_attack_mapping.csv"

    fields = [
        "cve", "cwe", "capec", "capec_name",
        "attack_id", "attack_name", "tactics", "status"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    cves = {row["cve"] for row in source_rows}
    mapped = {
        row["cve"] for row in results
        if row["status"] == "mapped"
    }
    attack_ids = {
        row["attack_id"] for row in results
        if row["status"] == "mapped"
    }

    print("CAPEC-ATT&CK mapping completed.")
    print(f"Total CVEs: {len(cves)}")
    print(f"CVEs mapped to ATT&CK: {len(mapped)}")
    print(f"CVEs without ATT&CK: {len(cves - mapped)}")
    print(f"Unique ATT&CK techniques: {len(attack_ids)}")
    print(f"Total mapping rows: {len(results)}")

    print("\nCVEs without ATT&CK mapping:")
    for cve in sorted(cves - mapped):
        print(cve)

    print(f"\nSaved to: {path}")


if __name__ == "__main__":
    main()
